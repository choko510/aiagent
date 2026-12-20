"""CAMP-K Phase K2 Backend Privacy Engine (SPEC-GAP-0105, R16-01..R16-05).

Implements:
- R16-01: Privacy Job Authority Closure (live DB RBAC, active user/membership check,
          bound single-use expiring confirm tokens, admin audit trail, legal-hold lock)
- R16-02: Durable Multi-Store Erasure (`privacy_erasure_steps`, `privacy_erasure_tombstones`,
          post-commit blob unlink with resume/retry, strict verified completion)
- R16-03: Authoritative Privacy Data Inventory (`PRIVACY_DATA_INVENTORY`) aligned 1:1 with PG tables
- R16-04: Async & Streaming DSAR Export (bounded batching -> gzip JSONL artifact, cancel, download,
          output quota, ResourceGovernor admission, restart recovery)
- R16-05: Opt-in Retention Scheduler & Legal Hold (expiry, cascade/strict scope propagation,
          durable `privacy_retention_cursors`, production worker maintenance tick)
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import psycopg
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes

from . import audit, metrics
from .db import Database, Row
from .resources import ResourceExhaustedError, ResourceGovernor

SubjectType = Literal["user", "workspace", "tenant"]
PrivacyJobKind = Literal["dsar_export", "erasure", "retention_gc"]
PrivacyJobStatus = Literal[
    "previewed",
    "queued",
    "running",
    "partial",
    "retryable",
    "completed",
    "blocked_legal_hold",
    "cancelled",
    "failed",
]
RetentionCategory = Literal[
    "messages",
    "runs",
    "domain_events",
    "artifacts",
    "memories",
    "audit_logs",
    "privacy_jobs",
]
ErasureMode = Literal["delete", "anonymize", "retain_with_justification"]
ExportMode = Literal[
    "stream_jsonl", "metadata_redacted", "excluded_binary", "excluded_derived_index", "excluded_compliance_log"
]
ScopePropagation = Literal["cascade", "strict"]
StorageKind = Literal["postgres", "blob_store", "tombstone_log", "audit_log"]

VALID_SUBJECT_TYPES: frozenset[str] = frozenset({"user", "workspace", "tenant"})
VALID_JOB_KINDS: frozenset[str] = frozenset({"dsar_export", "erasure", "retention_gc"})
VALID_JOB_STATUSES: frozenset[str] = frozenset(
    {
        "previewed",
        "queued",
        "running",
        "partial",
        "retryable",
        "completed",
        "blocked_legal_hold",
        "cancelled",
        "failed",
    }
)
VALID_RETENTION_CATEGORIES: frozenset[str] = frozenset(
    {"messages", "runs", "domain_events", "artifacts", "memories", "audit_logs", "privacy_jobs"}
)
SUPPORTED_RETENTION_CATEGORY_TARGETS: dict[str, tuple[str, ...]] = {
    "messages": ("agent.ui_messages", "agent.ui_notes"),
    "artifacts": (
        "agent.web_extraction_artifacts",
        "agent.generated_artifacts",
        "agent.mmi_artifacts",
        "agent.vision_consents",
        "agent.mmi_job_vision_bindings",
        "agent.canonical_observations",
        "agent.canonical_evidence",
        "agent.canonical_evidence_claim_edges",
        "agent.canonical_evidence_projections",
    ),
    "memories": ("agent.memory_records",),
}
SUPPORTED_RETENTION_CATEGORIES: frozenset[str] = frozenset(SUPPORTED_RETENTION_CATEGORY_TARGETS.keys())
RETAINED_NON_DELETABLE_CATEGORIES: frozenset[str] = VALID_RETENTION_CATEGORIES - SUPPORTED_RETENTION_CATEGORIES
VALID_SCOPE_PROPAGATIONS: frozenset[str] = frozenset({"cascade", "strict"})
PRIVACY_ADMIN_ROLES: frozenset[str] = frozenset({"admin", "owner", "compliance", "system"})

MAX_RETENTION_DAYS = 3650
MIN_RETENTION_DAYS = 1
MAX_GC_BATCH_LIMIT = 10_000
DEFAULT_GC_BATCH_LIMIT = 500
DEFAULT_CONFIRM_TTL_SECONDS = 900  # 15 minutes
DEFAULT_DSAR_BATCH_SIZE = 200
DEFAULT_DSAR_MAX_OUTPUT_BYTES = 50 * 1024 * 1024  # 50 MiB
DEFAULT_DSAR_ARTIFACT_TTL_HOURS = 24
DEFAULT_INLINE_BUNDLE_MAX_BYTES = 512 * 1024  # 512 KiB compat cap
DEFAULT_LEASE_SECONDS = 300
_REDACTED = "[REDACTED]"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PrivacyError(Exception):
    """Base error raised by the Privacy Engine."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        http_status: int = 400,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.detail = detail or {}


class PrivacyValidationError(PrivacyError):
    """Input validation or confirmation token verification error."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        http_status: int = 400,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code, message, http_status=http_status, detail=detail)


class PrivacyForbiddenError(PrivacyError):
    """Caller lacks live DB authorization for the requested privacy resource or action."""

    def __init__(self, code: str, message: str, *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(code, message, http_status=403, detail=detail)


class PrivacyNotFoundError(PrivacyError):
    """Requested privacy record was not found in the caller's tenant."""

    def __init__(self, code: str, message: str, *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(code, message, http_status=404, detail=detail)


class PrivacyConflictError(PrivacyError):
    """State conflict on a privacy job or legal hold."""

    def __init__(self, code: str, message: str, *, detail: dict[str, Any] | None = None) -> None:
        super().__init__(code, message, http_status=409, detail=detail)


class PrivacyLegalHoldBlockedError(PrivacyConflictError):
    """Operation blocked by an active legal hold."""

    def __init__(self, message: str, *, holds: list[dict[str, Any]]) -> None:
        super().__init__(
            "LEGAL_HOLD_ACTIVE",
            message,
            detail={"activeLegalHolds": holds},
        )
        self.holds = holds


class ErasureTombstoneError(PrivacyError):
    """Fail-closed error raised when external erasure tombstone ledger verification or reconciliation fails."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        http_status: int = 500,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code, message, http_status=http_status, detail=detail)


# ---------------------------------------------------------------------------
# R16-03 — Authoritative Privacy Data Inventory
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PrivacyStoreDescriptor:
    """Authoritative descriptor for a personal-data-bearing store."""

    store_id: str
    storage_kind: StorageKind
    location: str
    category: str
    retention_class: str
    exportable: bool
    erasable: bool
    export_mode: ExportMode
    erasure_mode: ErasureMode
    retention_supported: bool
    legal_hold_supported: bool
    restore_reappearance_prevention: bool
    implemented_tables: tuple[str, ...]
    secret_redaction_rule: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        raw["exportMode"] = self.export_mode
        raw["erasureMode"] = self.erasure_mode
        raw["retentionSupported"] = self.retention_supported
        raw["legalHoldSupported"] = self.legal_hold_supported
        raw["restoreReappearancePrevention"] = self.restore_reappearance_prevention
        raw["implementedTables"] = list(self.implemented_tables)
        raw["implemented_tables"] = list(self.implemented_tables)
        return raw


PRIVACY_DATA_INVENTORY: tuple[PrivacyStoreDescriptor, ...] = (
    PrivacyStoreDescriptor(
        store_id="pg_workspaces",
        storage_kind="postgres",
        location="agent.workspaces",
        category="identity",
        retention_class="identity_metadata",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=("agent.workspaces", "agent.tenant_memberships", "agent.users"),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Tenant-scoped workspace ownership and membership identity metadata (retained for FK integrity and access audit).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_ui_messages",
        storage_kind="postgres",
        location="agent.ui_messages",
        category="messages",
        retention_class="user_content",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="delete",
        retention_supported=True,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.ui_messages",
            "agent.ui_spaces",
            "agent.ui_channels",
            "agent.ui_threads",
            "agent.ui_channel_compactions",
            "agent.ui_chat_memory_chunks",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="User and assistant chat messages stored in UI spaces, channels, and threads.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_ui_notes",
        storage_kind="postgres",
        location="agent.ui_notes",
        category="messages",
        retention_class="user_content",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="delete",
        retention_supported=True,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=("agent.ui_notes",),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="User-authored notes scoped to personal chats, spaces, channels, or threads.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_tasks",
        storage_kind="postgres",
        location="agent.tasks",
        category="runs",
        retention_class="execution_metadata",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=("agent.tasks",),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Task lifecycle metadata owned by a user within a workspace (retained for billing/audit reconciliation).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_task_goal_revisions",
        storage_kind="postgres",
        location="agent.task_goal_revisions",
        category="runs",
        retention_class="append_only_execution",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=("agent.task_goal_revisions",),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Append-only task goal prompt revisions (immutable execution ledger).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_runs",
        storage_kind="postgres",
        location="agent.runs",
        category="runs",
        retention_class="execution_trace",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=(
            "agent.runs",
            "agent.run_checkpoints",
            "agent.run_stream_chunks",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Execution run state, checkpoints, usage counters, and stream chunks (append-only audit trace).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_persistent_goals",
        storage_kind="postgres",
        location="agent.persistent_goals",
        category="runs",
        retention_class="goal_execution",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=(
            "agent.persistent_goals",
            "agent.persistent_goal_events",
            "agent.persistent_goal_settlements",
            "agent.discovery_frontiers",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Persistent autonomous goal definitions, dispatch events, and cost settlement records.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_intel_evidence",
        storage_kind="postgres",
        location="agent.intel_assessments",
        category="runs",
        retention_class="evidence_ledger",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=(
            "agent.intel_assessments",
            "agent.intel_source_records",
            "agent.intel_reliability_receipts",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Intelligence assessments, source evidence records, and reliability receipts.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_domain_events",
        storage_kind="postgres",
        location="agent.domain_events",
        category="domain_events",
        retention_class="append_only_event",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=("agent.domain_events",),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Append-only domain event stream scoped to tenant and owner (retained for event-sourcing integrity).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_web_extraction_artifacts",
        storage_kind="postgres",
        location="agent.web_extraction_artifacts",
        category="artifacts",
        retention_class="extracted_content",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="delete",
        retention_supported=True,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=("agent.web_extraction_artifacts", "agent.web_extraction_jobs"),
        secret_redaction_rule="omit_raw_bytes_and_scrub_urls",  # noqa: S106
        description="Fetched web extraction snapshots and extraction job records owned by the subject.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_generated_artifacts",
        storage_kind="postgres",
        location="agent.generated_artifacts",
        category="artifacts",
        retention_class="generated_artifact",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="anonymize",
        retention_supported=True,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=("agent.generated_artifacts", "agent.generated_artifact_jobs"),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Generated document and media artifact metadata (revoked/tombstoned on erasure).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_mmi_artifacts",
        storage_kind="postgres",
        location="agent.mmi_artifacts",
        category="artifacts",
        retention_class="uploaded_and_asr_artifact",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="anonymize",
        retention_supported=True,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.mmi_artifacts",
            "agent.mmi_parse_jobs",
            "agent.mmi_upload_sessions",
            "agent.mmi_upload_chunks",
            "agent.vision_consents",
            "agent.mmi_job_vision_bindings",
            "agent.canonical_observations",
            "agent.canonical_evidence",
            "agent.canonical_evidence_claim_edges",
            "agent.canonical_evidence_projections",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Multimodal user upload, ASR ingestion, vision consents/job bindings, and CAMP-G canonical observation/evidence/claim-edge/projection records (DSAR exportable, cascade-erased with zero orphans, legal-hold & retention-GC aware).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_memory_records",
        storage_kind="postgres",
        location="agent.memory_records",
        category="memories",
        retention_class="memory_durable",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="anonymize",
        retention_supported=True,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.memory_records",
            "agent.memory_record_revisions",
            "agent.memory_consents",
            "agent.memory_consent_revisions",
            "agent.feedback_learning_entries",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Durable user memory records, consent ledgers, and feedback learning entries (revoked on erasure).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_memory_semantic_vectors",
        storage_kind="postgres",
        location="agent.memory_semantic_vectors",
        category="memories",
        retention_class="memory_derived_embedding",
        exportable=False,
        erasable=True,
        export_mode="excluded_derived_index",
        erasure_mode="delete",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.memory_semantic_vectors",
            "agent.memory_index_jobs",
            "agent.memory_index_cursors",
            "agent.memory_extraction_executions",
        ),
        secret_redaction_rule="exclude_derived_embedding_vectors",  # noqa: S106
        description="Mem0 derived semantic embedding vectors and index cursors (deleted directly when permitted or purged via delete index jobs and cursor invalidation during erasure).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_connector_credentials",
        storage_kind="postgres",
        location="agent.connector_connections",
        category="connectors",
        retention_class="connector_credential_metadata",
        exportable=True,
        erasable=False,
        export_mode="metadata_redacted",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.connector_connections",
            "agent.connector_credential_refs",
            "agent.connector_oauth_states",
            "agent.connector_manifests",
            "agent.connector_control_nonces",
            "agent.connector_quota_reservations",
            "agent.connector_quota_cooldowns",
            "agent.connector_quota_erasure_ledger",
        ),
        secret_redaction_rule="metadata_only_never_export_secrets_or_nonces",  # noqa: S106
        description="Connector connection and X-connector credential reference metadata (secrets never exported; revoked out-of-band).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_browser_sessions",
        storage_kind="postgres",
        location="agent.browser_sessions",
        category="browser",
        retention_class="browser_automation_state",
        exportable=True,
        erasable=False,
        export_mode="metadata_redacted",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.browser_sessions",
            "agent.browser_takeover_tickets",
            "agent.browser_takeover_leases",
            "agent.browser_takeover_input_receipts",
            "agent.learned_browser_actions",
            "agent.web_sessions",
            "agent.user_password_credentials",
        ),
        secret_redaction_rule="omit_cookies_csrf_and_session_hashes",  # noqa: S106
        description="Browser automation sessions, learned browser actions, web session metadata, and password login metadata (session tokens and password hashes scrubbed).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_event_subscriptions_and_watches",
        storage_kind="postgres",
        location="agent.event_subscriptions",
        category="automation",
        retention_class="subscription_and_watch",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.event_subscriptions",
            "agent.automation_watches",
            "agent.automation_watch_slots",
            "agent.watch_change_baselines",
            "agent.watch_change_decisions",
            "agent.automation_campaigns",
            "agent.campaign_task_bindings",
            "agent.event_ordering_watermarks",
            "agent.event_ordering_seen_keys",
            "agent.telegram_bot_configs",
            "agent.telegram_pairings",
            "agent.telegram_pairing_challenges",
            "agent.telegram_approval_callbacks",
            "agent.telegram_reply_outbox",
            "agent.telegram_seen_updates",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Event subscriptions, scheduled watches, change baselines, and automation campaign definitions.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_devices",
        storage_kind="postgres",
        location="agent.device_identities",
        category="devices",
        retention_class="device_identity_and_consent",
        exportable=True,
        erasable=False,
        export_mode="metadata_redacted",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.device_identities",
            "agent.device_consents",
            "agent.device_pairing_requests",
            "agent.device_connection_sessions",
            "agent.device_dispatches",
            "agent.device_task_handoffs",
        ),
        secret_redaction_rule="omit_pairing_tokens_and_session_digests",  # noqa: S106
        description="Paired device identities, capability consents, pairing requests, and dispatch records.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_notifications_and_outbox",
        storage_kind="postgres",
        location="agent.notification_bindings",
        category="notifications",
        retention_class="delivery_and_outbox",
        exportable=True,
        erasable=False,
        export_mode="metadata_redacted",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=(
            "agent.notification_bindings",
            "agent.notification_intents",
            "agent.notification_attempts",
            "agent.notification_digest_queue",
            "agent.outbox_messages",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Notification channel bindings, delivery intents, digest queues, and transactional outbox messages.",
    ),
    PrivacyStoreDescriptor(
        store_id="blob_store_artifacts",
        storage_kind="blob_store",
        location="blob_root/<tenant_id>/<subject_id>/*",
        category="artifacts",
        retention_class="binary_blob",
        exportable=False,
        erasable=True,
        export_mode="excluded_binary",
        erasure_mode="delete",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(),
        secret_redaction_rule="exclude_binary_payloads_from_dsar_json",  # noqa: S106
        description="Filesystem blob directories for uploaded and generated binary artifacts (durable step-tracked deletion).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_privacy_erasure_tombstones",
        storage_kind="tombstone_log",
        location="agent.privacy_erasure_tombstones",
        category="privacy_jobs",
        retention_class="restore_reappearance_prevention",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=("agent.privacy_erasure_tombstones", "agent.feedback_tombstones"),
        secret_redaction_rule="tombstone_receipt_digest_only",  # noqa: S106
        description="Durable PostgreSQL erasure tombstone ledger preventing erased subject data from reappearing after backup/restore.",
    ),
    PrivacyStoreDescriptor(
        store_id="memory_tombstone_log",
        storage_kind="tombstone_log",
        location="AIAGENT_MEMORY_TOMBSTONE_LOG",
        category="memories",
        retention_class="compliance_tombstone",
        exportable=False,
        erasable=False,
        export_mode="excluded_compliance_log",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(),
        secret_redaction_rule="hmac_sealed_id_only",  # noqa: S106
        description="Append-only HMAC-sealed external memory tombstone log for backup/restore reconciliation.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_audit_records",
        storage_kind="audit_log",
        location="agent.audit_records",
        category="audit_logs",
        retention_class="compliance_audit",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=("agent.audit_records",),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="Security and administrative audit log entries (redacted on export, retained for compliance).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_camp_a_runtime_state",
        storage_kind="postgres",
        location="agent.task_goal_specs",
        category="runtime_state",
        retention_class="operational_runtime",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="delete",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.task_goal_specs",
            "agent.run_execution_plans",
            "agent.run_verifications",
            "agent.subagent_delegations",
            "agent.sandbox_pipeline_runs",
            "agent.control_command_receipts",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="CAMP-A Migration 0072 runtime state tables (goal specs, plans, verifications, delegations, pipelines, control receipts).",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_camp_b_self_improvement_state",
        storage_kind="postgres",
        location="agent.task_experiences",
        category="self_improvement_state",
        retention_class="operational_learning",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="delete",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.learning_opt_in_policies",
            "agent.task_experiences",
            "agent.skill_candidates",
            "agent.skill_candidate_evaluations",
            "agent.managed_memory_extract_approvals",
            "agent.feedback_application_receipts",
            "agent.runtime_hook_registrations",
            "agent.runtime_hook_audit_receipts",
            "agent.agent_recipes",
            "agent.agent_recipe_runs",
            "agent.plugin_packages",
            "agent.plugin_publisher_keys",
            "agent.run_learning_pins",
            "agent.procedural_memory_extraction_executions",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="CAMP-B Migration 0075 self-improvement, hooks, recipes, plugins, feedback audit, and managed memory approval tables.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_camp_e_software_factory_state",
        storage_kind="postgres",
        location="agent.dev_git_patches,agent.dev_perf_benchmarks,agent.dev_cross_repo_plans,agent.dev_cross_repo_deliveries,agent.dev_review_preferences,agent.dev_env_templates",
        category="software_factory_state",
        retention_class="operational_development",
        exportable=True,
        erasable=True,
        export_mode="stream_jsonl",
        erasure_mode="delete",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.dev_git_patches",
            "agent.dev_perf_benchmarks",
            "agent.dev_cross_repo_plans",
            "agent.dev_cross_repo_deliveries",
            "agent.dev_review_preferences",
            "agent.dev_env_templates",
        ),
        secret_redaction_rule="scrub_keys_and_tokens",  # noqa: S106
        description="CAMP-E Migration 0078 software factory persisted Git patches, performance benchmarks, cross-repo DAG plans/deliveries, review preferences, and environment templates.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_camp_e_software_factory_ledgers",
        storage_kind="postgres",
        location="agent.dev_budget_reservations,agent.dev_feature_factory_claims",
        category="software_factory_operational_ledger",
        retention_class="operational_audit_ledger",
        exportable=False,
        erasable=False,
        export_mode="excluded_compliance_log",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=(
            "agent.dev_budget_reservations",
            "agent.dev_feature_factory_claims",
        ),
        secret_redaction_rule="no_user_pii_operational_ids_only",  # noqa: S106
        description="CAMP-E Migration 0078 non-PII operational root-run budget reservation ledger and feature-factory idempotency claim ledger.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_privacy_jobs",
        storage_kind="postgres",
        location="agent.privacy_jobs",
        category="privacy_jobs",
        retention_class="privacy_lifecycle",
        exportable=True,
        erasable=False,
        export_mode="stream_jsonl",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=False,
        implemented_tables=(
            "agent.privacy_jobs",
            "agent.privacy_erasure_steps",
            "agent.privacy_legal_holds",
            "agent.privacy_retention_policies",
            "agent.privacy_retention_cursors",
        ),
        secret_redaction_rule="strip_confirm_token_sha256",  # noqa: S106
        description="Durable DSAR export, erasure step plans, legal holds, retention policies, and cursor state.",
    ),
    PrivacyStoreDescriptor(
        store_id="pg_ai_connections",
        storage_kind="postgres",
        location="agent.ai_connections",
        category="ai_connections",
        retention_class="ai_connection_metadata",
        exportable=True,
        erasable=False,
        export_mode="metadata_redacted",
        erasure_mode="retain_with_justification",
        retention_supported=False,
        legal_hold_supported=True,
        restore_reappearance_prevention=True,
        implemented_tables=(
            "agent.ai_connections",
            "agent.ai_connection_models",
            "agent.ai_catalog_sync_state",
            "agent.ai_local_host_allowlist",
            "agent.ai_cli_connections",
            "agent.ai_cli_import_tickets",
        ),
        secret_redaction_rule="metadata_only_never_export_encrypted_secrets_or_cli_tokens",  # noqa: S106
        description="User-managed AI provider connections, synced model catalog metadata, local host allowlists, and official CLI connection/import metadata (encrypted secrets excluded).",
    ),
)


DSAR_EXPORT_STORE_KEYS: dict[str, str] = {
    "pg_workspaces": "workspaces",
    "pg_ui_messages": "messages",
    "pg_ui_notes": "notes",
    "pg_tasks": "tasks",
    "pg_task_goal_revisions": "task_goal_revisions",
    "pg_runs": "runs",
    "pg_persistent_goals": "persistent_goals",
    "pg_intel_evidence": "intel_evidence",
    "pg_domain_events": "domain_events",
    "pg_web_extraction_artifacts": "web_extraction_artifacts",
    "pg_generated_artifacts": "generated_artifacts",
    "pg_mmi_artifacts": "mmi_artifacts",
    "pg_memory_records": "memory_records",
    "pg_connector_credentials": "connector_credentials",
    "pg_browser_sessions": "browser_sessions",
    "pg_event_subscriptions_and_watches": "event_subscriptions_and_watches",
    "pg_devices": "devices",
    "pg_notifications_and_outbox": "notifications_and_outbox",
    "pg_privacy_erasure_tombstones": "privacy_erasure_tombstones",
    "pg_audit_records": "audit_records",
    "pg_privacy_jobs": "privacy_jobs",
    "pg_camp_a_runtime_state": "camp_a_runtime_state",
    "pg_camp_b_self_improvement_state": "camp_b_self_improvement_state",
    "pg_camp_e_software_factory_state": "camp_e_software_factory_state",
    "pg_ai_connections": "ai_connections",
}

ERASABLE_STORE_IDS: frozenset[str] = frozenset(
    {
        "pg_ui_messages",
        "pg_ui_notes",
        "pg_web_extraction_artifacts",
        "pg_generated_artifacts",
        "pg_mmi_artifacts",
        "pg_memory_records",
        "pg_memory_semantic_vectors",
        "pg_camp_a_runtime_state",
        "pg_camp_b_self_improvement_state",
        "pg_camp_e_software_factory_state",
        "blob_store_artifacts",
    }
)
DB_ERASABLE_STORE_IDS: tuple[str, ...] = (
    "pg_ui_messages",
    "pg_ui_notes",
    "pg_web_extraction_artifacts",
    "pg_generated_artifacts",
    "pg_mmi_artifacts",
    "pg_memory_records",
    "pg_memory_semantic_vectors",
    "pg_camp_a_runtime_state",
    "pg_camp_b_self_improvement_state",
    "pg_camp_e_software_factory_state",
)
RETAINED_WITH_JUSTIFICATION_STORE_IDS: tuple[str, ...] = tuple(
    entry.store_id for entry in PRIVACY_DATA_INVENTORY if entry.erasure_mode == "retain_with_justification"
)


def get_privacy_inventory() -> list[dict[str, Any]]:
    """Return the authoritative Privacy Data Inventory as JSON-serializable dicts."""
    return [entry.to_dict() for entry in PRIVACY_DATA_INVENTORY]


# ---------------------------------------------------------------------------
# Secret Scrubbing
# ---------------------------------------------------------------------------

_SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "authorization",
    "cookie",
    "credential",
    "bearer",
    "jwt",
    "session_key",
    "hmac",
    "passphrase",
    "csrf",
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # PEM private keys
    re.compile(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----"),
    # Platform API tokens
    re.compile(r"\baiag_[A-Za-z0-9_\-]{12,}\b"),
    # OpenAI / Anthropic / Stripe / Slack / GitHub style keys
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # JWTs
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    # Bearer headers embedded in text
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{12,}"),
    # Database URLs with embedded passwords
    re.compile(r"(?i)(postgres(?:ql)?://[^/\s:@]+:)([^/\s@]+)(@)"),
    # Inline key=value / key: value secrets
    re.compile(
        r"(?i)(\b(?:password|passwd|api[_-]?key|secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*[\"']?)([^\s\"',;}{]+)([\"']?)"
    ),
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(sub in lowered for sub in _SENSITIVE_KEY_SUBSTRINGS)


def _scrub_string(value: str) -> str:
    out = value
    for idx, pattern in enumerate(_SECRET_PATTERNS):
        out = pattern.sub(rf"\1{_REDACTED}\3", out) if idx in (8, 9) else pattern.sub(_REDACTED, out)
    return out


def _scrub_secrets(obj: Any) -> Any:
    """Recursively scrub secrets, tokens, API keys, and password hashes from any structure."""
    if obj is None or isinstance(obj, bool | int | float):
        return obj
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, uuid.UUID):
        return str(obj)
    if isinstance(obj, bytes | bytearray | memoryview):
        return _REDACTED
    if isinstance(obj, str):
        return _scrub_string(obj)
    if isinstance(obj, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                cleaned[key_str] = _REDACTED
            else:
                cleaned[key_str] = _scrub_secrets(v)
        return cleaned
    if isinstance(obj, list | tuple | set):
        return [_scrub_secrets(item) for item in obj]
    return _scrub_string(str(obj))


# ---------------------------------------------------------------------------
# Helpers & Serializers
# ---------------------------------------------------------------------------


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def _validate_uuid(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PrivacyValidationError("INVALID_UUID", f"{field_name} must be a non-empty UUID string")
    try:
        parsed = uuid.UUID(value.strip())
    except ValueError as exc:
        raise PrivacyValidationError("INVALID_UUID", f"{field_name} must be a valid UUID") from exc
    return str(parsed)


def _validate_optional_uuid(value: str | None, field_name: str) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return _validate_uuid(value, field_name)


def _validate_subject_type(subject_type: str) -> SubjectType:
    if subject_type not in VALID_SUBJECT_TYPES:
        raise PrivacyValidationError(
            "INVALID_SUBJECT_TYPE",
            f"subject_type must be one of {sorted(VALID_SUBJECT_TYPES)}",
        )
    return subject_type  # type: ignore[return-value]


def _validate_retention_category(category: str) -> RetentionCategory:
    if category not in VALID_RETENTION_CATEGORIES:
        raise PrivacyValidationError(
            "INVALID_DATA_CATEGORY",
            f"data_category must be one of {sorted(VALID_RETENTION_CATEGORIES)}",
        )
    return category  # type: ignore[return-value]


def _validate_scope_propagation(propagation: str) -> ScopePropagation:
    if propagation not in VALID_SCOPE_PROPAGATIONS:
        raise PrivacyValidationError(
            "INVALID_SCOPE_PROPAGATION",
            f"scope_propagation must be one of {sorted(VALID_SCOPE_PROPAGATIONS)}",
        )
    return propagation  # type: ignore[return-value]


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val)


def compute_confirm_token_hash(
    confirm_token: str,
    *,
    job_id: str,
    tenant_id: str,
    subject_type: str,
    subject_id: str,
    actor_user_id: str,
    workspace_id: str | None,
    expires_at: datetime,
) -> str:
    """Bind erasure confirmation token hash to (job_id, tenant, subject, actor, workspace, expires_at)."""
    exp_utc = _ensure_utc(expires_at).replace(microsecond=0).isoformat()
    payload = "|".join(
        [
            confirm_token,
            str(job_id),
            str(tenant_id),
            str(subject_type),
            str(subject_id),
            str(actor_user_id),
            str(workspace_id or ""),
            exp_utc,
        ]
    )
    return sha256_bytes(payload.encode("utf-8"))


def _default_export_root(blob_root: Path | None) -> Path:
    if blob_root is not None:
        return blob_root.resolve() / "_privacy_exports"
    env_root = os.environ.get("AIAGENT_PRIVACY_EXPORT_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    return (Path(tempfile.gettempdir()) / "aiagent-privacy-exports").resolve()


def _serialize_hold(row: Row, *, now: datetime | None = None) -> dict[str, Any]:
    effective_now = _ensure_utc(now)
    released_at = row.get("released_at")
    expires_at = row.get("expires_at")
    is_expired = expires_at is not None and _ensure_utc(expires_at) <= effective_now
    active = released_at is None and not is_expired
    return {
        "id": str(row["id"]),
        "tenantId": str(row["tenant_id"]),
        "subjectType": str(row["subject_type"]),
        "subjectId": str(row["subject_id"]),
        "reason": str(row["reason"]),
        "placedBy": str(row["placed_by"]),
        "placedAt": _iso(row["placed_at"]),
        "expiresAt": _iso(expires_at),
        "scopePropagation": str(row.get("scope_propagation") or "cascade"),
        "releasedAt": _iso(released_at),
        "releasedBy": str(row["released_by"]) if row.get("released_by") is not None else None,
        "expired": is_expired,
        "active": active,
        "metadata": dict(row.get("metadata_json") or {}),
    }


def _serialize_policy(row: Row) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "tenantId": str(row["tenant_id"]),
        "dataCategory": str(row["data_category"]),
        "retentionDays": int(row["retention_days"]),
        "enabled": bool(row["enabled"]),
        "updatedBy": str(row["updated_by"]),
        "updatedAt": _iso(row["updated_at"]),
    }


def _serialize_step(row: Row) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "tenantId": str(row["tenant_id"]),
        "jobId": str(row["job_id"]),
        "storeId": str(row["store_id"]),
        "storeKind": str(row["store_kind"]),
        "status": str(row["status"]),
        "attemptCount": int(row["attempt_count"]),
        "maxAttempts": int(row["max_attempts"]),
        "leaseOwner": row.get("lease_owner"),
        "leaseExpiresAt": _iso(row.get("lease_expires_at")),
        "deletedCount": int(row["deleted_count"]),
        "verifiedCount": int(row["verified_count"]),
        "lastError": row.get("last_error"),
        "updatedAt": _iso(row.get("updated_at")),
    }


def _serialize_job(row: Row) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "tenantId": str(row["tenant_id"]),
        "workspaceId": str(row["workspace_id"]) if row.get("workspace_id") is not None else None,
        "kind": str(row["kind"]),
        "subjectType": str(row["subject_type"]),
        "subjectId": str(row["subject_id"]),
        "status": str(row["status"]),
        "preview": dict(row.get("preview_json") or {}),
        "receipt": dict(row.get("receipt_json") or {}),
        "progress": dict(row.get("progress_json") or {}),
        "artifactSha256": row.get("artifact_sha256"),
        "artifactBytes": int(row["artifact_bytes"]) if row.get("artifact_bytes") is not None else None,
        "artifactExpiresAt": _iso(row.get("artifact_expires_at")),
        "confirmTokenExpiresAt": _iso(row.get("confirm_token_expires_at")),
        "cancelRequestedAt": _iso(row.get("cancel_requested_at")),
        "errorCode": row.get("error_code"),
        "createdBy": str(row["created_by"]),
        "createdAt": _iso(row["created_at"]),
        "startedAt": _iso(row.get("started_at")),
        "completedAt": _iso(row.get("completed_at")),
    }


_JOB_SELECT_COLS = """
    id, tenant_id, workspace_id, kind, subject_type, subject_id, status,
    confirm_token_expires_at, preview_json, receipt_json, progress_json,
    artifact_path, artifact_sha256, artifact_bytes, artifact_expires_at,
    lease_owner, lease_expires_at, cancel_requested_at,
    error_code, created_by, created_at, started_at, completed_at
"""

_HOLD_SELECT_COLS = """
    id, tenant_id, subject_type, subject_id, reason, placed_by,
    placed_at, expires_at, scope_propagation, released_at, released_by, metadata_json
"""


def _iter_paged(
    conn: psycopg.Connection[Row],
    sql: str,
    params: tuple[Any, ...],
    *,
    batch_size: int = DEFAULT_DSAR_BATCH_SIZE,
) -> Iterator[list[Row]]:
    """Yield bounded LIMIT/OFFSET pages from PostgreSQL without loading full result sets into memory."""
    offset = 0
    while True:
        rows = conn.execute(f"{sql} LIMIT %s OFFSET %s", (*params, batch_size, offset)).fetchall()
        if not rows:
            break
        yield rows
        if len(rows) < batch_size:
            break
        offset += len(rows)


def _can_query_table(conn: psycopg.Connection[Row], qualified_table: str, privilege: str = "SELECT") -> bool:
    """Return True if the active PostgreSQL role holds `privilege` on `qualified_table`."""
    row = conn.execute(
        "SELECT has_table_privilege(current_user, %s, %s) AS allowed",
        (qualified_table, privilege),
    ).fetchone()
    return bool(row and row["allowed"])


_CANONICAL_BLOB_SUBDIRS: tuple[Path, ...] = (
    Path("."),
    Path("artifacts") / "artifacts",
    Path("artifacts"),
    Path("mmi") / "quarantine",
    Path("quarantine"),
)


def _discover_subject_blobs(
    blob_root: Path | None,
    tenant_id: str,
    subject_type: SubjectType,
    subject_id: str,
    storage_keys: Iterable[str] = (),
) -> list[Path]:
    """Discover files under `blob_root` belonging to `(tenant_id, subject_id)` safely."""
    if blob_root is None:
        return []
    resolved_root = blob_root.resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        return []

    matched: dict[Path, Path] = {}

    def _add_if_safe(candidate: Path) -> None:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(resolved_root)
        except (OSError, ValueError):
            return
        if resolved.is_file():
            matched[resolved] = resolved

    for key in storage_keys:
        if not key or ".." in key or key.startswith("/"):
            continue
        for subdir in _CANONICAL_BLOB_SUBDIRS:
            _add_if_safe(resolved_root / subdir / key)

    for subdir in _CANONICAL_BLOB_SUBDIRS:
        tenant_dir = resolved_root / subdir / tenant_id
        if tenant_dir.exists() and tenant_dir.is_dir():
            if subject_type == "tenant" and subject_id == tenant_id:
                for p in tenant_dir.rglob("*"):
                    _add_if_safe(p)
            else:
                subject_dir = tenant_dir / subject_id
                if subject_dir.exists() and subject_dir.is_dir():
                    for p in subject_dir.rglob("*"):
                        _add_if_safe(p)
                for p in tenant_dir.rglob("*"):
                    if p.is_file() and subject_id in p.relative_to(tenant_dir).as_posix():
                        _add_if_safe(p)

    return sorted(matched.values())


def _discover_scoped_tombstone_blobs(
    blob_root: Path | None,
    tenant_id: str,
    subject_type: SubjectType,
    subject_id: str,
    storage_keys: Iterable[str] = (),
    *,
    cutoff_at: datetime | None = None,
    approved_scope: Mapping[str, Any] | None = None,
) -> list[Path]:
    """Discover blobs eligible for deletion during post-restore tombstone reconciliation.

    When `approved_scope` is present, ONLY blobs explicitly matching `deletedBlobPaths`,
    `deletedStorageKeys`, or pre-cutoff DB `storage_keys` are matched (never sweep-deleting
    post-erasure blobs). When `approved_scope` is absent (legacy tombstone), match pre-cutoff
    DB `storage_keys` plus subject blobs whose filesystem mtime <= `cutoff_at`.
    """
    if blob_root is None:
        return []
    resolved_root = blob_root.resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        return []

    matched: dict[Path, Path] = {}

    def _add_if_safe(candidate: Path) -> None:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(resolved_root)
        except (OSError, ValueError):
            return
        if resolved.is_file():
            matched[resolved] = resolved

    scope_present = isinstance(approved_scope, Mapping) and bool(approved_scope)
    explicit_rel_paths: set[str] = set()
    for key in storage_keys:
        if isinstance(key, str) and key and ".." not in key and not key.startswith("/"):
            explicit_rel_paths.add(key)

    if scope_present:
        assert isinstance(approved_scope, Mapping)
        for rel in approved_scope.get("deletedBlobPaths") or []:
            if isinstance(rel, str) and rel and ".." not in rel and not rel.startswith("/"):
                explicit_rel_paths.add(rel)
        for key in approved_scope.get("deletedStorageKeys") or []:
            if isinstance(key, str) and key and ".." not in key and not key.startswith("/"):
                explicit_rel_paths.add(key)
        for rel in sorted(explicit_rel_paths):
            for subdir in _CANONICAL_BLOB_SUBDIRS:
                _add_if_safe(resolved_root / subdir / rel)
        return sorted(matched.values())

    # Legacy tombstone without approvedScope: exact pre-cutoff storage_keys + subject blobs with mtime <= cutoff_at
    for rel in sorted(explicit_rel_paths):
        for subdir in _CANONICAL_BLOB_SUBDIRS:
            _add_if_safe(resolved_root / subdir / rel)

    cutoff_ts = _ensure_utc(cutoff_at).timestamp() if cutoff_at is not None else None
    for bp in _discover_subject_blobs(resolved_root, tenant_id, subject_type, subject_id, ()):
        if cutoff_ts is None:
            _add_if_safe(bp)
        else:
            try:
                if bp.stat().st_mtime <= cutoff_ts:
                    _add_if_safe(bp)
            except OSError:
                continue
    return sorted(matched.values())


# ---------------------------------------------------------------------------
# R17-03 — Independent External Erasure Tombstone Ledger (HMAC-SHA256)
# ---------------------------------------------------------------------------

_ERASURE_TOMBSTONE_LOCAL_LOCKS: dict[str, threading.RLock] = {}
_ERASURE_TOMBSTONE_LOCAL_LOCKS_GUARD = threading.Lock()
_TOMBSTONE_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "tombstoneId",
        "tenantId",
        "subjectType",
        "subjectId",
        "jobId",
        "receiptSha256",
        "erasedAt",
        "stores",
        "hmac",
    }
)


def _is_production_profile() -> bool:
    return os.environ.get("AIAGENT_PROFILE", "").strip().lower() == "production"


def _resolve_tombstone_log_path(tombstone_log_path: str | Path | None = None) -> Path | None:
    if tombstone_log_path is not None:
        raw = str(tombstone_log_path).strip()
        return Path(raw) if raw else None
    env_val = os.environ.get("AIAGENT_ERASURE_TOMBSTONE_LOG", "").strip()
    return Path(env_val) if env_val else None


def _parse_hmac_key_material(raw: str) -> bytes:
    cleaned = raw.strip()
    if len(cleaned) == 64:
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ErasureTombstoneError(
                "TOMBSTONE_HMAC_KEY_INVALID",
                "Invalid 64-character hex erasure tombstone HMAC key",
            ) from exc
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def _resolve_tombstone_hmac_keys(
    hmac_key: bytes | str | Mapping[str, bytes] | None = None,
) -> tuple[bytes | None, list[bytes]]:
    """Resolve `(primary_signing_key, candidate_verification_keys)` from explicit arg, env, or backup keyring."""
    candidates: list[bytes] = []

    def _add_key(k: bytes) -> None:
        if k not in candidates:
            candidates.append(k)

    if hmac_key is not None:
        if isinstance(hmac_key, bytes | bytearray):
            if not hmac_key:
                raise ErasureTombstoneError("TOMBSTONE_HMAC_KEY_INVALID", "Erasure tombstone HMAC key cannot be empty")
            _add_key(bytes(hmac_key))
        elif isinstance(hmac_key, str):
            if not hmac_key.strip():
                raise ErasureTombstoneError("TOMBSTONE_HMAC_KEY_INVALID", "Erasure tombstone HMAC key cannot be empty")
            _add_key(_parse_hmac_key_material(hmac_key))
        elif isinstance(hmac_key, Mapping):
            for v in hmac_key.values():
                if isinstance(v, bytes | bytearray) and v:
                    _add_key(bytes(v))
                elif isinstance(v, str) and v.strip():
                    _add_key(_parse_hmac_key_material(v))
        else:
            raise ErasureTombstoneError("TOMBSTONE_HMAC_KEY_INVALID", "Unsupported erasure tombstone HMAC key type")

    env_key = os.environ.get("AIAGENT_ERASURE_TOMBSTONE_HMAC_KEY", "").strip()
    if not env_key:
        env_key_file = os.environ.get("AIAGENT_ERASURE_TOMBSTONE_HMAC_KEY_FILE", "").strip()
        if env_key_file:
            kf = Path(env_key_file)
            if not kf.is_file():
                raise ErasureTombstoneError(
                    "TOMBSTONE_HMAC_KEY_MISSING",
                    f"Erasure tombstone HMAC key file not found: {env_key_file}",
                )
            env_key = kf.read_text(encoding="utf-8").strip()
    if env_key:
        _add_key(_parse_hmac_key_material(env_key))

    # Fallback to backup keyring HMAC keys (same env conventions as ops.py)
    raw_backup_keys = os.environ.get("AIAGENT_BACKUP_KEYS", "").strip()
    if raw_backup_keys:
        try:
            parsed = json.loads(raw_backup_keys)
            if isinstance(parsed, dict) and isinstance(parsed.get("keys"), dict):
                active_id = str(parsed.get("active") or "")
                keys_map = parsed["keys"]
                if active_id and active_id in keys_map:
                    _add_key(bytes.fromhex(str(keys_map[active_id]).strip()))
                for k_val in keys_map.values():
                    _add_key(bytes.fromhex(str(k_val).strip()))
        except (ValueError, KeyError, TypeError) as exc:
            raise ErasureTombstoneError(
                "TOMBSTONE_HMAC_KEY_INVALID",
                f"Invalid AIAGENT_BACKUP_KEYS JSON for erasure tombstone HMAC: {type(exc).__name__}",
            ) from exc

    raw_single = (
        os.environ.get("AIAGENT_BACKUP_ENCRYPTION_KEY", "").strip() or os.environ.get("AIAGENT_BACKUP_KEY", "").strip()
    )
    if not raw_single:
        b_file = (
            os.environ.get("AIAGENT_BACKUP_ENCRYPTION_KEY_FILE", "").strip()
            or os.environ.get("AIAGENT_BACKUP_KEY_FILE", "").strip()
        )
        if b_file and Path(b_file).is_file():
            raw_single = Path(b_file).read_text(encoding="utf-8").strip()
    if raw_single:
        _add_key(_parse_hmac_key_material(raw_single))

    if not candidates:
        if _is_production_profile():
            raise ErasureTombstoneError(
                "TOMBSTONE_HMAC_KEY_MISSING",
                "Production profile requires AIAGENT_ERASURE_TOMBSTONE_HMAC_KEY or backup keyring HMAC key",
            )
        return None, []
    return candidates[0], candidates


ERASURE_TOMBSTONE_GENESIS = "0" * 64


class ErasureTombstoneLog:
    """Append-only HMAC-SHA256 hash-chained external ledger with sealed `.head` sidecar for restore-safe erasure."""

    def __init__(
        self,
        path: str | Path,
        *,
        hmac_key: bytes | str | Mapping[str, bytes] | None = None,
    ) -> None:
        self.path = Path(path)
        self.head_path = Path(f"{self.path}.head")
        self.lock_path = Path(f"{self.path}.lock")
        self._hmac_key = hmac_key

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        lock_key = str(self.lock_path.resolve())
        with _ERASURE_TOMBSTONE_LOCAL_LOCKS_GUARD:
            local_lock = _ERASURE_TOMBSTONE_LOCAL_LOCKS.setdefault(lock_key, threading.RLock())
        with local_lock:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            with self.lock_path.open("a+b") as fh:
                if sys.platform == "win32":
                    import msvcrt

                    fh.seek(0)
                    if self.lock_path.stat().st_size == 0:
                        fh.write(b"\0")
                        fh.flush()
                        os.fsync(fh.fileno())
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    try:
                        yield
                    finally:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                    try:
                        yield
                    finally:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _canonical_bytes(payload: Mapping[str, Any]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @classmethod
    def _mac(cls, payload: Mapping[str, Any], key: bytes | None) -> str:
        raw = cls._canonical_bytes(payload)
        if key is None:
            return hashlib.sha256(raw).hexdigest()
        return hmac.new(key, raw, hashlib.sha256).hexdigest()

    @classmethod
    def _chain_digest(
        cls,
        prev_hash: str,
        generation: int,
        entry_core: Mapping[str, Any],
        key: bytes | None,
    ) -> str:
        return cls._mac({"prevHash": prev_hash, "generation": generation, "body": entry_core}, key)

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        if sys.platform == "win32":
            return
        try:
            dir_fd = os.open(str(directory), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

    def _write_head_unlocked(
        self,
        *,
        generation: int,
        chain_head: str,
        entry_count: int,
        key: bytes | None,
    ) -> dict[str, Any]:
        head_body: dict[str, Any] = {
            "generation": int(generation),
            "chainHead": str(chain_head),
            "entryCount": int(entry_count),
        }
        head_obj = {**head_body, "hmac": self._mac(head_body, key)}
        raw = (json.dumps(head_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        self.head_path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=self.head_path.name + ".", dir=self.head_path.parent)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temp_name, self.head_path)
            self._fsync_dir(self.head_path.parent)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
        return head_obj

    def _read_entries_unlocked(
        self,
        candidate_keys: list[bytes],
    ) -> tuple[list[dict[str, Any]], int, str]:
        if not self.path.exists():
            return [], 0, ERASURE_TOMBSTONE_GENESIS
        raw_text = self.path.read_text(encoding="utf-8")
        entries: list[dict[str, Any]] = []
        prev_hash = ERASURE_TOMBSTONE_GENESIS
        expected_gen = 1

        for lineno, line in enumerate(raw_text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                raw_obj = json.loads(line)
            except ValueError as exc:
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_CORRUPT",
                    f"External erasure tombstone log line {lineno} is not valid JSON",
                ) from exc
            if not isinstance(raw_obj, dict):
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_CORRUPT",
                    f"External erasure tombstone log line {lineno} must be a JSON object",
                )
            missing = _TOMBSTONE_REQUIRED_FIELDS - set(raw_obj.keys())
            if missing:
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_SCHEMA_INVALID",
                    f"External erasure tombstone log line {lineno} missing fields: {sorted(missing)}",
                )
            if not isinstance(raw_obj["stores"], list) or not all(isinstance(s, str) for s in raw_obj["stores"]):
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_SCHEMA_INVALID",
                    f"External erasure tombstone log line {lineno} has invalid 'stores' list",
                )
            try:
                _validate_uuid(str(raw_obj["tombstoneId"]), "tombstoneId")
                _validate_uuid(str(raw_obj["tenantId"]), "tenantId")
                _validate_subject_type(str(raw_obj["subjectType"]))
                _validate_uuid(str(raw_obj["subjectId"]), "subjectId")
                _validate_uuid(str(raw_obj["jobId"]), "jobId")
            except PrivacyValidationError as exc:
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_SCHEMA_INVALID",
                    f"External erasure tombstone log line {lineno} schema error: {exc.message}",
                ) from exc

            presented_mac = str(raw_obj["hmac"])
            body = {k: v for k, v in raw_obj.items() if k != "hmac"}
            if candidate_keys:
                verified = any(hmac.compare_digest(presented_mac, self._mac(body, k)) for k in candidate_keys)
            else:
                verified = hmac.compare_digest(presented_mac, self._mac(body, None))
            if not verified:
                raise ErasureTombstoneError(
                    "TOMBSTONE_HMAC_MISMATCH",
                    f"External erasure tombstone log HMAC verification failed at line {lineno}",
                )

            has_chain_fields = any(k in raw_obj for k in ("generation", "prevHash", "chainHead"))
            if has_chain_fields:
                raw_gen = raw_obj.get("generation")
                if not isinstance(raw_gen, int) or isinstance(raw_gen, bool) or raw_gen != expected_gen:
                    raise ErasureTombstoneError(
                        "TOMBSTONE_CHAIN_BROKEN",
                        f"External erasure tombstone log generation mismatch at line {lineno}: expected {expected_gen}, got {raw_gen!r}",
                    )
                raw_prev = raw_obj.get("prevHash")
                if not isinstance(raw_prev, str) or not hmac.compare_digest(raw_prev, prev_hash):
                    raise ErasureTombstoneError(
                        "TOMBSTONE_CHAIN_BROKEN",
                        f"External erasure tombstone log prevHash broken at line {lineno}",
                    )
                raw_head = raw_obj.get("chainHead")
                if not isinstance(raw_head, str) or len(raw_head) != 64:
                    raise ErasureTombstoneError(
                        "TOMBSTONE_CHAIN_BROKEN",
                        f"External erasure tombstone log chainHead invalid at line {lineno}",
                    )
                entry_core = {k: v for k, v in body.items() if k != "chainHead"}
                if candidate_keys:
                    chain_ok = any(
                        hmac.compare_digest(raw_head, self._chain_digest(prev_hash, expected_gen, entry_core, k))
                        for k in candidate_keys
                    )
                else:
                    chain_ok = hmac.compare_digest(
                        raw_head, self._chain_digest(prev_hash, expected_gen, entry_core, None)
                    )
                if not chain_ok:
                    raise ErasureTombstoneError(
                        "TOMBSTONE_CHAIN_BROKEN",
                        f"External erasure tombstone log chainHead digest mismatch at line {lineno}",
                    )
                prev_hash = raw_head
            else:
                # Legacy entry without explicit chain fields
                prev_hash = presented_mac

            expected_gen += 1
            entries.append(raw_obj)

        return entries, len(entries), prev_hash

    def _verify_head_unlocked(
        self,
        candidate_keys: list[bytes],
        *,
        actual_generation: int,
        actual_chain_head: str,
        actual_entry_count: int,
        require_head: bool,
    ) -> bool:
        if not self.head_path.exists():
            if require_head:
                raise ErasureTombstoneError(
                    "TOMBSTONE_HEAD_MISSING",
                    f"External erasure tombstone head seal not found: {self.head_path}",
                )
            return False
        if not self.head_path.is_file():
            raise ErasureTombstoneError(
                "TOMBSTONE_HEAD_INVALID",
                f"External erasure tombstone head seal is not a regular file: {self.head_path}",
            )
        try:
            raw_head = json.loads(self.head_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ErasureTombstoneError(
                "TOMBSTONE_HEAD_INVALID",
                f"External erasure tombstone head seal is not valid JSON: {self.head_path}",
            ) from exc
        if not isinstance(raw_head, dict):
            raise ErasureTombstoneError(
                "TOMBSTONE_HEAD_INVALID",
                "External erasure tombstone head seal must be a JSON object",
            )
        for req_k in ("generation", "chainHead", "entryCount", "hmac"):
            if req_k not in raw_head:
                raise ErasureTombstoneError(
                    "TOMBSTONE_HEAD_INVALID",
                    f"External erasure tombstone head seal missing field '{req_k}'",
                )
        head_gen = raw_head["generation"]
        head_chain = raw_head["chainHead"]
        head_count = raw_head["entryCount"]
        head_mac = raw_head["hmac"]
        if (
            not isinstance(head_gen, int)
            or isinstance(head_gen, bool)
            or head_gen < 0
            or not isinstance(head_count, int)
            or isinstance(head_count, bool)
            or head_count < 0
            or not isinstance(head_chain, str)
            or len(head_chain) != 64
            or not isinstance(head_mac, str)
        ):
            raise ErasureTombstoneError(
                "TOMBSTONE_HEAD_INVALID",
                "External erasure tombstone head seal has invalid field types",
            )
        head_body = {"generation": head_gen, "chainHead": head_chain, "entryCount": head_count}
        if candidate_keys:
            mac_ok = any(hmac.compare_digest(head_mac, self._mac(head_body, k)) for k in candidate_keys)
        else:
            mac_ok = hmac.compare_digest(head_mac, self._mac(head_body, None))
        if not mac_ok:
            raise ErasureTombstoneError(
                "TOMBSTONE_HEAD_INVALID",
                "External erasure tombstone head seal HMAC verification failed",
            )
        if (
            head_gen != actual_generation
            or head_count != actual_entry_count
            or not hmac.compare_digest(head_chain, actual_chain_head)
        ):
            raise ErasureTombstoneError(
                "TOMBSTONE_LOG_REWIND_OR_TRUNCATED",
                (
                    f"External erasure tombstone log does not match sealed head "
                    f"(head gen={head_gen} count={head_count}, log gen={actual_generation} count={actual_entry_count})"
                ),
            )
        return True

    def initialize(self) -> dict[str, Any]:
        """Explicitly initialize an empty generation-0 external erasure tombstone ledger and sealed `.head`."""
        primary_key, candidate_keys = _resolve_tombstone_hmac_keys(self._hmac_key)
        with self._lock():
            if self.path.exists():
                if not self.path.is_file():
                    raise ErasureTombstoneError(
                        "TOMBSTONE_LOG_INVALID",
                        f"External erasure tombstone log path is not a regular file: {self.path}",
                    )
                existing_entries, cur_gen, cur_head = self._read_entries_unlocked(candidate_keys)
                if existing_entries:
                    raise ErasureTombstoneError(
                        "TOMBSTONE_LOG_ALREADY_EXISTS",
                        f"Refusing to re-initialize non-empty erasure tombstone log ({len(existing_entries)} entries)",
                    )
                if not self.head_path.exists():
                    raise ErasureTombstoneError(
                        "TOMBSTONE_HEAD_MISSING",
                        (
                            f"Refusing to re-initialize erasure tombstone log {self.path}: "
                            f"log file exists without sealed head sidecar {self.head_path}"
                        ),
                    )
                self._verify_head_unlocked(
                    candidate_keys,
                    actual_generation=cur_gen,
                    actual_chain_head=cur_head,
                    actual_entry_count=0,
                    require_head=True,
                )
                return {
                    "path": str(self.path),
                    "headPath": str(self.head_path),
                    "generation": 0,
                    "chainHead": ERASURE_TOMBSTONE_GENESIS,
                    "entryCount": 0,
                    "alreadyInitialized": True,
                }
            else:
                if self.head_path.exists():
                    raise ErasureTombstoneError(
                        "TOMBSTONE_LOG_MISSING",
                        (
                            f"Refusing to re-initialize erasure tombstone log {self.path}: "
                            f"sealed head sidecar {self.head_path} exists without log file"
                        ),
                    )
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("ab") as fh:
                    fh.flush()
                    os.fsync(fh.fileno())
                self._fsync_dir(self.path.parent)

            self._write_head_unlocked(
                generation=0,
                chain_head=ERASURE_TOMBSTONE_GENESIS,
                entry_count=0,
                key=primary_key,
            )
            return {
                "path": str(self.path),
                "headPath": str(self.head_path),
                "generation": 0,
                "chainHead": ERASURE_TOMBSTONE_GENESIS,
                "entryCount": 0,
                "alreadyInitialized": False,
            }

    def append(
        self,
        *,
        tenant_id: str,
        subject_type: str,
        subject_id: str,
        job_id: str,
        receipt_sha256: str,
        erased_at: str,
        stores: Iterable[str],
        tombstone_id: str | None = None,
        approved_scope: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        primary_key, candidate_keys = _resolve_tombstone_hmac_keys(self._hmac_key)
        with self._lock():
            existing_entries, cur_gen, cur_head = self._read_entries_unlocked(candidate_keys)
            if self.head_path.exists():
                self._verify_head_unlocked(
                    candidate_keys,
                    actual_generation=cur_gen,
                    actual_chain_head=cur_head,
                    actual_entry_count=len(existing_entries),
                    require_head=True,
                )
            next_gen = cur_gen + 1
            prev_hash = cur_head
            entry_core: dict[str, Any] = {
                "generation": next_gen,
                "prevHash": prev_hash,
                "tombstoneId": tombstone_id or uuid7(),
                "tenantId": _validate_uuid(tenant_id, "tenant_id"),
                "subjectType": _validate_subject_type(subject_type),
                "subjectId": _validate_uuid(subject_id, "subject_id"),
                "jobId": _validate_uuid(job_id, "job_id"),
                "receiptSha256": str(receipt_sha256),
                "erasedAt": str(erased_at),
                "stores": sorted({str(s) for s in stores if str(s).strip()}),
            }
            if approved_scope is not None:
                entry_core["approvedScope"] = dict(approved_scope)
            chain_head = self._chain_digest(prev_hash, next_gen, entry_core, primary_key)
            body = {**entry_core, "chainHead": chain_head}
            entry = {**body, "hmac": self._mac(body, primary_key)}
            line = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"

            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("ab") as fh:
                fh.write(line.encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
            self._write_head_unlocked(
                generation=next_gen,
                chain_head=chain_head,
                entry_count=len(existing_entries) + 1,
                key=primary_key,
            )
        return entry

    def read_verified_snapshot(
        self,
        *,
        require_exists: bool = False,
        require_head: bool | None = None,
    ) -> dict[str, Any]:
        eff_require_head = require_exists if require_head is None else bool(require_head)
        if not self.path.exists():
            if require_exists:
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_MISSING",
                    f"External erasure tombstone log not found: {self.path}",
                )
            if self.head_path.exists():
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_REWIND_OR_TRUNCATED",
                    f"External erasure tombstone log missing while sealed head exists: {self.head_path}",
                )
            return {
                "entries": [],
                "generation": 0,
                "chainHead": ERASURE_TOMBSTONE_GENESIS,
                "entryCount": 0,
                "headVerified": False,
            }
        if not self.path.is_file():
            raise ErasureTombstoneError(
                "TOMBSTONE_LOG_INVALID",
                f"External erasure tombstone log path is not a regular file: {self.path}",
            )

        _, candidate_keys = _resolve_tombstone_hmac_keys(self._hmac_key)
        with self._lock():
            entries, cur_gen, cur_head = self._read_entries_unlocked(candidate_keys)
            head_verified = self._verify_head_unlocked(
                candidate_keys,
                actual_generation=cur_gen,
                actual_chain_head=cur_head,
                actual_entry_count=len(entries),
                require_head=eff_require_head,
            )
        return {
            "entries": entries,
            "generation": cur_gen,
            "chainHead": cur_head,
            "entryCount": len(entries),
            "headVerified": head_verified,
        }

    def read_verified(
        self,
        *,
        require_exists: bool = False,
        require_head: bool | None = None,
    ) -> list[dict[str, Any]]:
        return list(self.read_verified_snapshot(require_exists=require_exists, require_head=require_head)["entries"])


# ---------------------------------------------------------------------------
# PrivacyService
# ---------------------------------------------------------------------------


class PrivacyService:
    """Tenant-isolated Privacy Lifecycle service (R16-01..R16-05)."""

    def __init__(self, db: Database) -> None:
        self._db = db

    # ------------------------------------------------------------------
    # Internal authority, locking & audit helpers
    # ------------------------------------------------------------------

    def _acquire_tenant_hold_lock(self, conn: psycopg.Connection[Row], tenant_id: str) -> None:
        """Transaction-scoped advisory lock serializing Legal Hold placement vs Erasure/Retention GC."""
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"privacy_hold:{tenant_id}",))

    def _verify_actor_authority(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        actor_id: str,
        *,
        workspace_id: str | None = None,
        require_admin: bool = False,
        subject_type: str | None = None,
        subject_id: str | None = None,
        job_created_by: str | None = None,
        job_workspace_id: str | None = None,
        system_worker: bool = False,
    ) -> dict[str, Any]:
        """Re-verify live DB user/membership active state, role_code, owner, subject, and workspace."""
        if system_worker:
            return {"isAdmin": True, "roleCode": "system", "actorId": actor_id}

        row = conn.execute(
            """
            SELECT u.disabled_at AS user_disabled_at,
                   tm.role_code,
                   tm.disabled_at AS membership_disabled_at
            FROM agent.users u
            JOIN agent.tenant_memberships tm
              ON tm.user_id = u.id AND tm.tenant_id = %s
            WHERE u.id = %s
            """,
            (tenant_id, actor_id),
        ).fetchone()
        if row is None or row["user_disabled_at"] is not None or row["membership_disabled_at"] is not None:
            raise PrivacyForbiddenError(
                "ACTOR_DISABLED_OR_UNAUTHORIZED",
                "Caller is disabled or does not hold an active membership in this tenant",
            )

        role_code = str(row["role_code"]).strip().lower()
        is_admin = role_code in PRIVACY_ADMIN_ROLES

        if require_admin and not is_admin:
            raise PrivacyForbiddenError(
                "PRIVACY_ADMIN_REQUIRED",
                "Admin or compliance role required for this privacy operation",
            )

        if not is_admin:
            if subject_type is not None and (subject_type != "user" or str(subject_id) != actor_id):
                raise PrivacyForbiddenError(
                    "PRIVACY_SUBJECT_FORBIDDEN",
                    "Non-admin callers may only access their own user privacy lifecycle",
                )
            if job_created_by is not None and str(job_created_by) != actor_id:
                raise PrivacyForbiddenError(
                    "PRIVACY_JOB_FORBIDDEN",
                    "Caller is not authorized to access another user's privacy job",
                )
            if workspace_id is not None and job_workspace_id is not None and str(workspace_id) != str(job_workspace_id):
                raise PrivacyForbiddenError(
                    "PRIVACY_WORKSPACE_FORBIDDEN",
                    "Caller workspace does not match the privacy job workspace scope",
                )

        return {"isAdmin": is_admin, "roleCode": role_code, "actorId": actor_id}

    def _record_privacy_audit(
        self,
        conn: psycopg.Connection[Row],
        *,
        tenant_id: str,
        actor_id: str,
        action_code: str,
        target_type: str,
        target_ref: str,
        detail: dict[str, object] | None = None,
    ) -> str:
        """Persist redacted structured audit entry for privacy operations."""
        return audit.record_audit(
            conn,
            tenant_id=tenant_id,
            action_code=action_code,
            target_type=target_type,
            subject_ref=actor_id,
            target_ref=target_ref,
            detail=detail or {},
        )

    def _resolve_owner_user_ids(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        subject_type: SubjectType,
        subject_id: str,
    ) -> list[str]:
        if subject_type == "user":
            return [subject_id]
        if subject_type == "workspace":
            rows = conn.execute(
                "SELECT DISTINCT owner_user_id FROM agent.workspaces WHERE tenant_id = %s AND id = %s",
                (tenant_id, subject_id),
            ).fetchall()
            return [str(r["owner_user_id"]) for r in rows]
        rows = conn.execute(
            "SELECT DISTINCT user_id FROM agent.tenant_memberships WHERE tenant_id = %s ORDER BY user_id",
            (tenant_id,),
        ).fetchall()
        return [str(r["user_id"]) for r in rows]

    def _find_active_legal_holds(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        subject_type: SubjectType,
        subject_id: str,
        *,
        now: datetime | None = None,
        for_share: bool = False,
    ) -> list[dict[str, Any]]:
        """Find non-released, non-expired legal holds blocking `(subject_type, subject_id)` with scope propagation."""
        effective_now = _ensure_utc(now)
        lock_sql = " FOR SHARE" if (for_share and _can_query_table(conn, "agent.privacy_legal_holds", "UPDATE")) else ""
        rows = conn.execute(
            f"""
            SELECT {_HOLD_SELECT_COLS}
            FROM agent.privacy_legal_holds
            WHERE tenant_id = %s
              AND released_at IS NULL
              AND (expires_at IS NULL OR expires_at > %s)
              AND (
                  (subject_type = %s AND subject_id = %s)
                  OR (
                      scope_propagation = 'cascade'
                      AND subject_type = 'tenant'
                      AND subject_id = %s
                  )
                  OR (
                      scope_propagation = 'cascade'
                      AND %s = 'user'
                      AND subject_type = 'workspace'
                      AND subject_id IN (
                          SELECT id FROM agent.workspaces
                          WHERE tenant_id = %s AND owner_user_id = %s
                      )
                  )
              )
            ORDER BY placed_at ASC{lock_sql}
            """,
            (tenant_id, effective_now, subject_type, subject_id, tenant_id, subject_type, tenant_id, subject_id),
        ).fetchall()
        out = [_serialize_hold(r, now=effective_now) for r in rows]
        if _can_query_table(conn, "agent.dev_env_templates", "SELECT"):
            ce_pred, ce_args = self._subject_predicate(subject_type, subject_id)
            tpl_holds = conn.execute(
                f"SELECT template_id, created_at FROM agent.dev_env_templates"
                f" WHERE tenant_id = %s{ce_pred} AND legal_hold = true AND status <> 'GC_DELETED'",
                (tenant_id, *ce_args),
            ).fetchall()
            for th in tpl_holds:
                out.append(
                    {
                        "id": f"dev-env-template:{th['template_id']}",
                        "tenantId": tenant_id,
                        "subjectType": subject_type,
                        "subjectId": subject_id,
                        "reason": "DEV_ENV_TEMPLATE_LEGAL_HOLD",
                        "scopePropagation": "direct",
                        "placedAt": th["created_at"].isoformat()
                        if hasattr(th["created_at"], "isoformat")
                        else str(th["created_at"]),
                        "active": True,
                    }
                )
        return out

    def _subject_predicate(
        self,
        subject_type: SubjectType,
        subject_id: str,
        *,
        user_col: str | None = "owner_user_id",
        workspace_col: str | None = "workspace_id",
    ) -> tuple[str, tuple[Any, ...]]:
        if subject_type == "user" and user_col is not None:
            return f" AND {user_col} = %s", (subject_id,)
        if subject_type == "workspace" and workspace_col is not None:
            return f" AND {workspace_col} = %s", (subject_id,)
        return "", ()

    def _list_subject_tasks(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        subject_type: SubjectType,
        subject_id: str,
    ) -> list[Row]:
        pred, extra = self._subject_predicate(subject_type, subject_id)
        return conn.execute(
            f"SELECT id, owner_user_id, workspace_id FROM agent.tasks WHERE tenant_id = %s{pred} ORDER BY created_at ASC",
            (tenant_id, *extra),
        ).fetchall()

    # ------------------------------------------------------------------
    # R16-03 — Inventory
    # ------------------------------------------------------------------

    def get_inventory(self) -> list[dict[str, Any]]:
        """Return the authoritative Privacy Data Inventory."""
        return get_privacy_inventory()

    # ------------------------------------------------------------------
    # R16-01 — Jobs Read API (Owner / Subject / Workspace / Live RBAC)
    # ------------------------------------------------------------------

    def list_jobs(
        self,
        tenant_id: str,
        *,
        actor_id: str | None = None,
        workspace_id: str | None = None,
        kind: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        tid = _validate_uuid(tenant_id, "tenant_id")
        aid = _validate_optional_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        if kind is not None and kind not in VALID_JOB_KINDS:
            raise PrivacyValidationError("INVALID_JOB_KIND", f"kind must be one of {sorted(VALID_JOB_KINDS)}")
        if status is not None and status not in VALID_JOB_STATUSES:
            raise PrivacyValidationError("INVALID_JOB_STATUS", f"status must be one of {sorted(VALID_JOB_STATUSES)}")
        eff_limit = max(1, min(int(limit), 200))

        with self._db.tx(tenant=tid) as conn:
            is_admin = True
            if aid is not None:
                auth = self._verify_actor_authority(conn, tid, aid, workspace_id=wid)
                is_admin = bool(auth["isAdmin"])

            clauses = ["tenant_id = %s"]
            params: list[Any] = [tid]
            if not is_admin and aid is not None:
                clauses.append("created_by = %s")
                params.append(aid)
                clauses.append("subject_type = 'user'")
                clauses.append("subject_id = %s")
                params.append(aid)
                if wid is not None:
                    clauses.append("(workspace_id IS NULL OR workspace_id = %s)")
                    params.append(wid)
            if kind is not None:
                clauses.append("kind = %s")
                params.append(kind)
            if status is not None:
                clauses.append("status = %s")
                params.append(status)
            params.append(eff_limit)
            where = " AND ".join(clauses)
            rows = conn.execute(
                f"""
                SELECT {_JOB_SELECT_COLS}
                FROM agent.privacy_jobs
                WHERE {where}
                ORDER BY created_at DESC
                LIMIT %s
                """,
                tuple(params),
            ).fetchall()
        return [_serialize_job(r) for r in rows]

    def get_job(
        self,
        tenant_id: str,
        job_id: str,
        *,
        actor_id: str | None = None,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        tid = _validate_uuid(tenant_id, "tenant_id")
        jid = _validate_uuid(job_id, "job_id")
        aid = _validate_optional_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        with self._db.tx(tenant=tid) as conn:
            row = conn.execute(
                f"""
                SELECT {_JOB_SELECT_COLS}
                FROM agent.privacy_jobs
                WHERE tenant_id = %s AND id = %s
                """,
                (tid, jid),
            ).fetchone()
            if row is None:
                raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"Privacy job {jid} not found")
            if aid is not None:
                self._verify_actor_authority(
                    conn,
                    tid,
                    aid,
                    workspace_id=wid,
                    subject_type=str(row["subject_type"]),
                    subject_id=str(row["subject_id"]),
                    job_created_by=str(row["created_by"]),
                    job_workspace_id=str(row["workspace_id"]) if row.get("workspace_id") is not None else None,
                )
            steps = conn.execute(
                """
                SELECT id, tenant_id, job_id, store_id, store_kind, status,
                       attempt_count, max_attempts, lease_owner, lease_expires_at,
                       deleted_count, verified_count, last_error, updated_at
                FROM agent.privacy_erasure_steps
                WHERE tenant_id = %s AND job_id = %s
                ORDER BY created_at ASC, store_id ASC
                """,
                (tid, jid),
            ).fetchall()
        job_dict = _serialize_job(row)
        if steps:
            job_dict["steps"] = [_serialize_step(s) for s in steps]
        return job_dict

    # ------------------------------------------------------------------
    # R16-04 — Async & Streaming DSAR Export
    # ------------------------------------------------------------------

    def enqueue_dsar_export(
        self,
        tenant_id: str,
        subject_type: str,
        subject_id: str,
        actor_id: str,
        *,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a durable queued DSAR export job after live DB authority verification."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        stype = _validate_subject_type(subject_type)
        sid = _validate_uuid(subject_id, "subject_id")
        aid = _validate_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        if stype == "tenant" and sid != tid:
            raise PrivacyValidationError(
                "TENANT_SUBJECT_MISMATCH",
                "For subject_type='tenant', subject_id must match caller tenant_id",
            )

        job_id = uuid7()
        initial_progress = {"processedRecords": 0, "processedStores": 0, "bytesWritten": 0}
        with self._db.tx(tenant=tid) as conn:
            auth = self._verify_actor_authority(
                conn,
                tid,
                aid,
                workspace_id=wid,
                subject_type=stype,
                subject_id=sid,
            )
            row = conn.execute(
                f"""
                INSERT INTO agent.privacy_jobs (
                    id, tenant_id, workspace_id, kind, subject_type, subject_id, status,
                    preview_json, receipt_json, progress_json, created_by
                )
                VALUES (%s, %s, %s, 'dsar_export', %s, %s, 'queued',
                        '{{}}'::jsonb, '{{}}'::jsonb, %s::jsonb, %s)
                RETURNING {_JOB_SELECT_COLS}
                """,
                (job_id, tid, wid, stype, sid, json.dumps(initial_progress), aid),
            ).fetchone()
            assert row is not None
            self._record_privacy_audit(
                conn,
                tenant_id=tid,
                actor_id=aid,
                action_code="PRIVACY_DSAR_EXPORT_REQUESTED",
                target_type="privacy_job",
                target_ref=job_id,
                detail={
                    "jobKind": "dsar_export",
                    "subjectType": stype,
                    "subjectId": sid,
                    "actorRole": auth["roleCode"],
                },
            )
            job_dict = _serialize_job(row)
        metrics.record_privacy_job("dsar_export", "queued")
        return {
            "jobId": job_id,
            "status": "queued",
            "subjectType": stype,
            "subjectId": sid,
            "job": job_dict,
        }

    def _is_cancel_requested(self, tenant_id: str, job_id: str) -> bool:
        with self._db.tx(tenant=tenant_id) as conn:
            row = conn.execute(
                "SELECT cancel_requested_at, status FROM agent.privacy_jobs WHERE tenant_id = %s AND id = %s",
                (tenant_id, job_id),
            ).fetchone()
            if row is None:
                return True
            return row["cancel_requested_at"] is not None or str(row["status"]) == "cancelled"

    def _iter_dsar_store_batches(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        subject_type: SubjectType,
        subject_id: str,
        job_id: str,
        *,
        batch_size: int = DEFAULT_DSAR_BATCH_SIZE,
    ) -> Iterator[tuple[str, list[dict[str, Any]]]]:
        """Yield `(store_key, scrubbed_rows_batch)` in bounded pages without full in-memory buffering."""
        # 1. Workspaces (including user display_name identity metadata)
        ws_pred, ws_extra = self._subject_predicate(
            subject_type, subject_id, user_col="w.owner_user_id", workspace_col="w.id"
        )
        for page in _iter_paged(
            conn,
            f"SELECT w.tenant_id, w.id, w.owner_user_id, u.display_name, w.created_at, w.disabled_at FROM agent.workspaces w LEFT JOIN agent.users u ON u.id = w.owner_user_id WHERE w.tenant_id = %s{ws_pred} ORDER BY w.created_at ASC, w.id ASC",
            (tenant_id, *ws_extra),
            batch_size=batch_size,
        ):
            yield "workspaces", [_scrub_secrets(dict(r)) for r in page]

        # 2. Tasks (collect only lightweight UUIDs for child FK scans)
        task_pred, task_extra = self._subject_predicate(subject_type, subject_id)
        task_refs: list[tuple[str, str]] = []
        for page in _iter_paged(
            conn,
            f"""
            SELECT tenant_id, id, owner_user_id, workspace_id, profile_code,
                   goal_revision, status_code, created_at, updated_at
            FROM agent.tasks
            WHERE tenant_id = %s{task_pred}
            ORDER BY created_at ASC, id ASC
            """,
            (tenant_id, *task_extra),
            batch_size=batch_size,
        ):
            for r in page:
                task_refs.append((str(r["id"]), str(r["owner_user_id"])))
            yield "tasks", [_scrub_secrets(dict(r)) for r in page]

        task_ids = [t[0] for t in task_refs]

        # 3. Task goal revisions & Runs (chunked by task_id batch)
        for i in range(0, len(task_ids), batch_size):
            tid_chunk = task_ids[i : i + batch_size]
            for page in _iter_paged(
                conn,
                """
                SELECT tenant_id, task_id, revision, goal_text, goal_sha256,
                       created_by_user_id, created_at
                FROM agent.task_goal_revisions
                WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                ORDER BY created_at ASC, revision ASC
                """,
                (tenant_id, tid_chunk),
                batch_size=batch_size,
            ):
                yield "task_goal_revisions", [_scrub_secrets(dict(r)) for r in page]

            for page in _iter_paged(
                conn,
                """
                SELECT tenant_id, id, task_id, attempt_no, status_code,
                       tokens_used, model_calls, result_text, error_code,
                       started_at, ended_at, created_at, updated_at
                FROM agent.runs
                WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, tid_chunk),
                batch_size=batch_size,
            ):
                yield "runs", [_scrub_secrets(dict(r)) for r in page]

            # CAMP-A R12: export structured goal specs & runtime closure tables under their parent stores
            for page in _iter_paged(
                conn,
                """
                SELECT tenant_id, id, task_id, goal_revision, owner_user_id, goal_id, objective,
                       acceptance_criteria_json, hard_constraints_json, soft_preferences_json,
                       allowed_tools_json, forbidden_actions_json, budget_micro_usd,
                       deadline_at, required_approvals_json, evidence_requirements_json,
                       source, parent_authority_json, immutable_sha256, created_at
                FROM agent.task_goal_specs
                WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                ORDER BY created_at ASC, goal_revision ASC
                """,
                (tenant_id, tid_chunk),
                batch_size=batch_size,
            ):
                yield (
                    "camp_a_runtime_state",
                    [{"record_kind": "task_goal_spec", **_scrub_secrets(dict(r))} for r in page],
                )

            for tbl_sql, kind in (
                (
                    """
                    SELECT tenant_id, id, task_id, run_id, goal_revision, plan_revision,
                           replan_count, replan_reason, steps_json, control_status,
                           steer_notes_json, loop_guard_state_json, planner_llm_calls,
                           planner_latency_ms, created_at, updated_at
                    FROM agent.run_execution_plans
                    WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                    ORDER BY created_at ASC, plan_revision ASC
                    """,
                    "run_execution_plan",
                ),
                (
                    """
                    SELECT tenant_id, id, task_id, run_id, goal_revision, verification_seq,
                           verdict, verifier_kind, report_json, created_at
                    FROM agent.run_verifications
                    WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                    ORDER BY created_at ASC, verification_seq ASC
                    """,
                    "run_verification",
                ),
                (
                    """
                    SELECT tenant_id, id, parent_task_id, parent_run_id, child_task_id, child_run_id,
                           subagent_id, role, execution_mode, depth, allowed_tools_json,
                           reserved_micro_usd, spent_micro_usd, status, verification_verdict,
                           result_summary, evidence_ids_json, error_message,
                           created_at, updated_at, settled_at
                    FROM agent.subagent_delegations
                    WHERE tenant_id = %s
                      AND id IN (
                          WITH tids(id) AS (SELECT unnest(%s::uuid[]))
                          SELECT d.id FROM agent.subagent_delegations d
                          WHERE d.tenant_id = agent.subagent_delegations.tenant_id
                            AND (d.parent_task_id IN (SELECT id FROM tids) OR d.child_task_id IN (SELECT id FROM tids))
                      )
                    ORDER BY created_at ASC, id ASC
                    """,
                    "subagent_delegation",
                ),
                (
                    """
                    SELECT tenant_id, id, task_id, run_id, pipeline_id, steps_json,
                           completed_outputs_json, artifact_refs_json, attempts_json,
                           effect_receipts_json, status, failed_step_id, error_message,
                           created_at, updated_at
                    FROM agent.sandbox_pipeline_runs
                    WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                    ORDER BY created_at ASC, id ASC
                    """,
                    "sandbox_pipeline_run",
                ),
                (
                    """
                    SELECT tenant_id, id, actor_user_id, command_kind, target_id, idempotency_key,
                           request_sha256, expected_revision, resulting_revision, http_status,
                           response_json, created_at
                    FROM agent.control_command_receipts
                    WHERE tenant_id = %s
                      AND id IN (
                          WITH tids(id) AS (SELECT unnest(%s::uuid[]))
                          SELECT r.id FROM agent.control_command_receipts r
                          WHERE r.tenant_id = agent.control_command_receipts.tenant_id
                            AND (
                                r.target_id IN (SELECT id FROM tids)
                                OR r.target_id IN (
                                    SELECT a.id FROM agent.approval_records a
                                    WHERE a.tenant_id = r.tenant_id AND a.task_id IN (SELECT id FROM tids)
                                )
                            )
                      )
                    ORDER BY created_at ASC, id ASC
                    """,
                    "control_command_receipt",
                ),
            ):
                for page in _iter_paged(
                    conn,
                    tbl_sql,
                    (tenant_id, tid_chunk),
                    batch_size=batch_size,
                ):
                    yield "camp_a_runtime_state", [{"record_kind": kind, **_scrub_secrets(dict(r))} for r in page]
        # 3c. CAMP-B Migration 0075 self-improvement, hooks, recipes, plugins, feedback audit
        camp_b_export_specs: tuple[tuple[str, str, str], ...] = (
            ("agent.learning_opt_in_policies", "learning_opt_in_policy", "updated_at"),
            ("agent.task_experiences", "task_experience", "created_at"),
            ("agent.skill_candidates", "skill_candidate", "created_at"),
            ("agent.skill_candidate_evaluations", "skill_candidate_evaluation", "created_at"),
            ("agent.managed_memory_extract_approvals", "managed_memory_extract_approval", "created_at"),
            ("agent.feedback_application_receipts", "feedback_application_receipt", "applied_at"),
            ("agent.runtime_hook_registrations", "runtime_hook_registration", "created_at"),
            ("agent.runtime_hook_audit_receipts", "runtime_hook_audit_receipt", "created_at"),
            ("agent.agent_recipes", "agent_recipe", "created_at"),
            ("agent.agent_recipe_runs", "agent_recipe_run", "created_at"),
            ("agent.plugin_packages", "plugin_package", "created_at"),
            ("agent.plugin_publisher_keys", "plugin_publisher_key", "created_at"),
            ("agent.run_learning_pins", "run_learning_pin", "created_at"),
            ("agent.procedural_memory_extraction_executions", "procedural_memory_extraction_execution", "created_at"),
        )
        cb_pred, cb_args = self._subject_predicate(subject_type, subject_id)
        for cb_tbl, cb_kind, cb_ts in camp_b_export_specs:
            if not _can_query_table(conn, cb_tbl, "SELECT"):
                continue
            for page in _iter_paged(
                conn,
                f"SELECT * FROM {cb_tbl} WHERE tenant_id = %s{cb_pred} ORDER BY {cb_ts} ASC",
                (tenant_id, *cb_args),
                batch_size=batch_size,
            ):
                yield (
                    "camp_b_self_improvement_state",
                    [{"record_kind": cb_kind, **_scrub_secrets(dict(r))} for r in page],
                )
        # 3d. CAMP-E Migration 0078 software factory state
        camp_e_export_specs: tuple[tuple[str, str, str], ...] = (
            ("agent.dev_git_patches", "dev_git_patch", "created_at"),
            ("agent.dev_perf_benchmarks", "dev_perf_benchmark", "created_at"),
            ("agent.dev_cross_repo_plans", "dev_cross_repo_plan", "created_at"),
            ("agent.dev_cross_repo_deliveries", "dev_cross_repo_delivery", "created_at"),
            ("agent.dev_review_preferences", "dev_review_preference", "created_at"),
            ("agent.dev_env_templates", "dev_env_template", "created_at"),
        )
        for ce_tbl, ce_kind, ce_ts in camp_e_export_specs:
            if not _can_query_table(conn, ce_tbl, "SELECT"):
                continue
            for page in _iter_paged(
                conn,
                f"SELECT * FROM {ce_tbl} WHERE tenant_id = %s{cb_pred} ORDER BY {ce_ts} ASC",
                (tenant_id, *cb_args),
                batch_size=batch_size,
            ):
                yield (
                    "camp_e_software_factory_state",
                    [{"record_kind": ce_kind, **_scrub_secrets(dict(r))} for r in page],
                )

        # 4. UI Messages & UI Notes (RLS requires aiagent.owner_user_id)
        owner_ids = self._resolve_owner_user_ids(conn, tenant_id, subject_type, subject_id)
        ws_filter = " AND workspace_id = %s" if subject_type == "workspace" else ""
        ws_args: tuple[Any, ...] = (subject_id,) if subject_type == "workspace" else ()
        for oid in owner_ids:
            conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (oid,))
            for page in _iter_paged(
                conn,
                f"""
                SELECT id, space_id, channel_id, thread_id, tenant_id,
                       owner_user_id, workspace_id, role, content, task_id,
                       run_id, referenced_channel_ids_json, referenced_message_ids_json,
                       created_at
                FROM agent.ui_messages
                WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, oid, *ws_args),
                batch_size=batch_size,
            ):
                yield "messages", [_scrub_secrets(dict(r)) for r in page]

            for page in _iter_paged(
                conn,
                f"""
                SELECT id, tenant_id, owner_user_id, workspace_id, scope_kind,
                       scope_id, title, body, share_scope, created_at, updated_at
                FROM agent.ui_notes
                WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, oid, *ws_args),
                batch_size=batch_size,
            ):
                yield "notes", [_scrub_secrets(dict(r)) for r in page]
        conn.execute("SELECT set_config('aiagent.owner_user_id', '', true)")

        # 5. Domain events
        if subject_type == "user":
            ev_sql = """
                SELECT tenant_id, id, aggregate_type, aggregate_id, event_kind,
                       payload_json, actor_json, audience_code, owner_user_id,
                       task_id, run_id, occurred_at, committed_at
                FROM agent.domain_events
                WHERE tenant_id = %s AND owner_user_id = %s
                ORDER BY delivery_offset ASC
            """
            ev_params: tuple[Any, ...] = (tenant_id, subject_id)
        elif subject_type == "workspace":
            if task_ids:
                ev_sql = """
                    SELECT tenant_id, id, aggregate_type, aggregate_id, event_kind,
                           payload_json, actor_json, audience_code, owner_user_id,
                           task_id, run_id, occurred_at, committed_at
                    FROM agent.domain_events
                    WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                    ORDER BY delivery_offset ASC
                """
                ev_params = (tenant_id, task_ids)
            else:
                ev_sql = ""
                ev_params = ()
        else:
            ev_sql = """
                SELECT tenant_id, id, aggregate_type, aggregate_id, event_kind,
                       payload_json, actor_json, audience_code, owner_user_id,
                       task_id, run_id, occurred_at, committed_at
                FROM agent.domain_events
                WHERE tenant_id = %s
                ORDER BY delivery_offset ASC
            """
            ev_params = (tenant_id,)

        if ev_sql:
            for page in _iter_paged(conn, ev_sql, ev_params, batch_size=batch_size):
                yield "domain_events", [_scrub_secrets(dict(r)) for r in page]

        # 6. Web extraction, generated, and MMI artifacts
        art_pred, art_extra = self._subject_predicate(subject_type, subject_id)
        for page in _iter_paged(
            conn,
            f"""
            SELECT tenant_id, id, owner_user_id, workspace_id, provenance_kind,
                   source_kind, base_url, status_code, content_type,
                   source_digest, byte_length, fetched_at, created_at
            FROM agent.web_extraction_artifacts
            WHERE tenant_id = %s{art_pred}
            ORDER BY created_at ASC, id ASC
            """,
            (tenant_id, *art_extra),
            batch_size=batch_size,
        ):
            yield "web_extraction_artifacts", [_scrub_secrets(dict(r)) for r in page]

        for page in _iter_paged(
            conn,
            f"""
            SELECT tenant_id, id, owner_user_id, workspace_id, task_id, run_id,
                   format, mime_type, file_name, byte_length, content_sha256,
                   status, created_at, expires_at, revoked_at
            FROM agent.generated_artifacts
            WHERE tenant_id = %s{art_pred}
            ORDER BY created_at ASC, id ASC
            """,
            (tenant_id, *art_extra),
            batch_size=batch_size,
        ):
            yield "generated_artifacts", [_scrub_secrets(dict(r)) for r in page]

        for page in _iter_paged(
            conn,
            f"""
            SELECT tenant_id, id, owner_user_id, workspace_id, original_filename,
                   declared_media_type, detected_format, content_sha256,
                   byte_length, quarantine_state, created_at, expires_at, revoked_at
            FROM agent.mmi_artifacts
            WHERE tenant_id = %s{art_pred}
            ORDER BY created_at ASC, id ASC
            """,
            (tenant_id, *art_extra),
            batch_size=batch_size,
        ):
            yield "mmi_artifacts", [_scrub_secrets(dict(r)) for r in page]

        canon_pred, canon_extra = self._subject_predicate(subject_type, subject_id, user_col="owner_id")
        if _can_query_table(conn, "agent.canonical_observations", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, observation_id, owner_id, workspace_id,
                       source_artifact_id, source_artifact_kind, content_hash,
                       parser_version, observation_type, payload_json, locator_json,
                       confidence, quality_flags_json, provenance_json,
                       observed_at, valid_until, revision_number,
                       revoked_at, revocation_reason, retention_until, created_at
                FROM agent.canonical_observations
                WHERE tenant_id = %s{canon_pred}
                ORDER BY created_at ASC, observation_id ASC
                """,
                (tenant_id, *canon_extra),
                batch_size=batch_size,
            ):
                yield (
                    "mmi_artifacts",
                    [_scrub_secrets({"record_kind": "canonical_observation", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.canonical_evidence", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, evidence_id, owner_id, workspace_id,
                       observation_id, source_artifact_id, claim_key, claim_summary,
                       normalized_value_json, verification_status, confidence,
                       provenance_json, observed_at, valid_until, revision_number,
                       revoked_at, revocation_reason, retention_until, created_at
                FROM agent.canonical_evidence
                WHERE tenant_id = %s{canon_pred}
                ORDER BY created_at ASC, evidence_id ASC
                """,
                (tenant_id, *canon_extra),
                batch_size=batch_size,
            ):
                yield "mmi_artifacts", [_scrub_secrets({"record_kind": "canonical_evidence", **dict(r)}) for r in page]

        if _can_query_table(conn, "agent.canonical_evidence_claim_edges", "SELECT") and _can_query_table(
            conn, "agent.canonical_evidence", "SELECT"
        ):
            for page in _iter_paged(
                conn,
                f"""
                SELECT e.tenant_id, e.edge_id, e.claim_key,
                       e.source_evidence_id, e.target_evidence_id,
                       e.relation, e.rationale, e.created_at
                FROM agent.canonical_evidence_claim_edges e
                WHERE e.tenant_id = %s
                  AND (
                      EXISTS (
                          SELECT 1 FROM agent.canonical_evidence ce
                          WHERE ce.tenant_id = e.tenant_id
                            AND ce.evidence_id = e.source_evidence_id{canon_pred.replace("AND ", "AND ce.")}
                      )
                      OR EXISTS (
                          SELECT 1 FROM agent.canonical_evidence ce
                          WHERE ce.tenant_id = e.tenant_id
                            AND ce.evidence_id = e.target_evidence_id{canon_pred.replace("AND ", "AND ce.")}
                      )
                  )
                ORDER BY e.created_at ASC, e.edge_id ASC
                """,
                (tenant_id, *canon_extra, *canon_extra),
                batch_size=batch_size,
            ):
                yield (
                    "mmi_artifacts",
                    [_scrub_secrets({"record_kind": "canonical_evidence_claim_edge", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.canonical_evidence_projections", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, job_id, owner_id, workspace_id,
                       source_artifact_id, state, lease_owner, lease_epoch,
                       expected_observation_count, written_observation_count,
                       expected_evidence_count, written_evidence_count,
                       last_error, attempt_count, started_at, completed_at,
                       updated_at, created_at
                FROM agent.canonical_evidence_projections
                WHERE tenant_id = %s{canon_pred}
                ORDER BY created_at ASC, job_id ASC
                """,
                (tenant_id, *canon_extra),
                batch_size=batch_size,
            ):
                yield (
                    "mmi_artifacts",
                    [_scrub_secrets({"record_kind": "canonical_evidence_projection", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.vision_consents", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, consent_id, owner_user_id, workspace_id,
                       artifact_id, content_hash, provider_id, scope,
                       crop_scope_hash, retention_policies_json, policy_revision,
                       issuer_id, approver_id, consent_revision,
                       expires_at, revoked_at, revocation_reason, created_at
                FROM agent.vision_consents
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, consent_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "mmi_artifacts",
                    [_scrub_secrets({"record_kind": "vision_consent", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.mmi_job_vision_bindings", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, job_id, owner_user_id, workspace_id,
                       artifact_id, content_hash, consent_id, provider_id,
                       crop_specs_json, redaction_boxes_json, crop_scope_hash,
                       created_at
                FROM agent.mmi_job_vision_bindings
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, job_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "mmi_artifacts",
                    [_scrub_secrets({"record_kind": "mmi_job_vision_binding", **dict(r)}) for r in page],
                )

        # 7. Memory records (RLS requires memory_tenant, memory_owner, memory_task)
        for t_id, o_id in task_refs:
            conn.execute(
                "SELECT set_config('aiagent.memory_tenant', %s, true), "
                "set_config('aiagent.memory_owner', %s, true), "
                "set_config('aiagent.memory_task', %s, true)",
                (tenant_id, o_id, t_id),
            )
            for page in _iter_paged(
                conn,
                """
                SELECT tenant_id, owner_user_id, task_id, id, revision,
                       recipient, consent_basis, observed_at, expires_at,
                       revoked_at, created_at, updated_at
                FROM agent.memory_records
                WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, o_id, t_id),
                batch_size=batch_size,
            ):
                yield "memory_records", [_scrub_secrets(dict(r)) for r in page]

        # 8. Audit records
        if subject_type == "tenant":
            audit_sql = """
                SELECT tenant_id, id, subject_ref, action_code, target_type,
                       target_ref, redacted_detail_json, recorded_at
                FROM agent.audit_records
                WHERE tenant_id = %s
                ORDER BY recorded_at ASC, id ASC
            """
            audit_params: tuple[Any, ...] = (tenant_id,)
        else:
            audit_sql = """
                SELECT tenant_id, id, subject_ref, action_code, target_type,
                       target_ref, redacted_detail_json, recorded_at
                FROM agent.audit_records
                WHERE tenant_id = %s AND (subject_ref = %s OR target_ref = %s)
                ORDER BY recorded_at ASC, id ASC
            """
            audit_params = (tenant_id, subject_id, subject_id)
        for page in _iter_paged(conn, audit_sql, audit_params, batch_size=batch_size):
            yield "audit_records", [_scrub_secrets(dict(r)) for r in page]

        # 9. Legal holds, tombstones, & prior privacy jobs
        for page in _iter_paged(
            conn,
            f"""
            SELECT {_HOLD_SELECT_COLS}
            FROM agent.privacy_legal_holds
            WHERE tenant_id = %s AND (
                (subject_type = %s AND subject_id = %s)
                OR (subject_type = 'tenant' AND subject_id = %s)
            )
            ORDER BY placed_at ASC, id ASC
            """,
            (tenant_id, subject_type, subject_id, tenant_id),
            batch_size=batch_size,
        ):
            yield "legal_holds", [_scrub_secrets(_serialize_hold(r)) for r in page]

        for page in _iter_paged(
            conn,
            f"""
            SELECT {_JOB_SELECT_COLS}
            FROM agent.privacy_jobs
            WHERE tenant_id = %s AND id <> %s
              AND (subject_type = %s AND subject_id = %s)
            ORDER BY created_at ASC, id ASC
            """,
            (tenant_id, job_id, subject_type, subject_id),
            batch_size=batch_size,
        ):
            yield "privacy_jobs", [_scrub_secrets(_serialize_job(r)) for r in page]

        # 10. Erasure tombstones (pg_privacy_erasure_tombstones)
        if _can_query_table(conn, "agent.privacy_erasure_tombstones", "SELECT"):
            if subject_type == "tenant":
                tomb_sql = """
                    SELECT id, tenant_id, subject_type, subject_id, store_id,
                           erased_at, job_id, receipt_sha256
                    FROM agent.privacy_erasure_tombstones
                    WHERE tenant_id = %s
                    ORDER BY erased_at ASC, id ASC
                """
                tomb_params: tuple[Any, ...] = (tenant_id,)
            else:
                tomb_sql = """
                    SELECT id, tenant_id, subject_type, subject_id, store_id,
                           erased_at, job_id, receipt_sha256
                    FROM agent.privacy_erasure_tombstones
                    WHERE tenant_id = %s AND subject_type = %s AND subject_id = %s
                    ORDER BY erased_at ASC, id ASC
                """
                tomb_params = (tenant_id, subject_type, subject_id)
            for page in _iter_paged(conn, tomb_sql, tomb_params, batch_size=batch_size):
                yield "privacy_erasure_tombstones", [_scrub_secrets(dict(r)) for r in page]
        if _can_query_table(conn, "agent.feedback_tombstones", "SELECT"):
            fb_tomb_pred, fb_tomb_args = self._subject_predicate(subject_type, subject_id)
            for page in _iter_paged(
                conn,
                f"SELECT * FROM agent.feedback_tombstones WHERE tenant_id = %s{fb_tomb_pred} ORDER BY erased_at ASC",
                (tenant_id, *fb_tomb_args),
                batch_size=batch_size,
            ):
                yield (
                    "privacy_erasure_tombstones",
                    [{"record_kind": "feedback_tombstone", **_scrub_secrets(dict(r))} for r in page],
                )

        # 11. Persistent goals (pg_persistent_goals)
        if _can_query_table(conn, "agent.persistent_goals", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, objective,
                       constraints_json, budget_micro_usd, reserved_micro_usd,
                       spent_micro_usd, progress, revision, state, active_task_id,
                       goal_kind, target_cycles, completed_cycles, priority,
                       next_eval_at, deadline_at, created_at, updated_at
                FROM agent.persistent_goals
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield "persistent_goals", [_scrub_secrets(dict(r)) for r in page]
        if _can_query_table(conn, "agent.discovery_frontiers", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT id::text, goal_id::text, plan_id, cycle_number, status,
                       coverage_ratio, population_known, actual_cost_micro_usd,
                       created_at::text
                FROM agent.discovery_frontiers
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "persistent_goals",
                    [{"record_kind": "discovery_frontier", **_scrub_secrets(dict(r))} for r in page],
                )

        # 12. Intelligence assessments & evidence (pg_intel_evidence)
        if _can_query_table(conn, "agent.intel_assessments", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, kind, entity_id,
                       mapping_revision, input_digest, status, payload_json,
                       stale_reason, invalidated_at, created_at
                FROM agent.intel_assessments
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield "intel_evidence", [_scrub_secrets(dict(r)) for r in page]

        # 13. Event subscriptions & automation watches (pg_event_subscriptions_and_watches; secrets excluded)
        if _can_query_table(conn, "agent.event_subscriptions", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, subscription_ref,
                       provider, transport, provider_stable_identity, display_hint,
                       event_types_json, filter_rules_json, goal_template, profile_code,
                       purpose, consent_ref, status, eligibility_state, revision,
                       generation, last_delivery_at, last_dispatch_at, last_error_code,
                       created_at, updated_at, revoked_at
                FROM agent.event_subscriptions
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "event_subscriptions_and_watches",
                    [_scrub_secrets({"record_kind": "event_subscription", **dict(r)}) for r in page],
                )
        if _can_query_table(conn, "agent.telegram_pairings", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id::text, chat_id, bot_ref, telegram_user_id, chat_type,
                       owner_user_id::text, workspace_id::text, active, paired_at::text, revoked_at::text
                FROM agent.telegram_pairings
                WHERE tenant_id = %s{art_pred}
                ORDER BY paired_at ASC, chat_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "event_subscriptions_and_watches",
                    [_scrub_secrets({"record_kind": "telegram_pairing", **dict(r)}) for r in page],
                )
        if _can_query_table(conn, "agent.event_ordering_watermarks", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id::text, owner_user_id::text, workspace_id::text,
                       stream_kind, stream_key, last_revision, last_event_id,
                       goal_id::text, goal_revision, updated_at::text, expires_at::text
                FROM agent.event_ordering_watermarks
                WHERE tenant_id = %s{art_pred}
                ORDER BY updated_at ASC, stream_key ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "event_subscriptions_and_watches",
                    [_scrub_secrets({"record_kind": "event_ordering_watermark", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.automation_watches", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, watch_id, owner_user_id, workspace_id, revision,
                       max_occurrences, timezone_id, start_utc, active, target_url,
                       profile_code, auto_dispatch_enabled, created_at, updated_at
                FROM agent.automation_watches
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, watch_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "event_subscriptions_and_watches",
                    [_scrub_secrets({"record_kind": "automation_watch", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.campaign_task_bindings", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id::text, task_id::text, owner_user_id::text, workspace_id::text,
                       campaign_id, cycle_id, logical_work_item_id, control_version,
                       goal_revision, dispatched_at::text, settled_at::text,
                       settlement_status, verified_success, actual_cost_micro_usd
                FROM agent.campaign_task_bindings
                WHERE tenant_id = %s{art_pred}
                ORDER BY dispatched_at ASC, task_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "event_subscriptions_and_watches",
                    [_scrub_secrets({"record_kind": "campaign_task_binding", **dict(r)}) for r in page],
                )

        # 14. Connector credentials metadata (pg_connector_credentials; metadata-only, NEVER secrets)
        if _can_query_table(conn, "agent.connector_connections", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, provider_id,
                       bound_origin, granted_scopes, status, enabled,
                       last_error_code, last_health_at, last_observed_at,
                       version, created_at, updated_at, revoked_at
                FROM agent.connector_connections
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "connector_credentials",
                    [_scrub_secrets({"record_kind": "connector_connection", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.connector_credential_refs", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, owner_user_id, workspace_id, provider_id,
                       bound_origin, granted_scopes, state,
                       expires_at, created_at, updated_at, revoked_at
                FROM agent.connector_credential_refs
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, provider_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "connector_credentials",
                    [_scrub_secrets({"record_kind": "connector_credential_ref", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.connector_quota_reservations", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, reservation_id, owner_user_id, workspace_id,
                       provider_id, operation_id, window_start, window_seconds,
                       reserved_calls, reserved_units, reserved_cost_micro_usd,
                       settled_calls, settled_units, settled_cost_micro_usd,
                       state, reason_code, created_at, settled_at
                FROM agent.connector_quota_reservations
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, reservation_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "connector_credentials",
                    [_scrub_secrets({"record_kind": "connector_quota_reservation", **dict(r)}) for r in page],
                )

        # 15. Browser sessions & learned actions (pg_browser_sessions; encrypted storage state excluded)
        if _can_query_table(conn, "agent.browser_sessions", "SELECT"):
            if subject_type == "user":
                bs_sql = """
                    SELECT tenant_id, id, owner_user_id, task_id, run_id, goal_revision,
                           mode, state, generation, current_url, takeover_reason,
                           created_at, updated_at, closed_at
                    FROM agent.browser_sessions
                    WHERE tenant_id = %s AND owner_user_id = %s
                    ORDER BY created_at ASC, id ASC
                """
                bs_params: tuple[Any, ...] = (tenant_id, subject_id)
            elif subject_type == "workspace":
                if task_ids:
                    bs_sql = """
                        SELECT tenant_id, id, owner_user_id, task_id, run_id, goal_revision,
                               mode, state, generation, current_url, takeover_reason,
                               created_at, updated_at, closed_at
                        FROM agent.browser_sessions
                        WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])
                        ORDER BY created_at ASC, id ASC
                    """
                    bs_params = (tenant_id, task_ids)
                else:
                    bs_sql = ""
                    bs_params = ()
            else:
                bs_sql = """
                    SELECT tenant_id, id, owner_user_id, task_id, run_id, goal_revision,
                           mode, state, generation, current_url, takeover_reason,
                           created_at, updated_at, closed_at
                    FROM agent.browser_sessions
                    WHERE tenant_id = %s
                    ORDER BY created_at ASC, id ASC
                """
                bs_params = (tenant_id,)
            if bs_sql:
                for page in _iter_paged(conn, bs_sql, bs_params, batch_size=batch_size):
                    yield (
                        "browser_sessions",
                        [_scrub_secrets({"record_kind": "browser_session", **dict(r)}) for r in page],
                    )

        if _can_query_table(conn, "agent.learned_browser_actions", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, origin,
                       action_name, dom_fingerprint, active, expires_at,
                       created_at, updated_at
                FROM agent.learned_browser_actions
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "browser_sessions",
                    [_scrub_secrets({"record_kind": "learned_browser_action", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.browser_takeover_tickets", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, ticket_id, owner_user_id, workspace_id, session_id,
                       reason, issued_at, expires_at, consumed_at, revoked_at
                FROM agent.browser_takeover_tickets
                WHERE tenant_id = %s{art_pred}
                ORDER BY issued_at ASC, ticket_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "browser_sessions",
                    [_scrub_secrets({"record_kind": "browser_takeover_ticket", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.browser_takeover_leases", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, lease_id, session_id, owner_user_id, workspace_id,
                       generation, control_state, granted_at, expires_at, revoked_at,
                       last_sequence, input_count
                FROM agent.browser_takeover_leases
                WHERE tenant_id = %s{art_pred}
                ORDER BY granted_at ASC, lease_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "browser_sessions",
                    [_scrub_secrets({"record_kind": "browser_takeover_lease", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.browser_takeover_input_receipts", "SELECT"):
            if subject_type == "user":
                rc_sql = """
                    SELECT tenant_id, session_id, lease_id, owner_user_id,
                           idempotency_key, sequence_no, input_kind, status,
                           created_at, updated_at
                    FROM agent.browser_takeover_input_receipts
                    WHERE tenant_id = %s AND owner_user_id = %s
                    ORDER BY created_at ASC, idempotency_key ASC
                """
                rc_params: tuple[Any, ...] = (tenant_id, subject_id)
            elif subject_type == "workspace":
                rc_sql = """
                    SELECT r.tenant_id, r.session_id, r.lease_id, r.owner_user_id,
                           r.idempotency_key, r.sequence_no, r.input_kind, r.status,
                           r.created_at, r.updated_at
                    FROM agent.browser_takeover_input_receipts r
                    JOIN agent.browser_takeover_leases l
                      ON l.tenant_id = r.tenant_id AND l.lease_id = r.lease_id
                    WHERE r.tenant_id = %s AND l.workspace_id = %s
                    ORDER BY r.created_at ASC, r.idempotency_key ASC
                """
                rc_params = (tenant_id, subject_id)
            else:
                rc_sql = """
                    SELECT tenant_id, session_id, lease_id, owner_user_id,
                           idempotency_key, sequence_no, input_kind, status,
                           created_at, updated_at
                    FROM agent.browser_takeover_input_receipts
                    WHERE tenant_id = %s
                    ORDER BY created_at ASC, idempotency_key ASC
                """
                rc_params = (tenant_id,)
            for page in _iter_paged(conn, rc_sql, rc_params, batch_size=batch_size):
                yield (
                    "browser_sessions",
                    [_scrub_secrets({"record_kind": "browser_takeover_input_receipt", **dict(r)}) for r in page],
                )

        # 16. Devices & consents (pg_devices; pairing tokens and public key digests excluded)
        if _can_query_table(conn, "agent.device_identities", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, device_id,
                       display_name, origin, online, paused, emergency_stopped,
                       revoked, last_seen_at, created_at, updated_at
                FROM agent.device_identities
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield "devices", [_scrub_secrets({"record_kind": "device_identity", **dict(r)}) for r in page]

        if _can_query_table(conn, "agent.device_consents", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, device_id,
                       capability_kind, target_scope_json, granted, consent_version,
                       expires_at, revoked_at, updated_at
                FROM agent.device_consents
                WHERE tenant_id = %s{art_pred}
                ORDER BY updated_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield "devices", [_scrub_secrets({"record_kind": "device_consent", **dict(r)}) for r in page]

        if _can_query_table(conn, "agent.device_task_handoffs", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, task_id, owner_user_id, workspace_id, run_id,
                       active_device_id, routing_policy, workspace_revision,
                       handoff_revision, checkpoint_id, checkpoint_sha256,
                       artifact_refs_json, status, created_at, updated_at
                FROM agent.device_task_handoffs
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, task_id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield "devices", [_scrub_secrets({"record_kind": "device_task_handoff", **dict(r)}) for r in page]

        # 17. Notifications & outbox metadata (pg_notifications_and_outbox; secrets excluded)
        if _can_query_table(conn, "agent.notification_bindings", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, channel, label,
                       destination_scheme, destination_host, destination_port,
                       redacted_target, binding_version, consent_granted,
                       consent_version, quiet_start_hour, quiet_end_hour,
                       timezone_id, opted_out_at, revoked_at, created_at, updated_at
                FROM agent.notification_bindings
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "notifications_and_outbox",
                    [_scrub_secrets({"record_kind": "notification_binding", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.notification_digest_queue", "SELECT"):
            if subject_type == "user":
                nd_sql = """
                    SELECT tenant_id, id, owner_user_id, destination_id, intent,
                           title, body, user_required, action, priority,
                           suppression_reason, expires_at, created_at, flushed_at
                    FROM agent.notification_digest_queue
                    WHERE tenant_id = %s AND owner_user_id = %s
                    ORDER BY created_at ASC, id ASC
                """
                nd_params: tuple[Any, ...] = (tenant_id, subject_id)
            elif subject_type == "workspace":
                if owner_ids:
                    nd_sql = """
                        SELECT tenant_id, id, owner_user_id, destination_id, intent,
                               title, body, user_required, action, priority,
                               suppression_reason, expires_at, created_at, flushed_at
                        FROM agent.notification_digest_queue
                        WHERE tenant_id = %s AND owner_user_id = ANY(%s::uuid[])
                        ORDER BY created_at ASC, id ASC
                    """
                    nd_params = (tenant_id, owner_ids)
                else:
                    nd_sql = ""
                    nd_params = ()
            else:
                nd_sql = """
                    SELECT tenant_id, id, owner_user_id, destination_id, intent,
                           title, body, user_required, action, priority,
                           suppression_reason, expires_at, created_at, flushed_at
                    FROM agent.notification_digest_queue
                    WHERE tenant_id = %s
                    ORDER BY created_at ASC, id ASC
                """
                nd_params = (tenant_id,)
            if nd_sql:
                for page in _iter_paged(conn, nd_sql, nd_params, batch_size=batch_size):
                    yield (
                        "notifications_and_outbox",
                        [_scrub_secrets({"record_kind": "notification_digest_queue", **dict(r)}) for r in page],
                    )

        # 18. User-managed AI connections & CLI metadata (pg_ai_connections; encrypted_secret & secret_key_id excluded)
        if _can_query_table(conn, "agent.ai_connections", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, display_name,
                       provider_id, route_kind, storage_target, normalized_endpoint,
                       auth_mode, secret_generation, default_model, allowed_purposes,
                       allow_autonomous, allow_metered_fallback, status, last_verified_at,
                       last_error_code, schema_revision, config_json, created_at,
                       updated_at, deleted_at
                FROM agent.ai_connections
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield "ai_connections", [_scrub_secrets({"record_kind": "ai_connection", **dict(r)}) for r in page]

        if _can_query_table(conn, "agent.ai_connection_models", "SELECT"):
            if subject_type == "user":
                acm_sql = """
                    SELECT tenant_id, connection_id, owner_user_id, provider_id, model_id,
                           version_id, display_name, source, observed_at, availability,
                           is_new, changed, deprecated, deprecation_date, replacement_model,
                           capabilities_json, limits_json, pricing_json, pricing_generation,
                           manual_overrides_json, conflicts_json, sync_generation, updated_at
                    FROM agent.ai_connection_models
                    WHERE tenant_id = %s AND owner_user_id = %s
                    ORDER BY updated_at ASC, connection_id ASC, model_id ASC
                """
                acm_params: tuple[Any, ...] = (tenant_id, subject_id)
            elif subject_type == "workspace":
                acm_sql = """
                    SELECT m.tenant_id, m.connection_id, m.owner_user_id, m.provider_id, m.model_id,
                           m.version_id, m.display_name, m.source, m.observed_at, m.availability,
                           m.is_new, m.changed, m.deprecated, m.deprecation_date, m.replacement_model,
                           m.capabilities_json, m.limits_json, m.pricing_json, m.pricing_generation,
                           m.manual_overrides_json, m.conflicts_json, m.sync_generation, m.updated_at
                    FROM agent.ai_connection_models m
                    WHERE m.tenant_id = %s
                      AND EXISTS (
                          SELECT 1 FROM agent.ai_connections ac
                          WHERE ac.tenant_id = m.tenant_id
                            AND ac.id = m.connection_id
                            AND ac.workspace_id = %s
                      )
                    ORDER BY m.updated_at ASC, m.connection_id ASC, m.model_id ASC
                """
                acm_params = (tenant_id, subject_id)
            else:
                acm_sql = """
                    SELECT tenant_id, connection_id, owner_user_id, provider_id, model_id,
                           version_id, display_name, source, observed_at, availability,
                           is_new, changed, deprecated, deprecation_date, replacement_model,
                           capabilities_json, limits_json, pricing_json, pricing_generation,
                           manual_overrides_json, conflicts_json, sync_generation, updated_at
                    FROM agent.ai_connection_models
                    WHERE tenant_id = %s
                    ORDER BY updated_at ASC, connection_id ASC, model_id ASC
                """
                acm_params = (tenant_id,)
            for page in _iter_paged(conn, acm_sql, acm_params, batch_size=batch_size):
                yield (
                    "ai_connections",
                    [_scrub_secrets({"record_kind": "ai_connection_model", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.ai_local_host_allowlist", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, scheme, host, port,
                       path_prefix, allow_unauthenticated_http, approved_at, revoked_at
                FROM agent.ai_local_host_allowlist
                WHERE tenant_id = %s{art_pred}
                ORDER BY approved_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "ai_connections",
                    [_scrub_secrets({"record_kind": "ai_local_host_allowlist", **dict(r)}) for r in page],
                )

        if _can_query_table(conn, "agent.ai_cli_connections", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, cli_kind, server_label,
                       status, secret_generation, quota_remaining_json, quota_observed_at,
                       last_verified_at, last_error_code, created_at, updated_at, deleted_at
                FROM agent.ai_cli_connections
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield "ai_connections", [_scrub_secrets({"record_kind": "ai_cli_connection", **dict(r)}) for r in page]

        if _can_query_table(conn, "agent.ai_cli_import_tickets", "SELECT"):
            for page in _iter_paged(
                conn,
                f"""
                SELECT tenant_id, id, owner_user_id, workspace_id, cli_kind, device_id,
                       server_id, server_label, purpose, target_connection_id,
                       target_generation, status, expires_at, consumed_at, created_at
                FROM agent.ai_cli_import_tickets
                WHERE tenant_id = %s{art_pred}
                ORDER BY created_at ASC, id ASC
                """,
                (tenant_id, *art_extra),
                batch_size=batch_size,
            ):
                yield (
                    "ai_connections",
                    [_scrub_secrets({"record_kind": "ai_cli_import_ticket", **dict(r)}) for r in page],
                )

    def execute_dsar_export_job(
        self,
        tenant_id: str,
        job_id: str,
        *,
        blob_root: Path | None = None,
        batch_size: int = DEFAULT_DSAR_BATCH_SIZE,
        max_output_bytes: int = DEFAULT_DSAR_MAX_OUTPUT_BYTES,
        artifact_ttl_hours: int = DEFAULT_DSAR_ARTIFACT_TTL_HOURS,
        lease_owner: str = "dsar-worker",
        resource_governor: ResourceGovernor | None = None,
        include_inline_bundle: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Execute a queued or lease-expired DSAR export job via bounded streaming gzip JSONL."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        jid = _validate_uuid(job_id, "job_id")
        eff_batch = max(1, min(int(batch_size), 2000))
        eff_max_bytes = max(256, int(max_output_bytes))
        effective_now = _ensure_utc(now)

        lease = None
        if resource_governor is not None:
            try:
                lease = resource_governor.admit(
                    "parser",
                    owner_key=f"{tid}:dsar_export",
                    task_id=jid,
                    run_id=jid,
                    lease_epoch=1,
                )
            except ResourceExhaustedError as exc:
                metrics.record_privacy_job("dsar_export", "deferred")
                return {
                    "jobId": jid,
                    "status": "queued",
                    "deferred": True,
                    "reason": exc.reason,
                    "retryAfterS": exc.retry_after_s,
                }

        try:
            # Claim job with row lock
            with self._db.tx(tenant=tid) as conn:
                row = conn.execute(
                    f"""
                    SELECT {_JOB_SELECT_COLS}
                    FROM agent.privacy_jobs
                    WHERE tenant_id = %s AND id = %s AND kind = 'dsar_export'
                    FOR UPDATE
                    """,
                    (tid, jid),
                ).fetchone()
                if row is None:
                    raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"DSAR export job {jid} not found")
                cur_status = str(row["status"])
                if cur_status == "cancelled" or row.get("cancel_requested_at") is not None:
                    updated_c = conn.execute(
                        f"""
                        UPDATE agent.privacy_jobs
                        SET status = 'cancelled', completed_at = COALESCE(completed_at, now()),
                            lease_owner = NULL, lease_expires_at = NULL
                        WHERE tenant_id = %s AND id = %s
                        RETURNING {_JOB_SELECT_COLS}
                        """,
                        (tid, jid),
                    ).fetchone()
                    assert updated_c is not None
                    return {"jobId": jid, "status": "cancelled", "job": _serialize_job(updated_c)}
                if cur_status == "completed":
                    job_dict = _serialize_job(row)
                    receipt = dict(row.get("receipt_json") or {})
                    return {
                        "jobId": jid,
                        "status": "completed",
                        "job": job_dict,
                        "receipt": receipt,
                        "bundleSha256": receipt.get("bundleSha256") or row.get("artifact_sha256"),
                        "artifactPath": row.get("artifact_path"),
                        "artifactBytes": row.get("artifact_bytes"),
                        "artifactExpiresAt": _iso(row.get("artifact_expires_at")),
                    }
                if cur_status == "running":
                    lease_exp = row.get("lease_expires_at")
                    if lease_exp is not None and _ensure_utc(lease_exp) > effective_now:
                        raise PrivacyConflictError("DSAR_JOB_IN_PROGRESS", f"DSAR job {jid} is actively leased")
                elif cur_status != "queued":
                    raise PrivacyConflictError(
                        "DSAR_JOB_INVALID_STATE", f"Cannot execute DSAR job from status '{cur_status}'"
                    )

                stype = _validate_subject_type(str(row["subject_type"]))
                sid = str(row["subject_id"])
                aid = str(row["created_by"])
                lease_until = effective_now + timedelta(seconds=DEFAULT_LEASE_SECONDS)
                conn.execute(
                    """
                    UPDATE agent.privacy_jobs
                    SET status = 'running',
                        started_at = COALESCE(started_at, now()),
                        lease_owner = %s,
                        lease_expires_at = %s
                    WHERE tenant_id = %s AND id = %s
                    """,
                    (lease_owner, lease_until, tid, jid),
                )

            export_root = _default_export_root(blob_root)
            target_dir = export_root / tid
            target_dir.mkdir(parents=True, exist_ok=True)
            tmp_path = target_dir / f"{jid}.jsonl.gz.tmp"
            final_path = target_dir / f"{jid}.jsonl.gz"

            record_counts: dict[str, int] = {store_key: 0 for store_key in DSAR_EXPORT_STORE_KEYS.values()}
            record_counts["legal_holds"] = 0
            seen_stores: set[str] = set()
            processed_records = 0
            uncompressed_bytes = 0
            stream_hasher = hashlib.sha256()
            cancelled = False

            try:
                with gzip.open(tmp_path, mode="wb", compresslevel=6) as gz_out:
                    header_line = (
                        _canonical_json(
                            {
                                "type": "header",
                                "exportVersion": "2.0",
                                "jobId": jid,
                                "tenantId": tid,
                                "subjectType": stype,
                                "subjectId": sid,
                                "generatedAt": effective_now.isoformat(),
                            }
                        )
                        + "\n"
                    ).encode("utf-8")
                    gz_out.write(header_line)
                    stream_hasher.update(header_line)
                    uncompressed_bytes += len(header_line)

                    with self._db.tx(tenant=tid) as read_conn:
                        for store_key, batch in self._iter_dsar_store_batches(
                            read_conn, tid, stype, sid, jid, batch_size=eff_batch
                        ):
                            if self._is_cancel_requested(tid, jid):
                                cancelled = True
                                break
                            seen_stores.add(store_key)
                            for rec in batch:
                                line = (
                                    _canonical_json({"type": "record", "store": store_key, "record": rec}) + "\n"
                                ).encode("utf-8")
                                uncompressed_bytes += len(line)
                                if uncompressed_bytes > eff_max_bytes:
                                    raise PrivacyError(
                                        "DSAR_OUTPUT_QUOTA_EXCEEDED",
                                        f"DSAR export exceeded max_output_bytes ({eff_max_bytes})",
                                        http_status=413,
                                        detail={"maxOutputBytes": eff_max_bytes, "bytesWritten": uncompressed_bytes},
                                    )
                                gz_out.write(line)
                                stream_hasher.update(line)
                                record_counts[store_key] = record_counts.get(store_key, 0) + 1
                                processed_records += 1

                            # Persist progress checkpoint
                            progress = {
                                "processedRecords": processed_records,
                                "processedStores": len(seen_stores),
                                "bytesWritten": uncompressed_bytes,
                            }
                            with self._db.tx(tenant=tid) as prog_conn:
                                prog_conn.execute(
                                    "UPDATE agent.privacy_jobs SET progress_json = %s::jsonb WHERE tenant_id = %s AND id = %s",
                                    (json.dumps(progress), tid, jid),
                                )

                if cancelled:
                    tmp_path.unlink(missing_ok=True)
                    with self._db.tx(tenant=tid) as conn:
                        updated_c = conn.execute(
                            f"""
                            UPDATE agent.privacy_jobs
                            SET status = 'cancelled',
                                lease_owner = NULL,
                                lease_expires_at = NULL,
                                completed_at = now()
                            WHERE tenant_id = %s AND id = %s
                            RETURNING {_JOB_SELECT_COLS}
                            """,
                            (tid, jid),
                        ).fetchone()
                        assert updated_c is not None
                    metrics.record_privacy_job("dsar_export", "cancelled")
                    return {"jobId": jid, "status": "cancelled", "job": _serialize_job(updated_c)}

                tmp_path.replace(final_path)
            except PrivacyError as exc:
                tmp_path.unlink(missing_ok=True)
                with self._db.tx(tenant=tid) as conn:
                    conn.execute(
                        """
                        UPDATE agent.privacy_jobs
                        SET status = 'failed',
                            error_code = %s,
                            lease_owner = NULL,
                            lease_expires_at = NULL,
                            completed_at = now()
                        WHERE tenant_id = %s AND id = %s
                        """,
                        (exc.code, tid, jid),
                    )
                metrics.record_privacy_job("dsar_export", "failed")
                raise

            # Compute compressed artifact digest & size
            art_hasher = hashlib.sha256()
            artifact_bytes = 0
            with final_path.open("rb") as f_in:
                while True:
                    chunk = f_in.read(65536)
                    if not chunk:
                        break
                    art_hasher.update(chunk)
                    artifact_bytes += len(chunk)
            artifact_sha256 = art_hasher.hexdigest()
            bundle_sha256 = stream_hasher.hexdigest()
            artifact_expires_at = effective_now + timedelta(hours=max(1, int(artifact_ttl_hours)))

            final_progress = {
                "processedRecords": processed_records,
                "processedStores": len(seen_stores),
                "bytesWritten": uncompressed_bytes,
                "compressedBytes": artifact_bytes,
            }
            receipt = {
                "jobId": jid,
                "kind": "dsar_export",
                "tenantId": tid,
                "subjectType": stype,
                "subjectId": sid,
                "actorId": aid,
                "recordCounts": record_counts,
                "totalRecords": processed_records,
                "bundleSha256": bundle_sha256,
                "artifactSha256": artifact_sha256,
                "artifactBytes": artifact_bytes,
                "uncompressedBytes": uncompressed_bytes,
                "artifactExpiresAt": artifact_expires_at.isoformat(),
                "exportedAt": effective_now.isoformat(),
            }

            with self._db.tx(tenant=tid) as conn:
                updated = conn.execute(
                    f"""
                    UPDATE agent.privacy_jobs
                    SET status = 'completed',
                        receipt_json = %s::jsonb,
                        progress_json = %s::jsonb,
                        artifact_path = %s,
                        artifact_sha256 = %s,
                        artifact_bytes = %s,
                        artifact_expires_at = %s,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        completed_at = now()
                    WHERE tenant_id = %s AND id = %s
                    RETURNING {_JOB_SELECT_COLS}
                    """,
                    (
                        json.dumps(receipt),
                        json.dumps(final_progress),
                        str(final_path),
                        artifact_sha256,
                        artifact_bytes,
                        artifact_expires_at,
                        tid,
                        jid,
                    ),
                ).fetchone()
                assert updated is not None
                job_dict = _serialize_job(updated)

            metrics.record_privacy_job("dsar_export", "completed")
            result: dict[str, Any] = {
                "jobId": jid,
                "status": "completed",
                "subjectType": stype,
                "subjectId": sid,
                "job": job_dict,
                "receipt": receipt,
                "progress": final_progress,
                "bundleSha256": bundle_sha256,
                "artifactSha256": artifact_sha256,
                "artifactBytes": artifact_bytes,
                "artifactExpiresAt": artifact_expires_at.isoformat(),
                "downloadPath": f"/v1/privacy/dsar/{jid}/download",
            }
            if include_inline_bundle and uncompressed_bytes <= DEFAULT_INLINE_BUNDLE_MAX_BYTES:
                hydrated: dict[str, list[dict[str, Any]]] = {k: [] for k in record_counts}
                with gzip.open(final_path, mode="rt", encoding="utf-8") as gz_in:
                    for raw_line in gz_in:
                        obj = json.loads(raw_line)
                        if obj.get("type") == "record":
                            hydrated.setdefault(str(obj["store"]), []).append(obj["record"])
                result["bundle"] = {
                    "exportVersion": "2.0",
                    "jobId": jid,
                    "tenantId": tid,
                    "subjectType": stype,
                    "subjectId": sid,
                    "generatedAt": effective_now.isoformat(),
                    "recordCounts": record_counts,
                    "records": hydrated,
                }
            return result
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=jid, lease_epoch=1)

    def create_dsar_export(
        self,
        tenant_id: str,
        subject_type: str,
        subject_id: str,
        actor_id: str,
        *,
        workspace_id: str | None = None,
        blob_root: Path | None = None,
        async_mode: bool = False,
        batch_size: int = DEFAULT_DSAR_BATCH_SIZE,
        max_output_bytes: int = DEFAULT_DSAR_MAX_OUTPUT_BYTES,
        artifact_ttl_hours: int = DEFAULT_DSAR_ARTIFACT_TTL_HOURS,
        resource_governor: ResourceGovernor | None = None,
        include_inline_bundle: bool = True,
    ) -> dict[str, Any]:
        """Enqueue a durable DSAR export job; execute streaming export immediately unless async_mode=True."""
        enqueued = self.enqueue_dsar_export(
            tenant_id,
            subject_type,
            subject_id,
            actor_id,
            workspace_id=workspace_id,
        )
        if async_mode:
            return enqueued
        return self.execute_dsar_export_job(
            tenant_id,
            enqueued["jobId"],
            blob_root=blob_root,
            batch_size=batch_size,
            max_output_bytes=max_output_bytes,
            artifact_ttl_hours=artifact_ttl_hours,
            resource_governor=resource_governor,
            include_inline_bundle=include_inline_bundle,
        )

    def cancel_dsar_export(
        self,
        tenant_id: str,
        job_id: str,
        actor_id: str,
        *,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        """Cancel a queued or running DSAR export job after live DB authority verification."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        jid = _validate_uuid(job_id, "job_id")
        aid = _validate_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        with self._db.tx(tenant=tid) as conn:
            row = conn.execute(
                f"""
                SELECT {_JOB_SELECT_COLS}
                FROM agent.privacy_jobs
                WHERE tenant_id = %s AND id = %s AND kind = 'dsar_export'
                FOR UPDATE
                """,
                (tid, jid),
            ).fetchone()
            if row is None:
                raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"DSAR export job {jid} not found")
            self._verify_actor_authority(
                conn,
                tid,
                aid,
                workspace_id=wid,
                subject_type=str(row["subject_type"]),
                subject_id=str(row["subject_id"]),
                job_created_by=str(row["created_by"]),
                job_workspace_id=str(row["workspace_id"]) if row.get("workspace_id") is not None else None,
            )
            status = str(row["status"])
            if status in ("completed", "failed", "cancelled"):
                raise PrivacyConflictError("DSAR_JOB_ALREADY_TERMINAL", f"DSAR job {jid} is already '{status}'")
            if status == "queued":
                updated = conn.execute(
                    f"""
                    UPDATE agent.privacy_jobs
                    SET status = 'cancelled',
                        cancel_requested_at = now(),
                        completed_at = now(),
                        lease_owner = NULL,
                        lease_expires_at = NULL
                    WHERE tenant_id = %s AND id = %s
                    RETURNING {_JOB_SELECT_COLS}
                    """,
                    (tid, jid),
                ).fetchone()
            else:
                updated = conn.execute(
                    f"""
                    UPDATE agent.privacy_jobs
                    SET cancel_requested_at = COALESCE(cancel_requested_at, now())
                    WHERE tenant_id = %s AND id = %s
                    RETURNING {_JOB_SELECT_COLS}
                    """,
                    (tid, jid),
                ).fetchone()
            assert updated is not None
            self._record_privacy_audit(
                conn,
                tenant_id=tid,
                actor_id=aid,
                action_code="PRIVACY_DSAR_CANCELLED",
                target_type="privacy_job",
                target_ref=jid,
                detail={"previousStatus": status, "newStatus": str(updated["status"])},
            )
            job_dict = _serialize_job(updated)
        return {"jobId": jid, "status": job_dict["status"], "job": job_dict}

    def open_dsar_download(
        self,
        tenant_id: str,
        job_id: str,
        actor_id: str,
        *,
        workspace_id: str | None = None,
        blob_root: Path | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Authorize and validate a completed DSAR artifact for streaming download."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        jid = _validate_uuid(job_id, "job_id")
        aid = _validate_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        effective_now = _ensure_utc(now)

        with self._db.tx(tenant=tid) as conn:
            row = conn.execute(
                f"""
                SELECT {_JOB_SELECT_COLS}
                FROM agent.privacy_jobs
                WHERE tenant_id = %s AND id = %s AND kind = 'dsar_export'
                """,
                (tid, jid),
            ).fetchone()
            if row is None:
                raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"DSAR export job {jid} not found")
            self._verify_actor_authority(
                conn,
                tid,
                aid,
                workspace_id=wid,
                subject_type=str(row["subject_type"]),
                subject_id=str(row["subject_id"]),
                job_created_by=str(row["created_by"]),
                job_workspace_id=str(row["workspace_id"]) if row.get("workspace_id") is not None else None,
            )

        if str(row["status"]) != "completed":
            raise PrivacyConflictError(
                "DSAR_ARTIFACT_NOT_READY",
                f"DSAR job {jid} is in status '{row['status']}', not completed",
            )
        exp = row.get("artifact_expires_at")
        if exp is not None and _ensure_utc(exp) <= effective_now:
            raise PrivacyError("DSAR_ARTIFACT_EXPIRED", "DSAR export artifact has expired", http_status=410)

        raw_path = row.get("artifact_path")
        if not raw_path:
            raise PrivacyNotFoundError("DSAR_ARTIFACT_MISSING", "DSAR export artifact path is missing")
        export_root = _default_export_root(blob_root)
        artifact_path = Path(str(raw_path)).resolve()
        try:
            artifact_path.relative_to(export_root)
        except ValueError as exc:
            raise PrivacyForbiddenError(
                "DSAR_ARTIFACT_PATH_INVALID", "DSAR artifact path is outside export root"
            ) from exc
        if not artifact_path.exists() or not artifact_path.is_file():
            raise PrivacyNotFoundError("DSAR_ARTIFACT_MISSING", "DSAR export artifact file not found on disk")

        return {
            "jobId": jid,
            "path": artifact_path,
            "filename": f"dsar-{jid}.jsonl.gz",
            "sha256": str(row.get("artifact_sha256") or ""),
            "bytes": int(row.get("artifact_bytes") or artifact_path.stat().st_size),
            "expiresAt": _iso(exp),
        }

    # ------------------------------------------------------------------
    # R16-01 & R16-02 — Durable Two-Step Multi-Store Erasure
    # ------------------------------------------------------------------

    def preview_erasure(
        self,
        tenant_id: str,
        subject_type: str,
        subject_id: str,
        actor_id: str,
        *,
        workspace_id: str | None = None,
        blob_root: Path | None = None,
        confirm_ttl_seconds: int = DEFAULT_CONFIRM_TTL_SECONDS,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Preview multi-store erasure, checking active legal holds and issuing a bound expiring confirm token."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        stype = _validate_subject_type(subject_type)
        sid = _validate_uuid(subject_id, "subject_id")
        aid = _validate_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        if stype == "tenant" and sid != tid:
            raise PrivacyValidationError(
                "TENANT_SUBJECT_MISMATCH",
                "For subject_type='tenant', subject_id must match caller tenant_id",
            )
        effective_now = _ensure_utc(now)
        ttl_s = max(1, int(confirm_ttl_seconds))
        expires_at = (effective_now + timedelta(seconds=ttl_s)).replace(microsecond=0)

        job_id = uuid7()
        with self._db.tx(tenant=tid) as conn:
            self._verify_actor_authority(
                conn,
                tid,
                aid,
                workspace_id=wid,
                subject_type=stype,
                subject_id=sid,
            )
            active_holds = self._find_active_legal_holds(conn, tid, stype, sid, now=effective_now)

            counts: dict[str, int] = {
                "ui_messages": 0,
                "ui_notes": 0,
                "web_extraction_artifacts": 0,
                "generated_artifacts": 0,
                "mmi_artifacts": 0,
                "memory_records": 0,
                "memory_semantic_vectors": 0,
                "pg_camp_a_runtime_state": 0,
                "pg_camp_b_self_improvement_state": 0,
                "pg_camp_e_software_factory_state": 0,
            }
            storage_keys: list[str] = []

            owner_ids = self._resolve_owner_user_ids(conn, tid, stype, sid)
            ws_filter = " AND workspace_id = %s" if stype == "workspace" else ""
            ws_args: tuple[Any, ...] = (sid,) if stype == "workspace" else ()
            for oid in owner_ids:
                conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (oid,))
                m_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.ui_messages WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}",
                    (tid, oid, *ws_args),
                ).fetchone()
                counts["ui_messages"] += int(m_row["cnt"]) if m_row else 0

                n_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.ui_notes WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}",
                    (tid, oid, *ws_args),
                ).fetchone()
                counts["ui_notes"] += int(n_row["cnt"]) if n_row else 0

            art_pred, art_extra = self._subject_predicate(stype, sid)
            w_row = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.web_extraction_artifacts WHERE tenant_id = %s{art_pred}",
                (tid, *art_extra),
            ).fetchone()
            counts["web_extraction_artifacts"] = int(w_row["cnt"]) if w_row else 0

            gen_rows = conn.execute(
                f"SELECT storage_key FROM agent.generated_artifacts WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}",
                (tid, *art_extra),
            ).fetchall()
            counts["generated_artifacts"] = len(gen_rows)
            storage_keys.extend(str(r["storage_key"]) for r in gen_rows if r.get("storage_key"))

            mmi_rows = conn.execute(
                f"SELECT storage_key FROM agent.mmi_artifacts WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}",
                (tid, *art_extra),
            ).fetchall()
            counts["mmi_artifacts"] = len(mmi_rows)
            storage_keys.extend(str(r["storage_key"]) for r in mmi_rows if r.get("storage_key"))

            canon_pred, canon_extra = self._subject_predicate(stype, sid, user_col="owner_id")
            if _can_query_table(conn, "agent.canonical_observations", "SELECT"):
                co_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.canonical_observations WHERE tenant_id = %s{canon_pred}",
                    (tid, *canon_extra),
                ).fetchone()
                counts["canonical_observations"] = int(co_row["cnt"]) if co_row else 0
            if _can_query_table(conn, "agent.canonical_evidence", "SELECT"):
                ce_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.canonical_evidence WHERE tenant_id = %s{canon_pred}",
                    (tid, *canon_extra),
                ).fetchone()
                counts["canonical_evidence"] = int(ce_row["cnt"]) if ce_row else 0
            if _can_query_table(conn, "agent.canonical_evidence_claim_edges", "SELECT") and _can_query_table(
                conn, "agent.canonical_evidence", "SELECT"
            ):
                edge_row = conn.execute(
                    f"""
                    SELECT count(*) AS cnt
                    FROM agent.canonical_evidence_claim_edges e
                    WHERE e.tenant_id = %s
                      AND (
                          EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.source_evidence_id{canon_pred.replace("AND ", "AND ce.")}
                          )
                          OR EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.target_evidence_id{canon_pred.replace("AND ", "AND ce.")}
                          )
                      )
                    """,
                    (tid, *canon_extra, *canon_extra),
                ).fetchone()
                counts["canonical_evidence_claim_edges"] = int(edge_row["cnt"]) if edge_row else 0
            if _can_query_table(conn, "agent.canonical_evidence_projections", "SELECT"):
                proj_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.canonical_evidence_projections WHERE tenant_id = %s{canon_pred}",
                    (tid, *canon_extra),
                ).fetchone()
                counts["canonical_evidence_projections"] = int(proj_row["cnt"]) if proj_row else 0
            if _can_query_table(conn, "agent.vision_consents", "SELECT"):
                vc_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.vision_consents WHERE tenant_id = %s{art_pred}",
                    (tid, *art_extra),
                ).fetchone()
                counts["vision_consents"] = int(vc_row["cnt"]) if vc_row else 0
            if _can_query_table(conn, "agent.mmi_job_vision_bindings", "SELECT"):
                vb_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.mmi_job_vision_bindings WHERE tenant_id = %s{art_pred}",
                    (tid, *art_extra),
                ).fetchone()
                counts["mmi_job_vision_bindings"] = int(vb_row["cnt"]) if vb_row else 0

            task_rows = self._list_subject_tasks(conn, tid, stype, sid)
            for trow in task_rows:
                t_id = str(trow["id"])
                o_id = str(trow["owner_user_id"])
                conn.execute(
                    "SELECT set_config('aiagent.memory_tenant', %s, true), "
                    "set_config('aiagent.memory_owner', %s, true), "
                    "set_config('aiagent.memory_task', %s, true)",
                    (tid, o_id, t_id),
                )
                mem_row = conn.execute(
                    """
                    SELECT count(*) AS cnt
                    FROM agent.memory_records
                    WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s AND revoked_at IS NULL
                    """,
                    (tid, o_id, t_id),
                ).fetchone()
                counts["memory_records"] += int(mem_row["cnt"]) if mem_row else 0
                if _can_query_table(conn, "agent.memory_semantic_vectors", "SELECT"):
                    vec_row = conn.execute(
                        """
                        SELECT count(*) AS cnt
                        FROM agent.memory_semantic_vectors
                        WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                        """,
                        (tid, o_id, t_id),
                    ).fetchone()
                    counts["memory_semantic_vectors"] += int(vec_row["cnt"]) if vec_row else 0
                elif _can_query_table(conn, "agent.memory_index_cursors", "SELECT"):
                    cur_row = conn.execute(
                        """
                        SELECT count(*) AS cnt
                        FROM agent.memory_index_cursors
                        WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                        """,
                        (tid, o_id, t_id),
                    ).fetchone()
                    counts["memory_semantic_vectors"] += int(cur_row["cnt"]) if cur_row else 0

            preview_task_ids = [str(r["id"]) for r in task_rows]
            camp_a_preview_tables = (
                "agent.task_goal_specs",
                "agent.run_execution_plans",
                "agent.run_verifications",
                "agent.subagent_delegations",
                "agent.sandbox_pipeline_runs",
                "agent.control_command_receipts",
            )
            for tbl in camp_a_preview_tables:
                if not _can_query_table(conn, tbl, "SELECT"):
                    continue
                if tbl == "agent.control_command_receipts":
                    if preview_task_ids or stype == "user":
                        if stype == "user" and preview_task_ids:
                            c_row = conn.execute(
                                f"SELECT count(*) AS cnt FROM {tbl}"
                                " WHERE tenant_id = %s AND ("
                                " target_id = ANY(%s::uuid[])"
                                " OR target_id IN (SELECT id FROM agent.approval_records WHERE tenant_id = %s AND task_id = ANY(%s::uuid[]))"
                                " OR actor_user_id = %s)",
                                (tid, preview_task_ids, tid, preview_task_ids, sid),
                            ).fetchone()
                        elif stype == "user":
                            c_row = conn.execute(
                                f"SELECT count(*) AS cnt FROM {tbl} WHERE tenant_id = %s AND actor_user_id = %s",
                                (tid, sid),
                            ).fetchone()
                        else:
                            c_row = conn.execute(
                                f"SELECT count(*) AS cnt FROM {tbl}"
                                " WHERE tenant_id = %s AND ("
                                " target_id = ANY(%s::uuid[])"
                                " OR target_id IN (SELECT id FROM agent.approval_records WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])))",
                                (tid, preview_task_ids, tid, preview_task_ids),
                            ).fetchone()
                        counts["pg_camp_a_runtime_state"] += int(c_row["cnt"]) if c_row else 0
                elif preview_task_ids:
                    if tbl == "agent.subagent_delegations":
                        c_row = conn.execute(
                            f"SELECT count(*) AS cnt FROM {tbl}"
                            " WHERE tenant_id = %s AND (parent_task_id = ANY(%s::uuid[]) OR child_task_id = ANY(%s::uuid[]))",
                            (tid, preview_task_ids, preview_task_ids),
                        ).fetchone()
                    else:
                        c_row = conn.execute(
                            f"SELECT count(*) AS cnt FROM {tbl} WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])",
                            (tid, preview_task_ids),
                        ).fetchone()
                    counts["pg_camp_a_runtime_state"] += int(c_row["cnt"]) if c_row else 0

            cb_pred, cb_args = self._subject_predicate(stype, sid)
            for cb_tbl in (
                "agent.learning_opt_in_policies",
                "agent.task_experiences",
                "agent.skill_candidates",
                "agent.skill_candidate_evaluations",
                "agent.managed_memory_extract_approvals",
                "agent.feedback_application_receipts",
                "agent.runtime_hook_registrations",
                "agent.runtime_hook_audit_receipts",
                "agent.agent_recipes",
                "agent.agent_recipe_runs",
                "agent.plugin_packages",
                "agent.plugin_publisher_keys",
                "agent.run_learning_pins",
                "agent.procedural_memory_extraction_executions",
            ):
                if not _can_query_table(conn, cb_tbl, "SELECT"):
                    continue
                c_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM {cb_tbl} WHERE tenant_id = %s{cb_pred}",
                    (tid, *cb_args),
                ).fetchone()
                counts["pg_camp_b_self_improvement_state"] += int(c_row["cnt"]) if c_row else 0
            for ce_tbl in (
                "agent.dev_git_patches",
                "agent.dev_perf_benchmarks",
                "agent.dev_cross_repo_plans",
                "agent.dev_cross_repo_deliveries",
                "agent.dev_review_preferences",
                "agent.dev_env_templates",
            ):
                if not _can_query_table(conn, ce_tbl, "SELECT"):
                    continue
                c_row = conn.execute(
                    f"SELECT count(*) AS cnt FROM {ce_tbl} WHERE tenant_id = %s{cb_pred}",
                    (tid, *cb_args),
                ).fetchone()
                counts["pg_camp_e_software_factory_state"] += int(c_row["cnt"]) if c_row else 0

            blob_files = _discover_subject_blobs(blob_root, tid, stype, sid, storage_keys)
            blob_count = len(blob_files)
            preview: dict[str, Any] = {
                "subjectType": stype,
                "subjectId": sid,
                "matchingCounts": counts,
                "totalMatchingRows": sum(counts.values()),
                "matchingBlobCount": blob_count,
                "activeLegalHolds": active_holds,
            }

            if active_holds:
                receipt: dict[str, Any] = {
                    "blockedByLegalHold": True,
                    "activeLegalHolds": active_holds,
                }
                row = conn.execute(
                    f"""
                    INSERT INTO agent.privacy_jobs (
                        id, tenant_id, workspace_id, kind, subject_type, subject_id, status,
                        confirm_token_sha256, confirm_token_expires_at, preview_json, receipt_json,
                        error_code, created_by, completed_at
                    )
                    VALUES (%s, %s, %s, 'erasure', %s, %s, 'blocked_legal_hold', NULL, NULL,
                            %s::jsonb, %s::jsonb, 'LEGAL_HOLD_ACTIVE', %s, now())
                    RETURNING {_JOB_SELECT_COLS}
                    """,
                    (job_id, tid, wid, stype, sid, json.dumps(preview), json.dumps(receipt), aid),
                ).fetchone()
                assert row is not None
                job_dict = _serialize_job(row)
                metrics.record_privacy_job("erasure", "blocked_legal_hold")
                return {
                    "jobId": job_id,
                    "status": "blocked_legal_hold",
                    "blockedByLegalHold": True,
                    "activeLegalHolds": active_holds,
                    "preview": preview,
                    "confirmToken": None,
                    "confirmTokenExpiresAt": None,
                    "job": job_dict,
                }

            confirm_token = "erasure_" + secrets.token_urlsafe(32)
            confirm_token_sha256 = compute_confirm_token_hash(
                confirm_token,
                job_id=job_id,
                tenant_id=tid,
                subject_type=stype,
                subject_id=sid,
                actor_user_id=aid,
                workspace_id=wid,
                expires_at=expires_at,
            )
            row = conn.execute(
                f"""
                INSERT INTO agent.privacy_jobs (
                    id, tenant_id, workspace_id, kind, subject_type, subject_id, status,
                    confirm_token_sha256, confirm_token_expires_at, preview_json, receipt_json, created_by
                )
                VALUES (%s, %s, %s, 'erasure', %s, %s, 'previewed', %s, %s, %s::jsonb, '{{}}'::jsonb, %s)
                RETURNING {_JOB_SELECT_COLS}
                """,
                (job_id, tid, wid, stype, sid, confirm_token_sha256, expires_at, json.dumps(preview), aid),
            ).fetchone()
            assert row is not None
            job_dict = _serialize_job(row)

        metrics.record_privacy_job("erasure", "previewed")
        return {
            "jobId": job_id,
            "status": "previewed",
            "blockedByLegalHold": False,
            "activeLegalHolds": [],
            "preview": preview,
            "confirmToken": confirm_token,
            "confirmTokenExpiresAt": expires_at.isoformat(),
            "job": job_dict,
        }

    def _upsert_erasure_step(
        self,
        conn: psycopg.Connection[Row],
        *,
        tenant_id: str,
        job_id: str,
        store_id: str,
        store_kind: StorageKind,
        status: str,
        attempt_count: int = 0,
        deleted_count: int = 0,
        verified_count: int = 0,
        last_error: str | None = None,
        metadata: dict[str, Any] | None = None,
        lease_owner: str | None = None,
        lease_expires_at: datetime | None = None,
    ) -> None:
        conn.execute(
            """
            INSERT INTO agent.privacy_erasure_steps (
                id, tenant_id, job_id, store_id, store_kind, status,
                attempt_count, lease_owner, lease_expires_at,
                deleted_count, verified_count, last_error, metadata_json, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, now())
            ON CONFLICT (job_id, store_id)
            DO UPDATE SET
                status = EXCLUDED.status,
                attempt_count = EXCLUDED.attempt_count,
                lease_owner = EXCLUDED.lease_owner,
                lease_expires_at = EXCLUDED.lease_expires_at,
                deleted_count = EXCLUDED.deleted_count,
                verified_count = EXCLUDED.verified_count,
                last_error = EXCLUDED.last_error,
                metadata_json = EXCLUDED.metadata_json,
                updated_at = now()
            """,
            (
                uuid7(),
                tenant_id,
                job_id,
                store_id,
                store_kind,
                status,
                attempt_count,
                lease_owner,
                lease_expires_at,
                deleted_count,
                verified_count,
                last_error,
                json.dumps(metadata or {}),
            ),
        )

    @staticmethod
    def _valid_scope_uuids(raw_ids: Any) -> list[str]:
        if not isinstance(raw_ids, list):
            return []
        out: list[str] = []
        for item in raw_ids:
            if not isinstance(item, str):
                continue
            try:
                out.append(str(uuid.UUID(item.strip())))
            except ValueError:
                continue
        return sorted(set(out))

    @classmethod
    def _row_scope_filter(
        cls,
        store_id: str,
        cutoff_at: datetime | None,
        approved_scope: Mapping[str, Any] | None,
    ) -> tuple[str, tuple[Any, ...]]:
        if cutoff_at is None:
            return "", ()
        eff_cutoff = _ensure_utc(cutoff_at)
        deleted_map = approved_scope.get("deletedRecordIds") if isinstance(approved_scope, Mapping) else None
        scoped_ids = cls._valid_scope_uuids(deleted_map.get(store_id) if isinstance(deleted_map, Mapping) else None)
        if scoped_ids:
            return " AND (created_at <= %s OR id = ANY(%s::uuid[]))", (eff_cutoff, scoped_ids)
        return " AND created_at <= %s", (eff_cutoff,)

    @classmethod
    def _vector_scoped_memory_ids(cls, approved_scope: Mapping[str, Any] | None) -> list[str]:
        if not isinstance(approved_scope, Mapping):
            return []
        deleted_map = approved_scope.get("deletedRecordIds")
        if not isinstance(deleted_map, Mapping):
            return []
        mem_ids = cls._valid_scope_uuids(deleted_map.get("pg_memory_records"))
        vec_ids = cls._valid_scope_uuids(deleted_map.get("pg_memory_semantic_vectors"))
        return sorted(set(mem_ids) | set(vec_ids))

    def _verify_db_erasure_stores(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        subject_type: SubjectType,
        subject_id: str,
        *,
        cutoff_at: datetime | None = None,
        approved_scope: Mapping[str, Any] | None = None,
    ) -> dict[str, int]:
        """Query live residual row counts across all 7 erasable PostgreSQL target stores."""
        residual: dict[str, int] = {store_id: 0 for store_id in DB_ERASABLE_STORE_IDS}
        owner_ids = self._resolve_owner_user_ids(conn, tenant_id, subject_type, subject_id)
        ws_filter = " AND workspace_id = %s" if subject_type == "workspace" else ""
        ws_args: tuple[Any, ...] = (subject_id,) if subject_type == "workspace" else ()

        msg_scope_sql, msg_scope_args = self._row_scope_filter("pg_ui_messages", cutoff_at, approved_scope)
        chunk_scope_sql = msg_scope_sql.replace("id = ANY", "source_message_id = ANY")
        comp_scope_sql = (
            " AND (last_covered_created_at IS NULL OR last_covered_created_at <= %s)" if cutoff_at is not None else ""
        )
        comp_scope_args: tuple[Any, ...] = (cutoff_at,) if cutoff_at is not None else ()
        note_scope_sql, note_scope_args = self._row_scope_filter("pg_ui_notes", cutoff_at, approved_scope)

        for oid in owner_ids:
            conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (oid,))
            vr_m = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.ui_messages WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{msg_scope_sql}",
                (tenant_id, oid, *ws_args, *msg_scope_args),
            ).fetchone()
            vr_chunks = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.ui_chat_memory_chunks WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{chunk_scope_sql}",
                (tenant_id, oid, *ws_args, *msg_scope_args),
            ).fetchone()
            vr_comp = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.ui_channel_compactions WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{comp_scope_sql}",
                (tenant_id, oid, *ws_args, *comp_scope_args),
            ).fetchone()
            residual["pg_ui_messages"] += (
                (int(vr_m["cnt"]) if vr_m else 0)
                + (int(vr_chunks["cnt"]) if vr_chunks else 0)
                + (int(vr_comp["cnt"]) if vr_comp else 0)
            )

            vr_n = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.ui_notes WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{note_scope_sql}",
                (tenant_id, oid, *ws_args, *note_scope_args),
            ).fetchone()
            residual["pg_ui_notes"] += int(vr_n["cnt"]) if vr_n else 0
        conn.execute("SELECT set_config('aiagent.owner_user_id', '', true)")

        art_pred, art_extra = self._subject_predicate(subject_type, subject_id)
        web_scope_sql, web_scope_args = self._row_scope_filter("pg_web_extraction_artifacts", cutoff_at, approved_scope)
        vr_w = conn.execute(
            f"SELECT count(*) AS cnt FROM agent.web_extraction_artifacts WHERE tenant_id = %s{art_pred}{web_scope_sql}",
            (tenant_id, *art_extra, *web_scope_args),
        ).fetchone()
        residual["pg_web_extraction_artifacts"] = int(vr_w["cnt"]) if vr_w else 0

        gen_scope_sql, gen_scope_args = self._row_scope_filter("pg_generated_artifacts", cutoff_at, approved_scope)
        vr_g = conn.execute(
            f"SELECT count(*) AS cnt FROM agent.generated_artifacts WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}{gen_scope_sql}",
            (tenant_id, *art_extra, *gen_scope_args),
        ).fetchone()
        residual["pg_generated_artifacts"] = int(vr_g["cnt"]) if vr_g else 0

        mmi_scope_sql, mmi_scope_args = self._row_scope_filter("pg_mmi_artifacts", cutoff_at, approved_scope)
        vr_mmi = conn.execute(
            f"SELECT count(*) AS cnt FROM agent.mmi_artifacts WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}{mmi_scope_sql}",
            (tenant_id, *art_extra, *mmi_scope_args),
        ).fetchone()
        residual["pg_mmi_artifacts"] = int(vr_mmi["cnt"]) if vr_mmi else 0
        canon_pred, canon_extra = self._subject_predicate(subject_type, subject_id, user_col="owner_id")
        canon_cutoff_sql = " AND created_at <= %s" if cutoff_at is not None else ""
        canon_cutoff_args: tuple[Any, ...] = (_ensure_utc(cutoff_at),) if cutoff_at is not None else ()
        if _can_query_table(conn, "agent.canonical_observations", "SELECT"):
            vr_co = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.canonical_observations WHERE tenant_id = %s{canon_pred}{canon_cutoff_sql}",
                (tenant_id, *canon_extra, *canon_cutoff_args),
            ).fetchone()
            residual["pg_mmi_artifacts"] += int(vr_co["cnt"]) if vr_co else 0
        if _can_query_table(conn, "agent.canonical_evidence", "SELECT"):
            vr_ce = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.canonical_evidence WHERE tenant_id = %s{canon_pred}{canon_cutoff_sql}",
                (tenant_id, *canon_extra, *canon_cutoff_args),
            ).fetchone()
            residual["pg_mmi_artifacts"] += int(vr_ce["cnt"]) if vr_ce else 0
        if _can_query_table(conn, "agent.canonical_evidence_claim_edges", "SELECT") and _can_query_table(
            conn, "agent.canonical_evidence", "SELECT"
        ):
            vr_edges = conn.execute(
                f"""
                SELECT count(*) AS cnt
                FROM agent.canonical_evidence_claim_edges e
                WHERE e.tenant_id = %s
                  AND (
                      EXISTS (
                          SELECT 1 FROM agent.canonical_evidence ce
                          WHERE ce.tenant_id = e.tenant_id
                            AND ce.evidence_id = e.source_evidence_id{canon_pred.replace("AND ", "AND ce.")}{canon_cutoff_sql.replace("created_at", "ce.created_at")}
                      )
                      OR EXISTS (
                          SELECT 1 FROM agent.canonical_evidence ce
                          WHERE ce.tenant_id = e.tenant_id
                            AND ce.evidence_id = e.target_evidence_id{canon_pred.replace("AND ", "AND ce.")}{canon_cutoff_sql.replace("created_at", "ce.created_at")}
                      )
                  )
                """,
                (tenant_id, *canon_extra, *canon_cutoff_args, *canon_extra, *canon_cutoff_args),
            ).fetchone()
            residual["pg_mmi_artifacts"] += int(vr_edges["cnt"]) if vr_edges else 0
        if _can_query_table(conn, "agent.canonical_evidence_projections", "SELECT"):
            vr_proj = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.canonical_evidence_projections WHERE tenant_id = %s{canon_pred}{canon_cutoff_sql}",
                (tenant_id, *canon_extra, *canon_cutoff_args),
            ).fetchone()
            residual["pg_mmi_artifacts"] += int(vr_proj["cnt"]) if vr_proj else 0
        if _can_query_table(conn, "agent.vision_consents", "SELECT"):
            vr_vc = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.vision_consents WHERE tenant_id = %s{art_pred}{canon_cutoff_sql}",
                (tenant_id, *art_extra, *canon_cutoff_args),
            ).fetchone()
            residual["pg_mmi_artifacts"] += int(vr_vc["cnt"]) if vr_vc else 0
        if _can_query_table(conn, "agent.mmi_job_vision_bindings", "SELECT"):
            vr_vb = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.mmi_job_vision_bindings WHERE tenant_id = %s{art_pred}{canon_cutoff_sql}",
                (tenant_id, *art_extra, *canon_cutoff_args),
            ).fetchone()
            residual["pg_mmi_artifacts"] += int(vr_vb["cnt"]) if vr_vb else 0

        mem_scope_sql, mem_scope_args = self._row_scope_filter("pg_memory_records", cutoff_at, approved_scope)
        vec_scoped_ids = self._vector_scoped_memory_ids(approved_scope)
        eff_cutoff = _ensure_utc(cutoff_at) if cutoff_at is not None else None

        can_query_vectors = _can_query_table(conn, "agent.memory_semantic_vectors", "DELETE")
        task_rows = self._list_subject_tasks(conn, tenant_id, subject_type, subject_id)
        for trow in task_rows:
            t_id = str(trow["id"])
            o_id = str(trow["owner_user_id"])
            conn.execute(
                "SELECT set_config('aiagent.memory_tenant', %s, true), "
                "set_config('aiagent.memory_owner', %s, true), "
                "set_config('aiagent.memory_task', %s, true)",
                (tenant_id, o_id, t_id),
            )
            vr_mem = conn.execute(
                f"""
                SELECT count(*) AS cnt FROM agent.memory_records
                WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s AND revoked_at IS NULL{mem_scope_sql}
                """,
                (tenant_id, o_id, t_id, *mem_scope_args),
            ).fetchone()
            residual["pg_memory_records"] += int(vr_mem["cnt"]) if vr_mem else 0
            if can_query_vectors:
                conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (o_id,))
                if eff_cutoff is None:
                    vr_vec = conn.execute(
                        """
                        SELECT count(*) AS cnt FROM agent.memory_semantic_vectors
                        WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                        """,
                        (tenant_id, o_id, t_id),
                    ).fetchone()
                else:
                    vr_vec = conn.execute(
                        """
                        SELECT count(*) AS cnt FROM agent.memory_semantic_vectors v
                        WHERE v.tenant_id = %s AND v.owner_user_id = %s AND v.task_id = %s
                          AND (
                              EXISTS (
                                  SELECT 1 FROM agent.memory_records mr
                                  WHERE mr.tenant_id = v.tenant_id
                                    AND mr.id = v.memory_id
                                    AND (mr.revoked_at IS NOT NULL OR mr.created_at <= %s)
                              )
                              OR (cardinality(%s::uuid[]) > 0 AND v.memory_id = ANY(%s::uuid[]))
                          )
                        """,
                        (tenant_id, o_id, t_id, eff_cutoff, vec_scoped_ids, vec_scoped_ids),
                    ).fetchone()
                residual["pg_memory_semantic_vectors"] += int(vr_vec["cnt"]) if vr_vec else 0
        conn.execute("SELECT set_config('aiagent.owner_user_id', '', true)")
        camp_a_tables = (
            "agent.task_goal_specs",
            "agent.run_execution_plans",
            "agent.run_verifications",
            "agent.subagent_delegations",
            "agent.sandbox_pipeline_runs",
            "agent.control_command_receipts",
        )
        subject_task_ids = [str(r["id"]) for r in task_rows]
        camp_a_scope_sql, camp_a_scope_args = self._row_scope_filter(
            "pg_camp_a_runtime_state", cutoff_at, approved_scope
        )
        for tbl in camp_a_tables:
            if not _can_query_table(conn, tbl, "SELECT"):
                continue
            if tbl == "agent.control_command_receipts":
                if not subject_task_ids and subject_type != "user":
                    continue
                if subject_type == "user" and subject_task_ids:
                    r_cnt = conn.execute(
                        f"SELECT count(*) AS cnt FROM {tbl}"
                        " WHERE tenant_id = %s AND ("
                        " target_id = ANY(%s::uuid[])"
                        " OR target_id IN (SELECT id FROM agent.approval_records WHERE tenant_id = %s AND task_id = ANY(%s::uuid[]))"
                        f" OR actor_user_id = %s){camp_a_scope_sql}",
                        (tenant_id, subject_task_ids, tenant_id, subject_task_ids, subject_id, *camp_a_scope_args),
                    ).fetchone()
                elif subject_type == "user":
                    r_cnt = conn.execute(
                        f"SELECT count(*) AS cnt FROM {tbl}"
                        f" WHERE tenant_id = %s AND actor_user_id = %s{camp_a_scope_sql}",
                        (tenant_id, subject_id, *camp_a_scope_args),
                    ).fetchone()
                else:
                    r_cnt = conn.execute(
                        f"SELECT count(*) AS cnt FROM {tbl}"
                        " WHERE tenant_id = %s AND ("
                        " target_id = ANY(%s::uuid[])"
                        " OR target_id IN (SELECT id FROM agent.approval_records WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])))"
                        f"{camp_a_scope_sql}",
                        (tenant_id, subject_task_ids, tenant_id, subject_task_ids, *camp_a_scope_args),
                    ).fetchone()
            elif not subject_task_ids:
                continue
            elif tbl == "agent.subagent_delegations":
                r_cnt = conn.execute(
                    f"SELECT count(*) AS cnt FROM {tbl}"
                    f" WHERE tenant_id = %s AND (parent_task_id = ANY(%s::uuid[]) OR child_task_id = ANY(%s::uuid[]))"
                    f"{camp_a_scope_sql}",
                    (tenant_id, subject_task_ids, subject_task_ids, *camp_a_scope_args),
                ).fetchone()
            else:
                r_cnt = conn.execute(
                    f"SELECT count(*) AS cnt FROM {tbl}"
                    f" WHERE tenant_id = %s AND task_id = ANY(%s::uuid[]){camp_a_scope_sql}",
                    (tenant_id, subject_task_ids, *camp_a_scope_args),
                ).fetchone()
            residual["pg_camp_a_runtime_state"] += int(r_cnt["cnt"]) if r_cnt else 0
        residual["pg_camp_b_self_improvement_state"] = 0
        cb_pred, cb_args = self._subject_predicate(subject_type, subject_id)
        eff_cutoff = _ensure_utc(cutoff_at) if cutoff_at is not None else None
        for cb_tbl, cb_ts in (
            ("agent.learning_opt_in_policies", "updated_at"),
            ("agent.task_experiences", "created_at"),
            ("agent.skill_candidates", "created_at"),
            ("agent.skill_candidate_evaluations", "created_at"),
            ("agent.managed_memory_extract_approvals", "created_at"),
            ("agent.feedback_application_receipts", "applied_at"),
            ("agent.runtime_hook_registrations", "created_at"),
            ("agent.runtime_hook_audit_receipts", "created_at"),
            ("agent.agent_recipes", "created_at"),
            ("agent.agent_recipe_runs", "created_at"),
            ("agent.plugin_packages", "created_at"),
            ("agent.plugin_publisher_keys", "created_at"),
            ("agent.run_learning_pins", "created_at"),
            ("agent.procedural_memory_extraction_executions", "created_at"),
        ):
            if not _can_query_table(conn, cb_tbl, "SELECT"):
                continue
            if eff_cutoff is not None:
                r_cnt = conn.execute(
                    f"SELECT count(*) AS cnt FROM {cb_tbl} WHERE tenant_id = %s{cb_pred} AND {cb_ts} <= %s",
                    (tenant_id, *cb_args, eff_cutoff),
                ).fetchone()
            else:
                r_cnt = conn.execute(
                    f"SELECT count(*) AS cnt FROM {cb_tbl} WHERE tenant_id = %s{cb_pred}",
                    (tenant_id, *cb_args),
                ).fetchone()
            residual["pg_camp_b_self_improvement_state"] += int(r_cnt["cnt"]) if r_cnt else 0
        residual["pg_camp_e_software_factory_state"] = 0
        for ce_tbl, ce_ts in (
            ("agent.dev_git_patches", "created_at"),
            ("agent.dev_perf_benchmarks", "created_at"),
            ("agent.dev_cross_repo_plans", "created_at"),
            ("agent.dev_cross_repo_deliveries", "created_at"),
            ("agent.dev_review_preferences", "created_at"),
            ("agent.dev_env_templates", "created_at"),
        ):
            if not _can_query_table(conn, ce_tbl, "SELECT"):
                continue
            if eff_cutoff is not None:
                r_cnt = conn.execute(
                    f"SELECT count(*) AS cnt FROM {ce_tbl} WHERE tenant_id = %s{cb_pred} AND {ce_ts} <= %s",
                    (tenant_id, *cb_args, eff_cutoff),
                ).fetchone()
            else:
                r_cnt = conn.execute(
                    f"SELECT count(*) AS cnt FROM {ce_tbl} WHERE tenant_id = %s{cb_pred}",
                    (tenant_id, *cb_args),
                ).fetchone()
            residual["pg_camp_e_software_factory_state"] += int(r_cnt["cnt"]) if r_cnt else 0
        return residual

    def _collect_subject_storage_keys(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        subject_type: SubjectType,
        subject_id: str,
        *,
        cutoff_at: datetime | None = None,
        approved_scope: Mapping[str, Any] | None = None,
    ) -> list[str]:
        """Collect generated/mmi artifact storage_keys for a subject (scoped when cutoff_at/approved_scope is set)."""
        art_pred, art_extra = self._subject_predicate(subject_type, subject_id)
        gen_scope_sql, gen_scope_args = self._row_scope_filter("pg_generated_artifacts", cutoff_at, approved_scope)
        mmi_scope_sql, mmi_scope_args = self._row_scope_filter("pg_mmi_artifacts", cutoff_at, approved_scope)
        keys: list[str] = []
        gen_rows = conn.execute(
            f"SELECT storage_key FROM agent.generated_artifacts WHERE tenant_id = %s{art_pred}{gen_scope_sql}",
            (tenant_id, *art_extra, *gen_scope_args),
        ).fetchall()
        keys.extend(str(r["storage_key"]) for r in gen_rows if r.get("storage_key"))
        mmi_rows = conn.execute(
            f"SELECT storage_key FROM agent.mmi_artifacts WHERE tenant_id = %s{art_pred}{mmi_scope_sql}",
            (tenant_id, *art_extra, *mmi_scope_args),
        ).fetchall()
        keys.extend(str(r["storage_key"]) for r in mmi_rows if r.get("storage_key"))
        if isinstance(approved_scope, Mapping):
            for k in approved_scope.get("deletedStorageKeys") or []:
                if isinstance(k, str) and k.strip():
                    keys.append(k.strip())
        return sorted(set(keys))

    def _execute_db_erasure_stores(
        self,
        conn: psycopg.Connection[Row],
        tenant_id: str,
        subject_type: SubjectType,
        subject_id: str,
        job_id: str,
        *,
        only_stores: set[str] | None = None,
        record_steps: bool = True,
        prior_steps: Mapping[str, Row] | None = None,
        cutoff_at: datetime | None = None,
        approved_scope: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, int], dict[str, int], list[str]]:
        """Execute DB erasure/revocation for all (or selected) erasable DB stores.

        Returns `(deleted_counts_by_store_id, verified_remaining_by_store_id, storage_keys)`.
        """
        targets = set(DB_ERASABLE_STORE_IDS) if only_stores is None else (set(only_stores) & set(DB_ERASABLE_STORE_IDS))
        deleted_by_store: dict[str, int] = {}
        remaining_by_store: dict[str, int] = {}
        storage_keys: list[str] = []

        owner_ids = self._resolve_owner_user_ids(conn, tenant_id, subject_type, subject_id)
        ws_filter = " AND workspace_id = %s" if subject_type == "workspace" else ""
        ws_args: tuple[Any, ...] = (subject_id,) if subject_type == "workspace" else ()
        art_pred, art_extra = self._subject_predicate(subject_type, subject_id)
        eff_cutoff = _ensure_utc(cutoff_at) if cutoff_at is not None else None
        vec_scoped_ids = self._vector_scoped_memory_ids(approved_scope)

        def _upsert_db_step(
            store_id: str,
            delta_del: int,
            rem: int,
            *,
            deleted_ids: list[str] | None = None,
            extra_storage_keys: list[str] | None = None,
        ) -> None:
            deleted_by_store[store_id] = delta_del
            remaining_by_store[store_id] = rem
            if not record_steps:
                return
            prev = prior_steps.get(store_id) if prior_steps else None
            prev_del = int(prev["deleted_count"]) if prev is not None else 0
            prev_att = int(prev["attempt_count"]) if prev is not None else 0
            prev_meta = dict(prev.get("metadata_json") or {}) if prev is not None else {}
            prev_ids = [str(x) for x in (prev_meta.get("deletedRecordIds") or []) if x]
            merged_ids = sorted(set(prev_ids) | set(deleted_ids or []))
            next_meta: dict[str, Any] = {**prev_meta, "deletedRecordIds": merged_ids}
            if extra_storage_keys is not None:
                prev_keys = [str(x) for x in (prev_meta.get("storageKeys") or []) if x]
                next_meta["storageKeys"] = sorted(set(prev_keys) | set(extra_storage_keys))
            self._upsert_erasure_step(
                conn,
                tenant_id=tenant_id,
                job_id=job_id,
                store_id=store_id,
                store_kind="postgres",
                status="completed" if rem == 0 else "retryable",
                attempt_count=prev_att + 1,
                deleted_count=prev_del + delta_del,
                verified_count=rem,
                last_error=None if rem == 0 else "RESIDUAL_DATA_DETECTED",
                metadata=next_meta,
            )

        if "pg_ui_messages" in targets:
            msg_del = 0
            msg_rem = 0
            msg_ids: list[str] = []
            msg_scope_sql, msg_scope_args = self._row_scope_filter("pg_ui_messages", cutoff_at, approved_scope)
            chunk_scope_sql = msg_scope_sql.replace("id = ANY", "source_message_id = ANY")
            comp_scope_sql = (
                " AND (last_covered_created_at IS NULL OR last_covered_created_at <= %s)"
                if cutoff_at is not None
                else ""
            )
            comp_scope_args: tuple[Any, ...] = (cutoff_at,) if cutoff_at is not None else ()
            for oid in owner_ids:
                conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (oid,))
                del_rows = conn.execute(
                    f"DELETE FROM agent.ui_messages WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{msg_scope_sql} RETURNING id, workspace_id, channel_id, thread_id",
                    (tenant_id, oid, *ws_args, *msg_scope_args),
                ).fetchall()
                conn.execute(
                    f"DELETE FROM agent.ui_chat_memory_chunks WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{chunk_scope_sql}",
                    (tenant_id, oid, *ws_args, *msg_scope_args),
                )
                conn.execute(
                    f"DELETE FROM agent.ui_channel_compactions WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{comp_scope_sql}",
                    (tenant_id, oid, *ws_args, *comp_scope_args),
                )
                affected_scopes = {
                    (
                        str(r["workspace_id"]),
                        str(r["channel_id"]),
                        str(r["thread_id"]) if r.get("thread_id") is not None else None,
                    )
                    for r in del_rows
                }
                for aw_id, ach_id, ath_id in affected_scopes:
                    conn.execute(
                        "DELETE FROM agent.ui_channel_compactions"
                        " WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND channel_id = %s"
                        " AND thread_id IS NOT DISTINCT FROM %s",
                        (tenant_id, oid, aw_id, ach_id, ath_id),
                    )
                msg_del += len(del_rows)
                msg_ids.extend(str(r["id"]) for r in del_rows)
                vr = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.ui_messages WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{msg_scope_sql}",
                    (tenant_id, oid, *ws_args, *msg_scope_args),
                ).fetchone()
                vr_chunks = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.ui_chat_memory_chunks WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{chunk_scope_sql}",
                    (tenant_id, oid, *ws_args, *msg_scope_args),
                ).fetchone()
                vr_comp = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.ui_channel_compactions WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{comp_scope_sql}",
                    (tenant_id, oid, *ws_args, *comp_scope_args),
                ).fetchone()
                affected_comp_rem = 0
                for aw_id, ach_id, ath_id in affected_scopes:
                    vr_ac = conn.execute(
                        "SELECT count(*) AS cnt FROM agent.ui_channel_compactions"
                        " WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND channel_id = %s"
                        " AND thread_id IS NOT DISTINCT FROM %s",
                        (tenant_id, oid, aw_id, ach_id, ath_id),
                    ).fetchone()
                    affected_comp_rem += int(vr_ac["cnt"]) if vr_ac else 0
                msg_rem += (
                    (int(vr["cnt"]) if vr else 0)
                    + (int(vr_chunks["cnt"]) if vr_chunks else 0)
                    + (int(vr_comp["cnt"]) if vr_comp else 0)
                    + affected_comp_rem
                )
            _upsert_db_step("pg_ui_messages", msg_del, msg_rem, deleted_ids=msg_ids)

        if "pg_ui_notes" in targets:
            note_del = 0
            note_rem = 0
            note_ids: list[str] = []
            note_scope_sql, note_scope_args = self._row_scope_filter("pg_ui_notes", cutoff_at, approved_scope)
            for oid in owner_ids:
                conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (oid,))
                del_rows = conn.execute(
                    f"DELETE FROM agent.ui_notes WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{note_scope_sql} RETURNING id",
                    (tenant_id, oid, *ws_args, *note_scope_args),
                ).fetchall()
                note_del += len(del_rows)
                note_ids.extend(str(r["id"]) for r in del_rows)
                vr = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.ui_notes WHERE tenant_id = %s AND owner_user_id = %s{ws_filter}{note_scope_sql}",
                    (tenant_id, oid, *ws_args, *note_scope_args),
                ).fetchone()
                note_rem += int(vr["cnt"]) if vr else 0
            _upsert_db_step("pg_ui_notes", note_del, note_rem, deleted_ids=note_ids)

        conn.execute("SELECT set_config('aiagent.owner_user_id', '', true)")

        erased_artifact_ids: list[str] = []

        if "pg_web_extraction_artifacts" in targets:
            web_scope_sql, web_scope_args = self._row_scope_filter(
                "pg_web_extraction_artifacts", cutoff_at, approved_scope
            )
            w_rows = conn.execute(
                f"DELETE FROM agent.web_extraction_artifacts WHERE tenant_id = %s{art_pred}{web_scope_sql} RETURNING id",
                (tenant_id, *art_extra, *web_scope_args),
            ).fetchall()
            w_del = len(w_rows)
            w_ids = [str(r["id"]) for r in w_rows]
            erased_artifact_ids.extend(w_ids)
            vr_w = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.web_extraction_artifacts WHERE tenant_id = %s{art_pred}{web_scope_sql}",
                (tenant_id, *art_extra, *web_scope_args),
            ).fetchone()
            w_rem = int(vr_w["cnt"]) if vr_w else 0
            _upsert_db_step("pg_web_extraction_artifacts", w_del, w_rem, deleted_ids=w_ids)

        if "pg_generated_artifacts" in targets:
            gen_scope_sql, gen_scope_args = self._row_scope_filter("pg_generated_artifacts", cutoff_at, approved_scope)
            gen_revoked = conn.execute(
                f"""
                UPDATE agent.generated_artifacts
                SET status = 'revoked', revoked_at = now()
                WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}{gen_scope_sql}
                RETURNING id, storage_key
                """,
                (tenant_id, *art_extra, *gen_scope_args),
            ).fetchall()
            gen_keys = [str(r["storage_key"]) for r in gen_revoked if r.get("storage_key")]
            gen_ids = [str(r["id"]) for r in gen_revoked]
            erased_artifact_ids.extend(gen_ids)
            storage_keys.extend(gen_keys)
            vr_g = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.generated_artifacts WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}{gen_scope_sql}",
                (tenant_id, *art_extra, *gen_scope_args),
            ).fetchone()
            g_rem = int(vr_g["cnt"]) if vr_g else 0
            _upsert_db_step(
                "pg_generated_artifacts",
                len(gen_revoked),
                g_rem,
                deleted_ids=gen_ids,
                extra_storage_keys=gen_keys,
            )

        if "pg_mmi_artifacts" in targets:
            mmi_scope_sql, mmi_scope_args = self._row_scope_filter("pg_mmi_artifacts", cutoff_at, approved_scope)
            mmi_revoked = conn.execute(
                f"""
                UPDATE agent.mmi_artifacts
                SET quarantine_state = 'revoked', revoked_at = now()
                WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}{mmi_scope_sql}
                RETURNING id, storage_key
                """,
                (tenant_id, *art_extra, *mmi_scope_args),
            ).fetchall()
            mmi_keys = [str(r["storage_key"]) for r in mmi_revoked if r.get("storage_key")]
            mmi_ids = [str(r["id"]) for r in mmi_revoked]
            erased_artifact_ids.extend(mmi_ids)
            storage_keys.extend(mmi_keys)
            canon_deleted = 0
            canon_rem = 0
            canon_pred, canon_extra = self._subject_predicate(subject_type, subject_id, user_col="owner_id")
            canon_cutoff_sql = " AND created_at <= %s" if cutoff_at is not None else ""
            canon_cutoff_args: tuple[Any, ...] = (_ensure_utc(cutoff_at),) if cutoff_at is not None else ()
            if _can_query_table(conn, "agent.canonical_evidence_claim_edges", "DELETE") and _can_query_table(
                conn, "agent.canonical_evidence", "SELECT"
            ):
                cur_edges = conn.execute(
                    f"""
                    DELETE FROM agent.canonical_evidence_claim_edges e
                    WHERE e.tenant_id = %s
                      AND (
                          EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.source_evidence_id
                                AND (
                                    (TRUE{canon_pred.replace("AND ", "AND ce.")}{canon_cutoff_sql.replace("created_at", "ce.created_at")})
                                    OR ce.source_artifact_id = ANY(%s::text[])
                                )
                          )
                          OR EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.target_evidence_id
                                AND (
                                    (TRUE{canon_pred.replace("AND ", "AND ce.")}{canon_cutoff_sql.replace("created_at", "ce.created_at")})
                                    OR ce.source_artifact_id = ANY(%s::text[])
                                )
                          )
                      )
                    """,
                    (
                        tenant_id,
                        *canon_extra,
                        *canon_cutoff_args,
                        erased_artifact_ids,
                        *canon_extra,
                        *canon_cutoff_args,
                        erased_artifact_ids,
                    ),
                )
                canon_deleted += max(0, cur_edges.rowcount)
                vr_edges = conn.execute(
                    f"""
                    SELECT count(*) AS cnt
                    FROM agent.canonical_evidence_claim_edges e
                    WHERE e.tenant_id = %s
                      AND (
                          EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.source_evidence_id
                                AND (
                                    (TRUE{canon_pred.replace("AND ", "AND ce.")}{canon_cutoff_sql.replace("created_at", "ce.created_at")})
                                    OR ce.source_artifact_id = ANY(%s::text[])
                                )
                          )
                          OR EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.target_evidence_id
                                AND (
                                    (TRUE{canon_pred.replace("AND ", "AND ce.")}{canon_cutoff_sql.replace("created_at", "ce.created_at")})
                                    OR ce.source_artifact_id = ANY(%s::text[])
                                )
                          )
                      )
                    """,
                    (
                        tenant_id,
                        *canon_extra,
                        *canon_cutoff_args,
                        erased_artifact_ids,
                        *canon_extra,
                        *canon_cutoff_args,
                        erased_artifact_ids,
                    ),
                ).fetchone()
                canon_rem += int(vr_edges["cnt"]) if vr_edges else 0
            if _can_query_table(conn, "agent.canonical_evidence", "DELETE"):
                cur_ev = conn.execute(
                    f"""
                    DELETE FROM agent.canonical_evidence
                    WHERE tenant_id = %s
                      AND (
                          (TRUE{canon_pred}{canon_cutoff_sql})
                          OR source_artifact_id = ANY(%s::text[])
                      )
                    """,
                    (tenant_id, *canon_extra, *canon_cutoff_args, erased_artifact_ids),
                )
                canon_deleted += max(0, cur_ev.rowcount)
                vr_ce = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.canonical_evidence WHERE tenant_id = %s{canon_pred}{canon_cutoff_sql}",
                    (tenant_id, *canon_extra, *canon_cutoff_args),
                ).fetchone()
                canon_rem += int(vr_ce["cnt"]) if vr_ce else 0
            if _can_query_table(conn, "agent.canonical_observations", "DELETE"):
                cur_obs = conn.execute(
                    f"""
                    DELETE FROM agent.canonical_observations
                    WHERE tenant_id = %s
                      AND (
                          (TRUE{canon_pred}{canon_cutoff_sql})
                          OR source_artifact_id = ANY(%s::text[])
                      )
                    """,
                    (tenant_id, *canon_extra, *canon_cutoff_args, erased_artifact_ids),
                )
                canon_deleted += max(0, cur_obs.rowcount)
                vr_co = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.canonical_observations WHERE tenant_id = %s{canon_pred}{canon_cutoff_sql}",
                    (tenant_id, *canon_extra, *canon_cutoff_args),
                ).fetchone()
                canon_rem += int(vr_co["cnt"]) if vr_co else 0
            if _can_query_table(conn, "agent.canonical_evidence_projections", "DELETE"):
                cur_proj = conn.execute(
                    f"""
                    DELETE FROM agent.canonical_evidence_projections
                    WHERE tenant_id = %s
                      AND (
                          (TRUE{canon_pred}{canon_cutoff_sql})
                          OR source_artifact_id = ANY(%s::text[])
                      )
                    """,
                    (tenant_id, *canon_extra, *canon_cutoff_args, erased_artifact_ids),
                )
                canon_deleted += max(0, cur_proj.rowcount)
                vr_proj = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.canonical_evidence_projections WHERE tenant_id = %s{canon_pred}{canon_cutoff_sql}",
                    (tenant_id, *canon_extra, *canon_cutoff_args),
                ).fetchone()
                canon_rem += int(vr_proj["cnt"]) if vr_proj else 0
            if _can_query_table(conn, "agent.mmi_job_vision_bindings", "DELETE"):
                cur_vb = conn.execute(
                    f"""
                    DELETE FROM agent.mmi_job_vision_bindings
                    WHERE tenant_id = %s
                      AND (
                          (TRUE{art_pred}{canon_cutoff_sql})
                          OR artifact_id = ANY(%s::text[])
                      )
                    """,
                    (tenant_id, *art_extra, *canon_cutoff_args, erased_artifact_ids),
                )
                canon_deleted += max(0, cur_vb.rowcount)
                vr_vb = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.mmi_job_vision_bindings WHERE tenant_id = %s{art_pred}{canon_cutoff_sql}",
                    (tenant_id, *art_extra, *canon_cutoff_args),
                ).fetchone()
                canon_rem += int(vr_vb["cnt"]) if vr_vb else 0
            if _can_query_table(conn, "agent.vision_consents", "DELETE"):
                cur_vc = conn.execute(
                    f"""
                    DELETE FROM agent.vision_consents
                    WHERE tenant_id = %s
                      AND (
                          (TRUE{art_pred}{canon_cutoff_sql})
                          OR artifact_id = ANY(%s::text[])
                      )
                    """,
                    (tenant_id, *art_extra, *canon_cutoff_args, erased_artifact_ids),
                )
                canon_deleted += max(0, cur_vc.rowcount)
                vr_vc = conn.execute(
                    f"SELECT count(*) AS cnt FROM agent.vision_consents WHERE tenant_id = %s{art_pred}{canon_cutoff_sql}",
                    (tenant_id, *art_extra, *canon_cutoff_args),
                ).fetchone()
                canon_rem += int(vr_vc["cnt"]) if vr_vc else 0
            vr_mmi = conn.execute(
                f"SELECT count(*) AS cnt FROM agent.mmi_artifacts WHERE tenant_id = %s AND revoked_at IS NULL{art_pred}{mmi_scope_sql}",
                (tenant_id, *art_extra, *mmi_scope_args),
            ).fetchone()
            mmi_rem = (int(vr_mmi["cnt"]) if vr_mmi else 0) + canon_rem
            _upsert_db_step(
                "pg_mmi_artifacts",
                len(mmi_revoked) + canon_deleted,
                mmi_rem,
                deleted_ids=mmi_ids,
                extra_storage_keys=mmi_keys,
            )

        if erased_artifact_ids and "pg_mmi_artifacts" not in targets:
            if _can_query_table(conn, "agent.canonical_evidence_claim_edges", "DELETE") and _can_query_table(
                conn, "agent.canonical_evidence", "SELECT"
            ):
                conn.execute(
                    """
                    DELETE FROM agent.canonical_evidence_claim_edges e
                    WHERE e.tenant_id = %s
                      AND (
                          EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.source_evidence_id
                                AND ce.source_artifact_id = ANY(%s::text[])
                          )
                          OR EXISTS (
                              SELECT 1 FROM agent.canonical_evidence ce
                              WHERE ce.tenant_id = e.tenant_id
                                AND ce.evidence_id = e.target_evidence_id
                                AND ce.source_artifact_id = ANY(%s::text[])
                          )
                      )
                    """,
                    (tenant_id, erased_artifact_ids, erased_artifact_ids),
                )
            if _can_query_table(conn, "agent.canonical_evidence", "DELETE"):
                conn.execute(
                    "DELETE FROM agent.canonical_evidence WHERE tenant_id = %s AND source_artifact_id = ANY(%s::text[])",
                    (tenant_id, erased_artifact_ids),
                )
            if _can_query_table(conn, "agent.canonical_observations", "DELETE"):
                conn.execute(
                    "DELETE FROM agent.canonical_observations WHERE tenant_id = %s AND source_artifact_id = ANY(%s::text[])",
                    (tenant_id, erased_artifact_ids),
                )
            if _can_query_table(conn, "agent.canonical_evidence_projections", "DELETE"):
                conn.execute(
                    "DELETE FROM agent.canonical_evidence_projections WHERE tenant_id = %s AND source_artifact_id = ANY(%s::text[])",
                    (tenant_id, erased_artifact_ids),
                )
            if _can_query_table(conn, "agent.mmi_job_vision_bindings", "DELETE"):
                conn.execute(
                    "DELETE FROM agent.mmi_job_vision_bindings WHERE tenant_id = %s AND artifact_id = ANY(%s::text[])",
                    (tenant_id, erased_artifact_ids),
                )
            if _can_query_table(conn, "agent.vision_consents", "DELETE"):
                conn.execute(
                    "DELETE FROM agent.vision_consents WHERE tenant_id = %s AND artifact_id = ANY(%s::text[])",
                    (tenant_id, erased_artifact_ids),
                )

        # Preserve minimal non-PII quota consumption totals via unified PostgresConnectorQuotaLedger authority (R16-04 / R17-04)
        if (
            (only_stores is None or "pg_connector_credentials" in only_stores)
            and subject_type in ("user", "workspace", "tenant")
            and _can_query_table(conn, "agent.connector_quota_reservations", "DELETE")
            and _can_query_table(conn, "agent.connector_quota_erasure_ledger", "INSERT")
        ):
            from aiagent_connectors.quota import PostgresConnectorQuotaLedger

            conn.execute("SELECT set_config('aiagent.privacy_erasure', '1', true)")
            try:
                PostgresConnectorQuotaLedger.erase_subject_reservations_in_tx(
                    conn,
                    tenant_id=tenant_id,
                    subject_type=subject_type,
                    subject_id=subject_id,
                )
            finally:
                conn.execute("SELECT set_config('aiagent.privacy_erasure', '0', true)")

        revoked_memories: list[tuple[str, str, str, int]] = []
        task_rows: list[Row] = []
        if (
            "pg_memory_records" in targets
            or "pg_memory_semantic_vectors" in targets
            or "pg_camp_a_runtime_state" in targets
        ):
            task_rows = self._list_subject_tasks(conn, tenant_id, subject_type, subject_id)

        if "pg_memory_records" in targets:
            mem_del = 0
            mem_rem = 0
            mem_ids: list[str] = []
            mem_scope_sql, mem_scope_args = self._row_scope_filter("pg_memory_records", cutoff_at, approved_scope)
            for trow in task_rows:
                t_id = str(trow["id"])
                o_id = str(trow["owner_user_id"])
                conn.execute(
                    "SELECT set_config('aiagent.memory_tenant', %s, true), "
                    "set_config('aiagent.memory_owner', %s, true), "
                    "set_config('aiagent.memory_task', %s, true)",
                    (tenant_id, o_id, t_id),
                )
                rev_rows = conn.execute(
                    f"""
                    UPDATE agent.memory_records
                    SET revoked_at = now(),
                        revision = revision + 1,
                        updated_at = now()
                    WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s AND revoked_at IS NULL{mem_scope_sql}
                    RETURNING id, revision
                    """,
                    (tenant_id, o_id, t_id, *mem_scope_args),
                ).fetchall()
                mem_del += len(rev_rows)
                for rr in rev_rows:
                    mid = str(rr["id"])
                    mem_ids.append(mid)
                    revoked_memories.append((o_id, t_id, mid, int(rr["revision"])))
                vr_mem = conn.execute(
                    f"""
                    SELECT count(*) AS cnt FROM agent.memory_records
                    WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s AND revoked_at IS NULL{mem_scope_sql}
                    """,
                    (tenant_id, o_id, t_id, *mem_scope_args),
                ).fetchone()
                mem_rem += int(vr_mem["cnt"]) if vr_mem else 0
            _upsert_db_step("pg_memory_records", mem_del, mem_rem, deleted_ids=mem_ids)

        if "pg_memory_semantic_vectors" in targets:
            vec_del = 0
            vec_rem = 0
            vec_ids: list[str] = []
            can_direct_delete_vectors = _can_query_table(conn, "agent.memory_semantic_vectors", "DELETE")
            for trow in task_rows:
                t_id = str(trow["id"])
                o_id = str(trow["owner_user_id"])
                conn.execute(
                    "SELECT set_config('aiagent.memory_tenant', %s, true), "
                    "set_config('aiagent.owner_user_id', %s, true), "
                    "set_config('aiagent.memory_owner', %s, true), "
                    "set_config('aiagent.memory_task', %s, true)",
                    (tenant_id, o_id, o_id, t_id),
                )
                if can_direct_delete_vectors:
                    if eff_cutoff is None:
                        del_vecs = conn.execute(
                            """
                            DELETE FROM agent.memory_semantic_vectors
                            WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                            RETURNING memory_id
                            """,
                            (tenant_id, o_id, t_id),
                        ).fetchall()
                    else:
                        del_vecs = conn.execute(
                            """
                            DELETE FROM agent.memory_semantic_vectors v
                            WHERE v.tenant_id = %s AND v.owner_user_id = %s AND v.task_id = %s
                              AND (
                                  EXISTS (
                                      SELECT 1 FROM agent.memory_records mr
                                      WHERE mr.tenant_id = v.tenant_id
                                        AND mr.id = v.memory_id
                                        AND (mr.revoked_at IS NOT NULL OR mr.created_at <= %s)
                                  )
                                  OR (cardinality(%s::uuid[]) > 0 AND v.memory_id = ANY(%s::uuid[]))
                              )
                            RETURNING v.memory_id
                            """,
                            (tenant_id, o_id, t_id, eff_cutoff, vec_scoped_ids, vec_scoped_ids),
                        ).fetchall()
                    vec_del += len(del_vecs)
                    vec_ids.extend(str(r["memory_id"]) for r in del_vecs)

                    if _can_query_table(conn, "agent.memory_index_cursors", "DELETE"):
                        if eff_cutoff is None:
                            cur_ic = conn.execute(
                                """
                                DELETE FROM agent.memory_index_cursors
                                WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                                """,
                                (tenant_id, o_id, t_id),
                            )
                        else:
                            cur_ic = conn.execute(
                                """
                                DELETE FROM agent.memory_index_cursors c
                                WHERE c.tenant_id = %s AND c.owner_user_id = %s AND c.task_id = %s
                                  AND NOT EXISTS (
                                      SELECT 1 FROM agent.memory_records mr
                                      WHERE mr.tenant_id = c.tenant_id
                                        AND mr.owner_user_id = c.owner_user_id
                                        AND mr.task_id = c.task_id
                                        AND mr.revoked_at IS NULL
                                  )
                                """,
                                (tenant_id, o_id, t_id),
                            )
                        vec_del += max(0, cur_ic.rowcount)

                    if _can_query_table(conn, "agent.memory_index_jobs", "DELETE"):
                        if eff_cutoff is None:
                            cur_ij = conn.execute(
                                """
                                DELETE FROM agent.memory_index_jobs
                                WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                                """,
                                (tenant_id, o_id, t_id),
                            )
                        else:
                            cur_ij = conn.execute(
                                """
                                DELETE FROM agent.memory_index_jobs j
                                WHERE j.tenant_id = %s AND j.owner_user_id = %s AND j.task_id = %s
                                  AND (
                                      j.created_at <= %s
                                      OR EXISTS (
                                          SELECT 1 FROM agent.memory_records mr
                                          WHERE mr.tenant_id = j.tenant_id
                                            AND mr.id = j.memory_id
                                            AND (mr.revoked_at IS NOT NULL OR mr.created_at <= %s)
                                      )
                                      OR (cardinality(%s::uuid[]) > 0 AND j.memory_id = ANY(%s::uuid[]))
                                  )
                                """,
                                (tenant_id, o_id, t_id, eff_cutoff, eff_cutoff, vec_scoped_ids, vec_scoped_ids),
                            )
                        vec_del += max(0, cur_ij.rowcount)

                    if eff_cutoff is None:
                        vr_vec = conn.execute(
                            """
                            SELECT count(*) AS cnt FROM agent.memory_semantic_vectors
                            WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                            """,
                            (tenant_id, o_id, t_id),
                        ).fetchone()
                    else:
                        vr_vec = conn.execute(
                            """
                            SELECT count(*) AS cnt FROM agent.memory_semantic_vectors v
                            WHERE v.tenant_id = %s AND v.owner_user_id = %s AND v.task_id = %s
                              AND (
                                  EXISTS (
                                      SELECT 1 FROM agent.memory_records mr
                                      WHERE mr.tenant_id = v.tenant_id
                                        AND mr.id = v.memory_id
                                        AND (mr.revoked_at IS NOT NULL OR mr.created_at <= %s)
                                  )
                                  OR (cardinality(%s::uuid[]) > 0 AND v.memory_id = ANY(%s::uuid[]))
                              )
                            """,
                            (tenant_id, o_id, t_id, eff_cutoff, vec_scoped_ids, vec_scoped_ids),
                        ).fetchone()
                    vec_rem += int(vr_vec["cnt"]) if vr_vec else 0
                else:
                    if _can_query_table(conn, "agent.memory_index_jobs", "UPDATE"):
                        if eff_cutoff is None:
                            cur_cancel = conn.execute(
                                """
                                UPDATE agent.memory_index_jobs
                                SET status = 'rejected_stale',
                                    last_error_code = 'PRIVACY_ERASURE',
                                    lease_owner = NULL,
                                    lease_expires_at = NULL,
                                    completed_at = now(),
                                    updated_at = now()
                                WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                                  AND job_kind IN ('upsert', 'reindex')
                                  AND status IN ('pending', 'processing')
                                """,
                                (tenant_id, o_id, t_id),
                            )
                        else:
                            cur_cancel = conn.execute(
                                """
                                UPDATE agent.memory_index_jobs j
                                SET status = 'rejected_stale',
                                    last_error_code = 'PRIVACY_ERASURE',
                                    lease_owner = NULL,
                                    lease_expires_at = NULL,
                                    completed_at = now(),
                                    updated_at = now()
                                WHERE j.tenant_id = %s AND j.owner_user_id = %s AND j.task_id = %s
                                  AND j.job_kind IN ('upsert', 'reindex')
                                  AND j.status IN ('pending', 'processing')
                                  AND (
                                      j.created_at <= %s
                                      OR EXISTS (
                                          SELECT 1 FROM agent.memory_records mr
                                          WHERE mr.tenant_id = j.tenant_id
                                            AND mr.id = j.memory_id
                                            AND (mr.revoked_at IS NOT NULL OR mr.created_at <= %s)
                                      )
                                      OR (cardinality(%s::uuid[]) > 0 AND j.memory_id = ANY(%s::uuid[]))
                                  )
                                """,
                                (tenant_id, o_id, t_id, eff_cutoff, eff_cutoff, vec_scoped_ids, vec_scoped_ids),
                            )
                        vec_del += max(0, cur_cancel.rowcount)
                    if _can_query_table(conn, "agent.memory_index_cursors", "UPDATE"):
                        if eff_cutoff is None:
                            cur_cur = conn.execute(
                                """
                                UPDATE agent.memory_index_cursors
                                SET rebuild_requested_at = now(),
                                    status = 'degraded',
                                    last_error_code = 'PRIVACY_ERASURE',
                                    updated_at = now()
                                WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                                  AND status <> 'degraded'
                                """,
                                (tenant_id, o_id, t_id),
                            )
                        else:
                            cur_cur = conn.execute(
                                """
                                UPDATE agent.memory_index_cursors c
                                SET rebuild_requested_at = now(),
                                    status = 'degraded',
                                    last_error_code = 'PRIVACY_ERASURE',
                                    updated_at = now()
                                WHERE c.tenant_id = %s AND c.owner_user_id = %s AND c.task_id = %s
                                  AND c.status <> 'degraded'
                                  AND NOT EXISTS (
                                      SELECT 1 FROM agent.memory_records mr
                                      WHERE mr.tenant_id = c.tenant_id
                                        AND mr.owner_user_id = c.owner_user_id
                                        AND mr.task_id = c.task_id
                                        AND mr.revoked_at IS NULL
                                  )
                                """,
                                (tenant_id, o_id, t_id),
                            )
                        vec_del += max(0, cur_cur.rowcount)
            if (
                not can_direct_delete_vectors
                and revoked_memories
                and _can_query_table(conn, "agent.memory_index_jobs", "INSERT")
                and _can_query_table(conn, "agent.memory_scope_epochs", "SELECT")
            ):
                for o_id, t_id, mem_id, new_rev in revoked_memories:
                    conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (o_id,))
                    conn.execute("SELECT set_config('aiagent.memory_owner', %s, true)", (o_id,))
                    ep_row = conn.execute(
                        """
                        SELECT source_epoch
                        FROM agent.memory_scope_epochs
                        WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                        """,
                        (tenant_id, o_id, t_id),
                    ).fetchone()
                    if ep_row is not None:
                        cur_ins = conn.execute(
                            """
                            INSERT INTO agent.memory_index_jobs (
                                tenant_id, id, owner_user_id, task_id, memory_id,
                                job_kind, target_revision, target_source_epoch,
                                restore_incarnation, embedding_model_version,
                                status, dedupe_key
                            )
                            VALUES (%s, %s, %s, %s, %s, 'delete', %s, %s, 1, 'privacy-erasure', 'pending', %s)
                            ON CONFLICT (tenant_id, dedupe_key) DO NOTHING
                            """,
                            (
                                tenant_id,
                                uuid7(),
                                o_id,
                                t_id,
                                mem_id,
                                max(1, new_rev),
                                max(1, int(ep_row["source_epoch"])),
                                f"privacy_erasure:{job_id}:{mem_id}:{new_rev}",
                            ),
                        )
                        vec_del += max(0, cur_ins.rowcount)
                        vec_ids.append(mem_id)
            conn.execute("SELECT set_config('aiagent.owner_user_id', '', true)")
            _upsert_db_step("pg_memory_semantic_vectors", vec_del, vec_rem, deleted_ids=vec_ids)

        if "pg_camp_a_runtime_state" in targets:
            camp_a_del = 0
            camp_a_rem = 0
            camp_a_ids: list[str] = []
            subject_task_ids = [str(r["id"]) for r in task_rows]
            camp_a_scope_sql, camp_a_scope_args = self._row_scope_filter(
                "pg_camp_a_runtime_state", cutoff_at, approved_scope
            )
            conn.execute("SELECT set_config('aiagent.privacy_erasure', '1', true)")
            camp_a_tables = (
                "agent.sandbox_pipeline_runs",
                "agent.subagent_delegations",
                "agent.run_verifications",
                "agent.run_execution_plans",
                "agent.control_command_receipts",
                "agent.task_goal_specs",
            )
            for tbl in camp_a_tables:
                if not _can_query_table(conn, tbl, "DELETE"):
                    continue
                if tbl == "agent.control_command_receipts":
                    if not subject_task_ids and subject_type != "user":
                        continue
                    if subject_type == "user" and subject_task_ids:
                        where_sql = (
                            " WHERE tenant_id = %s AND ("
                            " target_id = ANY(%s::uuid[])"
                            " OR target_id IN (SELECT id FROM agent.approval_records WHERE tenant_id = %s AND task_id = ANY(%s::uuid[]))"
                            f" OR actor_user_id = %s){camp_a_scope_sql}"
                        )
                        where_args = (
                            tenant_id,
                            subject_task_ids,
                            tenant_id,
                            subject_task_ids,
                            subject_id,
                            *camp_a_scope_args,
                        )
                    elif subject_type == "user":
                        where_sql = f" WHERE tenant_id = %s AND actor_user_id = %s{camp_a_scope_sql}"
                        where_args = (tenant_id, subject_id, *camp_a_scope_args)
                    else:
                        where_sql = (
                            " WHERE tenant_id = %s AND ("
                            " target_id = ANY(%s::uuid[])"
                            " OR target_id IN (SELECT id FROM agent.approval_records WHERE tenant_id = %s AND task_id = ANY(%s::uuid[])))"
                            f"{camp_a_scope_sql}"
                        )
                        where_args = (tenant_id, subject_task_ids, tenant_id, subject_task_ids, *camp_a_scope_args)
                    del_rows = conn.execute(f"DELETE FROM {tbl}{where_sql} RETURNING id", where_args).fetchall()
                    rem_row = conn.execute(f"SELECT count(*) AS cnt FROM {tbl}{where_sql}", where_args).fetchone()
                elif not subject_task_ids:
                    continue
                elif tbl == "agent.subagent_delegations":
                    del_rows = conn.execute(
                        f"DELETE FROM {tbl}"
                        f" WHERE tenant_id = %s AND (parent_task_id = ANY(%s::uuid[]) OR child_task_id = ANY(%s::uuid[]))"
                        f"{camp_a_scope_sql} RETURNING id",
                        (tenant_id, subject_task_ids, subject_task_ids, *camp_a_scope_args),
                    ).fetchall()
                    rem_row = conn.execute(
                        f"SELECT count(*) AS cnt FROM {tbl}"
                        f" WHERE tenant_id = %s AND (parent_task_id = ANY(%s::uuid[]) OR child_task_id = ANY(%s::uuid[]))"
                        f"{camp_a_scope_sql}",
                        (tenant_id, subject_task_ids, subject_task_ids, *camp_a_scope_args),
                    ).fetchone()
                else:
                    del_rows = conn.execute(
                        f"DELETE FROM {tbl}"
                        f" WHERE tenant_id = %s AND task_id = ANY(%s::uuid[]){camp_a_scope_sql} RETURNING id",
                        (tenant_id, subject_task_ids, *camp_a_scope_args),
                    ).fetchall()
                    rem_row = conn.execute(
                        f"SELECT count(*) AS cnt FROM {tbl}"
                        f" WHERE tenant_id = %s AND task_id = ANY(%s::uuid[]){camp_a_scope_sql}",
                        (tenant_id, subject_task_ids, *camp_a_scope_args),
                    ).fetchone()
                camp_a_del += len(del_rows)
                camp_a_ids.extend(str(r["id"]) for r in del_rows)
                camp_a_rem += int(rem_row["cnt"]) if rem_row else 0
            conn.execute("SELECT set_config('aiagent.privacy_erasure', '0', true)")
            _upsert_db_step("pg_camp_a_runtime_state", camp_a_del, camp_a_rem, deleted_ids=camp_a_ids)

        if "pg_camp_b_self_improvement_state" in targets:
            camp_b_del = 0
            camp_b_rem = 0
            cb_pred, cb_args = self._subject_predicate(subject_type, subject_id)
            eff_cutoff = _ensure_utc(cutoff_at) if cutoff_at is not None else None
            conn.execute("SELECT set_config('aiagent.privacy_erasure', '1', true)")
            for cb_tbl, cb_ts in (
                ("agent.skill_candidate_evaluations", "created_at"),
                ("agent.skill_candidates", "created_at"),
                ("agent.task_experiences", "created_at"),
                ("agent.learning_opt_in_policies", "updated_at"),
                ("agent.managed_memory_extract_approvals", "created_at"),
                ("agent.feedback_application_receipts", "applied_at"),
                ("agent.runtime_hook_audit_receipts", "created_at"),
                ("agent.runtime_hook_registrations", "created_at"),
                ("agent.agent_recipe_runs", "created_at"),
                ("agent.agent_recipes", "created_at"),
                ("agent.plugin_packages", "created_at"),
                ("agent.plugin_publisher_keys", "created_at"),
                ("agent.run_learning_pins", "created_at"),
                ("agent.procedural_memory_extraction_executions", "created_at"),
            ):
                if not _can_query_table(conn, cb_tbl, "DELETE"):
                    continue
                if eff_cutoff is not None:
                    cur = conn.execute(
                        f"DELETE FROM {cb_tbl} WHERE tenant_id = %s{cb_pred} AND {cb_ts} <= %s",
                        (tenant_id, *cb_args, eff_cutoff),
                    )
                    rem_row = conn.execute(
                        f"SELECT count(*) AS cnt FROM {cb_tbl} WHERE tenant_id = %s{cb_pred} AND {cb_ts} <= %s",
                        (tenant_id, *cb_args, eff_cutoff),
                    ).fetchone()
                else:
                    cur = conn.execute(
                        f"DELETE FROM {cb_tbl} WHERE tenant_id = %s{cb_pred}",
                        (tenant_id, *cb_args),
                    )
                    rem_row = conn.execute(
                        f"SELECT count(*) AS cnt FROM {cb_tbl} WHERE tenant_id = %s{cb_pred}",
                        (tenant_id, *cb_args),
                    ).fetchone()
                camp_b_del += max(0, int(cur.rowcount or 0))
                camp_b_rem += int(rem_row["cnt"]) if rem_row else 0
            conn.execute("SELECT set_config('aiagent.privacy_erasure', '0', true)")
            _upsert_db_step("pg_camp_b_self_improvement_state", camp_b_del, camp_b_rem)

        if "pg_camp_e_software_factory_state" in targets:
            camp_e_del = 0
            camp_e_rem = 0
            ce_pred, ce_args = self._subject_predicate(subject_type, subject_id)
            eff_cutoff = _ensure_utc(cutoff_at) if cutoff_at is not None else None
            conn.execute("SELECT set_config('aiagent.privacy_erasure', '1', true)")
            if _can_query_table(conn, "agent.dev_env_templates", "SELECT"):
                if eff_cutoff is not None:
                    tpl_rows = conn.execute(
                        f"SELECT snapshot_path FROM agent.dev_env_templates WHERE tenant_id = %s{ce_pred} AND created_at <= %s",
                        (tenant_id, *ce_args, eff_cutoff),
                    ).fetchall()
                else:
                    tpl_rows = conn.execute(
                        f"SELECT snapshot_path FROM agent.dev_env_templates WHERE tenant_id = %s{ce_pred}",
                        (tenant_id, *ce_args),
                    ).fetchall()
                tpl_root = Path(
                    os.environ.get("AIAGENT_ENV_TEMPLATE_ROOT")
                    or (Path(tempfile.gettempdir()) / "aiagent-env-templates")
                ).resolve()
                pending_tpl_unlinks: list[Path] = getattr(self, "_pending_post_commit_env_tpl_unlinks", [])
                for tr in tpl_rows:
                    sp_raw = tr.get("snapshot_path")
                    if isinstance(sp_raw, str) and sp_raw:
                        sp_path = Path(sp_raw).resolve()
                        if sp_path.is_relative_to(tpl_root):
                            pending_tpl_unlinks.append(sp_path)
                self._pending_post_commit_env_tpl_unlinks = pending_tpl_unlinks
            for ce_tbl, ce_ts in (
                ("agent.dev_git_patches", "created_at"),
                ("agent.dev_cross_repo_deliveries", "created_at"),
                ("agent.dev_cross_repo_plans", "created_at"),
                ("agent.dev_perf_benchmarks", "created_at"),
                ("agent.dev_review_preferences", "created_at"),
                ("agent.dev_env_templates", "created_at"),
            ):
                if not _can_query_table(conn, ce_tbl, "DELETE"):
                    continue
                if eff_cutoff is not None:
                    cur = conn.execute(
                        f"DELETE FROM {ce_tbl} WHERE tenant_id = %s{ce_pred} AND {ce_ts} <= %s",
                        (tenant_id, *ce_args, eff_cutoff),
                    )
                    rem_row = conn.execute(
                        f"SELECT count(*) AS cnt FROM {ce_tbl} WHERE tenant_id = %s{ce_pred} AND {ce_ts} <= %s",
                        (tenant_id, *ce_args, eff_cutoff),
                    ).fetchone()
                else:
                    cur = conn.execute(
                        f"DELETE FROM {ce_tbl} WHERE tenant_id = %s{ce_pred}",
                        (tenant_id, *ce_args),
                    )
                    rem_row = conn.execute(
                        f"SELECT count(*) AS cnt FROM {ce_tbl} WHERE tenant_id = %s{ce_pred}",
                        (tenant_id, *ce_args),
                    ).fetchone()
                camp_e_del += max(0, int(cur.rowcount or 0))
                camp_e_rem += int(rem_row["cnt"]) if rem_row else 0
            conn.execute("SELECT set_config('aiagent.privacy_erasure', '0', true)")
            _upsert_db_step("pg_camp_e_software_factory_state", camp_e_del, camp_e_rem)

        return deleted_by_store, remaining_by_store, storage_keys

    def _block_erasure_job_for_legal_hold(
        self,
        conn: psycopg.Connection[Row],
        *,
        tenant_id: str,
        job_id: str,
        subject_type: SubjectType,
        subject_id: str,
        actor_id: str,
        active_holds: list[dict[str, Any]],
    ) -> dict[str, Any]:
        blocked_receipt: dict[str, Any] = {
            "jobId": job_id,
            "kind": "erasure",
            "tenantId": tenant_id,
            "subjectType": subject_type,
            "subjectId": subject_id,
            "blockedByLegalHold": True,
            "activeLegalHolds": active_holds,
        }
        updated = conn.execute(
            f"""
            UPDATE agent.privacy_jobs
            SET status = 'blocked_legal_hold',
                confirm_token_sha256 = NULL,
                error_code = 'LEGAL_HOLD_ACTIVE',
                receipt_json = %s::jsonb,
                lease_owner = NULL,
                lease_expires_at = NULL,
                completed_at = now()
            WHERE tenant_id = %s AND id = %s
            RETURNING {_JOB_SELECT_COLS}
            """,
            (json.dumps(blocked_receipt), tenant_id, job_id),
        ).fetchone()
        assert updated is not None
        conn.execute(
            """
            UPDATE agent.privacy_erasure_steps
            SET lease_owner = NULL,
                lease_expires_at = NULL,
                updated_at = now()
            WHERE tenant_id = %s AND job_id = %s AND lease_owner IS NOT NULL
            """,
            (tenant_id, job_id),
        )
        self._record_privacy_audit(
            conn,
            tenant_id=tenant_id,
            actor_id=actor_id,
            action_code="PRIVACY_ERASURE_BLOCKED_LEGAL_HOLD",
            target_type="privacy_job",
            target_ref=job_id,
            detail={
                "subjectType": subject_type,
                "subjectId": subject_id,
                "holdCount": len(active_holds),
            },
        )
        metrics.record_privacy_job("erasure", "blocked_legal_hold")
        return {
            "jobId": job_id,
            "status": "blocked_legal_hold",
            "subjectType": subject_type,
            "subjectId": subject_id,
            "blockedByLegalHold": True,
            "activeLegalHolds": active_holds,
            "deletedCounts": {},
            "deletedBlobs": [],
            "failedBlobs": [],
            "receipt": blocked_receipt,
            "job": _serialize_job(updated),
        }

    def _finish_erasure_steps(
        self,
        tenant_id: str,
        job_id: str,
        *,
        actor_id: str,
        blob_root: Path | None = None,
        lease_owner: str = "erasure-worker",
        now: datetime | None = None,
        blob_unlink_fn: Callable[[Path], None] | None = None,
        allow_missing_blob_root: bool = False,
        tombstone_log_path: str | Path | None = None,
        tombstone_hmac_key: bytes | str | Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Execute remaining steps with atomic lease/retry tracking, live verification, external tombstone log, and finalization."""
        effective_now = _ensure_utc(now)
        unlink_op: Callable[[Path], None] = blob_unlink_fn or (lambda p: p.unlink(missing_ok=True))
        can_skip_missing_blob_root = bool(allow_missing_blob_root and not _is_production_profile())

        # 0. Flush any post-commit dev_env_templates snapshot unlinks queued by DB erasure
        for _sp in list(getattr(self, "_pending_post_commit_env_tpl_unlinks", [])):
            if _sp.is_file():
                os.chmod(_sp, 0o600)
                _sp.unlink(missing_ok=True)
        self._pending_post_commit_env_tpl_unlinks = []

        # 1. Load job, check mid-erasure legal holds, re-run any retryable DB steps, and atomically claim blob step
        pending_rel_blobs: list[str] = []
        saved_storage_keys: list[str] = []
        blob_step_attempt = 0
        blob_step_max = 5
        blob_step_needs_run = False
        blob_step_id: str | None = None
        stype: SubjectType = "user"
        sid = ""

        with self._db.tx(tenant=tenant_id) as conn:
            self._acquire_tenant_hold_lock(conn, tenant_id)
            job_row = conn.execute(
                f"SELECT {_JOB_SELECT_COLS} FROM agent.privacy_jobs WHERE tenant_id = %s AND id = %s FOR UPDATE",
                (tenant_id, job_id),
            ).fetchone()
            if job_row is None:
                raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"Erasure job {job_id} not found")
            stype = _validate_subject_type(str(job_row["subject_type"]))
            sid = str(job_row["subject_id"])

            if str(job_row["status"]) == "completed":
                receipt = dict(job_row.get("receipt_json") or {})
                steps = conn.execute(
                    """
                    SELECT id, tenant_id, job_id, store_id, store_kind, status,
                           attempt_count, max_attempts, lease_owner, lease_expires_at,
                           deleted_count, verified_count, last_error, updated_at
                    FROM agent.privacy_erasure_steps
                    WHERE tenant_id = %s AND job_id = %s
                    ORDER BY created_at ASC, store_id ASC
                    """,
                    (tenant_id, job_id),
                ).fetchall()
                return {
                    "jobId": job_id,
                    "status": "completed",
                    "subjectType": stype,
                    "subjectId": sid,
                    "blockedByLegalHold": False,
                    "activeLegalHolds": [],
                    "deletedCounts": dict(receipt.get("deletedCounts") or {}),
                    "deletedBlobs": list(receipt.get("deletedBlobs") or []),
                    "failedBlobs": list(receipt.get("failedBlobs") or []),
                    "receipt": receipt,
                    "receiptSha256": str(receipt.get("receiptSha256") or ""),
                    "steps": [_serialize_step(s) for s in steps],
                    "job": _serialize_job(job_row),
                }

            # R17-04 Item 3: Detect legal hold placed mid-erasure before deleting any further stores!
            active_holds = self._find_active_legal_holds(conn, tenant_id, stype, sid, now=effective_now, for_share=True)
            if active_holds:
                return self._block_erasure_job_for_legal_hold(
                    conn,
                    tenant_id=tenant_id,
                    job_id=job_id,
                    subject_type=stype,
                    subject_id=sid,
                    actor_id=actor_id,
                    active_holds=active_holds,
                )

            # R17-04 Item 4: Re-execute any retryable/pending DB erasure steps before finalization
            all_db_steps = conn.execute(
                """
                SELECT id, store_id, status, attempt_count, deleted_count, verified_count
                FROM agent.privacy_erasure_steps
                WHERE tenant_id = %s AND job_id = %s AND store_kind = 'postgres'
                FOR UPDATE
                """,
                (tenant_id, job_id),
            ).fetchall()
            prior_db_map = {str(r["store_id"]): r for r in all_db_steps}
            retry_db_stores = {
                str(r["store_id"])
                for r in all_db_steps
                if str(r["store_id"]) in DB_ERASABLE_STORE_IDS
                and (str(r["status"]) != "completed" or int(r["verified_count"]) > 0)
            }
            if retry_db_stores:
                _, _, extra_keys = self._execute_db_erasure_stores(
                    conn,
                    tenant_id,
                    stype,
                    sid,
                    job_id,
                    only_stores=retry_db_stores,
                    record_steps=True,
                    prior_steps=prior_db_map,
                )
                saved_storage_keys.extend(extra_keys)

            # R17-04 Item 2: Atomic lease acquisition with FOR UPDATE SKIP LOCKED + lease expiry check
            blob_check = conn.execute(
                """
                SELECT id, status, lease_owner, lease_expires_at
                FROM agent.privacy_erasure_steps
                WHERE tenant_id = %s AND job_id = %s AND store_id = 'blob_store_artifacts'
                """,
                (tenant_id, job_id),
            ).fetchone()
            if blob_check is not None and str(blob_check["status"]) != "completed":
                claimable = conn.execute(
                    """
                    SELECT id, status, attempt_count, max_attempts, lease_expires_at, metadata_json, deleted_count
                    FROM agent.privacy_erasure_steps
                    WHERE tenant_id = %s AND job_id = %s AND store_id = 'blob_store_artifacts'
                      AND status <> 'completed'
                      AND (lease_expires_at IS NULL OR lease_expires_at <= %s)
                    FOR UPDATE SKIP LOCKED
                    """,
                    (tenant_id, job_id, effective_now),
                ).fetchone()
                if claimable is None:
                    # Another worker holds an active lease or lock on this step -> do NOT execute!
                    steps_cur = conn.execute(
                        """
                        SELECT id, tenant_id, job_id, store_id, store_kind, status,
                               attempt_count, max_attempts, lease_owner, lease_expires_at,
                               deleted_count, verified_count, last_error, updated_at
                        FROM agent.privacy_erasure_steps
                        WHERE tenant_id = %s AND job_id = %s
                        ORDER BY created_at ASC, store_id ASC
                        """,
                        (tenant_id, job_id),
                    ).fetchall()
                    return {
                        "jobId": job_id,
                        "status": str(job_row["status"]),
                        "subjectType": stype,
                        "subjectId": sid,
                        "blockedByLegalHold": False,
                        "activeLegalHolds": [],
                        "leaseAcquired": False,
                        "leaseContended": True,
                        "deletedCounts": {},
                        "deletedBlobs": [],
                        "failedBlobs": [],
                        "steps": [_serialize_step(s) for s in steps_cur],
                        "job": _serialize_job(job_row),
                    }

                lease_until = effective_now + timedelta(seconds=DEFAULT_LEASE_SECONDS)
                claimed = conn.execute(
                    """
                    UPDATE agent.privacy_erasure_steps
                    SET status = 'running',
                        attempt_count = attempt_count + 1,
                        lease_owner = %s,
                        lease_expires_at = %s,
                        updated_at = now()
                    WHERE tenant_id = %s AND id = %s
                      AND status <> 'completed'
                      AND (lease_expires_at IS NULL OR lease_expires_at <= %s)
                    RETURNING id, attempt_count, max_attempts, metadata_json
                    """,
                    (lease_owner, lease_until, tenant_id, claimable["id"], effective_now),
                ).fetchone()
                if claimed is None:
                    return {
                        "jobId": job_id,
                        "status": str(job_row["status"]),
                        "subjectType": stype,
                        "subjectId": sid,
                        "blockedByLegalHold": False,
                        "activeLegalHolds": [],
                        "leaseAcquired": False,
                        "leaseContended": True,
                        "deletedCounts": {},
                        "deletedBlobs": [],
                        "failedBlobs": [],
                        "job": _serialize_job(job_row),
                    }
                blob_step_needs_run = True
                blob_step_id = str(claimed["id"])
                blob_step_attempt = int(claimed["attempt_count"])
                blob_step_max = int(claimed["max_attempts"])
                meta = dict(claimed.get("metadata_json") or {})
                pending_rel_blobs = [str(p) for p in (meta.get("pendingBlobs") or [])]
                saved_storage_keys.extend(str(k) for k in (meta.get("storageKeys") or []) if k)
                if not saved_storage_keys:
                    saved_storage_keys.extend(self._collect_subject_storage_keys(conn, tenant_id, stype, sid))

        # 2. Execute blob unlinks outside DB transaction (post-commit) and verify 0 remaining
        deleted_blobs: list[str] = []
        failed_blobs: list[str] = []
        remaining_blobs: list[str] = []
        last_error: str | None = None
        storage_unconfigured = False

        if blob_step_needs_run:
            if blob_root is None:
                if not can_skip_missing_blob_root:
                    storage_unconfigured = True
                    failed_blobs.extend(pending_rel_blobs)
                    remaining_blobs.extend(pending_rel_blobs)
                    last_error = "PRIVACY_STORAGE_UNCONFIGURED"
            else:
                resolved_root = blob_root.resolve()
                # Also re-discover any subject blobs on disk (e.g. when blob_root was previously unset)
                discovered_rel: list[str] = []
                for bp in _discover_subject_blobs(blob_root, tenant_id, stype, sid, saved_storage_keys):
                    try:
                        discovered_rel.append(bp.relative_to(resolved_root).as_posix())
                    except ValueError:
                        continue
                effective_pending = sorted(set(pending_rel_blobs) | set(discovered_rel))
                for rel in effective_pending:
                    candidate = (resolved_root / rel).resolve()
                    try:
                        candidate.relative_to(resolved_root)
                    except ValueError:
                        failed_blobs.append(rel)
                        remaining_blobs.append(rel)
                        last_error = f"BLOB_PATH_OUTSIDE_ROOT:{rel}"
                        continue
                    try:
                        if candidate.exists():
                            unlink_op(candidate)
                        if candidate.exists():
                            failed_blobs.append(rel)
                            remaining_blobs.append(rel)
                            last_error = f"BLOB_STILL_EXISTS:{rel}"
                        else:
                            deleted_blobs.append(rel)
                    except OSError as exc:
                        failed_blobs.append(rel)
                        remaining_blobs.append(rel)
                        last_error = f"{type(exc).__name__}: {exc}"

        # 3. Persist blob step outcome, run live post-step verification, write external tombstone log, and finalize
        external_tombstone_entry: dict[str, Any] | None = None
        with self._db.tx(tenant=tenant_id) as conn:
            self._acquire_tenant_hold_lock(conn, tenant_id)
            job_row = conn.execute(
                f"SELECT {_JOB_SELECT_COLS} FROM agent.privacy_jobs WHERE tenant_id = %s AND id = %s FOR UPDATE",
                (tenant_id, job_id),
            ).fetchone()
            assert job_row is not None
            stype = _validate_subject_type(str(job_row["subject_type"]))
            sid = str(job_row["subject_id"])

            # Re-check legal hold before finalizing (fail-closed if placed during blob unlink)
            active_holds_post = self._find_active_legal_holds(
                conn, tenant_id, stype, sid, now=effective_now, for_share=True
            )
            if active_holds_post:
                return self._block_erasure_job_for_legal_hold(
                    conn,
                    tenant_id=tenant_id,
                    job_id=job_id,
                    subject_type=stype,
                    subject_id=sid,
                    actor_id=actor_id,
                    active_holds=active_holds_post,
                )

            if blob_step_needs_run and blob_step_id is not None:
                prev_row = conn.execute(
                    """
                    SELECT deleted_count, metadata_json, lease_owner
                    FROM agent.privacy_erasure_steps
                    WHERE tenant_id = %s AND id = %s
                    FOR UPDATE
                    """,
                    (tenant_id, blob_step_id),
                ).fetchone()
                if prev_row is not None and prev_row.get("lease_owner") == lease_owner:
                    prev_meta = dict(prev_row.get("metadata_json") or {})
                    prev_deleted = list(prev_meta.get("deletedBlobs") or [])
                    all_deleted_blobs = sorted(set(prev_deleted) | set(deleted_blobs))

                    if storage_unconfigured or failed_blobs or remaining_blobs:
                        next_step_status = "retryable" if blob_step_attempt < blob_step_max else "failed"
                        verified_rem = (
                            max(1, len(remaining_blobs), len(saved_storage_keys))
                            if storage_unconfigured
                            else len(remaining_blobs)
                        )
                        next_meta = {
                            "pendingBlobs": remaining_blobs,
                            "storageKeys": sorted(set(saved_storage_keys)),
                            "deletedBlobs": all_deleted_blobs,
                            "failedBlobs": failed_blobs,
                            "storageUnconfigured": storage_unconfigured,
                        }
                        conn.execute(
                            """
                            UPDATE agent.privacy_erasure_steps
                            SET status = %s,
                                deleted_count = %s,
                                verified_count = %s,
                                last_error = %s,
                                lease_owner = NULL,
                                lease_expires_at = NULL,
                                metadata_json = %s::jsonb,
                                updated_at = now()
                            WHERE tenant_id = %s AND id = %s AND lease_owner = %s
                            """,
                            (
                                next_step_status,
                                len(all_deleted_blobs),
                                verified_rem,
                                last_error,
                                json.dumps(next_meta),
                                tenant_id,
                                blob_step_id,
                                lease_owner,
                            ),
                        )
                    else:
                        next_meta = {
                            "pendingBlobs": [],
                            "storageKeys": sorted(set(saved_storage_keys)),
                            "deletedBlobs": all_deleted_blobs,
                            "failedBlobs": [],
                            "skippedMissingBlobRoot": bool(blob_root is None and can_skip_missing_blob_root),
                        }
                        conn.execute(
                            """
                            UPDATE agent.privacy_erasure_steps
                            SET status = 'completed',
                                deleted_count = %s,
                                verified_count = 0,
                                last_error = NULL,
                                lease_owner = NULL,
                                lease_expires_at = NULL,
                                metadata_json = %s::jsonb,
                                updated_at = now()
                            WHERE tenant_id = %s AND id = %s AND lease_owner = %s
                            """,
                            (len(all_deleted_blobs), json.dumps(next_meta), tenant_id, blob_step_id, lease_owner),
                        )

            # R17-04 Item 4: Live post-step verification of all DB stores BEFORE finalizing!
            live_db_residual = self._verify_db_erasure_stores(conn, tenant_id, stype, sid)
            residual_detected = False
            for store_id_name, rem_cnt in live_db_residual.items():
                if rem_cnt > 0:
                    residual_detected = True
                    conn.execute(
                        """
                        UPDATE agent.privacy_erasure_steps
                        SET status = 'retryable',
                            verified_count = %s,
                            last_error = 'RESIDUAL_DATA_DETECTED',
                            lease_owner = NULL,
                            lease_expires_at = NULL,
                            updated_at = now()
                        WHERE tenant_id = %s AND job_id = %s AND store_id = %s
                        """,
                        (rem_cnt, tenant_id, job_id, store_id_name),
                    )

            # Also check for any newly created blobs if blob_root is configured and blob step was already completed
            if blob_root is not None:
                all_skeys = self._collect_subject_storage_keys(conn, tenant_id, stype, sid)
                rem_blob_paths = _discover_subject_blobs(blob_root, tenant_id, stype, sid, all_skeys)
                if rem_blob_paths:
                    resolved_root = blob_root.resolve()
                    rem_blob_rel = sorted(
                        {
                            bp.relative_to(resolved_root).as_posix()
                            for bp in rem_blob_paths
                            if bp.resolve().is_relative_to(resolved_root)
                        }
                    )
                    if rem_blob_rel:
                        residual_detected = True
                        cur_bstep = conn.execute(
                            """
                            SELECT status, metadata_json
                            FROM agent.privacy_erasure_steps
                            WHERE tenant_id = %s AND job_id = %s AND store_id = 'blob_store_artifacts'
                            FOR UPDATE
                            """,
                            (tenant_id, job_id),
                        ).fetchone()
                        if cur_bstep is not None and str(cur_bstep["status"]) == "completed":
                            bmeta = dict(cur_bstep.get("metadata_json") or {})
                            bmeta["pendingBlobs"] = rem_blob_rel
                            conn.execute(
                                """
                                UPDATE agent.privacy_erasure_steps
                                SET status = 'retryable',
                                    verified_count = %s,
                                    last_error = 'RESIDUAL_DATA_DETECTED',
                                    lease_owner = NULL,
                                    lease_expires_at = NULL,
                                    metadata_json = %s::jsonb,
                                    updated_at = now()
                                WHERE tenant_id = %s AND job_id = %s AND store_id = 'blob_store_artifacts'
                                """,
                                (len(rem_blob_rel), json.dumps(bmeta), tenant_id, job_id),
                            )

            step_rows = conn.execute(
                """
                SELECT id, tenant_id, job_id, store_id, store_kind, status,
                       attempt_count, max_attempts, lease_owner, lease_expires_at,
                       deleted_count, verified_count, last_error, metadata_json, updated_at
                FROM agent.privacy_erasure_steps
                WHERE tenant_id = %s AND job_id = %s
                ORDER BY created_at ASC, store_id ASC
                """,
                (tenant_id, job_id),
            ).fetchall()

            # R17-04 Item 7: Count ONLY genuine erasable target stores (never retained-with-justification/unsupported)
            erasable_steps = [sr for sr in step_rows if str(sr["store_id"]) in ERASABLE_STORE_IDS]
            excluded_steps = [sr for sr in step_rows if str(sr["store_id"]) not in ERASABLE_STORE_IDS]

            deleted_counts: dict[str, int] = {}
            all_deleted_blobs_final: list[str] = []
            all_failed_blobs_final: list[str] = []
            for sr in erasable_steps:
                sid_name = str(sr["store_id"])
                if sr["store_kind"] == "postgres":
                    short_key = sid_name.removeprefix("pg_")
                    deleted_counts[short_key] = int(sr["deleted_count"])
                elif sid_name == "blob_store_artifacts":
                    smeta = dict(sr.get("metadata_json") or {})
                    all_deleted_blobs_final = list(smeta.get("deletedBlobs") or [])
                    all_failed_blobs_final = list(smeta.get("failedBlobs") or [])

            all_completed = bool(erasable_steps) and all(
                str(sr["status"]) == "completed" and int(sr["verified_count"]) == 0 for sr in erasable_steps
            )
            any_failed_permanent = any(str(sr["status"]) == "failed" for sr in erasable_steps)
            any_storage_unconfigured = any(
                str(sr.get("last_error") or "") == "PRIVACY_STORAGE_UNCONFIGURED" for sr in erasable_steps
            )

            if not all_completed:
                job_status = "failed" if any_failed_permanent else "partial"
                if any_storage_unconfigured:
                    job_err_code = "PRIVACY_STORAGE_UNCONFIGURED"
                elif residual_detected:
                    job_err_code = "RESIDUAL_DATA_DETECTED"
                elif all_failed_blobs_final:
                    job_err_code = "BLOB_ERASURE_FAILED"
                else:
                    job_err_code = "ERASURE_INCOMPLETE"
                partial_receipt: dict[str, Any] = {
                    "jobId": job_id,
                    "kind": "erasure",
                    "tenantId": tenant_id,
                    "subjectType": stype,
                    "subjectId": sid,
                    "actorId": actor_id,
                    "partial": True,
                    "deletedCounts": deleted_counts,
                    "totalDeletedRows": sum(deleted_counts.values()),
                    "deletedBlobs": all_deleted_blobs_final,
                    "failedBlobs": all_failed_blobs_final,
                    "completedSteps": [
                        str(sr["store_id"])
                        for sr in erasable_steps
                        if str(sr["status"]) == "completed" and int(sr["verified_count"]) == 0
                    ],
                    "pendingSteps": [
                        str(sr["store_id"])
                        for sr in erasable_steps
                        if str(sr["status"]) != "completed" or int(sr["verified_count"]) > 0
                    ],
                    "retainedWithJustificationStores": list(RETAINED_WITH_JUSTIFICATION_STORE_IDS),
                    "excludedStores": [str(sr["store_id"]) for sr in excluded_steps],
                }
                updated = conn.execute(
                    f"""
                    UPDATE agent.privacy_jobs
                    SET status = %s,
                        error_code = %s,
                        receipt_json = %s::jsonb,
                        lease_owner = NULL,
                        lease_expires_at = NULL
                    WHERE tenant_id = %s AND id = %s
                    RETURNING {_JOB_SELECT_COLS}
                    """,
                    (
                        job_status,
                        job_err_code,
                        json.dumps(partial_receipt),
                        tenant_id,
                        job_id,
                    ),
                ).fetchone()
                assert updated is not None
                metrics.record_privacy_job("erasure", job_status)
                return {
                    "jobId": job_id,
                    "status": job_status,
                    "errorCode": job_err_code,
                    "subjectType": stype,
                    "subjectId": sid,
                    "blockedByLegalHold": False,
                    "activeLegalHolds": [],
                    "leaseAcquired": True,
                    "leaseContended": False,
                    "deletedCounts": deleted_counts,
                    "deletedBlobs": all_deleted_blobs_final,
                    "failedBlobs": all_failed_blobs_final,
                    "receipt": partial_receipt,
                    "receiptSha256": None,
                    "steps": [_serialize_step(sr) for sr in step_rows],
                    "job": _serialize_job(updated),
                }

            # All target stores deleted and verified == 0 -> write immutable receipt + external & DB tombstones!
            verified_store_ids = [str(sr["store_id"]) for sr in erasable_steps]
            deleted_record_ids_map: dict[str, list[str]] = {store_id: [] for store_id in DB_ERASABLE_STORE_IDS}
            deleted_storage_keys_set: set[str] = set()
            for sr in erasable_steps:
                sr_store_id = str(sr["store_id"])
                sr_meta = dict(sr.get("metadata_json") or {})
                if sr_store_id in deleted_record_ids_map:
                    deleted_record_ids_map[sr_store_id] = sorted(
                        {str(rid) for rid in (sr_meta.get("deletedRecordIds") or []) if rid}
                    )
                for sk in sr_meta.get("storageKeys") or []:
                    if isinstance(sk, str) and sk.strip():
                        deleted_storage_keys_set.add(sk.strip())

            approved_scope: dict[str, Any] = {
                "erasedAt": effective_now.isoformat(),
                "deletedStorageKeys": sorted(deleted_storage_keys_set),
                "deletedBlobPaths": sorted(set(all_deleted_blobs_final)),
                "deletedRecordIds": deleted_record_ids_map,
            }

            receipt_core: dict[str, Any] = {
                "jobId": job_id,
                "kind": "erasure",
                "tenantId": tenant_id,
                "subjectType": stype,
                "subjectId": sid,
                "actorId": actor_id,
                "deletedCounts": deleted_counts,
                "totalDeletedRows": sum(deleted_counts.values()),
                "deletedBlobs": all_deleted_blobs_final,
                "failedBlobs": [],
                "approvedScope": approved_scope,
                "verifiedStores": verified_store_ids,
                "completedSteps": verified_store_ids,
                "retainedWithJustificationStores": list(RETAINED_WITH_JUSTIFICATION_STORE_IDS),
                "excludedStores": [str(sr["store_id"]) for sr in excluded_steps],
                "completedAt": effective_now.isoformat(),
            }
            receipt_sha256 = sha256_bytes(_canonical_json(receipt_core).encode("utf-8"))
            receipt = {**receipt_core, "receiptSha256": receipt_sha256}

            # R17-03: Append HMAC-SHA256 authenticated entry to independent external tombstone ledger BEFORE DB commit
            eff_log_path = _resolve_tombstone_log_path(tombstone_log_path)
            if eff_log_path is not None:
                ext_log = ErasureTombstoneLog(eff_log_path, hmac_key=tombstone_hmac_key)
                external_tombstone_entry = ext_log.append(
                    tenant_id=tenant_id,
                    subject_type=stype,
                    subject_id=sid,
                    job_id=job_id,
                    receipt_sha256=receipt_sha256,
                    erased_at=effective_now.isoformat(),
                    stores=verified_store_ids,
                    approved_scope=approved_scope,
                )
                receipt["externalTombstoneId"] = external_tombstone_entry["tombstoneId"]

            tombstone_count = 0
            for sr in erasable_steps:
                cur_ts = conn.execute(
                    """
                    INSERT INTO agent.privacy_erasure_tombstones (
                        id, tenant_id, subject_type, subject_id, store_id, erased_at, job_id, receipt_sha256
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (tenant_id, subject_type, subject_id, store_id, job_id) DO NOTHING
                    """,
                    (uuid7(), tenant_id, stype, sid, str(sr["store_id"]), effective_now, job_id, receipt_sha256),
                )
                tombstone_count += max(0, cur_ts.rowcount)

            updated = conn.execute(
                f"""
                UPDATE agent.privacy_jobs
                SET status = 'completed',
                    error_code = NULL,
                    receipt_json = %s::jsonb,
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    completed_at = now()
                WHERE tenant_id = %s AND id = %s
                RETURNING {_JOB_SELECT_COLS}
                """,
                (json.dumps(receipt), tenant_id, job_id),
            ).fetchone()
            assert updated is not None
            self._record_privacy_audit(
                conn,
                tenant_id=tenant_id,
                actor_id=actor_id,
                action_code="PRIVACY_ERASURE_COMPLETED",
                target_type="privacy_job",
                target_ref=job_id,
                detail={
                    "subjectType": stype,
                    "subjectId": sid,
                    "totalDeletedRows": sum(deleted_counts.values()),
                    "deletedBlobCount": len(all_deleted_blobs_final),
                    "tombstoneCount": tombstone_count,
                    "externalTombstoneRecorded": external_tombstone_entry is not None,
                },
            )
            job_dict = _serialize_job(updated)

        metrics.record_privacy_job("erasure", "completed")
        result: dict[str, Any] = {
            "jobId": job_id,
            "status": "completed",
            "subjectType": stype,
            "subjectId": sid,
            "blockedByLegalHold": False,
            "activeLegalHolds": [],
            "leaseAcquired": True,
            "leaseContended": False,
            "deletedCounts": deleted_counts,
            "deletedBlobs": all_deleted_blobs_final,
            "failedBlobs": [],
            "tombstoneCount": tombstone_count,
            "receipt": receipt,
            "receiptSha256": receipt_sha256,
            "steps": [_serialize_step(sr) for sr in step_rows],
            "job": job_dict,
        }
        if external_tombstone_entry is not None:
            result["externalTombstone"] = external_tombstone_entry
        return result

    def confirm_erasure(
        self,
        tenant_id: str,
        job_id: str,
        confirm_token: str,
        actor_id: str,
        *,
        workspace_id: str | None = None,
        blob_root: Path | None = None,
        lease_owner: str = "api-erasure",
        now: datetime | None = None,
        blob_unlink_fn: Callable[[Path], None] | None = None,
        fail_after_db_commit: bool = False,
        allow_missing_blob_root: bool = False,
        tombstone_log_path: str | Path | None = None,
        tombstone_hmac_key: bytes | str | Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Confirm and execute a previewed erasure job with live RBAC, bound token check, legal-hold lock, and durable steps."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        jid = _validate_uuid(job_id, "job_id")
        aid = _validate_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        effective_now = _ensure_utc(now)
        can_skip_missing_blob_root = bool(allow_missing_blob_root and not _is_production_profile())

        if not isinstance(confirm_token, str) or not confirm_token.strip():
            raise PrivacyValidationError(
                "INVALID_CONFIRM_TOKEN",
                "confirm_token is required",
                http_status=403,
            )

        # Phase 1: Validate authority, bound token, legal holds, and execute DB store steps in one transaction.
        with self._db.tx(tenant=tid) as conn:
            self._acquire_tenant_hold_lock(conn, tid)
            row = conn.execute(
                f"""
                SELECT {_JOB_SELECT_COLS}, confirm_token_sha256
                FROM agent.privacy_jobs
                WHERE tenant_id = %s AND id = %s AND kind = 'erasure'
                FOR UPDATE
                """,
                (tid, jid),
            ).fetchone()
            if row is None:
                raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"Erasure job {jid} not found")

            stype = _validate_subject_type(str(row["subject_type"]))
            sid = str(row["subject_id"])
            job_ws_id = str(row["workspace_id"]) if row.get("workspace_id") is not None else None

            # R16-01: Live DB re-verification of actor active state, role, owner, subject, workspace!
            auth = self._verify_actor_authority(
                conn,
                tid,
                aid,
                workspace_id=wid,
                subject_type=stype,
                subject_id=sid,
                job_created_by=str(row["created_by"]),
                job_workspace_id=job_ws_id,
            )
            # Confirmation token is bound to the preview actor; another user (even admin) cannot confirm someone else's token
            if str(row["created_by"]) != aid:
                raise PrivacyForbiddenError(
                    "ERASURE_ACTOR_MISMATCH",
                    "Erasure confirmation must be executed by the same actor who initiated the preview",
                )

            status = str(row["status"])
            if status == "blocked_legal_hold":
                holds = list((row.get("receipt_json") or {}).get("activeLegalHolds") or [])
                raise PrivacyLegalHoldBlockedError("Erasure job is blocked by an active legal hold", holds=holds)
            if status != "previewed":
                raise PrivacyConflictError(
                    "ERASURE_JOB_INVALID_STATE",
                    f"Erasure job {jid} cannot be confirmed from status '{status}'",
                )

            token_exp = row.get("confirm_token_expires_at")
            if token_exp is not None and effective_now > _ensure_utc(token_exp):
                raise PrivacyValidationError(
                    "CONFIRM_TOKEN_EXPIRED",
                    "Erasure confirmation token has expired",
                    http_status=403,
                )

            stored_hash = row.get("confirm_token_sha256")
            if not isinstance(stored_hash, str) or token_exp is None:
                raise PrivacyValidationError(
                    "INVALID_CONFIRM_TOKEN",
                    "Invalid erasure confirmation token",
                    http_status=403,
                )
            presented_hash = compute_confirm_token_hash(
                confirm_token,
                job_id=jid,
                tenant_id=tid,
                subject_type=stype,
                subject_id=sid,
                actor_user_id=aid,
                workspace_id=wid if wid is not None else job_ws_id,
                expires_at=_ensure_utc(token_exp),
            )
            if not hmac.compare_digest(stored_hash, presented_hash):
                raise PrivacyValidationError(
                    "INVALID_CONFIRM_TOKEN",
                    "Invalid erasure confirmation token",
                    http_status=403,
                )

            # Fail-closed legal hold re-check under tenant advisory lock + FOR SHARE
            active_holds = self._find_active_legal_holds(conn, tid, stype, sid, now=effective_now, for_share=True)
            if active_holds:
                return self._block_erasure_job_for_legal_hold(
                    conn,
                    tenant_id=tid,
                    job_id=jid,
                    subject_type=stype,
                    subject_id=sid,
                    actor_id=aid,
                    active_holds=active_holds,
                )

            # Transition previewed -> running and consume single-use token IMMEDIATELY
            lease_until = effective_now + timedelta(seconds=DEFAULT_LEASE_SECONDS)
            conn.execute(
                """
                UPDATE agent.privacy_jobs
                SET status = 'running',
                    confirm_token_sha256 = NULL,
                    started_at = COALESCE(started_at, now()),
                    lease_owner = %s,
                    lease_expires_at = %s
                WHERE tenant_id = %s AND id = %s
                """,
                (lease_owner, lease_until, tid, jid),
            )

            # Steps 1-7: Execute all erasable DB target stores
            _, _, storage_keys = self._execute_db_erasure_stores(
                conn,
                tid,
                stype,
                sid,
                jid,
                record_steps=True,
            )

            # Step 8: blob_store_artifacts (fail-closed when blob_root is unset unless explicitly allowed in non-prod)
            pending_rel: list[str] = []
            if blob_root is not None:
                resolved_root = blob_root.resolve()
                for bp in _discover_subject_blobs(blob_root, tid, stype, sid, storage_keys):
                    try:
                        pending_rel.append(bp.relative_to(resolved_root).as_posix())
                    except ValueError:
                        continue
                self._upsert_erasure_step(
                    conn,
                    tenant_id=tid,
                    job_id=jid,
                    store_id="blob_store_artifacts",
                    store_kind="blob_store",
                    status="pending" if pending_rel else "completed",
                    attempt_count=0 if pending_rel else 1,
                    deleted_count=0,
                    verified_count=len(pending_rel),
                    metadata={
                        "pendingBlobs": pending_rel,
                        "storageKeys": sorted(set(storage_keys)),
                        "deletedBlobs": [],
                        "failedBlobs": [],
                    },
                )
            elif can_skip_missing_blob_root:
                self._upsert_erasure_step(
                    conn,
                    tenant_id=tid,
                    job_id=jid,
                    store_id="blob_store_artifacts",
                    store_kind="blob_store",
                    status="completed",
                    attempt_count=1,
                    deleted_count=0,
                    verified_count=0,
                    metadata={
                        "pendingBlobs": [],
                        "storageKeys": sorted(set(storage_keys)),
                        "deletedBlobs": [],
                        "failedBlobs": [],
                        "skippedMissingBlobRoot": True,
                    },
                )
            else:
                self._upsert_erasure_step(
                    conn,
                    tenant_id=tid,
                    job_id=jid,
                    store_id="blob_store_artifacts",
                    store_kind="blob_store",
                    status="retryable",
                    attempt_count=0,
                    deleted_count=0,
                    verified_count=max(1, len(storage_keys)),
                    last_error="PRIVACY_STORAGE_UNCONFIGURED",
                    metadata={
                        "pendingBlobs": [],
                        "storageKeys": sorted(set(storage_keys)),
                        "deletedBlobs": [],
                        "failedBlobs": [],
                        "storageUnconfigured": True,
                    },
                )

            self._record_privacy_audit(
                conn,
                tenant_id=tid,
                actor_id=aid,
                action_code="PRIVACY_ERASURE_CONFIRMED",
                target_type="privacy_job",
                target_ref=jid,
                detail={
                    "subjectType": stype,
                    "subjectId": sid,
                    "actorRole": auth["roleCode"],
                    "pendingBlobCount": len(pending_rel),
                    "blobRootConfigured": blob_root is not None,
                },
            )
            # Commit Transaction 1: DB rows erased, job status is STILL 'running' (NEVER 'completed')!

        if fail_after_db_commit:
            with self._db.tx(tenant=tid) as conn:
                conn.execute(
                    "UPDATE agent.privacy_jobs SET status = 'partial', error_code = 'WORKER_KILLED_AFTER_DB_COMMIT' WHERE tenant_id = %s AND id = %s",
                    (tid, jid),
                )
            raise RuntimeError("SIMULATED_WORKER_KILL_AFTER_DB_COMMIT")

        # Phase 2: Post-commit blob unlink + live verification + external & DB tombstones + finalization
        return self._finish_erasure_steps(
            tid,
            jid,
            actor_id=aid,
            blob_root=blob_root,
            lease_owner=lease_owner,
            now=effective_now,
            blob_unlink_fn=blob_unlink_fn,
            allow_missing_blob_root=allow_missing_blob_root,
            tombstone_log_path=tombstone_log_path,
            tombstone_hmac_key=tombstone_hmac_key,
        )

    def resume_erasure_job(
        self,
        tenant_id: str,
        job_id: str,
        actor_id: str | None = None,
        *,
        workspace_id: str | None = None,
        blob_root: Path | None = None,
        lease_owner: str = "erasure-resumer",
        now: datetime | None = None,
        blob_unlink_fn: Callable[[Path], None] | None = None,
        system_worker: bool = False,
        allow_missing_blob_root: bool = False,
        tombstone_log_path: str | Path | None = None,
        tombstone_hmac_key: bytes | str | Mapping[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Idempotently resume a partial, retryable, or lease-expired running erasure job."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        jid = _validate_uuid(job_id, "job_id")
        aid = _validate_optional_uuid(actor_id, "actor_id")
        wid = _validate_optional_uuid(workspace_id, "workspace_id")
        effective_now = _ensure_utc(now)

        with self._db.tx(tenant=tid) as conn:
            self._acquire_tenant_hold_lock(conn, tid)
            row = conn.execute(
                f"SELECT {_JOB_SELECT_COLS} FROM agent.privacy_jobs WHERE tenant_id = %s AND id = %s AND kind = 'erasure' FOR UPDATE",
                (tid, jid),
            ).fetchone()
            if row is None:
                raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"Erasure job {jid} not found")
            effective_actor = aid or str(row["created_by"])
            stype = _validate_subject_type(str(row["subject_type"]))
            sid = str(row["subject_id"])
            if not system_worker:
                self._verify_actor_authority(
                    conn,
                    tid,
                    effective_actor,
                    workspace_id=wid,
                    subject_type=stype,
                    subject_id=sid,
                    job_created_by=str(row["created_by"]),
                    job_workspace_id=str(row["workspace_id"]) if row.get("workspace_id") is not None else None,
                )
            status = str(row["status"])
            if status == "completed":
                # Idempotent return of immutable receipt
                pass
            elif status not in ("partial", "retryable", "running"):
                raise PrivacyConflictError(
                    "ERASURE_JOB_NOT_RESUMABLE",
                    f"Erasure job {jid} cannot be resumed from status '{status}'",
                )
            else:
                # R17-04 Item 3: Fail-closed if a legal hold was placed mid-erasure!
                active_holds = self._find_active_legal_holds(conn, tid, stype, sid, now=effective_now, for_share=True)
                if active_holds:
                    return self._block_erasure_job_for_legal_hold(
                        conn,
                        tenant_id=tid,
                        job_id=jid,
                        subject_type=stype,
                        subject_id=sid,
                        actor_id=effective_actor,
                        active_holds=active_holds,
                    )

        return self._finish_erasure_steps(
            tid,
            jid,
            actor_id=effective_actor,
            blob_root=blob_root,
            lease_owner=lease_owner,
            now=effective_now,
            blob_unlink_fn=blob_unlink_fn,
            allow_missing_blob_root=allow_missing_blob_root,
            tombstone_log_path=tombstone_log_path,
            tombstone_hmac_key=tombstone_hmac_key,
        )

    # ------------------------------------------------------------------
    # R16-05 — Legal Hold Lifecycle (Expiry, Scope Propagation, Audit)
    # ------------------------------------------------------------------

    def place_legal_hold(
        self,
        tenant_id: str,
        subject_type: str,
        subject_id: str,
        reason: str,
        actor_id: str,
        *,
        metadata: dict[str, Any] | None = None,
        expires_at: datetime | None = None,
        scope_propagation: str = "cascade",
    ) -> dict[str, Any]:
        """Place a new active legal hold on a user, workspace, or tenant."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        stype = _validate_subject_type(subject_type)
        sid = _validate_uuid(subject_id, "subject_id")
        aid = _validate_uuid(actor_id, "actor_id")
        prop = _validate_scope_propagation(scope_propagation)
        if stype == "tenant" and sid != tid:
            raise PrivacyValidationError(
                "TENANT_SUBJECT_MISMATCH",
                "For subject_type='tenant', subject_id must match caller tenant_id",
            )
        clean_reason = reason.strip() if isinstance(reason, str) else ""
        if not clean_reason:
            raise PrivacyValidationError("INVALID_REASON", "Legal hold reason must be non-empty")

        exp_utc = _ensure_utc(expires_at) if expires_at is not None else None
        hold_id = uuid7()
        meta_json = json.dumps(metadata or {})
        with self._db.tx(tenant=tid) as conn:
            self._acquire_tenant_hold_lock(conn, tid)
            row = conn.execute(
                f"""
                INSERT INTO agent.privacy_legal_holds (
                    id, tenant_id, subject_type, subject_id, reason, placed_by,
                    expires_at, scope_propagation, metadata_json
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                RETURNING {_HOLD_SELECT_COLS}
                """,
                (hold_id, tid, stype, sid, clean_reason, aid, exp_utc, prop, meta_json),
            ).fetchone()
            assert row is not None
            self._record_privacy_audit(
                conn,
                tenant_id=tid,
                actor_id=aid,
                action_code="PRIVACY_LEGAL_HOLD_PLACED",
                target_type="privacy_legal_hold",
                target_ref=hold_id,
                detail={
                    "subjectType": stype,
                    "subjectId": sid,
                    "scopePropagation": prop,
                    "hasExpiry": exp_utc is not None,
                },
            )
        return _serialize_hold(row)

    def release_legal_hold(
        self,
        tenant_id: str,
        hold_id: str,
        actor_id: str,
        *,
        require_admin_check: bool = False,
    ) -> dict[str, Any]:
        """Release an active legal hold and persist an admin audit trail record."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        hid = _validate_uuid(hold_id, "hold_id")
        aid = _validate_uuid(actor_id, "actor_id")
        with self._db.tx(tenant=tid) as conn:
            if require_admin_check:
                self._verify_actor_authority(conn, tid, aid, require_admin=True)
            self._acquire_tenant_hold_lock(conn, tid)
            existing = conn.execute(
                """
                SELECT id, subject_type, subject_id, released_at
                FROM agent.privacy_legal_holds
                WHERE tenant_id = %s AND id = %s
                FOR UPDATE
                """,
                (tid, hid),
            ).fetchone()
            if existing is None:
                raise PrivacyNotFoundError("LEGAL_HOLD_NOT_FOUND", f"Legal hold {hid} not found")
            if existing["released_at"] is not None:
                raise PrivacyConflictError("LEGAL_HOLD_ALREADY_RELEASED", f"Legal hold {hid} is already released")
            row = conn.execute(
                f"""
                UPDATE agent.privacy_legal_holds
                SET released_at = now(), released_by = %s
                WHERE tenant_id = %s AND id = %s
                RETURNING {_HOLD_SELECT_COLS}
                """,
                (aid, tid, hid),
            ).fetchone()
            assert row is not None
            self._record_privacy_audit(
                conn,
                tenant_id=tid,
                actor_id=aid,
                action_code="PRIVACY_LEGAL_HOLD_RELEASED",
                target_type="privacy_legal_hold",
                target_ref=hid,
                detail={
                    "subjectType": str(existing["subject_type"]),
                    "subjectId": str(existing["subject_id"]),
                },
            )
        return _serialize_hold(row)

    def list_legal_holds(
        self,
        tenant_id: str,
        *,
        active_only: bool = False,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """List legal holds for a tenant."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        effective_now = _ensure_utc(now)
        with self._db.tx(tenant=tid) as conn:
            if active_only:
                rows = conn.execute(
                    f"""
                    SELECT {_HOLD_SELECT_COLS}
                    FROM agent.privacy_legal_holds
                    WHERE tenant_id = %s
                      AND released_at IS NULL
                      AND (expires_at IS NULL OR expires_at > %s)
                    ORDER BY placed_at DESC
                    """,
                    (tid, effective_now),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    SELECT {_HOLD_SELECT_COLS}
                    FROM agent.privacy_legal_holds
                    WHERE tenant_id = %s
                    ORDER BY placed_at DESC
                    """,
                    (tid,),
                ).fetchall()
        return [_serialize_hold(r, now=effective_now) for r in rows]

    # ------------------------------------------------------------------
    # R16-05 — Retention Policies (Opt-In Safety)
    # ------------------------------------------------------------------

    def upsert_retention_policy(
        self,
        tenant_id: str,
        data_category: str,
        retention_days: int,
        actor_id: str,
        *,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Create or update an explicit opt-in tenant retention policy for a data category."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        cat = _validate_retention_category(data_category)
        if cat not in SUPPORTED_RETENTION_CATEGORIES:
            raise PrivacyValidationError(
                "RETENTION_CATEGORY_UNSUPPORTED",
                f"Retention deletion is not supported for retained-with-justification category '{cat}'; "
                f"supported categories: {sorted(SUPPORTED_RETENTION_CATEGORIES)}",
                detail={
                    "dataCategory": cat,
                    "supportedCategories": sorted(SUPPORTED_RETENTION_CATEGORIES),
                    "unsupportedCategories": [cat],
                },
            )
        aid = _validate_uuid(actor_id, "actor_id")
        if not isinstance(retention_days, int) or isinstance(retention_days, bool):
            raise PrivacyValidationError("INVALID_RETENTION_DAYS", "retention_days must be an integer")
        if retention_days < MIN_RETENTION_DAYS or retention_days > MAX_RETENTION_DAYS:
            raise PrivacyValidationError(
                "INVALID_RETENTION_DAYS",
                f"retention_days must be between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS}",
            )

        policy_id = uuid7()
        with self._db.tx(tenant=tid) as conn:
            row = conn.execute(
                """
                INSERT INTO agent.privacy_retention_policies (
                    id, tenant_id, data_category, retention_days, enabled, updated_by, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, now())
                ON CONFLICT (tenant_id, data_category)
                DO UPDATE SET
                    retention_days = EXCLUDED.retention_days,
                    enabled = EXCLUDED.enabled,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = now()
                RETURNING id, tenant_id, data_category, retention_days, enabled, updated_by, updated_at
                """,
                (policy_id, tid, cat, retention_days, bool(enabled), aid),
            ).fetchone()
            assert row is not None
            self._record_privacy_audit(
                conn,
                tenant_id=tid,
                actor_id=aid,
                action_code="PRIVACY_RETENTION_POLICY_UPSERTED",
                target_type="privacy_retention_policy",
                target_ref=str(row["id"]),
                detail={
                    "dataCategory": cat,
                    "retentionDays": retention_days,
                    "enabled": bool(enabled),
                },
            )
        return _serialize_policy(row)

    def list_retention_policies(self, tenant_id: str) -> list[dict[str, Any]]:
        """List retention policies configured for a tenant."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        with self._db.tx(tenant=tid) as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, data_category, retention_days, enabled, updated_by, updated_at
                FROM agent.privacy_retention_policies
                WHERE tenant_id = %s
                ORDER BY data_category ASC
                """,
                (tid,),
            ).fetchall()
        return [_serialize_policy(r) for r in rows]

    # ------------------------------------------------------------------
    # R16-05 — Bounded Global Retention GC with Durable Cursors
    # ------------------------------------------------------------------

    def _update_retention_cursor(
        self,
        conn: psycopg.Connection[Row],
        *,
        tenant_id: str,
        data_category: str,
        status: str,
        cursor_ts: datetime | None,
        lease_owner: str | None = None,
        lease_expires_at: datetime | None = None,
        last_error: str | None = None,
        increment_retry: bool = False,
    ) -> None:
        conn.execute(
            """
            INSERT INTO agent.privacy_retention_cursors (
                id, tenant_id, data_category, cursor_ts, lease_owner, lease_expires_at,
                retry_count, last_run_at, last_error, status, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, now(), %s, %s, now())
            ON CONFLICT (tenant_id, data_category)
            DO UPDATE SET
                cursor_ts = COALESCE(EXCLUDED.cursor_ts, agent.privacy_retention_cursors.cursor_ts),
                lease_owner = EXCLUDED.lease_owner,
                lease_expires_at = EXCLUDED.lease_expires_at,
                retry_count = CASE WHEN %s THEN agent.privacy_retention_cursors.retry_count + 1 ELSE 0 END,
                last_run_at = now(),
                last_error = EXCLUDED.last_error,
                status = EXCLUDED.status,
                updated_at = now()
            """,
            (
                uuid7(),
                tenant_id,
                data_category,
                cursor_ts,
                lease_owner,
                lease_expires_at,
                1 if increment_retry else 0,
                last_error,
                status,
                increment_retry,
            ),
        )

    def run_retention_gc(
        self,
        tenant_id: str,
        actor_id: str,
        *,
        batch_limit: int = DEFAULT_GC_BATCH_LIMIT,
        resource_governor: ResourceGovernor | None = None,
        now: datetime | None = None,
        lease_owner: str = "retention-gc",
        existing_job_id: str | None = None,
    ) -> dict[str, Any]:
        """Run bounded opt-in retention GC respecting ResourceGovernor, legal holds (with expiry/cascade), and cursors."""
        tid = _validate_uuid(tenant_id, "tenant_id")
        aid = _validate_uuid(actor_id, "actor_id")
        ex_jid = _validate_optional_uuid(existing_job_id, "existing_job_id")
        if (
            not isinstance(batch_limit, int)
            or isinstance(batch_limit, bool)
            or batch_limit < 1
            or batch_limit > MAX_GC_BATCH_LIMIT
        ):
            raise PrivacyValidationError(
                "INVALID_BATCH_LIMIT",
                f"batch_limit must be an integer between 1 and {MAX_GC_BATCH_LIMIT}",
            )

        job_id = ex_jid or uuid7()
        effective_now = _ensure_utc(now)

        def _persist_gc_job(
            conn: psycopg.Connection[Row],
            *,
            status_val: str,
            receipt_payload: dict[str, Any],
            error_code_val: str | None = None,
            mark_started: bool = False,
            mark_completed: bool = False,
        ) -> Row:
            if ex_jid is not None:
                upd = conn.execute(
                    f"""
                    UPDATE agent.privacy_jobs
                    SET status = %s,
                        receipt_json = %s::jsonb,
                        error_code = %s,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        started_at = CASE WHEN %s THEN COALESCE(started_at, now()) ELSE started_at END,
                        completed_at = CASE WHEN %s THEN now() ELSE completed_at END
                    WHERE tenant_id = %s AND id = %s AND kind = 'retention_gc'
                    RETURNING {_JOB_SELECT_COLS}
                    """,
                    (
                        status_val,
                        json.dumps(receipt_payload),
                        error_code_val,
                        mark_started,
                        mark_completed,
                        tid,
                        job_id,
                    ),
                ).fetchone()
                if upd is not None:
                    return upd
            ins = conn.execute(
                f"""
                INSERT INTO agent.privacy_jobs (
                    id, tenant_id, kind, subject_type, subject_id, status,
                    preview_json, receipt_json, error_code, created_by, started_at, completed_at
                )
                VALUES (
                    %s, %s, 'retention_gc', 'tenant', %s, %s,
                    '{{}}'::jsonb, %s::jsonb, %s, %s,
                    CASE WHEN %s THEN now() ELSE NULL END,
                    CASE WHEN %s THEN now() ELSE NULL END
                )
                RETURNING {_JOB_SELECT_COLS}
                """,
                (
                    job_id,
                    tid,
                    tid,
                    status_val,
                    json.dumps(receipt_payload),
                    error_code_val,
                    aid,
                    mark_started,
                    mark_completed,
                ),
            ).fetchone()
            assert ins is not None
            return ins

        # 1. ResourceGovernor backpressure admission check
        lease = None
        if resource_governor is not None:
            try:
                lease = resource_governor.admit(
                    "parser",
                    owner_key=f"{tid}:retention_gc",
                    task_id=job_id,
                    run_id=job_id,
                    lease_epoch=1,
                )
            except ResourceExhaustedError as exc:
                deferred_receipt: dict[str, Any] = {
                    "jobId": job_id,
                    "kind": "retention_gc",
                    "tenantId": tid,
                    "deferred": True,
                    "reason": exc.reason,
                    "pressureLevel": exc.pressure_level,
                    "retryAfterS": exc.retry_after_s,
                    "batchLimit": batch_limit,
                    "deletedCounts": {},
                    "unsupportedCategories": [],
                }
                with self._db.tx(tenant=tid) as conn:
                    row = _persist_gc_job(
                        conn,
                        status_val="queued",
                        receipt_payload=deferred_receipt,
                        error_code_val=exc.reason,
                    )
                    job_dict = _serialize_job(row)
                metrics.record_privacy_job("retention_gc", "deferred")
                return {
                    "jobId": job_id,
                    "status": "queued",
                    "deferred": True,
                    "reason": exc.reason,
                    "retryAfterS": exc.retry_after_s,
                    "skippedLegalHold": False,
                    "deletedCounts": {},
                    "unsupportedCategories": [],
                    "totalDeleted": 0,
                    "receipt": deferred_receipt,
                    "job": job_dict,
                }

        try:
            with self._db.tx(tenant=tid) as conn:
                self._acquire_tenant_hold_lock(conn, tid)

                if ex_jid is not None:
                    existing_row = conn.execute(
                        f"""
                        SELECT {_JOB_SELECT_COLS}
                        FROM agent.privacy_jobs
                        WHERE tenant_id = %s AND id = %s AND kind = 'retention_gc'
                        FOR UPDATE
                        """,
                        (tid, ex_jid),
                    ).fetchone()
                    if existing_row is None:
                        raise PrivacyNotFoundError("PRIVACY_JOB_NOT_FOUND", f"Retention GC job {ex_jid} not found")
                    if str(existing_row["status"]) == "completed":
                        rec_done = dict(existing_row.get("receipt_json") or {})
                        return {
                            "jobId": ex_jid,
                            "status": "completed",
                            "deferred": False,
                            "skippedLegalHold": False,
                            "deletedCounts": dict(rec_done.get("deletedCounts") or {}),
                            "unsupportedCategories": list(rec_done.get("unsupportedCategories") or []),
                            "totalDeleted": int(rec_done.get("totalDeleted") or 0),
                            "receipt": rec_done,
                            "job": _serialize_job(existing_row),
                        }
                    if str(existing_row["status"]) == "running":
                        l_exp = existing_row.get("lease_expires_at")
                        if l_exp is not None and _ensure_utc(l_exp) > effective_now:
                            raise PrivacyConflictError(
                                "RETENTION_JOB_IN_PROGRESS",
                                f"Retention GC job {ex_jid} is actively leased",
                            )
                    prior_rec = dict(existing_row.get("receipt_json") or {})
                    if (
                        isinstance(prior_rec.get("batchLimit"), int)
                        and 1 <= prior_rec["batchLimit"] <= MAX_GC_BATCH_LIMIT
                    ):
                        batch_limit = min(batch_limit, int(prior_rec["batchLimit"]))

                # 2. Check active non-expired legal holds in this tenant
                all_active_holds = conn.execute(
                    f"""
                    SELECT {_HOLD_SELECT_COLS}
                    FROM agent.privacy_legal_holds
                    WHERE tenant_id = %s
                      AND released_at IS NULL
                      AND (expires_at IS NULL OR expires_at > %s)
                    ORDER BY placed_at ASC
                    """,
                    (tid, effective_now),
                ).fetchall()
                serialized_holds = [_serialize_hold(h, now=effective_now) for h in all_active_holds]
                tenant_holds = [
                    h
                    for h in serialized_holds
                    if h["subjectType"] == "tenant"
                    and h["subjectId"] == tid
                    and h.get("scopePropagation", "cascade") == "cascade"
                ]
                if tenant_holds:
                    hold_receipt: dict[str, Any] = {
                        "jobId": job_id,
                        "kind": "retention_gc",
                        "tenantId": tid,
                        "skippedLegalHold": True,
                        "activeLegalHolds": tenant_holds,
                        "deletedCounts": {},
                        "unsupportedCategories": [],
                        "totalDeleted": 0,
                    }
                    row = _persist_gc_job(
                        conn,
                        status_val="blocked_legal_hold",
                        receipt_payload=hold_receipt,
                        error_code_val="LEGAL_HOLD_ACTIVE",
                        mark_started=True,
                        mark_completed=True,
                    )
                    job_dict = _serialize_job(row)
                    metrics.record_privacy_job("retention_gc", "blocked_legal_hold")
                    return {
                        "jobId": job_id,
                        "status": "blocked_legal_hold",
                        "deferred": False,
                        "skippedLegalHold": True,
                        "activeLegalHolds": tenant_holds,
                        "deletedCounts": {},
                        "unsupportedCategories": [],
                        "totalDeleted": 0,
                        "receipt": hold_receipt,
                        "job": job_dict,
                    }

                held_user_ids = sorted({h["subjectId"] for h in serialized_holds if h["subjectType"] == "user"})
                held_workspace_ids = sorted(
                    {h["subjectId"] for h in serialized_holds if h["subjectType"] == "workspace"}
                )

                # Opt-in safety: ONLY explicitly enabled policies are processed; default is zero deletion.
                policies = conn.execute(
                    """
                    SELECT id, tenant_id, data_category, retention_days, enabled, updated_by, updated_at
                    FROM agent.privacy_retention_policies
                    WHERE tenant_id = %s AND enabled = true
                    ORDER BY data_category ASC
                    """,
                    (tid,),
                ).fetchall()

                deleted_counts: dict[str, int] = {}
                unsupported_categories: list[str] = []
                remaining = batch_limit
                truncated = False

                for pol in policies:
                    category = str(pol["data_category"])
                    days = int(pol["retention_days"])
                    cutoff = effective_now - timedelta(days=days)

                    # R17-04 Items 6 & 7: Unsupported / retained-with-justification categories are NEVER
                    # counted in deletedCounts or silently marked completed!
                    if category not in SUPPORTED_RETENTION_CATEGORIES:
                        unsupported_categories.append(category)
                        self._update_retention_cursor(
                            conn,
                            tenant_id=tid,
                            data_category=category,
                            status="idle",
                            cursor_ts=None,
                            lease_owner=None,
                            lease_expires_at=None,
                            last_error="RETENTION_CATEGORY_UNSUPPORTED",
                        )
                        continue

                    if remaining <= 0:
                        truncated = True
                        break

                    cat_deleted = 0

                    if category == "messages":
                        owner_ids = self._resolve_owner_user_ids(conn, tid, "tenant", tid)
                        for oid in owner_ids:
                            if remaining <= 0:
                                truncated = True
                                break
                            if oid in held_user_ids:
                                continue
                            conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (oid,))
                            cur_m = conn.execute(
                                """
                                DELETE FROM agent.ui_messages
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.ui_messages
                                    WHERE tenant_id = %s
                                      AND owner_user_id = %s
                                      AND created_at < %s
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                RETURNING workspace_id, channel_id, thread_id
                                """,
                                (tid, oid, cutoff, held_workspace_ids, remaining),
                            )
                            del_m_rows = cur_m.fetchall()
                            n_m = len(del_m_rows)
                            if n_m > 0:
                                conn.execute(
                                    """
                                    DELETE FROM agent.ui_channel_compactions
                                    WHERE tenant_id = %s
                                      AND owner_user_id = %s
                                      AND (last_covered_created_at IS NULL OR last_covered_created_at < %s)
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    """,
                                    (tid, oid, cutoff, held_workspace_ids),
                                )
                                gc_scopes = {
                                    (
                                        str(r["workspace_id"]),
                                        str(r["channel_id"]),
                                        str(r["thread_id"]) if r.get("thread_id") is not None else None,
                                    )
                                    for r in del_m_rows
                                }
                                for aw_id, ach_id, ath_id in gc_scopes:
                                    conn.execute(
                                        """
                                        DELETE FROM agent.ui_channel_compactions
                                        WHERE tenant_id = %s
                                          AND owner_user_id = %s
                                          AND workspace_id = %s
                                          AND channel_id = %s
                                          AND thread_id IS NOT DISTINCT FROM %s
                                        """,
                                        (tid, oid, aw_id, ach_id, ath_id),
                                    )
                            cat_deleted += n_m
                            remaining -= n_m

                            if remaining > 0:
                                cur_n = conn.execute(
                                    """
                                    DELETE FROM agent.ui_notes
                                    WHERE ctid IN (
                                        SELECT ctid FROM agent.ui_notes
                                        WHERE tenant_id = %s
                                          AND owner_user_id = %s
                                          AND created_at < %s
                                          AND NOT (workspace_id = ANY(%s::uuid[]))
                                        ORDER BY created_at ASC
                                        LIMIT %s
                                    )
                                    """,
                                    (tid, oid, cutoff, held_workspace_ids, remaining),
                                )
                                n_n = max(0, cur_n.rowcount)
                                cat_deleted += n_n
                                remaining -= n_n

                    elif category == "artifacts":
                        cur_w = conn.execute(
                            """
                            DELETE FROM agent.web_extraction_artifacts
                            WHERE ctid IN (
                                SELECT ctid FROM agent.web_extraction_artifacts
                                WHERE tenant_id = %s
                                  AND created_at < %s
                                  AND NOT (owner_user_id = ANY(%s::uuid[]))
                                  AND NOT (workspace_id = ANY(%s::uuid[]))
                                ORDER BY created_at ASC
                                LIMIT %s
                            )
                            """,
                            (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                        )
                        n_w = max(0, cur_w.rowcount)
                        cat_deleted += n_w
                        remaining -= n_w

                        if remaining > 0:
                            cur_g = conn.execute(
                                """
                                UPDATE agent.generated_artifacts
                                SET status = 'revoked', revoked_at = now()
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.generated_artifacts
                                    WHERE tenant_id = %s
                                      AND revoked_at IS NULL
                                      AND created_at < %s
                                      AND NOT (owner_user_id = ANY(%s::uuid[]))
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                            )
                            n_g = max(0, cur_g.rowcount)
                            cat_deleted += n_g
                            remaining -= n_g

                        if remaining > 0:
                            cur_mmi = conn.execute(
                                """
                                UPDATE agent.mmi_artifacts
                                SET quarantine_state = 'revoked', revoked_at = now()
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.mmi_artifacts
                                    WHERE tenant_id = %s
                                      AND revoked_at IS NULL
                                      AND created_at < %s
                                      AND NOT (owner_user_id = ANY(%s::uuid[]))
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                            )
                            n_mmi = max(0, cur_mmi.rowcount)
                            cat_deleted += n_mmi
                            remaining -= n_mmi

                        if remaining > 0 and _can_query_table(conn, "agent.canonical_observations", "DELETE"):
                            # Deleting canonical_observations cascades to canonical_evidence and canonical_evidence_claim_edges
                            # via ON DELETE CASCADE FKs while strictly honoring Legal Hold exclusions.
                            cur_co = conn.execute(
                                """
                                DELETE FROM agent.canonical_observations
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.canonical_observations
                                    WHERE tenant_id = %s
                                      AND created_at < %s
                                      AND NOT (owner_id = ANY(%s::uuid[]))
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                            )
                            n_co = max(0, cur_co.rowcount)
                            cat_deleted += n_co
                            remaining -= n_co

                        if remaining > 0 and _can_query_table(conn, "agent.canonical_evidence", "DELETE"):
                            cur_ce = conn.execute(
                                """
                                DELETE FROM agent.canonical_evidence
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.canonical_evidence
                                    WHERE tenant_id = %s
                                      AND created_at < %s
                                      AND NOT (owner_id = ANY(%s::uuid[]))
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                            )
                            n_ce = max(0, cur_ce.rowcount)
                            cat_deleted += n_ce
                            remaining -= n_ce

                        if remaining > 0 and _can_query_table(conn, "agent.canonical_evidence_projections", "DELETE"):
                            cur_proj = conn.execute(
                                """
                                DELETE FROM agent.canonical_evidence_projections
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.canonical_evidence_projections
                                    WHERE tenant_id = %s
                                      AND created_at < %s
                                      AND NOT (owner_id = ANY(%s::uuid[]))
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                            )
                            n_proj = max(0, cur_proj.rowcount)
                            cat_deleted += n_proj
                            remaining -= n_proj

                        if remaining > 0 and _can_query_table(conn, "agent.mmi_job_vision_bindings", "DELETE"):
                            cur_vb = conn.execute(
                                """
                                DELETE FROM agent.mmi_job_vision_bindings
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.mmi_job_vision_bindings
                                    WHERE tenant_id = %s
                                      AND created_at < %s
                                      AND NOT (owner_user_id = ANY(%s::uuid[]))
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                            )
                            n_vb = max(0, cur_vb.rowcount)
                            cat_deleted += n_vb
                            remaining -= n_vb

                        if remaining > 0 and _can_query_table(conn, "agent.vision_consents", "DELETE"):
                            cur_vc = conn.execute(
                                """
                                DELETE FROM agent.vision_consents
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.vision_consents
                                    WHERE tenant_id = %s
                                      AND created_at < %s
                                      AND NOT (owner_user_id = ANY(%s::uuid[]))
                                      AND NOT (workspace_id = ANY(%s::uuid[]))
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, cutoff, held_user_ids, held_workspace_ids, remaining),
                            )
                            n_vc = max(0, cur_vc.rowcount)
                            cat_deleted += n_vc
                            remaining -= n_vc

                    elif category == "memories":
                        task_rows = self._list_subject_tasks(conn, tid, "tenant", tid)
                        for trow in task_rows:
                            if remaining <= 0:
                                truncated = True
                                break
                            o_id = str(trow["owner_user_id"])
                            w_id = str(trow["workspace_id"])
                            if o_id in held_user_ids or w_id in held_workspace_ids:
                                continue
                            t_id = str(trow["id"])
                            conn.execute(
                                "SELECT set_config('aiagent.memory_tenant', %s, true), "
                                "set_config('aiagent.memory_owner', %s, true), "
                                "set_config('aiagent.memory_task', %s, true)",
                                (tid, o_id, t_id),
                            )
                            cur_mem = conn.execute(
                                """
                                UPDATE agent.memory_records
                                SET revoked_at = now(),
                                    revision = revision + 1,
                                    updated_at = now()
                                WHERE ctid IN (
                                    SELECT ctid FROM agent.memory_records
                                    WHERE tenant_id = %s
                                      AND owner_user_id = %s
                                      AND task_id = %s
                                      AND revoked_at IS NULL
                                      AND created_at < %s
                                    ORDER BY created_at ASC
                                    LIMIT %s
                                )
                                """,
                                (tid, o_id, t_id, cutoff, remaining),
                            )
                            n_mem = max(0, cur_mem.rowcount)
                            cat_deleted += n_mem
                            remaining -= n_mem

                    deleted_counts[category] = cat_deleted
                    self._update_retention_cursor(
                        conn,
                        tenant_id=tid,
                        data_category=category,
                        status="completed",
                        cursor_ts=cutoff,
                        lease_owner=lease_owner,
                        lease_expires_at=None,
                    )

                total_deleted = sum(deleted_counts.values())
                receipt: dict[str, Any] = {
                    "jobId": job_id,
                    "kind": "retention_gc",
                    "tenantId": tid,
                    "actorId": aid,
                    "deferred": False,
                    "skippedLegalHold": False,
                    "enabledPolicyCount": len(policies),
                    "heldUserIdsSkipped": held_user_ids,
                    "heldWorkspaceIdsSkipped": held_workspace_ids,
                    "batchLimit": batch_limit,
                    "truncatedByBatchLimit": truncated,
                    "deletedCounts": deleted_counts,
                    "unsupportedCategories": unsupported_categories,
                    "skippedRetainedCategories": unsupported_categories,
                    "totalDeleted": total_deleted,
                    "executedAt": effective_now.isoformat(),
                }
                row = _persist_gc_job(
                    conn,
                    status_val="completed",
                    receipt_payload=receipt,
                    error_code_val=None,
                    mark_started=True,
                    mark_completed=True,
                )
                self._record_privacy_audit(
                    conn,
                    tenant_id=tid,
                    actor_id=aid,
                    action_code="PRIVACY_RETENTION_GC_RUN",
                    target_type="privacy_job",
                    target_ref=job_id,
                    detail={
                        "enabledPolicyCount": len(policies),
                        "totalDeleted": total_deleted,
                        "unsupportedCategories": unsupported_categories,
                        "batchLimit": batch_limit,
                    },
                )
                job_dict = _serialize_job(row)

            metrics.record_privacy_job("retention_gc", "completed")
            return {
                "jobId": job_id,
                "status": "completed",
                "deferred": False,
                "skippedLegalHold": False,
                "enabledPolicyCount": len(policies),
                "heldUserIdsSkipped": held_user_ids,
                "heldWorkspaceIdsSkipped": held_workspace_ids,
                "batchLimit": batch_limit,
                "truncatedByBatchLimit": truncated,
                "deletedCounts": deleted_counts,
                "unsupportedCategories": unsupported_categories,
                "skippedRetainedCategories": unsupported_categories,
                "totalDeleted": total_deleted,
                "receipt": receipt,
                "job": job_dict,
            }
        finally:
            if resource_governor is not None and lease is not None:
                resource_governor.release(lease, run_id=job_id, lease_epoch=1)

    # ------------------------------------------------------------------
    # R16-05 & R17-04 — Worker Scheduled Maintenance Tick
    # ------------------------------------------------------------------

    def run_scheduled_maintenance(
        self,
        *,
        worker_id: str = "privacy-worker",
        blob_root: Path | None = None,
        resource_governor: ResourceGovernor | None = None,
        batch_limit: int = DEFAULT_GC_BATCH_LIMIT,
        max_items: int = 20,
        now: datetime | None = None,
        allow_missing_blob_root: bool = False,
        tombstone_log_path: str | Path | None = None,
        tombstone_hmac_key: bytes | str | Mapping[str, bytes] | None = None,
    ) -> dict[str, int]:
        """Process queued/expired DSAR exports, partial/retryable erasures, queued retention jobs, and opt-in retention GC."""
        effective_now = _ensure_utc(now)
        eff_max = max(1, min(int(max_items), 200))
        summary = {"dsarProcessed": 0, "erasureResumed": 0, "retentionGcRuns": 0, "errors": 0}
        tenant_ids: list[str] = []
        with self._db.conn() as conn:
            work_items = conn.execute(
                "SELECT work_kind, tenant_id, job_id, data_category FROM agent.privacy_list_pending_work(%s)",
                (eff_max,),
            ).fetchall()
            if _can_query_table(conn, "agent.tenants", "SELECT"):
                trows = conn.execute(
                    "SELECT id FROM agent.tenants ORDER BY created_at ASC LIMIT %s", (eff_max,)
                ).fetchall()
                tenant_ids = [str(r["id"]) for r in trows]

        # R17-04 Item 5: Reliably discover and drain any queued / lease-expired retention_gc jobs first
        seen_gc_tenants: set[str] = set()
        candidate_tenants = list(dict.fromkeys([*(str(i["tenant_id"]) for i in work_items), *tenant_ids]))
        for tid in candidate_tenants:
            try:
                queued_jobs: list[Row] = []
                with self._db.tx(tenant=tid) as conn:
                    queued_jobs = conn.execute(
                        """
                        SELECT id, created_by
                        FROM agent.privacy_jobs
                        WHERE tenant_id = %s
                          AND kind = 'retention_gc'
                          AND (
                              status = 'queued'
                              OR (status = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= %s)
                          )
                        ORDER BY created_at ASC
                        LIMIT %s
                        """,
                        (tid, effective_now, eff_max),
                    ).fetchall()
                for qj in queued_jobs:
                    res_q = self.run_retention_gc(
                        tid,
                        str(qj["created_by"]),
                        batch_limit=batch_limit,
                        resource_governor=resource_governor,
                        now=effective_now,
                        lease_owner=worker_id,
                        existing_job_id=str(qj["id"]),
                    )
                    seen_gc_tenants.add(tid)
                    if not res_q.get("deferred"):
                        summary["retentionGcRuns"] += 1
            except Exception:
                summary["errors"] += 1

        for item in work_items:
            kind = str(item["work_kind"])
            tid = str(item["tenant_id"])
            jid = str(item["job_id"]) if item.get("job_id") is not None else None
            try:
                if kind == "dsar_export" and jid is not None:
                    res = self.execute_dsar_export_job(
                        tid,
                        jid,
                        blob_root=blob_root,
                        lease_owner=worker_id,
                        resource_governor=resource_governor,
                        include_inline_bundle=False,
                        now=effective_now,
                    )
                    if not res.get("deferred"):
                        summary["dsarProcessed"] += 1
                elif kind == "erasure_resume" and jid is not None:
                    res_er = self.resume_erasure_job(
                        tid,
                        jid,
                        blob_root=blob_root,
                        lease_owner=worker_id,
                        now=effective_now,
                        system_worker=True,
                        allow_missing_blob_root=allow_missing_blob_root,
                        tombstone_log_path=tombstone_log_path,
                        tombstone_hmac_key=tombstone_hmac_key,
                    )
                    if not res_er.get("leaseContended"):
                        summary["erasureResumed"] += 1
                elif kind == "retention_gc" and tid not in seen_gc_tenants:
                    seen_gc_tenants.add(tid)
                    res_gc = self.run_retention_gc(
                        tid,
                        tid,
                        batch_limit=batch_limit,
                        resource_governor=resource_governor,
                        now=effective_now,
                        lease_owner=worker_id,
                    )
                    if not res_gc.get("deferred"):
                        summary["retentionGcRuns"] += 1
            except Exception:
                summary["errors"] += 1
        return summary


# ---------------------------------------------------------------------------
# R17-03 — Post-Restore Erasure Tombstone Reconciliation
# ---------------------------------------------------------------------------


def _normalize_blob_roots(blob_root: Path | str | Iterable[Path | str] | None) -> list[Path]:
    if blob_root is None:
        return []
    if isinstance(blob_root, Path | str):
        raw = str(blob_root).strip()
        return [Path(raw)] if raw else []
    roots: list[Path] = []
    seen: set[str] = set()
    for item in blob_root:
        raw = str(item).strip()
        if not raw:
            continue
        p = Path(raw)
        key = str(p.resolve())
        if key not in seen:
            seen.add(key)
            roots.append(p)
    return roots


def reapply_erasure_tombstones(
    db: Database | str,
    *,
    tombstone_log_path: str | Path | None = None,
    hmac_key: bytes | str | Mapping[str, bytes] | None = None,
    blob_root: Path | str | Iterable[Path | str] | None = None,
    require_log: bool | None = None,
    now: datetime | None = None,
    reconciled_by: str = "ops-restore",
) -> dict[str, Any]:
    """Verify the external HMAC-SHA256 hash-chained erasure tombstone ledger and re-apply all tombstones.

    Fail-closed on missing log/head (when `require_log=True` or in production), tampered HMAC/head,
    broken hash chain, truncation/rewind (including DB-vs-external anti-rewind cross-check), or
    incomplete reconciliation. Enforces approvedScope / cutoff_at so post-erasure data is NEVER deleted,
    and records Legal Hold conflicts in `privacy_jobs`, `audit_records`, and `privacy_restore_state`
    while keeping quarantine active.
    """
    is_prod = _is_production_profile()
    if is_prod and require_log is False:
        raise ErasureTombstoneError(
            "TOMBSTONE_LOG_REQUIRED_IN_PRODUCTION",
            "require_log=False is forbidden in production profile",
        )
    eff_require_log = True if is_prod else bool(require_log)
    effective_now = _ensure_utc(now)
    eff_log_path = _resolve_tombstone_log_path(tombstone_log_path)
    if eff_log_path is None:
        if eff_require_log:
            raise ErasureTombstoneError(
                "TOMBSTONE_LOG_NOT_CONFIGURED",
                "External erasure tombstone log path is required but not configured",
            )
        return {
            "reconciled": False,
            "status": "skipped",
            "tombstoneLogPath": None,
            "externalGeneration": 0,
            "tombstoneChainHead": ERASURE_TOMBSTONE_GENESIS,
            "externalTombstoneCount": 0,
            "tombstonesProcessed": 0,
            "reappliedDeletedRows": 0,
            "reappliedDeletedBlobs": [],
            "ensuredDbTombstones": 0,
            "skippedLegalHoldCount": 0,
            "legalHoldConflicts": [],
            "skippedMissingTenantCount": 0,
            "skippedReason": "log_not_configured",
        }

    ext_log = ErasureTombstoneLog(eff_log_path, hmac_key=hmac_key)
    snapshot = ext_log.read_verified_snapshot(require_exists=eff_require_log, require_head=eff_require_log)
    external_entries: list[dict[str, Any]] = list(snapshot["entries"])
    ext_generation = int(snapshot["generation"])
    ext_chain_head = str(snapshot["chainHead"])

    owns_db = isinstance(db, str)
    db_inst: Database = Database(db) if isinstance(db, str) else db
    blob_roots = _normalize_blob_roots(blob_root)
    svc = PrivacyService(db_inst)

    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    external_keys: set[tuple[str, str, str, str]] = set()
    for entry in external_entries:
        key = (
            str(entry["tenantId"]),
            str(entry["subjectType"]),
            str(entry["subjectId"]),
            str(entry["jobId"]),
        )
        external_keys.add(key)
        entry_scope = entry.get("approvedScope") if isinstance(entry.get("approvedScope"), Mapping) else None
        existing = merged.get(key)
        if existing is None:
            merged[key] = {
                "tombstoneId": str(entry["tombstoneId"]),
                "tenantId": key[0],
                "subjectType": key[1],
                "subjectId": key[2],
                "jobId": key[3],
                "receiptSha256": str(entry["receiptSha256"]),
                "erasedAt": str(entry["erasedAt"]),
                "stores": sorted({str(s) for s in entry["stores"] if str(s) in ERASABLE_STORE_IDS}),
                "approvedScope": dict(entry_scope) if entry_scope is not None else None,
                "source": "external_ledger",
            }
        else:
            existing["stores"] = sorted(
                set(existing["stores"]) | {str(s) for s in entry["stores"] if str(s) in ERASABLE_STORE_IDS}
            )
            if existing.get("approvedScope") is None and entry_scope is not None:
                existing["approvedScope"] = dict(entry_scope)

    try:
        db_tenants: set[str] = set()
        current_incarnation = 1
        has_restore_state_table = False
        with db_inst.conn() as conn:
            if _can_query_table(conn, "agent.schema_control", "SELECT"):
                sc_row = conn.execute("SELECT restore_incarnation FROM agent.schema_control LIMIT 1").fetchone()
                if sc_row is not None and sc_row.get("restore_incarnation") is not None:
                    current_incarnation = int(sc_row["restore_incarnation"])

            has_restore_state_table = _can_query_table(conn, "agent.privacy_restore_state", "SELECT")
            if has_restore_state_table:
                max_row = conn.execute(
                    "SELECT MAX(external_generation) AS max_gen FROM agent.privacy_restore_state"
                ).fetchone()
                if max_row is not None and max_row.get("max_gen") is not None:
                    prev_max_gen = int(max_row["max_gen"])
                    if prev_max_gen > ext_generation:
                        raise ErasureTombstoneError(
                            "TOMBSTONE_LOG_REWIND_DETECTED",
                            (
                                f"External erasure tombstone log generation ({ext_generation}) is older than "
                                f"recorded DB privacy_restore_state generation ({prev_max_gen})"
                            ),
                        )

            if _can_query_table(conn, "agent.tenants", "SELECT"):
                for tr in conn.execute("SELECT id FROM agent.tenants").fetchall():
                    db_tenants.add(str(tr["id"]))

        # Discover pre-backup tombstones already present in restored DB + DB-vs-external anti-rewind check
        for tid in sorted(db_tenants):
            with db_inst.tx(tenant=tid) as conn:
                if not _can_query_table(conn, "agent.privacy_erasure_tombstones", "SELECT"):
                    continue
                trows = conn.execute(
                    """
                    SELECT t.tenant_id, t.subject_type, t.subject_id, t.job_id, t.store_id,
                           t.erased_at, t.receipt_sha256, j.receipt_json
                    FROM agent.privacy_erasure_tombstones t
                    LEFT JOIN agent.privacy_jobs j
                        ON j.tenant_id = t.tenant_id AND j.id = t.job_id
                    WHERE t.tenant_id = %s
                    ORDER BY t.erased_at ASC
                    """,
                    (tid,),
                ).fetchall()
                for tr in trows:
                    key = (
                        str(tr["tenant_id"]),
                        str(tr["subject_type"]),
                        str(tr["subject_id"]),
                        str(tr["job_id"]),
                    )
                    rec_json_raw = tr.get("receipt_json")
                    had_external_tombstone = isinstance(rec_json_raw, Mapping) and bool(
                        rec_json_raw.get("externalTombstoneId")
                    )
                    if (
                        eff_require_log
                        and key not in external_keys
                        and (_is_production_profile() or had_external_tombstone)
                    ):
                        raise ErasureTombstoneError(
                            "TOMBSTONE_LOG_REWIND_DETECTED",
                            (
                                f"Restored DB contains erasure tombstone ({key[1]}:{key[2]}, job={key[3]}) "
                                "missing from external erasure tombstone ledger (possible ledger rewind/truncation)"
                            ),
                        )
                    store_id = str(tr["store_id"])
                    if store_id not in ERASABLE_STORE_IDS:
                        continue
                    rec_json = tr.get("receipt_json")
                    db_scope = (
                        dict(rec_json["approvedScope"])
                        if isinstance(rec_json, Mapping) and isinstance(rec_json.get("approvedScope"), Mapping)
                        else None
                    )
                    existing = merged.get(key)
                    if existing is None:
                        merged[key] = {
                            "tombstoneId": uuid7(),
                            "tenantId": key[0],
                            "subjectType": key[1],
                            "subjectId": key[2],
                            "jobId": key[3],
                            "receiptSha256": str(tr["receipt_sha256"]),
                            "erasedAt": _iso(tr["erased_at"]) or effective_now.isoformat(),
                            "stores": [store_id],
                            "approvedScope": db_scope,
                            "source": "db_pre_backup",
                        }
                    else:
                        if store_id not in existing["stores"]:
                            existing["stores"] = sorted([*existing["stores"], store_id])
                        if existing.get("approvedScope") is None and db_scope is not None:
                            existing["approvedScope"] = db_scope

        tombstones_processed = 0
        total_reapplied_rows = 0
        reapplied_blobs: list[str] = []
        ensured_db_tombstones = 0
        legal_hold_conflicts: list[dict[str, Any]] = []
        skipped_missing_tenant = 0

        for item in merged.values():
            tid = item["tenantId"]
            stype = _validate_subject_type(item["subjectType"])
            sid = item["subjectId"]
            jid = item["jobId"]
            receipt_sha = item["receiptSha256"]
            approved_scope: dict[str, Any] | None = (
                dict(item["approvedScope"]) if isinstance(item.get("approvedScope"), Mapping) else None
            )
            erased_at_raw = (
                str(approved_scope["erasedAt"])
                if approved_scope and approved_scope.get("erasedAt")
                else str(item["erasedAt"])
            )
            try:
                erased_at_dt = _ensure_utc(datetime.fromisoformat(erased_at_raw.replace("Z", "+00:00")))
            except ValueError as exc:
                raise ErasureTombstoneError(
                    "TOMBSTONE_LOG_SCHEMA_INVALID",
                    f"Invalid erasedAt timestamp {erased_at_raw!r} in erasure tombstone (job={jid})",
                ) from exc
            target_stores = item["stores"] or sorted(ERASABLE_STORE_IDS)
            storage_keys: list[str] = []

            if tid not in db_tenants:
                skipped_missing_tenant += 1
            else:
                with db_inst.tx(tenant=tid) as conn:
                    svc._acquire_tenant_hold_lock(conn, tid)
                    active_holds = svc._find_active_legal_holds(
                        conn, tid, stype, sid, now=effective_now, for_share=True
                    )
                    if active_holds:
                        if item.get("source") == "db_pre_backup":
                            pre_residual = svc._verify_db_erasure_stores(
                                conn,
                                tid,
                                stype,
                                sid,
                                cutoff_at=erased_at_dt,
                                approved_scope=approved_scope,
                            )
                            if sum(pre_residual.values()) == 0:
                                tombstones_processed += 1
                                continue
                        conflict_receipt = {
                            "jobId": jid,
                            "kind": "erasure",
                            "tenantId": tid,
                            "subjectType": stype,
                            "subjectId": sid,
                            "receiptSha256": receipt_sha,
                            "errorCode": "RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT",
                            "blockedByLegalHold": True,
                            "activeLegalHolds": active_holds,
                            "reconciledAfterRestore": False,
                            "detectedAt": effective_now.isoformat(),
                        }
                        if approved_scope is not None:
                            conflict_receipt["approvedScope"] = approved_scope
                        conn.execute(
                            """
                            INSERT INTO agent.privacy_jobs (
                                id, tenant_id, kind, subject_type, subject_id, status, error_code,
                                preview_json, receipt_json, created_by, started_at, completed_at
                            )
                            VALUES (
                                %s, %s, 'erasure', %s, %s, 'blocked_legal_hold',
                                'RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT',
                                '{}'::jsonb, %s::jsonb, %s, %s, NULL
                            )
                            ON CONFLICT (id) DO UPDATE
                            SET status = 'blocked_legal_hold',
                                error_code = 'RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT',
                                receipt_json = EXCLUDED.receipt_json,
                                completed_at = NULL
                            """,
                            (jid, tid, stype, sid, json.dumps(conflict_receipt), sid, erased_at_dt),
                        )
                        svc._record_privacy_audit(
                            conn,
                            tenant_id=tid,
                            actor_id=sid,
                            action_code="PRIVACY_RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT",
                            target_type="privacy_job",
                            target_ref=jid,
                            detail={
                                "subjectType": stype,
                                "subjectId": sid,
                                "tombstoneId": item["tombstoneId"],
                                "errorCode": "RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT",
                                "activeHoldIds": [str(h["id"]) for h in active_holds],
                            },
                        )
                        legal_hold_conflicts.append(
                            {
                                "tenantId": tid,
                                "subjectType": stype,
                                "subjectId": sid,
                                "jobId": jid,
                                "tombstoneId": item["tombstoneId"],
                                "errorCode": "RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT",
                                "activeHoldIds": [str(h["id"]) for h in active_holds],
                            }
                        )
                        continue

                    storage_keys = svc._collect_subject_storage_keys(
                        conn,
                        tid,
                        stype,
                        sid,
                        cutoff_at=erased_at_dt,
                        approved_scope=approved_scope,
                    )
                    del_by_store, _, extra_keys = svc._execute_db_erasure_stores(
                        conn,
                        tid,
                        stype,
                        sid,
                        jid,
                        record_steps=False,
                        cutoff_at=erased_at_dt,
                        approved_scope=approved_scope,
                    )
                    storage_keys = sorted(set(storage_keys) | set(extra_keys))
                    total_reapplied_rows += sum(del_by_store.values())

                    # Fail-closed verification: zero residual pre-cutoff / scoped rows across all DB target stores
                    residual = svc._verify_db_erasure_stores(
                        conn,
                        tid,
                        stype,
                        sid,
                        cutoff_at=erased_at_dt,
                        approved_scope=approved_scope,
                    )
                    nonzero = {k: v for k, v in residual.items() if v > 0}
                    if nonzero:
                        raise ErasureTombstoneError(
                            "TOMBSTONE_RECONCILE_INCOMPLETE",
                            f"Post-restore erasure tombstone reconciliation left residual rows for {stype}:{sid}: {nonzero}",
                            detail={"residual": nonzero, "jobId": jid},
                        )

                    # Ensure parent privacy_jobs row exists (and clears any prior legal-hold conflict)
                    reconciled_receipt: dict[str, Any] = {
                        "jobId": jid,
                        "kind": "erasure",
                        "tenantId": tid,
                        "subjectType": stype,
                        "subjectId": sid,
                        "receiptSha256": receipt_sha,
                        "reconciledAfterRestore": True,
                        "reconciledAt": effective_now.isoformat(),
                    }
                    if approved_scope is not None:
                        reconciled_receipt["approvedScope"] = approved_scope
                    conn.execute(
                        """
                        INSERT INTO agent.privacy_jobs (
                            id, tenant_id, kind, subject_type, subject_id, status, error_code,
                            preview_json, receipt_json, created_by, started_at, completed_at
                        )
                        VALUES (%s, %s, 'erasure', %s, %s, 'completed', NULL, '{}'::jsonb, %s::jsonb, %s, %s, %s)
                        ON CONFLICT (id) DO UPDATE
                        SET status = 'completed',
                            error_code = NULL,
                            receipt_json = EXCLUDED.receipt_json,
                            completed_at = COALESCE(agent.privacy_jobs.completed_at, EXCLUDED.completed_at)
                        WHERE agent.privacy_jobs.error_code = 'RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT'
                           OR agent.privacy_jobs.status = 'blocked_legal_hold'
                        """,
                        (jid, tid, stype, sid, json.dumps(reconciled_receipt), sid, erased_at_dt, erased_at_dt),
                    )

                    # Ensure tombstone records exist in agent.privacy_erasure_tombstones for all erased stores
                    for store_id in target_stores:
                        cur_ts = conn.execute(
                            """
                            INSERT INTO agent.privacy_erasure_tombstones (
                                id, tenant_id, subject_type, subject_id, store_id, erased_at, job_id, receipt_sha256
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (tenant_id, subject_type, subject_id, store_id, job_id) DO NOTHING
                            """,
                            (uuid7(), tid, stype, sid, store_id, erased_at_dt, jid, receipt_sha),
                        )
                        ensured_db_tombstones += max(0, cur_ts.rowcount)

                    # Preserve audit_records and append reconciliation audit entry
                    svc._record_privacy_audit(
                        conn,
                        tenant_id=tid,
                        actor_id=sid,
                        action_code="PRIVACY_ERASURE_TOMBSTONE_REAPPLIED",
                        target_type="privacy_job",
                        target_ref=jid,
                        detail={
                            "subjectType": stype,
                            "subjectId": sid,
                            "reappliedDeletedRows": sum(del_by_store.values()),
                            "tombstoneId": item["tombstoneId"],
                        },
                    )

            # Re-apply deletion ONLY on scoped/pre-cutoff blobs (never sweep-deleting post-erasure blobs!)
            for root in blob_roots:
                resolved_root = root.resolve()
                for bp in _discover_scoped_tombstone_blobs(
                    root,
                    tid,
                    stype,
                    sid,
                    storage_keys,
                    cutoff_at=erased_at_dt,
                    approved_scope=approved_scope,
                ):
                    try:
                        bp.unlink(missing_ok=True)
                        if bp.exists():
                            raise ErasureTombstoneError(
                                "TOMBSTONE_BLOB_RECONCILE_FAILED",
                                f"Failed to unlink restored blob during tombstone reconciliation: {bp}",
                            )
                        reapplied_blobs.append(bp.relative_to(resolved_root).as_posix())
                    except OSError as exc:
                        raise ErasureTombstoneError(
                            "TOMBSTONE_BLOB_RECONCILE_FAILED",
                            f"OS error unlinking restored blob during tombstone reconciliation: {exc}",
                        ) from exc

            tombstones_processed += 1

        has_conflicts = len(legal_hold_conflicts) > 0
        final_status = "conflict_legal_hold" if has_conflicts else "reconciled"
        reconciled = not has_conflicts

        if has_restore_state_table:
            with db_inst.conn() as conn, conn.transaction():
                if _can_query_table(conn, "agent.privacy_restore_state", "INSERT"):
                    conn.execute(
                        """
                        INSERT INTO agent.privacy_restore_state (
                            restore_incarnation, status, external_generation, tombstone_chain_head,
                            tombstones_processed, conflict_count, conflicts_json,
                            reconciled_at, reconciled_by, updated_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, now())
                        ON CONFLICT (restore_incarnation) DO UPDATE
                        SET status = EXCLUDED.status,
                            external_generation = EXCLUDED.external_generation,
                            tombstone_chain_head = EXCLUDED.tombstone_chain_head,
                            tombstones_processed = EXCLUDED.tombstones_processed,
                            conflict_count = EXCLUDED.conflict_count,
                            conflicts_json = EXCLUDED.conflicts_json,
                            reconciled_at = EXCLUDED.reconciled_at,
                            reconciled_by = EXCLUDED.reconciled_by,
                            updated_at = now()
                        """,
                        (
                            current_incarnation,
                            final_status,
                            ext_generation,
                            ext_chain_head,
                            tombstones_processed,
                            len(legal_hold_conflicts),
                            json.dumps(legal_hold_conflicts),
                            effective_now if reconciled else None,
                            reconciled_by,
                        ),
                    )

        return {
            "reconciled": reconciled,
            "status": final_status,
            "restoreIncarnation": current_incarnation,
            "externalGeneration": ext_generation,
            "tombstoneChainHead": ext_chain_head,
            "tombstoneLogPath": str(eff_log_path),
            "externalTombstoneCount": len(external_entries),
            "tombstonesProcessed": tombstones_processed,
            "reappliedDeletedRows": total_reapplied_rows,
            "reappliedDeletedBlobs": sorted(set(reapplied_blobs)),
            "ensuredDbTombstones": ensured_db_tombstones,
            "skippedLegalHoldCount": len(legal_hold_conflicts),
            "legalHoldConflicts": legal_hold_conflicts,
            "skippedMissingTenantCount": skipped_missing_tenant,
        }
    finally:
        if owns_db:
            db_inst.close()


def erase_external_channel_and_ordering_data(
    conn: Any,
    *,
    tenant_id: str,
    owner_user_id: str,
) -> dict[str, int]:
    """Erase Telegram channel & durable ordering records for a user when no legal hold is active (R6/R7)."""
    counts: dict[str, int] = {}
    if _can_query_table(conn, "agent.telegram_approval_callbacks", "DELETE"):
        r = conn.execute(
            "DELETE FROM agent.telegram_approval_callbacks WHERE tenant_id=%s::uuid AND owner_user_id=%s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["telegram_approval_callbacks"] = int(r.rowcount or 0)
    if _can_query_table(conn, "agent.telegram_seen_updates", "DELETE") and _can_query_table(
        conn, "agent.telegram_pairings", "SELECT"
    ):
        r = conn.execute(
            "DELETE FROM agent.telegram_seen_updates s USING agent.telegram_pairings p"
            " WHERE s.tenant_id = p.tenant_id AND s.chat_id = p.chat_id"
            " AND p.tenant_id = %s::uuid AND p.owner_user_id = %s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["telegram_seen_updates"] = int(r.rowcount or 0)
    if _can_query_table(conn, "agent.telegram_pairings", "DELETE"):
        r = conn.execute(
            "DELETE FROM agent.telegram_pairings WHERE tenant_id=%s::uuid AND owner_user_id=%s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["telegram_pairings"] = int(r.rowcount or 0)
    if _can_query_table(conn, "agent.telegram_pairing_challenges", "DELETE"):
        r = conn.execute(
            "DELETE FROM agent.telegram_pairing_challenges WHERE tenant_id=%s::uuid AND owner_user_id=%s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["telegram_pairing_challenges"] = int(r.rowcount or 0)
    if _can_query_table(conn, "agent.telegram_reply_outbox", "DELETE"):
        r = conn.execute(
            "DELETE FROM agent.telegram_reply_outbox WHERE tenant_id=%s::uuid AND owner_user_id=%s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["telegram_reply_outbox"] = int(r.rowcount or 0)
    if _can_query_table(conn, "agent.telegram_bot_configs", "DELETE"):
        r = conn.execute(
            "DELETE FROM agent.telegram_bot_configs WHERE tenant_id=%s::uuid AND owner_user_id=%s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["telegram_bot_configs"] = int(r.rowcount or 0)
    if _can_query_table(conn, "agent.event_ordering_seen_keys", "DELETE"):
        r = conn.execute(
            "DELETE FROM agent.event_ordering_seen_keys WHERE tenant_id=%s::uuid AND owner_user_id=%s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["event_ordering_seen_keys"] = int(r.rowcount or 0)
    if _can_query_table(conn, "agent.event_ordering_watermarks", "DELETE"):
        r = conn.execute(
            "DELETE FROM agent.event_ordering_watermarks WHERE tenant_id=%s::uuid AND owner_user_id=%s::uuid",
            (tenant_id, owner_user_id),
        )
        counts["event_ordering_watermarks"] = int(r.rowcount or 0)
    return counts
