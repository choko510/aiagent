"""PostgreSQL + KeyRing + ModelGateway runner for the bounded Mem0 semantic index worker."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import json
import logging
import os
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Any, Literal

from aiagent_context.models import SafeStop, forbid_secrets
from aiagent_core import config
from aiagent_core.db import Database
from aiagent_core.resources import ResourceExhaustedError, ResourceGovernor
from aiagent_memory.mem0_adapter import Mem0SemanticAdapter, VectorHit
from aiagent_memory.memory_indexer import (
    BoundedMemoryIndexer,
    MemoryIndexBatchReport,
    MemoryIndexJob,
    MemoryIndexMaterial,
)
from aiagent_memory.retrieval import MemoryRecord
from psycopg.types.json import Jsonb

from .context_artifacts import artifact_aad
from .context_keys import KeyRing
from .providers import FakeEmbeddingProvider, LocalOnnxEmbeddingProvider, ProviderError

_LOG = logging.getLogger("aiagent.memory_indexer")
_MAX_INDEX_TEXT_BYTES = 32_768


class _BufferedVectorStore:
    """Buffers vector output from Mem0SemanticAdapter so Postgres commit_vector is one atomic TX."""

    def __init__(self) -> None:
        self.pending: dict[tuple[str, str], tuple[float, ...]] = {}

    def upsert_vector(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        task_id: str,
        memory_id: str,
        revision: int,
        source_epoch: int,
        restore_incarnation: int,
        embedding_model_version: str,
        content_digest: str,
        vector: tuple[float, ...],
    ) -> None:
        del owner_id, task_id, revision, source_epoch, restore_incarnation, embedding_model_version, content_digest
        self.pending[(tenant_id, memory_id)] = tuple(float(x) for x in vector)

    def search_vectors(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        task_id: str,
        restore_incarnation: int,
        embedding_model_version: str,
        query_vector: tuple[float, ...],
        top_k: int,
    ) -> tuple[VectorHit, ...]:
        del tenant_id, owner_id, task_id, restore_incarnation, embedding_model_version, query_vector, top_k
        return ()

    def delete_vector(
        self,
        *,
        tenant_id: str,
        memory_id: str,
        embedding_model_version: str | None = None,
    ) -> None:
        del embedding_model_version
        self.pending.pop((tenant_id, memory_id), None)


class PostgresModelGatewayIndexQueue:
    """Claims and processes jobs purely through SECURITY DEFINER routines (zero direct table SELECT)."""

    def __init__(
        self,
        db: Database,
        key_ring: KeyRing,
        buffered_store: _BufferedVectorStore,
        *,
        lease_seconds: int = 60,
    ) -> None:
        self.db = db
        self.key_ring = key_ring
        self.buffered_store = buffered_store
        self.lease_seconds = max(5, min(lease_seconds, 600))
        self._worker_id = "mem0-indexer"

    def claim_jobs(self, worker_id: str, *, limit: int) -> tuple[MemoryIndexJob, ...]:
        self._worker_id = worker_id
        with self.db.tx() as c:
            rows = c.execute(
                "SELECT * FROM agent.memory_index_claim_jobs(%s,%s,%s)",
                (worker_id, limit, self.lease_seconds),
            ).fetchall()
        return tuple(
            MemoryIndexJob(
                tenant_id=str(r["tenant_id"]),
                job_id=str(r["job_id"]),
                owner_user_id=str(r["owner_user_id"]),
                task_id=str(r["task_id"]),
                memory_id=str(r["memory_id"]),
                job_kind=r["job_kind"],
                target_revision=int(r["target_revision"]),
                target_source_epoch=int(r["target_source_epoch"]),
                restore_incarnation=int(r["restore_incarnation"]),
                embedding_model_version=str(r["embedding_model_version"]),
                attempts=int(r["attempts"]),
                max_attempts=int(r["max_attempts"]),
            )
            for r in rows
        )

    def load_active_material(self, job: MemoryIndexJob, *, now: datetime) -> MemoryIndexMaterial | None:
        with self.db.tx() as c:
            row = c.execute(
                "SELECT * FROM agent.memory_index_fetch_ciphertext(%s,%s,%s,%s,%s,%s)",
                (
                    job.tenant_id,
                    job.owner_user_id,
                    job.task_id,
                    job.memory_id,
                    job.job_id,
                    self._worker_id,
                ),
            ).fetchone()
        if row is None:
            return None
        if not bool(row["consent_ok"]):
            raise SafeStop("RECIPIENT_CONSENT")
        key_id = str(row["key_id"])
        try:
            cipher = self.key_ring.cipher(key_id)
        except KeyError as exc:
            raise SafeStop("KEY_UNAVAILABLE") from exc
        proj_id = str(row["projection_artifact_id"])
        aad = artifact_aad(job.tenant_id, job.owner_user_id, job.task_id, str(row["run_id"]), proj_id, key_id)
        decoded = json.loads(cipher.decrypt(bytes(row["nonce"]), bytes(row["ciphertext"]), aad))
        body = base64.b64decode(decoded["body"], validate=True)
        if sha256(body).hexdigest() != str(row["content_sha256"]).strip() or len(body) != int(row["byte_length"]):
            raise SafeStop("SOURCE_MISMATCH")
        text = body.decode("utf-8", "strict")
        rec = MemoryRecord(
            ref=job.memory_id,
            tenant_id=job.tenant_id,
            owner_id=job.owner_user_id,
            scope_task_id=job.task_id,
            text=text,
            source_refs=(str(row["source_artifact_id"]),),
            observed_at=row["observed_at"].isoformat(),
            expires_at=(row["expires_at"] or (now + timedelta(days=1))).isoformat(),
            status="active",
            consent_basis=str(row["consent_basis"]),
            revision=int(row["current_revision"]),
        )
        return MemoryIndexMaterial(
            record=rec,
            current_source_epoch=int(row["current_source_epoch"]),
            current_restore_incarnation=int(row["current_restore_incarnation"]),
        )

    def complete_delete(self, job: MemoryIndexJob, *, reason: str | None = None) -> None:
        with self.db.tx() as c:
            c.execute(
                "SELECT agent.memory_index_complete_delete(%s,%s,%s,%s)",
                (job.tenant_id, job.job_id, self._worker_id, reason),
            )

    def reject_stale(self, job: MemoryIndexJob, *, reason: str) -> None:
        with self.db.tx() as c:
            c.execute(
                "SELECT agent.memory_index_fail_job(%s,%s,%s,%s,true)",
                (job.tenant_id, job.job_id, self._worker_id, reason),
            )

    def fail_job(self, job: MemoryIndexJob, *, error_code: str) -> None:
        with self.db.tx() as c:
            c.execute(
                "SELECT agent.memory_index_fail_job(%s,%s,%s,%s,false)",
                (job.tenant_id, job.job_id, self._worker_id, error_code),
            )

    def commit_indexed(
        self,
        job: MemoryIndexJob,
        *,
        content_digest: str,
        vector_dims: int,
        vector: tuple[float, ...] | None = None,
    ) -> Literal["indexed", "rejected_stale"]:
        vec = vector if vector is not None else self.buffered_store.pending.pop((job.tenant_id, job.memory_id), None)
        if vec is None:
            self.fail_job(job, error_code="VECTOR_MISSING")
            return "rejected_stale"
        with self.db.tx() as c:
            row = c.execute(
                "SELECT agent.memory_index_commit_vector(%s,%s,%s,%s,%s,%s) AS outcome",
                (
                    job.tenant_id,
                    job.job_id,
                    self._worker_id,
                    content_digest,
                    vector_dims,
                    Jsonb([float(x) for x in vec]),
                ),
            ).fetchone()
        outcome = str(row["outcome"]) if row else "rejected_stale"
        return "indexed" if outcome == "indexed" else "rejected_stale"


def _is_local_only_embedding_provider(provider_name: str, provider: Any) -> bool:
    cap_fn = getattr(provider, "capability", None)
    if callable(cap_fn):
        try:
            cap = cap_fn("default")
            if getattr(cap, "external_recipient", None) is True:
                return False
            if getattr(cap, "external_recipient", None) is False:
                return True
        except Exception:
            return False
    explicit_ext = getattr(provider, "external_recipient", None)
    if explicit_ext is True:
        return False
    if explicit_ext is False:
        return True
    return provider_name in ("fake", "local") or isinstance(
        provider, (FakeEmbeddingProvider, LocalOnnxEmbeddingProvider)
    )


def _run_embed_provider(
    provider: Any,
    model_name: str,
    text: str,
    purpose: str,
    *,
    deadline_ms: int = 1500,
) -> tuple[float, ...]:
    timeout_s = max(0.05, float(deadline_ms) / 1000.0)

    # Avoid double thread-pool / asyncio.run overhead for synchronous local ONNX providers.
    if isinstance(provider, LocalOnnxEmbeddingProvider):
        fut: concurrent.futures.Future[tuple[list[float], dict[str, int]]] | None = None
        try:
            executor = provider._get_executor()
            fut = executor.submit(provider.embed_sync, model_name, text, purpose=purpose)
            vec, _ = fut.result(timeout=timeout_s)
            return tuple(float(x) for x in vec)
        except (TimeoutError, concurrent.futures.TimeoutError) as exc:
            if fut is not None:
                fut.cancel()
            raise SafeStop("EMBED_TIMEOUT") from exc
        except ProviderError as exc:
            raise SafeStop(f"PROVIDER_{exc.code}") from exc

    async def _call() -> tuple[float, ...]:
        vec, _ = await asyncio.wait_for(provider.embed(model_name, text, purpose=purpose), timeout=timeout_s)
        return tuple(float(x) for x in vec)

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        try:
            return asyncio.run(_call())
        except TimeoutError as exc:
            raise SafeStop("EMBED_TIMEOUT") from exc
        except ProviderError as exc:
            raise SafeStop(f"PROVIDER_{exc.code}") from exc
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    timed_out = False
    try:
        return pool.submit(asyncio.run, _call()).result(timeout=timeout_s + 0.25)
    except (TimeoutError, concurrent.futures.TimeoutError) as exc:
        timed_out = True
        raise SafeStop("EMBED_TIMEOUT") from exc
    except ProviderError as exc:
        raise SafeStop(f"PROVIDER_{exc.code}") from exc
    finally:
        pool.shutdown(wait=not timed_out, cancel_futures=timed_out)


_UNTRUSTED_ORIGIN_TOKENS = frozenset(
    {"web", "email", "mail", "external_mcp", "mcp", "scrape", "browser", "fetch", "http", "watch", "x_v2", "untrusted"}
)


def _trace_contains_untrusted_origin(trace_items: Sequence[Any], conversation_text: str = "") -> bool:
    """Detect untrusted external content in both explicit provenance fields and real checkpoint_json tool calls."""
    for item in trace_items:
        if not isinstance(item, dict):
            continue
        for key in ("source_trust", "trust", "origin", "source_type", "kind"):
            val = str(item.get(key) or "").strip().lower()
            if val and any(tok in val for tok in _UNTRUSTED_ORIGIN_TOKENS):
                return True
        tool_calls = item.get("tool_calls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("tool_name") or tc.get("name") or tc.get("tool") or "").strip().lower()
                if tname and any(tok in tname for tok in _UNTRUSTED_ORIGIN_TOKENS):
                    return True
    lower_conv = (conversation_text or "").lower()
    return any(marker in lower_conv for marker in ("[untrusted", "web_extract", "browser.open", "mcp.", "email_body"))


def run_postgres_index_batch(
    db: Database,
    key_ring: KeyRing,
    *,
    embedding_providers: dict[str, Any] | None = None,
    worker_id: str = "mem0-indexer",
    max_jobs_per_batch: int = 20,
    now: datetime | None = None,
    external_background_authorizer: Callable[..., None] | None = None,
    governor: ResourceGovernor | None = None,
) -> MemoryIndexBatchReport:
    """Run one bounded indexing batch against PostgreSQL using gateway-held KeyRing + EmbeddingProvider.

    MEM-02: Background indexing defaults to local/fake providers ONLY and explicitly refuses
    external remote embedding calls (`EXTERNAL_BACKGROUND_EMBEDDING_DISABLED`) unless an explicit
    authorized ModelGateway background policy authorizer approves the request. Delete jobs still
    run unconditionally so revoked/deleted vectors never linger. Callers running repeated
    batches with `provider="local"` should pass a shared `embedding_providers` mapping to
    avoid reloading the ONNX session on each batch.
    """
    eff_profile = config.profile()
    allowed, reason = config.semantic_memory_availability_decision(profile=eff_profile)
    if not allowed:
        return MemoryIndexBatchReport(disabled_reason=reason)

    provider_name, cfg_version, cfg_dims = config.configured_embedding_provider_and_model()
    model_name = cfg_version.split(":")[1]
    owned_local_provider: LocalOnnxEmbeddingProvider | None = None
    if embedding_providers is not None:
        providers = embedding_providers
    elif provider_name == "local":
        from .local_embedding_manager import EmbeddingModelManagerError, resolve_local_embedding_model_dir

        try:
            resolved_dir, _ = resolve_local_embedding_model_dir()
        except EmbeddingModelManagerError as exc:
            _LOG.warning("local embedding provider not wired in indexer batch: %s", exc.code)
            resolved_dir = ""
        if resolved_dir:
            try:
                owned_local_provider = LocalOnnxEmbeddingProvider.from_env(dimensions=cfg_dims)
                providers = {"local": owned_local_provider}
            except (config.ConfigError, ProviderError) as exc:
                _LOG.warning("local embedding provider not wired in indexer batch: %s", exc)
                providers = {}
        else:
            providers = {}
    elif eff_profile != "production":
        providers = {"fake": FakeEmbeddingProvider(dimensions=cfg_dims)}
    else:
        providers = {}
    provider = providers.get(provider_name)

    class _ProviderEmbeddingPort:
        @property
        def model_version(self) -> str:
            return cfg_version

        @property
        def dimensions(self) -> int:
            return cfg_dims

        def embed(
            self,
            text: str,
            *,
            purpose: Literal["memory_index", "memory_search"],
            tenant_id: str,
            owner_id: str,
            task_id: str,
            deadline_ms: int = 1500,
        ) -> tuple[float, ...]:
            if provider is None:
                raise SafeStop("EMBEDDING_PROVIDER_UNAVAILABLE")
            if (
                config.profile() == "production"
                and not config.unlock_all_enabled()
                and (provider_name == "fake" or isinstance(provider, FakeEmbeddingProvider))
            ):
                raise SafeStop("FAKE_EMBEDDING_PRODUCTION_DISABLED")
            cap_fn = getattr(provider, "capability", None)
            if callable(cap_fn):
                cap = cap_fn(model_name)
                if int(getattr(cap, "dimensions", cfg_dims)) != cfg_dims:
                    raise SafeStop("EMBEDDING_DIMENSION_MISMATCH")
            if not isinstance(text, str) or not text.strip():
                raise SafeStop("EMPTY_MEMORY_TEXT")
            if len(text.encode("utf-8")) > _MAX_INDEX_TEXT_BYTES:
                raise SafeStop("INDEX_TEXT_TOO_LARGE")
            forbid_secrets(text)
            if not _is_local_only_embedding_provider(provider_name, provider):
                if external_background_authorizer is None:
                    raise SafeStop("EXTERNAL_BACKGROUND_EMBEDDING_DISABLED")
                external_background_authorizer(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    task_id=task_id,
                    provider_name=provider_name,
                    model_version=cfg_version,
                    text=text,
                    purpose=purpose,
                    deadline_ms=deadline_ms,
                )
            eff_deadline_ms = deadline_ms
            if provider_name == "local":
                raw_local_dl = os.environ.get("AIAGENT_MEMORY_EMBEDDING_LOCAL_DEADLINE_MS", "").strip()
                if raw_local_dl.isascii() and raw_local_dl.isdigit():
                    eff_deadline_ms = max(100, min(int(raw_local_dl), 60_000))
                elif not getattr(provider, "is_loaded", True):
                    # Allow extra headroom on cold-start (SHA-256 + ONNX session creation + ORT optimization).
                    eff_deadline_ms = max(deadline_ms, 15_000)
            return _run_embed_provider(provider, model_name, text, purpose, deadline_ms=eff_deadline_ms)

    lease = None
    if governor is not None:
        try:
            lease = governor.admit(
                "embedding",
                owner_key="system:memory_indexer",
                task_id="memory-indexer",
                run_id=worker_id,
                lease_epoch=1,
            )
        except ResourceExhaustedError as exc:
            return MemoryIndexBatchReport(disabled_reason=exc.reason)

    try:
        buffered = _BufferedVectorStore()
        queue = PostgresModelGatewayIndexQueue(db, key_ring, buffered)
        adapter = Mem0SemanticAdapter(_ProviderEmbeddingPort(), buffered)
        worker = BoundedMemoryIndexer(queue, adapter, worker_id=worker_id, max_jobs_per_batch=max_jobs_per_batch)
        return worker.process_batch(now=now or datetime.now(UTC))
    finally:
        if owned_local_provider is not None:
            owned_local_provider.close()
        if governor is not None and lease is not None:
            governor.release(lease, run_id=worker_id, lease_epoch=1)
            governor.record_job_completed(inflight_jobs=0)


class MemoryIndexWorker:
    """Bounded ModelGateway-owned background loop for Mem0 durable index & delete jobs."""

    def __init__(
        self,
        db: Database,
        key_ring: KeyRing,
        *,
        embedding_providers: dict[str, Any] | None = None,
        worker_id: str | None = None,
        batch_size: int = 16,
        poll_interval_s: float | None = None,
        max_backoff_s: float = 30.0,
        external_background_authorizer: Callable[..., None] | None = None,
        governor: ResourceGovernor | None = None,
    ) -> None:
        self.db = db
        self.key_ring = key_ring
        self.embedding_providers = embedding_providers
        self.worker_id = worker_id or f"model-gateway-mem0-indexer:{os.getpid()}"
        self.governor = governor
        bounded_batch = max(1, min(int(batch_size), 64))
        if governor is not None and not governor.profile.optional_workers_default:
            bounded_batch = min(bounded_batch, 4)
        self.batch_size = bounded_batch
        env_poll = os.environ.get("AIAGENT_MEMORY_INDEX_POLL_S", "").strip()
        raw_poll = float(env_poll) if env_poll else 2.0
        eff_poll = max(0.05, poll_interval_s if poll_interval_s is not None else raw_poll)
        if poll_interval_s is None and governor is not None and not governor.profile.optional_workers_default:
            eff_poll = max(eff_poll, 10.0)
        self.poll_interval_s = eff_poll
        self.max_backoff_s = max(self.poll_interval_s, float(max_backoff_s))
        self._external_authorizer = external_background_authorizer
        self.running = False
        self.pgvector_available: bool | None = None
        self.last_run_at: datetime | None = None
        self.last_success_at: datetime | None = None
        self.last_report: MemoryIndexBatchReport | None = None
        self.last_error: str | None = None
        self.consecutive_errors = 0

    def _check_pgvector(self) -> bool:
        try:
            with self.db.conn() as c:
                row = c.execute("SELECT agent.pgvector_available() AS ok").fetchone()
                avail = bool(row and row["ok"])
                self.pgvector_available = avail
                return avail
        except Exception:
            self.pgvector_available = False
            return False

    def run_once(self, *, now: datetime | None = None) -> MemoryIndexBatchReport:
        allowed, reason = config.semantic_memory_availability_decision(profile=config.profile())
        if not allowed:
            rep = MemoryIndexBatchReport(disabled_reason=reason)
            self.last_report = rep
            return rep
        self._check_pgvector()
        self.last_run_at = now or datetime.now(UTC)
        rep = run_postgres_index_batch(
            self.db,
            self.key_ring,
            embedding_providers=self.embedding_providers,
            worker_id=self.worker_id,
            max_jobs_per_batch=self.batch_size,
            now=now,
            external_background_authorizer=self._external_authorizer,
            governor=self.governor,
        )
        self.last_report = rep
        if rep.failed == 0 and rep.disabled_reason is None:
            self.last_success_at = self.last_run_at
            self.last_error = None
            self.consecutive_errors = 0
        elif rep.disabled_reason is not None:
            self.last_error = rep.disabled_reason
        elif rep.failed > 0:
            self.consecutive_errors += 1
            self.last_error = "INDEX_BATCH_PARTIAL_FAILURE"
        return rep

    async def run_loop(self, stop_event: asyncio.Event) -> None:
        self.running = True
        try:
            while not stop_event.is_set():
                delay = self.poll_interval_s
                try:
                    rep = await asyncio.to_thread(self.run_once)
                    if rep.disabled_reason is not None:
                        delay = self.max_backoff_s
                    elif rep.claimed >= self.batch_size:
                        delay = 0.05
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self.consecutive_errors += 1
                    self.last_error = f"{type(exc).__name__}"
                    _LOG.warning("mem0 index worker iteration failed: %s", type(exc).__name__)
                    delay = min(self.max_backoff_s, self.poll_interval_s * (2 ** min(self.consecutive_errors, 5)))
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
                except TimeoutError:
                    continue
        finally:
            self.running = False

    def status_snapshot(self) -> dict[str, Any]:
        gov_pressure = self.governor.current_decision().pressure_level if self.governor is not None else None
        gov_profile = self.governor.profile.name if self.governor is not None else None
        return {
            "workerId": self.worker_id,
            "running": self.running,
            "externalBackgroundEmbeddingEnabled": self._external_authorizer is not None,
            "pgvectorAvailable": self.pgvector_available,
            "retrievalMode": "pgvector_semantic" if self.pgvector_available else "keyword_fallback",
            "resourceProfile": gov_profile,
            "governorPressure": gov_pressure,
            "lastRunAt": self.last_run_at.isoformat() if self.last_run_at else None,
            "lastSuccessAt": self.last_success_at.isoformat() if self.last_success_at else None,
            "lastError": self.last_error,
            "consecutiveErrors": self.consecutive_errors,
            "lastReport": (
                {
                    "claimed": self.last_report.claimed,
                    "indexed": self.last_report.indexed,
                    "deleted": self.last_report.deleted,
                    "rejectedStale": self.last_report.rejected_stale,
                    "failed": self.last_report.failed,
                    "disabledReason": self.last_report.disabled_reason,
                }
                if self.last_report is not None
                else None
            ),
        }


class MemoryExtractionWorker:
    """Consumes durable 'memory_extract' queue jobs under least-privilege aiagent_model_gateway role (R7-01/R9-04/Hotfix)."""

    def __init__(
        self,
        db: Database,
        *,
        worker_id: str = "mem0-extractor",
        complete_fn: Callable[..., str] | None = None,
        ingest_put_fn: Callable[[str, str, str, str, str, str], str] | None = None,
        key_ring: KeyRing | None = None,
        poll_interval_s: float = 1.0,
        retention_hours: int = 24,
        feedback_db: Database | None = None,
    ) -> None:
        self.db = db
        self.feedback_db = feedback_db
        self.worker_id = worker_id
        self.complete_fn = complete_fn
        self.ingest_put_fn = ingest_put_fn
        self.key_ring = key_ring
        self.poll_interval_s = max(0.1, float(poll_interval_s))
        self.retention_hours = max(1, int(retention_hours))

    def _resolve_key_ring(self) -> KeyRing | None:
        if self.key_ring is not None:
            return self.key_ring
        gw = getattr(self.complete_fn, "__self__", None)
        raw = getattr(gw, "context_key", None) or getattr(gw, "context_keys", None) or getattr(gw, "ring", None)
        if isinstance(raw, bytes):
            return KeyRing.single(raw)
        if isinstance(raw, KeyRing):
            return raw
        return None

    @staticmethod
    def _facts_aad(tenant_id: str, task_id: str, run_id: str, source_revision: int, key_id: str) -> bytes:
        return f"mem_extract_exec:{tenant_id}:{task_id}:{run_id}:{source_revision}:{key_id}".encode()

    def _encrypt_facts(
        self,
        *,
        tenant_id: str,
        task_id: str,
        run_id: str,
        source_revision: int,
        facts: list[dict[str, Any]],
    ) -> tuple[str, bytes, bytes]:
        ring = self._resolve_key_ring()
        if ring is None:
            raise RuntimeError("EXTRACTION_KEY_RING_UNCONFIGURED")
        key_id = ring.active
        cipher = ring.cipher(key_id)
        nonce = os.urandom(12)
        aad = self._facts_aad(tenant_id, task_id, run_id, source_revision, key_id)
        pt = json.dumps(facts, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ct = cipher.encrypt(nonce, pt, aad)
        return key_id, nonce, ct

    def _decrypt_facts(
        self,
        *,
        tenant_id: str,
        task_id: str,
        run_id: str,
        source_revision: int,
        key_id: str | None,
        nonce: bytes | None,
        ciphertext: bytes | None,
    ) -> list[dict[str, Any]]:
        if not key_id or not nonce or not ciphertext:
            return []
        ring = self._resolve_key_ring()
        if ring is None:
            raise RuntimeError("EXTRACTION_KEY_RING_UNCONFIGURED")
        cipher = ring.cipher(str(key_id))
        aad = self._facts_aad(tenant_id, task_id, run_id, source_revision, str(key_id))
        pt = cipher.decrypt(bytes(nonce), bytes(ciphertext), aad)
        parsed = json.loads(pt.decode("utf-8"))
        return list(parsed) if isinstance(parsed, list) else []

    def _invoke_complete(
        self,
        system_prompt: str,
        conversation_text: str,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        task_id: str,
        run_id: str,
        source_revision: int,
        on_dispatch: Callable[[str | None], None],
    ) -> str:
        import inspect

        assert self.complete_fn is not None
        try:
            sig = inspect.signature(self.complete_fn)
            params = sig.parameters
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            accepts_kw = has_var_kw or "tenant_id" in params
            accepts_dispatch = has_var_kw or "on_dispatch" in params
        except (TypeError, ValueError):
            accepts_kw = False
            accepts_dispatch = False
        if accepts_kw:
            kw: dict[str, Any] = {
                "tenant_id": tenant_id,
                "owner_user_id": owner_id,
                "workspace_id": workspace_id,
                "task_id": task_id,
                "run_id": run_id,
                "source_revision": source_revision,
            }
            if accepts_dispatch:
                kw["on_dispatch"] = on_dispatch
            else:
                on_dispatch(None)
            return self.complete_fn(system_prompt, conversation_text, **kw)
        on_dispatch(None)
        return self.complete_fn(system_prompt, conversation_text)

    def _record_proc_exec_state(
        self,
        *,
        tenant_id: str,
        task_id: str,
        run_id: str,
        source_revision: int,
        action: str,
        attempt_id: str | None = None,
    ) -> None:
        with self.db.tx() as c:
            c.execute(
                "SELECT agent.procedural_memory_extract_record_state(%s::uuid, %s::uuid, %s::uuid, %s, %s, %s::uuid)",
                (tenant_id, task_id, run_id, source_revision, action, attempt_id),
            )

    def _record_exec_state(
        self,
        *,
        tenant_id: str,
        task_id: str,
        run_id: str,
        source_revision: int,
        action: str,
        facts_key_id: str | None = None,
        facts_nonce: bytes | None = None,
        facts_ciphertext: bytes | None = None,
        facts_expires_at: datetime | None = None,
        attempt_id: str | None = None,
        cost_micro_usd: int | None = None,
    ) -> bool:
        with self.db.tx() as c:
            row = c.execute(
                "SELECT agent.memory_extract_record_execution_state("
                "%s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s, %s, %s::uuid, %s) AS ok",
                (
                    tenant_id,
                    task_id,
                    run_id,
                    source_revision,
                    self.worker_id,
                    action,
                    facts_key_id,
                    facts_nonce,
                    facts_ciphertext,
                    facts_expires_at,
                    attempt_id,
                    cost_micro_usd,
                ),
            ).fetchone()
            return bool(row and row["ok"])

    def purge_expired_facts(self, *, limit: int = 200) -> int:
        with self.db.tx() as c:
            row = c.execute("SELECT agent.memory_extract_purge_expired_facts(%s) AS n", (limit,)).fetchone()
            return int(row["n"]) if row is not None else 0

    def _load_active_feedback_entries(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
    ) -> dict[str, Any]:
        """Load active, non-expired, non-revoked, non-tombstoned FeedbackEntry rows from PG for conflict detection (CAMP-B R6)."""
        from aiagent_memory.feedback_learning import FeedbackScope, PostgresFeedbackLearningStore

        target_db = self.feedback_db if self.feedback_db is not None else self.db
        try:
            with target_db.conn() as c:
                store = PostgresFeedbackLearningStore(c)
                return store.resolve_deterministic(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                    scopes={
                        FeedbackScope.USER: owner_user_id,
                        FeedbackScope.WORKSPACE: workspace_id,
                    },
                )
        except Exception as exc:
            if exc.__class__.__name__ == "InsufficientPrivilege":
                _LOG.warning("feedback_learning_entries_select_denied_for_role: %s", exc)
                return {}
            raise

    def extract_and_stage_procedural_memories(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        source_task_id: str,
        verified_trace: Sequence[dict[str, Any]],
        external_egress_consent: bool,
        model_gateway_complete: Callable[[str, str], str],
        source_revision: int = 1,
        policy_mode: str = "APPROVAL_REQUIRED",
        pre_stage_check: Callable[[], bool] | None = None,
    ) -> Any:
        """CAMP-B R6/REV-C-04: Gated production caller for procedural memory extraction.

        Invokes ``extract_procedural_memories`` (which executes the pinned
        ``PROCEDURAL_MEMORY_SYSTEM_PROMPT`` through ``model_gateway_complete``) and
        stages proposed entries into ``PostgresManagedExtractApprovalStore`` for
        human review rather than auto-committing.
        """
        from aiagent_memory.feedback_learning import FeedbackScope
        from aiagent_memory.managed_mem0 import (
            ManagedMem0Extractor,
            MemoryPolicyMode,
            PostgresManagedExtractApprovalStore,
            extract_procedural_memories,
        )

        if not external_egress_consent:
            raise PermissionError("external_egress_consent is required for procedural memory extraction")
        existing_entries = self._load_active_feedback_entries(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
        )
        trace_text = json.dumps(list(verified_trace), ensure_ascii=False, sort_keys=True)
        has_untrusted_trace = _trace_contains_untrusted_origin(verified_trace)
        guard_enabled = os.environ.get("AIAGENT_MEMORY_UNTRUSTED_PROMOTION_GUARD", "1").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        effective_trusted_source = not (guard_enabled and has_untrusted_trace)
        resolved_mode = (
            MemoryPolicyMode.APPROVAL_REQUIRED
            if not effective_trusted_source
            else (
                MemoryPolicyMode(policy_mode)
                if policy_mode in {m.value for m in MemoryPolicyMode}
                else MemoryPolicyMode.APPROVAL_REQUIRED
            )
        )
        extractor = ManagedMem0Extractor(mode=resolved_mode)
        candidates = extract_procedural_memories(
            extractor=extractor,
            task_trace_text=trace_text,
            model_gateway_complete=model_gateway_complete,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            scope=FeedbackScope.WORKSPACE,
            scope_id=workspace_id,
            source_ref=source_task_id,
            source_revision=max(1, int(source_revision)),
            server_verified_consent=external_egress_consent,
            server_verified_trusted_source=effective_trusted_source,
            existing_entries=existing_entries,
        )
        if pre_stage_check is not None and not pre_stage_check():
            return None
        target_db = self.feedback_db or self.db
        with target_db.tx(tenant_id) as conn:
            approval_store = PostgresManagedExtractApprovalStore(conn)
            return approval_store.submit_for_approval(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                source_task_id=source_task_id,
                candidates=candidates,
                existing_entries=existing_entries,
                external_egress_consent=external_egress_consent,
            )

    def run_once(self) -> int:
        from aiagent_core.queue import QueuePort
        from aiagent_domain import uuid7
        from aiagent_memory.feedback_learning import FeedbackScope
        from aiagent_memory.managed_mem0 import (
            ManagedMem0Extractor,
            MemoryPolicyMode,
            load_pinned_mem0_prompts,
            normalize_mem0_raw_output,
        )

        from .model_gateway import BackgroundExtractionUnknownError

        if not config.memory_extraction_availability_decision(profile=config.profile())[0]:
            return 0
        try:
            self.purge_expired_facts(limit=50)
        except Exception:
            pass
        q = QueuePort(self.db)
        job = q.dequeue("memory_extract", self.worker_id)
        if job is None:
            return 0
        if self.complete_fn is None:
            q.nack(job, "EXTRACTION_PROVIDER_UNCONFIGURED", retryable=True)
            return 0
        try:
            payload = job.payload
            tenant_id = str(payload.get("tenantId", ""))
            owner_id = str(payload.get("ownerUserId", ""))
            task_id = str(payload.get("taskId", ""))
            run_id = str(payload.get("runId", ""))
            expected_inc = int(payload.get("restoreIncarnation", 0) or 0)
            with self.db.conn() as c:
                src = c.execute(
                    "SELECT workspace_id::text, goal_revision, goal_text, transcript_json, result_text,"
                    " consent_ok, restore_incarnation"
                    " FROM agent.memory_extract_fetch_run_context(%s::uuid, %s::uuid, %s::uuid, %s::uuid)",
                    (tenant_id, owner_id, task_id, run_id),
                ).fetchone()
            if src is None or not bool(src["consent_ok"]):
                if tenant_id and owner_id:
                    with self.db.tx() as c:
                        c.execute(
                            "SELECT agent.memory_extract_purge_owner_facts(%s::uuid, %s::uuid)", (tenant_id, owner_id)
                        )
                q.ack(job, "SKIP_NO_CONSENT_OR_INACTIVE")
                return 0
            if expected_inc > 0 and int(src["restore_incarnation"]) != expected_inc:
                q.ack(job, "STALE_RESTORE_INCARNATION")
                return 0
            ws_id = str(src["workspace_id"])
            lines: list[str] = []
            goal_text = str(src["goal_text"] or "").strip()
            if goal_text:
                lines.append(f"user: {goal_text}")
            tx_items = src["transcript_json"] if isinstance(src["transcript_json"], list) else []
            for entry in tx_items[-12:]:
                if isinstance(entry, dict):
                    kind = str(entry.get("kind", ""))
                    content = str(entry.get("content") or "").strip()
                    if kind in ("user", "assistant") and content:
                        lines.append(f"{kind}: {content}")
            result_text = str(src["result_text"] or "").strip()
            if result_text:
                lines.append(f"assistant: {result_text}")
            conversation_text = "\n".join(lines)[:8000].strip()
            if not conversation_text:
                q.ack(job, "SKIP_EMPTY_CONVERSATION")
                return 0

            extraction_kind_pre = str(payload.get("extractionKind") or "declarative").strip().lower()
            autosave_ok, _ = config.semantic_autosave_availability_decision(profile=config.profile())
            if not autosave_ok and extraction_kind_pre != "procedural":
                q.ack(job, "SKIP_AUTOSAVE_DISABLED")
                return 0
            src_rev = max(1, int(src["goal_revision"]))

            extraction_kind = str(payload.get("extractionKind") or "semantic").strip().lower()
            requested_mode_raw = str(payload.get("memoryPolicyMode") or "").strip().upper()

            # Acquire durable execution state BEFORE any LLM call (isolated table for procedural vs semantic: C-P1-1)
            with self.db.tx() as c:
                if extraction_kind == "procedural":
                    acq = c.execute(
                        "SELECT decision, restore_incarnation"
                        " FROM agent.procedural_memory_extract_acquire_execution("
                        "%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s)",
                        (tenant_id, owner_id, ws_id, task_id, run_id, src_rev, expected_inc, self.worker_id, 120),
                    ).fetchone()
                else:
                    acq = c.execute(
                        "SELECT decision, facts_key_id, facts_nonce, facts_ciphertext, restore_incarnation"
                        " FROM agent.memory_extract_acquire_execution("
                        "%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s)",
                        (tenant_id, owner_id, ws_id, task_id, run_id, src_rev, expected_inc, self.worker_id, 120),
                    ).fetchone()
            if acq is None:
                q.nack(job, "ACQUIRE_FAILED", retryable=True)
                return 0
            decision = str(acq["decision"])
            cur_inc = int(acq["restore_incarnation"])

            if decision in (
                "SKIP_COMPLETED",
                "DENIED_SCOPE",
                "DENIED_CONSENT",
                "STALE_REVISION",
                "STALE_INCARNATION",
                "PARK_UNKNOWN",
            ):
                q.ack(job, decision)
                return 0
            if decision == "BUSY_IN_FLIGHT":
                q.nack(job, "BUSY_IN_FLIGHT", retryable=True)
                return 0

            # R17-06 (B16-07): Determine authoritative memory policy from DB, never trusting payload to weaken APPROVAL_REQUIRED.
            if extraction_kind == "procedural":
                db_authoritative_mode = MemoryPolicyMode.APPROVAL_REQUIRED
                if requested_mode_raw and requested_mode_raw != MemoryPolicyMode.APPROVAL_REQUIRED.value:
                    # Reject any payload attempt to downgrade APPROVAL_REQUIRED (0 LLM calls)
                    self._record_proc_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="RELEASE",
                    )
                    q.ack(job, "POLICY_DOWNGRADE_REJECTED")
                    return 0
                policy_mode = db_authoritative_mode
            else:
                # Semantic extraction: allow tightening to APPROVAL_REQUIRED, never weakening past DB default
                policy_mode = (
                    MemoryPolicyMode.APPROVAL_REQUIRED
                    if requested_mode_raw == MemoryPolicyMode.APPROVAL_REQUIRED.value
                    else MemoryPolicyMode.CONSENTED_AUTOSAVE
                )

            # R16-07 / R17-06 (B-07 / B16-07): Normal MemoryExtractionWorker path for procedural memory extraction
            if extraction_kind == "procedural":

                def _check_live_procedural_authority() -> bool:
                    try:
                        from aiagent_skills.self_improvement import PostgresSelfImprovementStore

                        pol = PostgresSelfImprovementStore(self.feedback_db or self.db).get_opt_in_policy(
                            tenant_id=tenant_id,
                            owner_user_id=owner_id,
                            workspace_id=ws_id,
                        )
                        if not (pol.managed_mem0_extraction_enabled and pol.capture_enabled):
                            return False
                    except Exception:
                        return False
                    with self.db.conn() as c:
                        recheck_p = c.execute(
                            "SELECT goal_revision, consent_ok, restore_incarnation"
                            " FROM agent.memory_extract_fetch_run_context(%s::uuid, %s::uuid, %s::uuid, %s::uuid)",
                            (tenant_id, owner_id, task_id, run_id),
                        ).fetchone()
                    return bool(
                        recheck_p is not None
                        and bool(recheck_p["consent_ok"])
                        and max(1, int(recheck_p["goal_revision"])) == src_rev
                        and int(recheck_p["restore_incarnation"]) == cur_inc
                    )

                # Verify live DB opt-in + consent immediately BEFORE any LLM call
                if not _check_live_procedural_authority():
                    self._record_proc_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="RELEASE",
                    )
                    q.ack(job, "SKIP_PROCEDURAL_OPT_IN_DISABLED")
                    return 0

                proc_dispatched = False

                def _mark_proc_dispatched(att_id: str | None) -> None:
                    nonlocal proc_dispatched
                    proc_dispatched = True
                    self._record_proc_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="DISPATCHED",
                        attempt_id=att_id,
                    )

                def _complete_proc(sys_p: str, usr_p: str) -> str:
                    # Re-check immediately before invoking LLM to close race window
                    if not _check_live_procedural_authority():
                        raise PermissionError("procedural_opt_in_or_consent_revoked_before_llm")
                    return self._invoke_complete(
                        sys_p,
                        usr_p,
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=ws_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        on_dispatch=_mark_proc_dispatched,
                    )

                def _recheck_before_stage() -> bool:
                    # Re-verify BOTH live DB opt-in policy AND consent/goal_revision/restore_incarnation before staging
                    return _check_live_procedural_authority()

                verified_trace_items = [e for e in tx_items if isinstance(e, dict)]
                if result_text:
                    verified_trace_items.append({"kind": "verified_result", "content": result_text})
                try:
                    staged = self.extract_and_stage_procedural_memories(
                        tenant_id=tenant_id,
                        owner_user_id=owner_id,
                        workspace_id=ws_id,
                        source_task_id=task_id,
                        verified_trace=verified_trace_items,
                        external_egress_consent=True,
                        model_gateway_complete=_complete_proc,
                        source_revision=src_rev,
                        policy_mode=policy_mode.value,
                        pre_stage_check=_recheck_before_stage,
                    )
                except BackgroundExtractionUnknownError as unk:
                    self._record_proc_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="UNKNOWN",
                        attempt_id=unk.attempt_id,
                    )
                    q.ack(job, "PARK_UNKNOWN")
                    return 0
                except PermissionError:
                    if proc_dispatched:
                        self._record_proc_exec_state(
                            tenant_id=tenant_id,
                            task_id=task_id,
                            run_id=run_id,
                            source_revision=src_rev,
                            action="UNKNOWN",
                        )
                        q.ack(job, "PARK_UNKNOWN")
                    else:
                        self._record_proc_exec_state(
                            tenant_id=tenant_id,
                            task_id=task_id,
                            run_id=run_id,
                            source_revision=src_rev,
                            action="RELEASE",
                        )
                        q.ack(job, "SKIP_PROCEDURAL_OPT_IN_DISABLED")
                    return 0
                except Exception:
                    if proc_dispatched:
                        self._record_proc_exec_state(
                            tenant_id=tenant_id,
                            task_id=task_id,
                            run_id=run_id,
                            source_revision=src_rev,
                            action="UNKNOWN",
                        )
                        q.ack(job, "PARK_UNKNOWN")
                        return 0
                    self._record_proc_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="RELEASE",
                    )
                    raise
                if staged is None:
                    self._record_proc_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="COMPLETED" if proc_dispatched else "RELEASE",
                    )
                    q.ack(job, "STALE_OR_CONSENT_REVOKED_AFTER_PROCEDURAL_EXTRACT")
                    return 0
                self._record_proc_exec_state(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    run_id=run_id,
                    source_revision=src_rev,
                    action="COMPLETED",
                )
                q.ack(job, f"PROCEDURAL_STAGED:{staged.approval_id}")
                return 1

            sem_guard_enabled = os.environ.get("AIAGENT_MEMORY_UNTRUSTED_PROMOTION_GUARD", "1").strip().lower() in {
                "1",
                "true",
                "yes",
                "on",
            }
            sem_has_untrusted = _trace_contains_untrusted_origin(
                tx_items,
                conversation_text=conversation_text if isinstance(conversation_text, str) else "",
            )
            sem_trusted_source = not (sem_guard_enabled and sem_has_untrusted)
            if not sem_trusted_source:
                policy_mode = MemoryPolicyMode.APPROVAL_REQUIRED
            ext = ManagedMem0Extractor(mode=policy_mode)
            sanitized_facts: list[dict[str, Any]]
            if decision == "REUSE_EXTRACTED":
                sanitized_facts = self._decrypt_facts(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    run_id=run_id,
                    source_revision=src_rev,
                    key_id=acq["facts_key_id"],
                    nonce=acq["facts_nonce"],
                    ciphertext=acq["facts_ciphertext"],
                )
            elif decision == "PROCEED":
                prompts = load_pinned_mem0_prompts(enabled=True)
                system_prompt = prompts["user_extraction"]
                dispatched_flag = False

                def _mark_dispatched(att_id: str | None) -> None:
                    nonlocal dispatched_flag
                    dispatched_flag = True
                    self._record_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="DISPATCHED",
                        attempt_id=att_id,
                    )

                try:
                    raw_output = self._invoke_complete(
                        system_prompt,
                        conversation_text,
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=ws_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        on_dispatch=_mark_dispatched,
                    )
                except BackgroundExtractionUnknownError as unk:
                    self._record_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="UNKNOWN",
                        attempt_id=unk.attempt_id,
                    )
                    q.ack(job, "PARK_UNKNOWN")
                    return 0
                except Exception:
                    if dispatched_flag:
                        self._record_exec_state(
                            tenant_id=tenant_id,
                            task_id=task_id,
                            run_id=run_id,
                            source_revision=src_rev,
                            action="UNKNOWN",
                        )
                        q.ack(job, "PARK_UNKNOWN")
                        return 0
                    self._record_exec_state(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        action="RELEASE",
                    )
                    raise
                normalized = normalize_mem0_raw_output(raw_output)
                # Filter secrets & rejected/NOOP candidates BEFORE encrypting and persisting!
                existing_entries = self._load_active_feedback_entries(
                    tenant_id=tenant_id,
                    owner_user_id=owner_id,
                    workspace_id=ws_id,
                )
                filtered_cands = (
                    ext.extract_candidates(
                        tenant_id=tenant_id,
                        owner_user_id=owner_id,
                        workspace_id=ws_id,
                        scope=FeedbackScope.USER,
                        scope_id=owner_id,
                        source_ref=task_id,
                        source_revision=src_rev,
                        consent_granted=True,
                        trusted_source=sem_trusted_source,
                        raw_facts=normalized,
                        existing_entries=existing_entries,
                    )
                    if normalized
                    else []
                )
                sanitized_facts = [
                    {
                        "key": c.key,
                        "value": c.value,
                        "kind": c.kind.value,
                        "confidence": c.confidence,
                        "entities": list(c.entities),
                    }
                    for c in filtered_cands
                    if c.rejection_reason is None and c.proposed_op.value != "NOOP" and c.consent_granted
                ]
                meta = getattr(getattr(self.complete_fn, "__self__", None), "_last_background_extraction_meta", None)
                meta_dict = meta if isinstance(meta, dict) else {}
                f_key_id: str | None = None
                f_nonce: bytes | None = None
                f_ct: bytes | None = None
                f_exp: datetime | None = None
                if sanitized_facts:
                    f_key_id, f_nonce, f_ct = self._encrypt_facts(
                        tenant_id=tenant_id,
                        task_id=task_id,
                        run_id=run_id,
                        source_revision=src_rev,
                        facts=sanitized_facts,
                    )
                    f_exp = datetime.now(UTC) + timedelta(hours=self.retention_hours)
                self._record_exec_state(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    run_id=run_id,
                    source_revision=src_rev,
                    action="EXTRACTED",
                    facts_key_id=f_key_id,
                    facts_nonce=f_nonce,
                    facts_ciphertext=f_ct,
                    facts_expires_at=f_exp,
                    attempt_id=meta_dict.get("attempt_id"),
                    cost_micro_usd=meta_dict.get("cost_micro_usd"),
                )
            else:
                q.nack(job, f"UNEXPECTED_DECISION:{decision}", retryable=True)
                return 0

            # Re-verify consent, latest revision, and restore_incarnation BEFORE canonical commit
            with self.db.conn() as c:
                recheck = c.execute(
                    "SELECT goal_revision, consent_ok, restore_incarnation"
                    " FROM agent.memory_extract_fetch_run_context(%s::uuid, %s::uuid, %s::uuid, %s::uuid)",
                    (tenant_id, owner_id, task_id, run_id),
                ).fetchone()
            if (
                recheck is None
                or not bool(recheck["consent_ok"])
                or max(1, int(recheck["goal_revision"])) != src_rev
                or int(recheck["restore_incarnation"]) != cur_inc
                or (expected_inc > 0 and int(recheck["restore_incarnation"]) != expected_inc)
            ):
                if recheck is None or not bool(recheck["consent_ok"]):
                    with self.db.tx() as c:
                        c.execute(
                            "SELECT agent.memory_extract_purge_owner_facts(%s::uuid, %s::uuid)", (tenant_id, owner_id)
                        )
                q.ack(job, "STALE_OR_REVOKED_BEFORE_COMMIT")
                return 0

            commit_existing_entries = (
                self._load_active_feedback_entries(
                    tenant_id=tenant_id,
                    owner_user_id=owner_id,
                    workspace_id=ws_id,
                )
                if sanitized_facts
                else {}
            )
            cands = (
                ext.extract_candidates(
                    tenant_id=tenant_id,
                    owner_user_id=owner_id,
                    workspace_id=ws_id,
                    scope=FeedbackScope.USER,
                    scope_id=owner_id,
                    source_ref=task_id,
                    source_revision=src_rev,
                    consent_granted=True,
                    trusted_source=True,
                    raw_facts=sanitized_facts,
                    existing_entries=commit_existing_entries,
                )
                if sanitized_facts
                else []
            )
            # R16-07 (B-08): In APPROVAL_REQUIRED mode, forbid canonical memory commit before human approval
            if policy_mode == MemoryPolicyMode.APPROVAL_REQUIRED:
                from aiagent_memory.managed_mem0 import PostgresManagedExtractApprovalStore

                target_db = self.feedback_db or self.db
                with target_db.tx(tenant_id) as approval_conn:
                    staged_sem = PostgresManagedExtractApprovalStore(approval_conn).submit_for_approval(
                        tenant_id=tenant_id,
                        owner_user_id=owner_id,
                        workspace_id=ws_id,
                        source_task_id=task_id,
                        candidates=cands,
                        existing_entries=commit_existing_entries,
                        external_egress_consent=True,
                    )
                self._record_exec_state(
                    tenant_id=tenant_id,
                    task_id=task_id,
                    run_id=run_id,
                    source_revision=src_rev,
                    action="COMPLETED",
                )
                q.ack(job, f"STAGED_FOR_APPROVAL:{staged_sem.approval_id}")
                return 1
            saved_count = 0
            if cands and self.ingest_put_fn is not None:
                _, model_version, _ = config.configured_embedding_provider_and_model()
                sem_ok = config.semantic_memory_availability_decision(profile=config.profile())[0]
                now = datetime.now(UTC)
                expires = now + timedelta(days=365)
                for cand in cands:
                    if (
                        cand.rejection_reason is not None
                        or cand.proposed_op.value == "NOOP"
                        or not cand.consent_granted
                    ):
                        continue
                    fact_text = f"{cand.key}: {cand.value}".strip()
                    if not fact_text:
                        continue
                    digest = cand.content_hash or sha256(fact_text.encode("utf-8")).hexdigest()[:24]
                    art_id = str(self.ingest_put_fn(tenant_id, owner_id, ws_id, task_id, fact_text, f"mem0:{digest}"))
                    mem_id = str(uuid7())
                    with self.db.tx() as c:
                        row = c.execute(
                            "SELECT memory_id, source_epoch, created FROM agent.memory_extract_commit_canonical_idempotent("
                            "%s::uuid, %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s::uuid, %s::uuid,"
                            " %s, %s, %s, %s, %s, %s)",
                            (
                                tenant_id,
                                owner_id,
                                ws_id,
                                task_id,
                                run_id,
                                src_rev,
                                digest,
                                mem_id,
                                art_id,
                                "managed_mem0",
                                "approved_setting",
                                now,
                                expires,
                                model_version,
                                sem_ok,
                            ),
                        ).fetchone()
                    if row is not None and bool(row["created"]):
                        saved_count += 1
            # COMPLETED unconditionally erases stored encrypted facts & clears lease
            self._record_exec_state(
                tenant_id=tenant_id,
                task_id=task_id,
                run_id=run_id,
                source_revision=src_rev,
                action="COMPLETED",
            )
            q.ack(job, f"EXTRACTED:{saved_count}")
            return saved_count
        except Exception as exc:
            _LOG.warning("memory extraction job failed: %s", type(exc).__name__)
            q.nack(job, "EXTRACTION_ERROR", retryable=True)
            return 0

    async def run_loop(self, stopping: asyncio.Event) -> None:
        while not stopping.is_set():
            try:
                await asyncio.to_thread(self.run_once)
            except Exception as exc:
                _LOG.warning("memory extraction loop error: %s", type(exc).__name__)
            try:
                await asyncio.wait_for(stopping.wait(), timeout=self.poll_interval_s)
            except TimeoutError:
                pass
