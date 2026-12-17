"""Opt-in source transfer receiver; session registration is not authority.

The production authority bridge is not implemented. In particular, callers must
not register a session from unverified RPC fields or treat staging as permission
to execute. The session registry is process-local and deliberately not enabled
by the supervisor entry point.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import os
import stat
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiagent_development.code_intelligence.git_proof import GitTreeProof, TreeObject
from aiagent_development.code_intelligence.models import Coverage, Identity
from aiagent_development.code_intelligence.projection import (
    ProjectionFile,
    ProjectionManifest,
    projection_manifest_digest,
)
from aiagent_development.code_intelligence.projection_stage import _open_trusted_parent, stage_git_projection
from aiagent_development.code_intelligence.projection_stream import ProjectionStreamReceipt

from .binary_transfer import MAX_SOURCE, receive_async
from .source_ticket import (
    artifact_binding,
    artifact_transfer_key,
    source_binding,
    source_transfer_key,
    verify_source_ticket,
)


class SourceAuthority:
    """A remote lease, inactive until the first fresh Gateway heartbeat."""

    def __init__(self, expires_at: int, *, heartbeat_seconds: float = 3.0) -> None:
        if not time.time() < expires_at <= time.time() + 60 or not 0.1 <= heartbeat_seconds <= 10:
            raise ValueError("invalid source authority")
        self._expires_at, self._period = expires_at, heartbeat_seconds
        self._deadline: float | None = None
        self._revoked = False
        self._lock = threading.Lock()
        self.revoked = asyncio.Event()

    def registration_allowed(self) -> bool:
        with self._lock:
            return not self._revoked and time.time() < self._expires_at

    def __call__(self) -> bool:
        with self._lock:
            return (
                not self._revoked
                and self._deadline is not None
                and time.monotonic() < self._deadline
                and time.time() < self._expires_at
            )

    def renew(self) -> bool:
        with self._lock:
            now = time.monotonic()
            if (
                self._revoked
                or time.time() >= self._expires_at
                or (self._deadline is not None and now >= self._deadline)
            ):
                self._revoked = True
                self.revoked.set()
                return False
            self._deadline = now + self._period
            return True

    def cancel(self) -> None:
        with self._lock:
            self._revoked = True
        self.revoked.set()

    async def watch(self) -> None:
        """Set the execution event when a renewed lease expires."""
        while not self.revoked.is_set():
            if not self():
                self.cancel()
                return
            await asyncio.sleep(min(0.1, self._period / 2))


@dataclass(frozen=True, slots=True)
class CapturedArtifact:
    """Bounded bytes and receipt obtained from the Supervisor capture context."""

    data: bytes = field(repr=False)
    proof: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class ArtifactTransfer:
    artifact: CapturedArtifact
    key: bytes = field(repr=False)
    binding: bytes = field(repr=False)
    active: Callable[[], bool]
    deadline: float


StagedCallback = Callable[[int], Awaitable[CapturedArtifact | None] | CapturedArtifact | None]
Registration = tuple[Callable[[], bool], StagedCallback] | tuple[Callable[[], bool], StagedCallback, bool]


@dataclass(frozen=True, slots=True)
class SourceSession:
    session_id: str
    execution_id: str
    attempt_id: str
    binding_sha256: str
    snapshot_id: str
    key: bytes = field(repr=False)
    manifest: ProjectionManifest = field(repr=False)
    receipt: ProjectionStreamReceipt
    proof: GitTreeProof = field(repr=False)
    identity: Identity = field(repr=False)
    deadline: float
    active: Callable[[], bool]
    on_staged: StagedCallback
    require_complete: bool = False

    def transfer_binding(self) -> bytes:
        return source_binding(
            self.session_id,
            self.execution_id,
            self.attempt_id,
            self.binding_sha256,
            self.snapshot_id,
            self.receipt.byte_length,
            self.receipt.sha256,
        )


class SourceSessions:
    """One-shot in-memory staging sessions supplied by a trusted integration."""

    def __init__(
        self,
        parent: Path,
        *,
        ticket_key: bytes | None = None,
        registration_factory: Callable[[dict[str, Any]], Registration] | None = None,
        ntlint_scan_fixture: bool = False,
    ) -> None:
        if type(ntlint_scan_fixture) is not bool or (
            ntlint_scan_fixture
            and (os.environ.get("AIAGENT_PROFILE") != "test" or os.environ.get("AIAGENT_NTLINT_BRIDGE_FIXTURE") != "1")
        ):
            raise ValueError("ntlint scan fixture unavailable")
        self.parent = parent
        self._ticket_key = ticket_key
        self._registration_factory = registration_factory
        self._ntlint_scan_fixture = ntlint_scan_fixture
        self._pending: dict[str, SourceSession] = {}
        self._used: dict[str, float] = {}
        self._live: dict[str, SourceSession] = {}
        self._reserved: dict[str, int] = {}

    def register_authorized(self, body: dict[str, Any], consume: Callable[[str], None]) -> dict[str, str]:
        """Register only a signed DB-issued ticket and a server-selected consumer.

        The configured factory must supply a live, fail-closed authority bridge.
        Registration is unavailable without that integration; it is never supplied
        by request data. The Supervisor journal provides a restart replay fence.
        """
        base_fields = {"ticket", "files", "total_bytes", "commit_proof", "trees"}
        if (
            self._ticket_key is None
            or self._registration_factory is None
            or (
                self._ntlint_scan_fixture
                and (
                    os.environ.get("AIAGENT_PROFILE") != "test"
                    or os.environ.get("AIAGENT_NTLINT_BRIDGE_FIXTURE") != "1"
                )
            )
            or set(body)
            not in (
                base_fields,
                base_fields | {"execution_binding", "grant"},
                base_fields | {"execution_binding", "grant", "command_descriptor"},
            )
        ):
            raise ValueError("source registration unavailable")
        p = verify_source_ticket(self._ticket_key, body["ticket"])
        if "execution_binding" in body:
            if not isinstance(body["execution_binding"], dict) or not isinstance(body["grant"], dict):
                raise ValueError("index authority unavailable")
            if "command_descriptor" in body:
                from .command_authority import verify_command_binding

                if not isinstance(body["command_descriptor"], dict):
                    raise ValueError("command authority unavailable")
                verify_command_binding(p, body["execution_binding"], body["command_descriptor"])
                p["_command_descriptor"] = body["command_descriptor"]
            else:
                from .scip_authority import verify_index_binding

                verify_index_binding(p, body["execution_binding"])
            p["_execution_binding"] = body["execution_binding"]
            p["_grant"] = body["grant"]
        files, trees, total = body["files"], body["trees"], body["total_bytes"]
        if not isinstance(files, list) or len(files) > 10000 or not isinstance(trees, list) or len(trees) > 10000:
            raise ValueError("invalid projection metadata")
        if type(total) is not int or total < 0 or type(body["commit_proof"]) is not str:
            raise ValueError("invalid projection metadata")
        try:
            entries = []
            for f in files:
                if not isinstance(f, dict) or set(f) != {"path", "blob_id", "sha256", "size"}:
                    raise ValueError("invalid projection metadata")
                if any(type(f[k]) is not str for k in ("path", "blob_id", "sha256")) or type(f["size"]) is not int:
                    raise ValueError("invalid projection metadata")
                entries.append(ProjectionFile(f["path"], f["blob_id"], f["sha256"], f["size"]))
            objects = []
            for tree in trees:
                if not isinstance(tree, dict) or set(tree) != {"oid", "data"}:
                    raise ValueError("invalid Git proof")
                if type(tree["oid"]) is not str or type(tree["data"]) is not str:
                    raise ValueError("invalid Git proof")
                objects.append(TreeObject(tree["oid"], base64.b64decode(tree["data"], validate=True)))
            proof = GitTreeProof(base64.b64decode(body["commit_proof"], validate=True), tuple(objects))
        except (ValueError, TypeError) as exc:
            raise ValueError("invalid source registration") from exc
        identity = Identity(p["tenant"], p["owner"], p["repository_binding"], p["revision"], p["commit"])
        manifest = ProjectionManifest(identity, p["tree"], tuple(entries), total, Coverage.PARTIAL, ())
        if projection_manifest_digest(manifest) != p["manifest_sha256"]:
            manifest = ProjectionManifest(
                identity, p["tree"], tuple(entries), total, Coverage.PARTIAL, (), "ntlint-selected-v1"
            )
            if projection_manifest_digest(manifest) != p["manifest_sha256"]:
                raise ValueError("source manifest mismatch")
            # This selected-source policy is restricted to the exact offline
            # ntlint recipe. It must not weaken the complete SCIP projection.
            from aiagent_development.ntlint_recipe import ntlint_dry_run_recipe

            descriptor = p.get("_command_descriptor")
            if not isinstance(descriptor, dict) or descriptor.get("kind") != "static-check":
                raise ValueError("selected source recipe unavailable")
            argv = descriptor.get("argv")
            if not isinstance(argv, list) or len(argv) < 9 or argv[-3] not in ("bare", "file"):
                raise ValueError("selected source recipe unavailable")
            is_scan = self._ntlint_scan_fixture and argv[2] == "/usr/local/lib/aiagent-ntlint/scan-runner.mjs"
            selected = tuple(argv[4:-4] if is_scan else argv[4:-5])
            if set(selected) != {entry.path for entry in entries}:
                raise ValueError("selected source scope mismatch")
            if is_scan:
                from aiagent_development.ntlint_scan_recipe import ntlint_scan_recipe

                expected_argv = ntlint_scan_recipe(manifest, selected, arm=argv[-3]).argv
            else:
                dry_run = ntlint_dry_run_recipe(manifest, selected, arm=argv[-3])
                expected_argv = dry_run.argv
            if argv != list(expected_argv):
                raise ValueError("selected source recipe mismatch")
            if not is_scan:
                # Derived from the verified manifest and exact argv, never supplied by RPC data.
                p["_ntlint_dry_run"] = dry_run
        elif isinstance(p.get("_command_descriptor"), dict):
            descriptor = p["_command_descriptor"]
            argv = descriptor.get("argv")
            if (
                descriptor.get("kind") == "static-check"
                and isinstance(argv, list)
                and len(argv) >= 10
                and argv[:4]
                == [
                    "/usr/local/bin/node",
                    "--openssl-config=/dev/null",
                    "/usr/local/lib/aiagent-ntlint/node_modules/noul-testlint/dist/main.mjs",
                    "check",
                ]
            ):
                from aiagent_development.ntlint_recipe import ntlint_dry_run_recipe

                dry_run = ntlint_dry_run_recipe(manifest, tuple(argv[4:-5]), arm=argv[-3])
                if argv != list(dry_run.argv):
                    raise ValueError("ntlint dry-run recipe mismatch")
                p["_ntlint_dry_run"] = dry_run
        p["_projection_policy"] = manifest.policy
        registration = self._registration_factory(p)
        active, staged = registration[:2]
        require_complete = registration[2] if len(registration) == 3 else False
        if type(require_complete) is not bool:
            raise ValueError("invalid source policy")
        register_allowed = active.registration_allowed if isinstance(active, SourceAuthority) else active
        if not register_allowed():
            raise ValueError("source authority unavailable")
        receipt = ProjectionStreamReceipt(p["source_sha256"], p["source_bytes"], len(entries))
        session = SourceSession(
            p["session"],
            p["execution"],
            p["attempt"],
            p["binding_sha256"],
            p["snapshot"],
            source_transfer_key(self._ticket_key, p["session"]),
            manifest,
            receipt,
            proof,
            identity,
            time.monotonic() + max(0, p["expires_at"] - time.time()),
            active,
            staged,
            require_complete,
        )
        # Both fences are persisted before acceptance. An interrupted registration
        # loses availability rather than permitting a second execution.
        consume("source-session:" + p["session"])
        consume("source-execution:" + p["execution"])
        if not register_allowed():
            raise ValueError("source authority revoked")
        self.register(session)
        return {"sessionId": session.session_id}

    def register(self, session: SourceSession) -> None:
        now = time.monotonic()
        for session_id, pending in tuple(self._pending.items()):
            if now >= pending.deadline:
                self._pending.pop(session_id, None)
                self._live.pop(session_id, None)
                self._reserved.pop(session_id, None)
                self._used[session_id] = pending.deadline
        for session_id, expiry in tuple(self._used.items()):
            if now >= expiry:
                self._used.pop(session_id, None)
        if (
            not session.session_id
            or len(session.session_id) > 128
            or session.session_id in self._pending
            or session.session_id in self._used
            or len(self._pending) >= 1024
            or len(self._used) >= 100000
            or len(session.key) < 32
            or type(session.require_complete) is not bool
            or type(session.receipt.byte_length) is not int
            or not 1 <= session.receipt.byte_length <= MAX_SOURCE
            or len(self._reserved) >= 8
            or sum(self._reserved.values()) + session.receipt.byte_length > 256 * 1024 * 1024
            or not now < session.deadline <= now + 300
        ):
            raise ValueError("invalid source session")
        self._pending[session.session_id] = session
        self._live[session.session_id] = session
        self._reserved[session.session_id] = session.receipt.byte_length

    def _scoped(self, body: dict[str, Any]) -> SourceSession | None:
        if set(body) != {"tenantId", "sessionId", "executionId", "attemptId", "bindingSha256"}:
            return None
        sid = body.get("sessionId")
        if type(sid) is not str:
            return None
        session = self._live.get(sid)
        if session is None or (body["tenantId"], body["executionId"], body["attemptId"], body["bindingSha256"]) != (
            session.identity.tenant_id,
            session.execution_id,
            session.attempt_id,
            session.binding_sha256,
        ):
            return None
        return session

    def renew(self, body: dict[str, Any]) -> bool:
        session = self._scoped(body)
        return bool(session is not None and isinstance(session.active, SourceAuthority) and session.active.renew())

    def cancel(self, body: dict[str, Any]) -> bool:
        session = self._scoped(body)
        if session is None or not isinstance(session.active, SourceAuthority):
            return False
        session.active.cancel()
        if self._pending.pop(session.session_id, None) is not None:
            self._reserved.pop(session.session_id, None)
        self._used[session.session_id] = session.deadline
        self._live.pop(session.session_id, None)
        return True

    def cancel_ticket(self, body: dict[str, Any], consume: Callable[[str], None]) -> tuple[str, str, str, str]:
        """Fence even a cancellation which arrives before registration."""
        if self._ticket_key is None or set(body) != {"ticket"}:
            raise ValueError("source cancellation unavailable")
        p = verify_source_ticket(self._ticket_key, body["ticket"])
        scope = {
            "tenantId": p["tenant"],
            "sessionId": p["session"],
            "executionId": p["execution"],
            "attemptId": p["attempt"],
            "bindingSha256": p["binding_sha256"],
        }
        session = self._scoped(scope)
        if session is None:
            consume("source-session:" + p["session"])
            consume("source-execution:" + p["execution"])
        elif not self.cancel(scope):
            raise ValueError("source cancellation unavailable")
        return p["tenant"], p["execution"], p["attempt"], p["binding_sha256"]

    def end(self, session: SourceSession) -> None:
        self._reserved.pop(session.session_id, None)
        # The sender may still be validating the final frame when the receiver
        # closes. Only the handler that claimed this session may release it.
        asyncio.get_running_loop().call_later(2, self._live.pop, session.session_id, None)

    def claim(self, body: dict[str, Any]) -> SourceSession:
        if set(body) != {"sessionId"} or type(body["sessionId"]) is not str:
            raise ValueError("invalid source session")
        session_id = body["sessionId"]
        session = self._pending.pop(session_id, None)
        if session is None:
            raise ValueError("unknown source session")
        self._used[session_id] = session.deadline
        if not session.active():
            self._reserved.pop(session_id, None)
            self._live.pop(session_id, None)
            raise ValueError("source authority not renewed")
        return session

    async def receive(self, session: SourceSession, reader: asyncio.StreamReader) -> dict[str, Any] | ArtifactTransfer:
        parent_fd = _open_trusted_parent(self.parent)
        watcher = asyncio.create_task(session.active.watch()) if isinstance(session.active, SourceAuthority) else None
        try:
            info = os.fstat(parent_fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError("source parent is not private")
            return await self._receive_session(session, reader, parent_fd)
        finally:
            os.close(parent_fd)
            if watcher is not None:
                watcher.cancel()
                await asyncio.gather(watcher, return_exceptions=True)

    async def _receive_session(
        self, session: SourceSession, reader: asyncio.StreamReader, parent_fd: int
    ) -> dict[str, Any] | ArtifactTransfer:
        with tempfile.TemporaryFile(dir=f"/proc/self/fd/{parent_fd}") as quarantine:
            await receive_async(
                reader,
                quarantine,
                key=session.key,
                binding=session.transfer_binding(),
                expected_size=session.receipt.byte_length,
                expected_sha256=session.receipt.sha256,
                deadline=session.deadline,
                active=session.active,
            )
            # A half-close marks the end of this dedicated data mode. Any extra
            # bytes are rejected before exposing the staged directory.
            while True:
                remaining = session.deadline - time.monotonic()
                if remaining <= 0 or not session.active():
                    raise ValueError("source session expired or revoked")
                try:
                    extra = await asyncio.wait_for(reader.read(1), timeout=min(remaining, 0.1))
                    break
                except TimeoutError:
                    continue
            if extra:
                raise ValueError("extra source data")
            quarantine.seek(0)
            stopped = threading.Event()

            def active() -> bool:
                return not stopped.is_set() and session.active()

            stage = stage_git_projection(
                self.parent,
                quarantine,
                session.manifest,
                session.receipt,
                session.proof,
                session.identity,
                deadline=session.deadline,
                active=active,
                require_complete=session.require_complete,
            )
            worker = asyncio.create_task(asyncio.to_thread(stage.__enter__))
            try:
                staged = await asyncio.shield(worker)
            except asyncio.CancelledError:
                # Do not close the quarantine while its worker still reads it.
                # Cooperative checkpoints stop proof verification and staging.
                stopped.set()
                try:
                    await worker
                except Exception:
                    pass
                else:
                    await asyncio.to_thread(stage.__exit__, None, None, None)
                raise
            try:
                if not session.active() or time.monotonic() >= session.deadline:
                    raise ValueError("source session revoked")
                result = session.on_staged(staged.root_fd)
                if inspect.isawaitable(result):
                    result = await result
                if not session.active() or time.monotonic() >= session.deadline:
                    raise ValueError("source session revoked")
                if result is not None:
                    if (
                        not isinstance(result, CapturedArtifact)
                        or not isinstance(result.data, bytes)
                        or not 1 <= len(result.data) <= 4 * 1024 * 1024
                        or not isinstance(result.proof, bytes)
                        or not 1 <= len(result.proof) <= 16384
                    ):
                        raise ValueError("invalid artifact capture")
                    digest = hashlib.sha256(result.data).hexdigest()
                    return ArtifactTransfer(
                        result,
                        artifact_transfer_key(session.key),
                        artifact_binding(session.transfer_binding(), digest, len(result.data)),
                        session.active,
                        session.deadline,
                    )
            finally:
                stopped.set()
                await asyncio.to_thread(stage.__exit__, None, None, None)
        return {"staged": True}
