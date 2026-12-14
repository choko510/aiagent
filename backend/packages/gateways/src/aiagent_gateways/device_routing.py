"""Local/Cloud device capability routing, CAS cross-device task handoff, and emergency stop controls (BE-52, BE-53, BE-54)."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from aiagent_core.db import Database
from aiagent_domain import is_uuid7


class RouteTarget(StrEnum):
    LOCAL_DEVICE = "local_device"
    CLOUD_FALLBACK = "cloud_fallback"
    PAUSE_ASK_USER = "pause_ask_user"
    REJECTED = "rejected"


class RoutingPolicy(StrEnum):
    LOCAL_ONLY = "local_only"
    PREFER_LOCAL_ASK_CLOUD = "prefer_local_ask_cloud"
    PREFER_LOCAL_ALLOW_CLOUD = "prefer_local_allow_cloud"
    CLOUD_ONLY = "cloud_only"


class HandoffError(PermissionError):
    """Raised on CAS conflict, stale device, unresolved UNKNOWN effect, or forbidden secret/USB transfer."""


FORBIDDEN_HANDOFF_KEYS: frozenset[str] = frozenset(
    {"api_key", "secret", "token", "password", "cookie", "live_pid", "usb_handle", "private_key"}
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_no_forbidden_keys(obj: Any, *, path: str = "") -> None:
    if isinstance(obj, Mapping):
        for raw_k, v in obj.items():
            k = str(raw_k)
            low = k.lower()
            if any(bad in low for bad in FORBIDDEN_HANDOFF_KEYS):
                raise HandoffError(f"forbidden secret/process/USB key in handoff payload: {k!r}")
            _validate_no_forbidden_keys(v, path=f"{path}.{k}" if path else k)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _validate_no_forbidden_keys(item, path=f"{path}[{idx}]")


def _validate_artifact_refs(
    artifact_refs: Sequence[Mapping[str, Any]],
    *,
    expected_workspace_id: str,
) -> list[dict[str, Any]]:
    validated: list[dict[str, Any]] = []
    for item in artifact_refs:
        if not isinstance(item, Mapping):
            raise HandoffError("invalid artifact reference entry")
        _validate_no_forbidden_keys(item)
        artifact_id = str(item.get("artifactId") or "").strip()
        sha256 = str(item.get("sha256") or "").strip().lower()
        ws_id = str(item.get("workspaceId") or expected_workspace_id).strip()
        if not artifact_id or len(artifact_id) > 256:
            raise HandoffError("artifact reference missing valid artifactId")
        if not _HEX64_RE.match(sha256):
            raise HandoffError(f"artifact reference {artifact_id!r} missing valid 64-hex sha256")
        if ws_id != expected_workspace_id:
            raise HandoffError(
                f"workspace ACL violation on artifact {artifact_id!r}: {ws_id!r} != {expected_workspace_id!r}"
            )
        entry: dict[str, Any] = {
            "artifactId": artifact_id,
            "sha256": sha256,
            "workspaceId": ws_id,
        }
        if item.get("relativePath") is not None:
            rel = str(item["relativePath"]).strip()
            if ".." in rel.split("/") or rel.startswith("/") or "\\" in rel:
                raise HandoffError(f"invalid relativePath on artifact {artifact_id!r}")
            entry["relativePath"] = rel
        validated.append(entry)
    return validated


@dataclass(frozen=True)
class DeviceCapabilityAd:
    device_id: str
    tenant_id: str
    owner_id: str
    os_name: str
    sdk_tags: frozenset[str] = frozenset()
    has_gpu: bool = False
    usb_devices: frozenset[str] = frozenset()
    free_ram_mb: int = 2048
    online: bool = True
    healthy: bool = True
    revoked: bool = False
    permitted_capabilities: frozenset[str] = frozenset()
    capability_revision: int = 0
    presence_lease_valid: bool = True
    workspace_id: str | None = None


@dataclass(frozen=True)
class ExecutionRequirement:
    tenant_id: str
    owner_id: str
    required_capability: str
    required_os: str | None = None
    required_sdks: frozenset[str] = frozenset()
    requires_gpu: bool = False
    requires_usb: bool = False
    min_ram_mb: int = 512
    allow_cloud_fallback: bool = True
    workspace_id: str | None = None
    routing_policy: RoutingPolicy | None = None
    changes_privacy_or_billing_on_cloud: bool = False


@dataclass(frozen=True)
class RoutingDecision:
    target: RouteTarget
    selected_device_id: str | None
    reason: str
    provenance: dict[str, object] = field(default_factory=dict)


class LocalCloudRouter:
    """Selects between authorized local devices and explicit cloud fallback / pause-ask based on capabilities, lease, and policy."""

    def __init__(self) -> None:
        self._emergency_stopped: set[str] = set()

    def emergency_stop(self, device_id: str) -> None:
        self._emergency_stopped.add(device_id)

    def clear_emergency_stop(self, device_id: str) -> None:
        self._emergency_stopped.discard(device_id)

    def route(self, *, req: ExecutionRequirement, devices: list[DeviceCapabilityAd]) -> RoutingDecision:
        if req.routing_policy == RoutingPolicy.CLOUD_ONLY:
            if req.requires_usb:
                return RoutingDecision(
                    target=RouteTarget.REJECTED,
                    selected_device_id=None,
                    reason="cloud_only policy incompatible with USB requirement",
                    provenance={"capability": req.required_capability, "routing_policy": req.routing_policy.value},
                )
            return RoutingDecision(
                target=RouteTarget.CLOUD_FALLBACK,
                selected_device_id=None,
                reason="explicit cloud_only routing policy selected",
                provenance={
                    "execution_plane": "cloud",
                    "capability": req.required_capability,
                    "routing_policy": req.routing_policy.value,
                },
            )

        eligible: list[DeviceCapabilityAd] = []
        for dev in devices:
            if dev.revoked or dev.device_id in self._emergency_stopped:
                continue
            if not dev.online or not dev.healthy or not dev.presence_lease_valid:
                continue
            if dev.tenant_id != req.tenant_id or dev.owner_id != req.owner_id:
                continue
            if req.workspace_id is not None and dev.workspace_id is not None and dev.workspace_id != req.workspace_id:
                continue
            if req.required_capability not in dev.permitted_capabilities:
                continue
            if req.required_os is not None and dev.os_name.lower() != req.required_os.lower():
                continue
            if not req.required_sdks.issubset(dev.sdk_tags):
                continue
            if req.requires_gpu and not dev.has_gpu:
                continue
            if req.requires_usb and not dev.usb_devices:
                continue
            if dev.free_ram_mb < req.min_ram_mb:
                continue
            eligible.append(dev)

        if eligible:
            eligible.sort(key=lambda d: (-d.free_ram_mb, -d.capability_revision, d.device_id))
            chosen = eligible[0]
            return RoutingDecision(
                target=RouteTarget.LOCAL_DEVICE,
                selected_device_id=chosen.device_id,
                reason="matched healthy authorized local device",
                provenance={
                    "device_id": chosen.device_id,
                    "os": chosen.os_name,
                    "capability": req.required_capability,
                    "capability_revision": chosen.capability_revision,
                    "free_ram_mb": chosen.free_ram_mb,
                },
            )

        policy = req.routing_policy
        if req.requires_usb or policy == RoutingPolicy.LOCAL_ONLY:
            return RoutingDecision(
                target=RouteTarget.REJECTED,
                selected_device_id=None,
                reason="no eligible local device and local_only policy or USB required",
                provenance={
                    "capability": req.required_capability,
                    "routing_policy": policy.value if policy is not None else "local_only",
                },
            )

        if policy == RoutingPolicy.PREFER_LOCAL_ASK_CLOUD or (
            req.allow_cloud_fallback and req.changes_privacy_or_billing_on_cloud
        ):
            return RoutingDecision(
                target=RouteTarget.PAUSE_ASK_USER,
                selected_device_id=None,
                reason="no eligible local device online; pause and ask user before cloud fallback",
                provenance={
                    "execution_plane": "paused_pending_user_consent",
                    "capability": req.required_capability,
                    "routing_policy": policy.value if policy is not None else "prefer_local_ask_cloud",
                    "changes_privacy_or_billing": req.changes_privacy_or_billing_on_cloud,
                },
            )

        if req.allow_cloud_fallback:
            return RoutingDecision(
                target=RouteTarget.CLOUD_FALLBACK,
                selected_device_id=None,
                reason="no eligible local device online; falling back safely to cloud",
                provenance={
                    "execution_plane": "cloud",
                    "capability": req.required_capability,
                    "routing_policy": policy.value if policy is not None else "prefer_local_allow_cloud",
                },
            )

        return RoutingDecision(
            target=RouteTarget.REJECTED,
            selected_device_id=None,
            reason="no eligible local device and cloud fallback disallowed or USB required",
            provenance={"capability": req.required_capability},
        )


@dataclass
class TaskHandoffRecord:
    task_id: str
    tenant_id: str
    owner_id: str
    active_device_id: str
    workspace_revision: str
    handoff_revision: int
    checkpoint_id: str
    artifact_ids: tuple[str, ...] = ()
    has_unknown_effect: bool = False
    workspace_id: str = ""
    run_id: str | None = None
    routing_policy: RoutingPolicy = RoutingPolicy.LOCAL_ONLY
    checkpoint_sha256: str = ""
    artifact_refs: tuple[dict[str, Any], ...] = ()
    status: str = "ACTIVE"


class CrossDeviceHandoffManager:
    """Manages CAS-fenced task handoff across devices while blocking secret/USB/process transfer and unresolved UNKNOWN effects."""

    def __init__(self) -> None:
        self._records: dict[str, TaskHandoffRecord] = {}

    def register(self, record: TaskHandoffRecord) -> None:
        self._records[record.task_id] = record

    def handoff(
        self,
        *,
        task_id: str,
        tenant_id: str,
        owner_id: str,
        from_device_id: str,
        to_device_id: str,
        expected_revision: int,
        new_checkpoint_id: str,
        transfer_payload: dict[str, object],
    ) -> TaskHandoffRecord:
        rec = self._records.get(task_id)
        if rec is None:
            raise HandoffError(f"task {task_id!r} not found")
        if rec.tenant_id != tenant_id or rec.owner_id != owner_id:
            raise HandoffError("tenant/owner mismatch on handoff")
        if rec.active_device_id != from_device_id:
            raise HandoffError(f"stale device {from_device_id!r}; active owner is {rec.active_device_id!r}")
        if rec.handoff_revision != expected_revision:
            raise HandoffError(f"CAS revision mismatch: expected {expected_revision}, got {rec.handoff_revision}")
        if rec.has_unknown_effect:
            raise HandoffError("cannot hand off task with unresolved UNKNOWN effect; reconcile first")

        _validate_no_forbidden_keys(transfer_payload)

        updated = TaskHandoffRecord(
            task_id=rec.task_id,
            tenant_id=rec.tenant_id,
            owner_id=rec.owner_id,
            active_device_id=to_device_id,
            workspace_revision=rec.workspace_revision,
            handoff_revision=rec.handoff_revision + 1,
            checkpoint_id=new_checkpoint_id,
            artifact_ids=rec.artifact_ids,
            has_unknown_effect=False,
            workspace_id=rec.workspace_id,
            run_id=rec.run_id,
            routing_policy=rec.routing_policy,
            checkpoint_sha256=rec.checkpoint_sha256,
            artifact_refs=rec.artifact_refs,
            status=rec.status,
        )
        self._records[task_id] = updated
        return updated


class PostgresDeviceRoutingStore:
    """PostgreSQL-backed authority for live device capability ads, routing decisions, and CAS-fenced task handoffs (SPEC-GAP-0095)."""

    def __init__(self, db: Database, *, router: LocalCloudRouter | None = None) -> None:
        self.db = db
        self.router = router or LocalCloudRouter()

    def publish_capability_ad(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        device_id: str,
        capability_revision: int,
        advertised_capabilities: Sequence[str],
        os_name: str = "windows",
        sdk_tags: Sequence[str] = (),
        has_gpu: bool = False,
        usb_devices: Sequence[str] = (),
        free_ram_mb: int = 2048,
        healthy: bool = True,
        lease_ttl_s: int = 120,
    ) -> dict[str, Any]:
        if capability_revision < 0:
            raise ValueError("capability_revision must be >= 0")
        if free_ram_mb < 0:
            raise ValueError("free_ram_mb must be >= 0")
        if lease_ttl_s <= 0 or lease_ttl_s > 3600:
            raise ValueError("lease_ttl_s must be in 1..3600")
        clean_os = os_name.strip().lower()[:64] or "windows"
        caps = sorted({str(c).strip() for c in advertised_capabilities if str(c).strip()})
        sdks = sorted({str(s).strip() for s in sdk_tags if str(s).strip()})
        usbs = sorted({str(u).strip() for u in usb_devices if str(u).strip()})
        lease_until = datetime.now(UTC) + timedelta(seconds=lease_ttl_s)

        with self.db.tx(tenant=tenant_id) as c:
            dev = c.execute(
                "SELECT id, revoked, emergency_stopped, paused, capability_revision"
                " FROM agent.device_identities"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s FOR UPDATE",
                (tenant_id, owner_user_id, device_id),
            ).fetchone()
            if dev is None:
                raise HandoffError("DEVICE_NOT_FOUND")
            if dev["revoked"]:
                raise HandoffError("DEVICE_REVOKED")
            if dev["emergency_stopped"]:
                raise HandoffError("DEVICE_EMERGENCY_STOPPED")
            cur_rev = int(dev["capability_revision"])
            if capability_revision < cur_rev:
                raise HandoffError(f"STALE_CAPABILITY_REVISION:{capability_revision}<{cur_rev}")
            row = c.execute(
                """
                UPDATE agent.device_identities
                   SET advertised_capabilities = %s,
                       capability_revision = %s,
                       os_name = %s,
                       sdk_tags = %s,
                       has_gpu = %s,
                       usb_devices = %s,
                       free_ram_mb = %s,
                       healthy = %s,
                       presence_lease_expires_at = %s,
                       online = true,
                       last_seen_at = now(),
                       updated_at = now()
                 WHERE tenant_id = %s AND owner_user_id = %s AND device_id = %s
                RETURNING device_id, workspace_id, advertised_capabilities, capability_revision,
                          os_name, sdk_tags, has_gpu, usb_devices, free_ram_mb,
                          healthy, online, presence_lease_expires_at
                """,
                (
                    caps,
                    capability_revision,
                    clean_os,
                    sdks,
                    bool(has_gpu),
                    usbs,
                    int(free_ram_mb),
                    bool(healthy),
                    lease_until,
                    tenant_id,
                    owner_user_id,
                    device_id,
                ),
            ).fetchone()
        assert row is not None
        return {
            "deviceId": str(row["device_id"]),
            "workspaceId": str(row["workspace_id"]),
            "advertisedCapabilities": list(row["advertised_capabilities"] or []),
            "capabilityRevision": int(row["capability_revision"]),
            "osName": str(row["os_name"]),
            "sdkTags": list(row["sdk_tags"] or []),
            "hasGpu": bool(row["has_gpu"]),
            "usbDevices": list(row["usb_devices"] or []),
            "freeRamMb": int(row["free_ram_mb"]),
            "healthy": bool(row["healthy"]),
            "online": bool(row["online"]),
            "presenceLeaseExpiresAt": row["presence_lease_expires_at"].isoformat()
            if row["presence_lease_expires_at"] is not None
            else None,
        }

    def list_device_ads(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str | None = None,
    ) -> list[DeviceCapabilityAd]:
        with self.db.tx(tenant=tenant_id) as c:
            params: list[Any] = [tenant_id, owner_user_id]
            ws_clause = ""
            if workspace_id is not None:
                ws_clause = " AND workspace_id = %s"
                params.append(workspace_id)
            devs = c.execute(
                f"""
                SELECT device_id, workspace_id, os_name, sdk_tags, has_gpu, usb_devices,
                       free_ram_mb, online, healthy, paused, emergency_stopped, revoked,
                       advertised_capabilities, capability_revision,
                       (presence_lease_expires_at IS NULL OR presence_lease_expires_at > clock_timestamp()) AS lease_valid
                  FROM agent.device_identities
                 WHERE tenant_id = %s AND owner_user_id = %s{ws_clause}
                 ORDER BY device_id ASC
                """,
                tuple(params),
            ).fetchall()
            consents = c.execute(
                """
                SELECT device_id, capability_kind
                  FROM agent.device_consents
                 WHERE tenant_id = %s AND owner_user_id = %s
                   AND granted = true
                   AND revoked_at IS NULL
                   AND (expires_at IS NULL OR expires_at > clock_timestamp())
                """,
                (tenant_id, owner_user_id),
            ).fetchall()

        granted_by_dev: dict[str, set[str]] = {}
        for row in consents:
            granted_by_dev.setdefault(str(row["device_id"]), set()).add(str(row["capability_kind"]))

        ads: list[DeviceCapabilityAd] = []
        for d in devs:
            did = str(d["device_id"])
            granted = granted_by_dev.get(did, set())
            advertised = set(d["advertised_capabilities"] or [])
            # Live advertised capabilities intersect with granted consents; if device has advertised caps,
            # only mutually advertised & granted capabilities are routable.
            effective_caps = (granted & advertised) if advertised else granted
            is_stopped = bool(d["revoked"]) or bool(d["emergency_stopped"]) or bool(d["paused"])
            if bool(d["emergency_stopped"]):
                self.router.emergency_stop(did)
            else:
                self.router.clear_emergency_stop(did)
            ads.append(
                DeviceCapabilityAd(
                    device_id=did,
                    tenant_id=tenant_id,
                    owner_id=owner_user_id,
                    os_name=str(d["os_name"] or "windows"),
                    sdk_tags=frozenset(d["sdk_tags"] or ()),
                    has_gpu=bool(d["has_gpu"]),
                    usb_devices=frozenset(d["usb_devices"] or ()),
                    free_ram_mb=int(d["free_ram_mb"]),
                    online=bool(d["online"]) and not bool(d["paused"]),
                    healthy=bool(d["healthy"]),
                    revoked=is_stopped,
                    permitted_capabilities=frozenset(effective_caps),
                    capability_revision=int(d["capability_revision"]),
                    presence_lease_valid=bool(d["lease_valid"]),
                    workspace_id=str(d["workspace_id"]),
                )
            )
        return ads

    def route_for_task(
        self,
        *,
        req: ExecutionRequirement,
        task_id: str | None = None,
    ) -> RoutingDecision:
        ads = self.list_device_ads(
            tenant_id=req.tenant_id,
            owner_user_id=req.owner_id,
            workspace_id=req.workspace_id,
        )
        decision = self.router.route(req=req, devices=ads)
        if task_id is not None and is_uuid7(task_id):
            payload = {
                "target": decision.target.value,
                "selectedDeviceId": decision.selected_device_id,
                "reason": decision.reason,
                "provenance": decision.provenance,
            }
            new_status = "PAUSED_NEEDS_USER" if decision.target == RouteTarget.PAUSE_ASK_USER else None
            with self.db.tx(tenant=req.tenant_id) as c:
                if new_status is not None:
                    c.execute(
                        """
                        UPDATE agent.device_task_handoffs
                           SET last_routing_decision_json = %s::jsonb,
                               status = %s,
                               updated_at = now()
                         WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                        """,
                        (json.dumps(payload), new_status, req.tenant_id, req.owner_id, task_id),
                    )
                else:
                    c.execute(
                        """
                        UPDATE agent.device_task_handoffs
                           SET last_routing_decision_json = %s::jsonb,
                               updated_at = now()
                         WHERE tenant_id = %s AND owner_user_id = %s AND task_id = %s
                        """,
                        (json.dumps(payload), req.tenant_id, req.owner_id, task_id),
                    )
        return decision

    @staticmethod
    def _row_to_record(row: Mapping[str, Any]) -> TaskHandoffRecord:
        refs_raw = row.get("artifact_refs_json") or []
        refs = tuple(dict(r) for r in refs_raw if isinstance(r, Mapping))
        return TaskHandoffRecord(
            task_id=str(row["task_id"]),
            tenant_id=str(row["tenant_id"]),
            owner_id=str(row["owner_user_id"]),
            active_device_id=str(row["active_device_id"] or ""),
            workspace_revision=str(row["workspace_revision"]),
            handoff_revision=int(row["handoff_revision"]),
            checkpoint_id=str(row["checkpoint_id"]),
            artifact_ids=tuple(str(r.get("artifactId") or "") for r in refs),
            has_unknown_effect=(str(row["status"]) == "RECONCILIATION_REQUIRED"),
            workspace_id=str(row["workspace_id"]),
            run_id=str(row["run_id"]) if row.get("run_id") is not None else None,
            routing_policy=RoutingPolicy(str(row["routing_policy"])),
            checkpoint_sha256=str(row["checkpoint_sha256"]),
            artifact_refs=refs,
            status=str(row["status"]),
        )

    def register_task_handoff(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        task_id: str,
        active_device_id: str | None,
        workspace_revision: str,
        checkpoint_id: str,
        checkpoint_sha256: str,
        artifact_refs: Sequence[Mapping[str, Any]] = (),
        routing_policy: RoutingPolicy = RoutingPolicy.LOCAL_ONLY,
        run_id: str | None = None,
    ) -> TaskHandoffRecord:
        cp_sha = checkpoint_sha256.strip().lower()
        if not _HEX64_RE.match(cp_sha):
            raise HandoffError("checkpoint_sha256 must be a valid 64-hex SHA-256 digest")
        validated_refs = _validate_artifact_refs(artifact_refs, expected_workspace_id=workspace_id)
        with self.db.tx(tenant=tenant_id) as c:
            task = c.execute(
                "SELECT workspace_id, owner_user_id FROM agent.tasks WHERE tenant_id=%s AND id=%s",
                (tenant_id, task_id),
            ).fetchone()
            if task is None or str(task["owner_user_id"]) != owner_user_id or str(task["workspace_id"]) != workspace_id:
                raise HandoffError("TASK_SCOPE_MISMATCH")
            if active_device_id is not None:
                dev = c.execute(
                    "SELECT revoked, emergency_stopped, paused FROM agent.device_identities"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND device_id=%s",
                    (tenant_id, owner_user_id, workspace_id, active_device_id),
                ).fetchone()
                if dev is None:
                    raise HandoffError("DEVICE_NOT_FOUND")
                if dev["revoked"] or dev["emergency_stopped"] or dev["paused"]:
                    raise HandoffError("DEVICE_STOPPED_OR_PAUSED")
            row = c.execute(
                """
                INSERT INTO agent.device_task_handoffs (
                  tenant_id, task_id, owner_user_id, workspace_id, run_id,
                  active_device_id, routing_policy, workspace_revision,
                  handoff_revision, checkpoint_id, checkpoint_sha256,
                  artifact_refs_json, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s::jsonb, 'ACTIVE')
                RETURNING *
                """,
                (
                    tenant_id,
                    task_id,
                    owner_user_id,
                    workspace_id,
                    run_id,
                    active_device_id,
                    routing_policy.value,
                    workspace_revision,
                    checkpoint_id,
                    cp_sha,
                    json.dumps(validated_refs),
                ),
            ).fetchone()
        assert row is not None
        return self._row_to_record(row)

    def get_task_handoff(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        task_id: str,
    ) -> TaskHandoffRecord | None:
        with self.db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.device_task_handoffs WHERE tenant_id=%s AND owner_user_id=%s AND task_id=%s",
                (tenant_id, owner_user_id, task_id),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_record(row)

    def handoff_task(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        task_id: str,
        from_device_id: str,
        to_device_id: str,
        expected_revision: int,
        new_checkpoint_id: str,
        new_checkpoint_sha256: str,
        artifact_refs: Sequence[Mapping[str, Any]] | None = None,
        transfer_payload: Mapping[str, Any] | None = None,
        grant_expires_at_ms: int | None = None,
    ) -> TaskHandoffRecord:
        if grant_expires_at_ms is not None and int(grant_expires_at_ms) <= int(time.time() * 1000):
            raise HandoffError("EXPIRED_GRANT")
        cp_sha = new_checkpoint_sha256.strip().lower()
        if not _HEX64_RE.match(cp_sha):
            raise HandoffError("new_checkpoint_sha256 must be a valid 64-hex SHA-256 digest")
        if transfer_payload is not None:
            _validate_no_forbidden_keys(transfer_payload)

        with self.db.tx(tenant=tenant_id) as c:
            rec = c.execute(
                "SELECT * FROM agent.device_task_handoffs WHERE tenant_id=%s AND task_id=%s FOR UPDATE",
                (tenant_id, task_id),
            ).fetchone()
            if rec is None:
                raise HandoffError(f"task {task_id!r} not found")
            if str(rec["owner_user_id"]) != owner_user_id:
                raise HandoffError("OWNER_MISMATCH_ON_HANDOFF")
            if str(rec["active_device_id"] or "") != from_device_id:
                raise HandoffError(
                    f"stale device {from_device_id!r}; active owner is {str(rec['active_device_id'] or '')!r}"
                )
            if int(rec["handoff_revision"]) != int(expected_revision):
                raise HandoffError(
                    f"CAS revision mismatch: expected {expected_revision}, got {int(rec['handoff_revision'])}"
                )

            workspace_id = str(rec["workspace_id"])
            validated_refs = (
                _validate_artifact_refs(artifact_refs, expected_workspace_id=workspace_id)
                if artifact_refs is not None
                else list(rec["artifact_refs_json"] or [])
            )

            # Check canonical Effect/Dispatch authority for any unresolved UNKNOWN / SENDING / DISPATCHED effects.
            unresolved_dispatch = c.execute(
                """
                SELECT d.id, d.status
                  FROM agent.device_dispatches d
                  JOIN agent.tool_intents ti
                    ON ti.tenant_id = d.tenant_id AND ti.id = d.tool_intent_id
                 WHERE d.tenant_id = %s
                   AND ti.task_id = %s
                   AND d.status IN ('UNKNOWN', 'DISPATCHED')
                 LIMIT 1
                """,
                (tenant_id, task_id),
            ).fetchone()
            unresolved_intent = c.execute(
                """
                SELECT id, status_code
                  FROM agent.tool_intents
                 WHERE tenant_id = %s
                   AND task_id = %s
                   AND status_code IN ('UNKNOWN', 'SENDING')
                 LIMIT 1
                """,
                (tenant_id, task_id),
            ).fetchone()
            if unresolved_dispatch is not None or unresolved_intent is not None:
                c.execute(
                    "UPDATE agent.device_task_handoffs SET status='RECONCILIATION_REQUIRED', updated_at=now()"
                    " WHERE tenant_id=%s AND task_id=%s",
                    (tenant_id, task_id),
                )
                raise HandoffError("UNRESOLVED_UNKNOWN_EFFECT: reconcile before handoff")

            # Verify target device authority, owner/workspace binding, health, online, and presence lease.
            target_dev = c.execute(
                """
                SELECT online, healthy, paused, emergency_stopped, revoked,
                       (presence_lease_expires_at IS NULL OR presence_lease_expires_at > clock_timestamp()) AS lease_valid
                  FROM agent.device_identities
                 WHERE tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND device_id = %s
                 FOR SHARE
                """,
                (tenant_id, owner_user_id, workspace_id, to_device_id),
            ).fetchone()
            if target_dev is None:
                raise HandoffError("TARGET_DEVICE_NOT_FOUND_OR_SCOPE_MISMATCH")
            if target_dev["revoked"]:
                raise HandoffError("TARGET_DEVICE_REVOKED")
            if target_dev["emergency_stopped"]:
                raise HandoffError("TARGET_DEVICE_EMERGENCY_STOPPED")
            if target_dev["paused"]:
                raise HandoffError("TARGET_DEVICE_PAUSED")
            if not target_dev["online"] or not target_dev["healthy"] or not target_dev["lease_valid"]:
                raise HandoffError("TARGET_DEVICE_OFFLINE_OR_UNHEALTHY")

            updated = c.execute(
                """
                UPDATE agent.device_task_handoffs
                   SET active_device_id = %s,
                       handoff_revision = handoff_revision + 1,
                       checkpoint_id = %s,
                       checkpoint_sha256 = %s,
                       artifact_refs_json = %s::jsonb,
                       status = 'ACTIVE',
                       updated_at = now()
                 WHERE tenant_id = %s AND task_id = %s AND handoff_revision = %s
                RETURNING *
                """,
                (
                    to_device_id,
                    new_checkpoint_id,
                    cp_sha,
                    json.dumps(validated_refs),
                    tenant_id,
                    task_id,
                    expected_revision,
                ),
            ).fetchone()
            if updated is None:
                raise HandoffError("CAS_CONFLICT")
        return self._row_to_record(updated)


@dataclass(frozen=True)
class ScreenshotRoiRequest:
    """Typed backend/device contract for screenshot ROI selection without touching general client UI."""

    session_id: str
    device_id: str
    x: int
    y: int
    width: int
    height: int

    def __post_init__(self) -> None:
        if self.x < 0 or self.y < 0 or self.width <= 0 or self.height <= 0:
            raise ValueError("invalid ROI coordinates")
