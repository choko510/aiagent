"""Tool Gateway executor for paired local devices (`device_inspect_readonly` & `device_action`).

Default-OFF (`AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=0`) and fail-closed in production
unless isolation + device gateway attestations are verified. Enforces tenant/owner/
workspace/claim/consent/window fencing, single-use permit nonces, emergency stop
checks, and preserves UNKNOWN effect semantics on lost ACK / timeout.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aiagent_core import config, control
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_domain import is_uuid7, sha256_hex, uuid7

from . import device_gates as _GATES
from .device_dispatch import (
    ActiveDeviceRegistry,
    DeviceAuthoritySigner,
    DeviceDispatcher,
    DeviceDispatchError,
    DeviceOutcomeUnknown,
    RpcDeviceDispatcher,
    build_signed_grant_and_permit,
    verify_device_signed_receipt,
)
from .device_routing import (
    ExecutionRequirement,
    LocalCloudRouter,
    PostgresDeviceRoutingStore,
    RouteTarget,
    RoutingPolicy,
)
from .executors import Destination, ExecutorFailed, ExecutorUnknown, valid_receipt

DeviceProductionGateStatus = _GATES.DeviceProductionGateStatus
RpcKeyConfigError = _GATES.RpcKeyConfigError
SigningKeyConfigError = _GATES.SigningKeyConfigError
is_valid_gateway_endpoint = _GATES.is_valid_gateway_endpoint
resolve_control_signing_key = _GATES.resolve_control_signing_key
resolve_rpc_key_for_caller = _GATES.resolve_rpc_key_for_caller
resolve_rpc_keys = _GATES.resolve_rpc_keys

_CAPABILITY_BY_OP: dict[str, str] = {
    "desktop_enumerate_windows": "desktop_enumerate",
    "desktop_capture_roi": "desktop_capture_roi",
    "cua_inspect": "cua_inspect",
    "cua_get_window_state": "cua_inspect",
    "chrome_inspect": "chrome_inspect",
    "chrome_tab_inspect": "chrome_inspect",
    "project_discover": "project_discover",
    "android_list_devices": "android_adb",
    "android_logcat_readonly": "android_adb",
    "desktop_input": "desktop_input",
    "cua_action": "cua_action",
    "chrome_action": "chrome_action",
    "build_recipe": "build_recipe",
    "android_install": "android_adb",
    "android_launch": "android_adb",
    "native_read_file": "workspace_read_native",
    "native_read_file_range": "workspace_read_native",
    "native_search_text": "workspace_read_native",
    "native_find_files": "workspace_read_native",
    "native_list_directory": "workspace_read_native",
    "native_file_metadata": "workspace_read_native",
    "native_count_lines": "workspace_read_native",
    "native_disk_usage": "workspace_read_native",
    "native_sort_lines": "workspace_read_native",
    "native_unique_lines": "workspace_read_native",
    "native_compare_files": "workspace_read_native",
    "native_batch_readonly": "workspace_read_native",
}

_NATIVE_WORKSPACE_READONLY_OPS = frozenset(
    {
        "native_read_file",
        "native_read_file_range",
        "native_search_text",
        "native_find_files",
        "native_list_directory",
        "native_file_metadata",
        "native_count_lines",
        "native_disk_usage",
        "native_sort_lines",
        "native_unique_lines",
        "native_compare_files",
        "native_batch_readonly",
    }
)

_WINDOW_BOUND_OPS = frozenset(
    {
        "desktop_capture_roi",
        "cua_inspect",
        "cua_get_window_state",
        "desktop_input",
        "cua_action",
    }
)

_CUA_READONLY_INNER_OPS = frozenset({"list_windows", "get_window_state"})
_POLICY_STRICTNESS: dict[RoutingPolicy, int] = {
    RoutingPolicy.LOCAL_ONLY: 3,
    RoutingPolicy.PREFER_LOCAL_ASK_CLOUD: 2,
    RoutingPolicy.PREFER_LOCAL_ALLOW_CLOUD: 1,
    RoutingPolicy.CLOUD_ONLY: 0,
}

# R9-02: Explicit local -> cloud capability convertibility table.
# USB/ADB (android_*) and local Windows GUI / authenticated local browser writes (desktop_*, cua_*, chrome_action)
# are intentionally excluded and MUST fail closed if cloud fallback is attempted.
_CLOUD_CONVERTIBLE_OPS: dict[str, str] = {
    "build_recipe": "sandbox_cell",
    "project_discover": "sandbox_cell",
    "native_read_file": "sandbox_cell",
    "native_read_file_range": "sandbox_cell",
    "native_list_directory": "sandbox_cell",
}

# R9-04: Maximum allowed inline screenshot base64 size in WSS result (large PNGs must use artifact transport).
_MAX_INLINE_SCREENSHOT_B64_BYTES = 32 * 1024


def _validate_typed_operation_payload(operation: str, args: Mapping[str, Any]) -> None:
    """R8-01: Strictly enforce read-only outer operation vs inner typed payload authority pre-send."""
    if operation in ("cua_inspect", "cua_get_window_state") and "call" in args and args.get("call") is not None:
        call = args.get("call")
        if not isinstance(call, Mapping):
            raise ExecutorFailed("CUA_READONLY_OP_CANNOT_EXECUTE_WRITE_CALL")
        inner_op = str(call.get("op") or "").strip().lower()
        if inner_op not in _CUA_READONLY_INNER_OPS:
            raise ExecutorFailed("CUA_READONLY_OP_CANNOT_EXECUTE_WRITE_CALL")
    if (
        operation in ("chrome_inspect", "chrome_tab_inspect")
        and "chromeOp" in args
        and args.get("chromeOp") is not None
    ):
        chrome_op = args.get("chromeOp")
        if not isinstance(chrome_op, Mapping):
            raise ExecutorFailed("CHROME_INSPECT_MUST_BE_READONLY")
        raw_op = chrome_op.get("op")
        raw_kind = chrome_op.get("kind")
        if raw_op is not None and str(raw_op).strip().lower() != "read":
            raise ExecutorFailed("CHROME_INSPECT_MUST_BE_READONLY")
        if raw_kind is not None and str(raw_kind).strip().lower() != "read":
            raise ExecutorFailed("CHROME_INSPECT_MUST_BE_READONLY")
        if raw_op is None and raw_kind is None:
            raise ExecutorFailed("CHROME_INSPECT_MUST_BE_READONLY")


def _valid_trusted_proxy_cidrs(raw: str | None) -> bool:
    try:
        return len(_GATES.parse_trusted_proxy_cidrs(raw)) > 0
    except ValueError:
        return False


def evaluate_device_production_gates(
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    require_signed_receipt: bool | None = None,
    service_role: str = "all",
) -> Any:
    """Evaluate all R6/R10/R11 production activation gates fail-closed via canonical `device_gateway.gates`."""
    e = env if env is not None else os.environ
    eff_profile = (profile if profile is not None else config.profile(e)).strip().lower()
    return _GATES.evaluate_device_production_gates(
        profile=eff_profile,
        env=e,
        require_signed_receipt=require_signed_receipt,
        service_role=service_role,  # type: ignore[arg-type]
    )


def device_real_drivers_enabled(*, profile: str | None = None, service_role: str = "tool_gateway") -> tuple[bool, str]:
    """Return `(allowed, reason)`. Default-OFF everywhere; production requires explicit opt-in and all R6/R11 gates."""
    status = evaluate_device_production_gates(profile=profile, service_role=service_role)
    if not status.real_drivers_enabled:
        return False, "DEVICE_REAL_DRIVERS_DISABLED"
    if status.profile != "production":
        return True, "ok"
    if not status.device_enabled:
        return False, "DEVICE_PRODUCTION_DISABLED"
    if not status.allowed:
        return False, f"DEVICE_PRODUCTION_GATES_UNMET:{','.join(status.remaining_gates)}"
    return True, "ok"


def device_gateway_wired(*, env: Mapping[str, str] | None = None, caller: str = "tool_gateway") -> bool:
    """True only when cross-process Device Gateway relay endpoint + valid caller RPC key are configured."""
    e = env if env is not None else os.environ
    if not is_valid_gateway_endpoint(e.get("AIAGENT_DEVICE_GATEWAY_ENDPOINT")):
        return False
    try:
        return resolve_rpc_key_for_caller(caller, env=e, required=True) is not None
    except RpcKeyConfigError:
        return False


def device_tool_surface_allowed(
    *,
    profile: str | None = None,
    wired: bool | None = None,
) -> tuple[bool, str]:
    """Shared fail-closed admission check for `device_inspect_readonly` and `device_action`."""
    allowed, reason = device_real_drivers_enabled(profile=profile)
    if not allowed:
        return False, reason
    is_wired = wired if wired is not None else device_gateway_wired()
    if not is_wired:
        return False, "DEVICE_GATEWAY_UNWIRED"
    return True, "ok"


class CanonicalCloudFallbackHandler:
    """Production Cloud Fallback handler reusing existing Cloud Sandbox Cell / Browser executors (R9-02).

    Never fabricates synthetic receipts from `effect_key`; delegates to the canonical cloud executor
    in the production composition map and returns its real execution receipt and output.
    """

    def __init__(self, executors_map: dict[str, Any]) -> None:
        self._executors = executors_map

    @staticmethod
    def _build_sandbox_args(operation: str, args: dict[str, Any]) -> dict[str, Any]:
        cwd = str(args.get("cwdRelative") or ".")
        if cwd.startswith("/") or ".." in Path(cwd).parts:
            raise ExecutorFailed("INVALID_CLOUD_FALLBACK_CWD")
        if operation == "build_recipe":
            recipe = str(args.get("recipe") or "").strip().lower()
            recipe_argv: dict[str, list[str]] = {
                "cargo_test": ["cargo", "test", "--no-fail-fast"],
                "cargo_check": ["cargo", "check"],
                "pytest": ["pytest", "-q"],
                "npm_test": ["npm", "test"],
            }
            if recipe not in recipe_argv:
                raise ExecutorFailed("UNSUPPORTED_CLOUD_BUILD_RECIPE")
            return {"argv": recipe_argv[recipe], "cwdRelative": cwd}
        if operation == "project_discover":
            return {"argv": ["ls", "-la"], "cwdRelative": cwd}
        if operation in _NATIVE_WORKSPACE_READONLY_OPS:
            payload = args.get("nativePayload")
            rel_path = str(payload.get("path") or ".") if isinstance(payload, dict) else "."
            if rel_path.startswith("/") or ".." in Path(rel_path).parts:
                raise ExecutorFailed("INVALID_CLOUD_FALLBACK_PATH")
            if operation == "native_read_file":
                return {"argv": ["cat", "--", rel_path], "cwdRelative": cwd}
            if operation == "native_read_file_range":
                # W4-I04 / J-FINAL-02: Strictly preserve offset/limit (or startLine/endLine) bounds.
                p_dict = payload if isinstance(payload, dict) else {}
                max_range_bytes = 1_048_576
                if "startLine" in p_dict or "endLine" in p_dict:
                    try:
                        start_line = int(p_dict.get("startLine", 1))
                        end_line = int(p_dict.get("endLine", start_line + 200))
                    except (TypeError, ValueError) as exc:
                        raise ExecutorFailed("INVALID_CLOUD_FALLBACK_RANGE") from exc
                    if start_line < 1 or end_line < start_line or (end_line - start_line + 1) > 5000:
                        raise ExecutorFailed("INVALID_CLOUD_FALLBACK_RANGE")
                    script = (
                        "import itertools, sys; "
                        "s, e = int(sys.argv[2]), int(sys.argv[3]); "
                        "f = open(sys.argv[1], 'r', encoding='utf-8', errors='replace'); "
                        "sys.stdout.write(''.join(itertools.islice(f, s - 1, e)))"
                    )
                    return {
                        "argv": ["python3", "-c", script, rel_path, str(start_line), str(end_line)],
                        "cwdRelative": cwd,
                    }
                try:
                    offset = int(p_dict.get("offset", 0))
                    limit = int(p_dict.get("limit", 65536))
                except (TypeError, ValueError) as exc:
                    raise ExecutorFailed("INVALID_CLOUD_FALLBACK_RANGE") from exc
                if offset < 0 or limit <= 0 or limit > max_range_bytes:
                    raise ExecutorFailed("INVALID_CLOUD_FALLBACK_RANGE")
                script = (
                    "import sys; "
                    "off, lim = int(sys.argv[2]), int(sys.argv[3]); "
                    "f = open(sys.argv[1], 'rb'); f.seek(off); "
                    "sys.stdout.buffer.write(f.read(lim))"
                )
                return {
                    "argv": ["python3", "-c", script, rel_path, str(offset), str(limit)],
                    "cwdRelative": cwd,
                }
            if operation == "native_list_directory":
                return {"argv": ["ls", "-la", "--", rel_path], "cwdRelative": cwd}
            raise ExecutorFailed("OPERATION_NOT_CLOUD_CONVERTIBLE")
        raise ExecutorFailed("OPERATION_NOT_CLOUD_CONVERTIBLE")

    async def __call__(self, effect_key: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        operation = str(args.get("operation") or "")
        target_name = _CLOUD_CONVERTIBLE_OPS.get(operation)
        if target_name is None:
            raise ExecutorFailed("OPERATION_NOT_CLOUD_CONVERTIBLE")
        target_exec = self._executors.get(target_name)
        if target_exec is None:
            if target_name == "sandbox_cell":
                raise ExecutorFailed("INTERNAL_DEPENDENCY_PENDING:CAMP_E_SANDBOX_CELL_UNCONFIGURED")
            raise ExecutorFailed(f"CLOUD_FALLBACK_EXECUTOR_UNCONFIGURED:{target_name}")

        has_ctx = hasattr(target_exec, "context") and isinstance(target_exec.context, dict)
        if has_ctx:
            target_exec.context[effect_key] = dict(ctx)
        try:
            if target_name == "sandbox_cell":
                cloud_args = self._build_sandbox_args(operation, args)
                res = await target_exec.execute(effect_key, cloud_args, None)
                if not isinstance(res, dict) or not res.get("toolAttemptId") or not res.get("outcome"):
                    raise ExecutorFailed("CLOUD_FALLBACK_MISSING_CANONICAL_RECEIPT")
                out_digest = sha256_hex(res)[:24]
                return {
                    "receipt": f"sandbox-cell:{res['toolAttemptId']}:{out_digest}"[:120],
                    "cloudExecutor": "sandbox_cell",
                    "toolAttemptId": str(res["toolAttemptId"]),
                    "outcome": str(res["outcome"]),
                    "result": res,
                }
            raise ExecutorFailed("OPERATION_NOT_CLOUD_CONVERTIBLE")
        finally:
            if has_ctx:
                target_exec.context.pop(effect_key, None)


class DeviceExecutor:
    """Executes admitted `device_inspect_readonly` and `device_action` intents via `DeviceDispatcher`."""

    def __init__(
        self,
        db: Database,
        *,
        dispatcher: DeviceDispatcher | None = None,
        signer: DeviceAuthoritySigner | None = None,
        cloud_fallback_handler: Any = None,
    ) -> None:
        self.db = db
        self.dispatcher_wired: bool = dispatcher is not None
        self.dispatcher: DeviceDispatcher = dispatcher or ActiveDeviceRegistry()
        prof = config.profile()
        if signer is not None:
            if prof == "production":
                try:
                    resolved = resolve_control_signing_key(required=True)
                except SigningKeyConfigError as exc:
                    raise RuntimeError(str(exc)) from exc
                assert resolved is not None
                if not isinstance(signer, DeviceAuthoritySigner) or not hmac.compare_digest(
                    signer.public_key_bytes(), resolved.public_key_bytes
                ):
                    raise RuntimeError("DEVICE_CONTROL_SIGNING_KEY_MISMATCH")
            self.signer = signer
        else:
            try:
                resolved = resolve_control_signing_key(required=(prof == "production"))
            except SigningKeyConfigError as exc:
                raise RuntimeError(str(exc)) from exc
            if resolved is not None:
                self.signer = DeviceAuthoritySigner(resolved.to_ed25519_private_key())
            else:
                self.signer = DeviceAuthoritySigner()
        self.context: dict[str, dict[str, Any]] = {}
        self.cloud_fallback_handler = cloud_fallback_handler

    def destination(self) -> Destination | None:
        return None  # Device actions flow over the authenticated device WSS channel, not HTTP proxy egress.

    def bind_request(self, tool: str, args: dict[str, Any], *, claim: Claim) -> dict[str, Any]:
        """Bind target device, operation, and window/workspace/APK identity into request hash before approval."""
        if not self.dispatcher_wired:
            raise ExecutorFailed("DEVICE_REAL_DRIVERS_UNWIRED")
        device_id = str(args.get("deviceId") or "")
        operation = str(args.get("operation") or "")
        if operation not in _CAPABILITY_BY_OP:
            raise ExecutorFailed("INVALID_DEVICE_OPERATION")
        _validate_typed_operation_payload(operation, args)
        if device_id in ("", "auto") and bool(args.get("autoRoute") or device_id == "auto"):
            cap_kind = _CAPABILITY_BY_OP[operation]
            # R8-05: Resolve canonical workspace & user-approved routing policy from DB (LLM args cannot relax policy).
            with self.db.tx(tenant=claim.tenant_id) as c:
                task_row = c.execute(
                    "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (claim.tenant_id, claim.task_id, claim.owner_user_id),
                ).fetchone()
                if task_row is None:
                    raise ExecutorFailed("SCOPE_REVOKED")
                canonical_ws_id = str(task_row["workspace_id"])
                ho_row = c.execute(
                    "SELECT routing_policy, status, transfer_state FROM agent.device_task_handoffs"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND task_id=%s",
                    (claim.tenant_id, claim.owner_user_id, claim.task_id),
                ).fetchone()
                handoff_in_progress = ho_row is not None and str(ho_row.get("transfer_state") or "COMMITTED") in (
                    "PREPARING",
                    "TRANSFERRED",
                    "VERIFIED",
                    "UNKNOWN",
                )
                has_unresolved = (
                    (
                        ho_row is not None
                        and (
                            str(ho_row.get("status") or "") == "RECONCILIATION_REQUIRED"
                            or str(ho_row.get("transfer_state") or "") == "UNKNOWN"
                        )
                    )
                    or c.execute(
                        "SELECT 1 FROM agent.device_dispatches d"
                        " JOIN agent.tool_intents ti ON ti.tenant_id=d.tenant_id AND ti.id=d.tool_intent_id"
                        " WHERE d.tenant_id=%s AND ti.task_id=%s AND d.status IN ('UNKNOWN','DISPATCHED') LIMIT 1",
                        (claim.tenant_id, claim.task_id),
                    ).fetchone()
                    is not None
                    or c.execute(
                        "SELECT 1 FROM agent.tool_intents"
                        " WHERE tenant_id=%s AND task_id=%s AND status_code IN ('UNKNOWN','SENDING') LIMIT 1",
                        (claim.tenant_id, claim.task_id),
                    ).fetchone()
                    is not None
                )
            db_policy = (
                RoutingPolicy(str(ho_row["routing_policy"]))
                if ho_row is not None and ho_row.get("routing_policy")
                else RoutingPolicy.LOCAL_ONLY
            )
            # LLM args may only request an equally strict or stricter policy, never relax DB policy.
            raw_arg_policy = str(args.get("routingPolicy") or "").strip().lower()
            if raw_arg_policy:
                try:
                    arg_policy = RoutingPolicy(raw_arg_policy)
                except ValueError as exc:
                    raise ExecutorFailed("INVALID_ROUTING_POLICY") from exc
                routing_policy = (
                    arg_policy if _POLICY_STRICTNESS[arg_policy] >= _POLICY_STRICTNESS[db_policy] else db_policy
                )
            else:
                routing_policy = db_policy
            allow_cloud = routing_policy in (
                RoutingPolicy.PREFER_LOCAL_ALLOW_CLOUD,
                RoutingPolicy.CLOUD_ONLY,
            )
            changes_privacy_or_billing = bool(
                args.get("changesPrivacyOrBillingOnCloud", False)
                or routing_policy in (RoutingPolicy.LOCAL_ONLY, RoutingPolicy.PREFER_LOCAL_ASK_CLOUD)
            )
            routing_store = PostgresDeviceRoutingStore(self.db, router=LocalCloudRouter())
            decision = routing_store.route_for_task(
                req=ExecutionRequirement(
                    tenant_id=claim.tenant_id,
                    owner_id=claim.owner_user_id,
                    required_capability=cap_kind,
                    required_os=str(args["requiredOs"]) if args.get("requiredOs") else None,
                    required_sdks=frozenset(str(x) for x in (args.get("requiredSdks") or ())),
                    requires_gpu=bool(args.get("requiresGpu", False)),
                    requires_usb=bool(args.get("requiresUsb", False)),
                    min_ram_mb=int(args.get("minRamMb", 512)),
                    allow_cloud_fallback=allow_cloud and not has_unresolved,
                    workspace_id=canonical_ws_id,
                    routing_policy=routing_policy,
                    changes_privacy_or_billing_on_cloud=changes_privacy_or_billing,
                ),
                task_id=claim.task_id,
            )
            if has_unresolved and decision.target != RouteTarget.LOCAL_DEVICE:
                raise ExecutorFailed("UNRESOLVED_UNKNOWN_EFFECT_BLOCKS_CLOUD_FALLBACK")
            if handoff_in_progress and decision.target != RouteTarget.LOCAL_DEVICE:
                raise ExecutorFailed("HANDOFF_IN_PROGRESS_BLOCKS_CLOUD_FALLBACK")
            if routing_policy == RoutingPolicy.LOCAL_ONLY and decision.target != RouteTarget.LOCAL_DEVICE:
                raise ExecutorFailed("NO_ELIGIBLE_DEVICE")
            if decision.target in (RouteTarget.PAUSE_ASK_USER, RouteTarget.CLOUD_FALLBACK):
                cloud_exec_kind = _CLOUD_CONVERTIBLE_OPS.get(operation)
                if cloud_exec_kind is None or bool(args.get("requiresUsb", False)):
                    raise ExecutorFailed("OPERATION_NOT_CLOUD_CONVERTIBLE")
                if decision.target == RouteTarget.PAUSE_ASK_USER:
                    return {
                        "tool": tool,
                        "deviceId": "cloud_pending_approval",
                        "operation": operation,
                        "workspaceId": canonical_ws_id,
                        "routingTarget": "pause_ask_user",
                        "cloudTargetExecutor": cloud_exec_kind,
                        "routingRequiresApproval": True,
                        "routingReason": decision.reason,
                    }
                return {
                    "tool": tool,
                    "deviceId": "cloud_fallback",
                    "operation": operation,
                    "workspaceId": canonical_ws_id,
                    "routingTarget": "cloud_fallback",
                    "cloudTargetExecutor": cloud_exec_kind,
                    "routingRequiresApproval": False,
                    "routingReason": decision.reason,
                }
            if decision.target != RouteTarget.LOCAL_DEVICE or not decision.selected_device_id:
                raise ExecutorFailed("NO_ELIGIBLE_DEVICE")
            device_id = decision.selected_device_id
            args["deviceId"] = device_id
        if not is_uuid7(device_id):
            raise ExecutorFailed("INVALID_DEVICE_OPERATION")
        if operation in _WINDOW_BOUND_OPS and (not args.get("windowIdentity") or not args.get("windowGeneration")):
            raise ExecutorFailed("WINDOW_BINDING_REQUIRED")
        if operation == "android_install" and (
            not args.get("serial") or not args.get("packageId") or not args.get("apkSha256")
        ):
            raise ExecutorFailed("ANDROID_INSTALL_SCOPE_REQUIRED")
        if operation == "build_recipe" and (not args.get("workspaceId") or not args.get("recipe")):
            raise ExecutorFailed("BUILD_RECIPE_SCOPE_REQUIRED")
        if operation in _NATIVE_WORKSPACE_READONLY_OPS and (
            not args.get("workspaceId") or not isinstance(args.get("nativePayload"), dict)
        ):
            raise ExecutorFailed("NATIVE_WORKSPACE_SCOPE_REQUIRED")
        if operation in ("chrome_tab_inspect", "chrome_action") and (
            not args.get("origin") or not args.get("tabId") or not args.get("documentGeneration")
        ):
            raise ExecutorFailed("CHROME_TAB_BINDING_REQUIRED")
        with self.db.tx(tenant=claim.tenant_id) as c:
            row = c.execute(
                "SELECT device_claim_epoch, paused, emergency_stopped, revoked"
                " FROM agent.device_identities"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                (claim.tenant_id, claim.owner_user_id, device_id),
            ).fetchone()
            if row is None:
                raise ExecutorFailed("DEVICE_NOT_FOUND")
            if row["revoked"] or row["emergency_stopped"] or row["paused"]:
                raise ExecutorFailed("DEVICE_STOPPED_OR_PAUSED")
            claim_epoch = int(row["device_claim_epoch"])
        return {
            "tool": tool,
            "deviceId": device_id,
            "operation": operation,
            "deviceClaimEpoch": claim_epoch,
            "windowIdentity": str(args.get("windowIdentity") or ""),
            "windowGeneration": str(args.get("windowGeneration") or ""),
            "workspaceId": str(args.get("workspaceId") or ""),
            "serial": str(args.get("serial") or ""),
            "packageId": str(args.get("packageId") or ""),
            "apkSha256": str(args.get("apkSha256") or ""),
            **(
                {"nativePayloadSha256": sha256_hex(args["nativePayload"])}
                if operation in _NATIVE_WORKSPACE_READONLY_OPS and isinstance(args.get("nativePayload"), dict)
                else {}
            ),
        }

    def _validate_consent_scope(
        self,
        operation: str,
        args: dict[str, Any],
        scope_json: dict[str, Any],
    ) -> None:
        win_id = str(args.get("windowIdentity") or "")
        win_gen = str(args.get("windowGeneration") or "")
        if operation in _WINDOW_BOUND_OPS:
            allowed_gens = scope_json.get("allowedWindowGenerations")
            allowed_ids = scope_json.get("allowedWindowIdentities")
            if isinstance(allowed_gens, list) and win_gen not in allowed_gens:
                raise ExecutorFailed("WINDOW_IDENTITY_MISMATCH")
            if isinstance(allowed_ids, list) and win_id not in allowed_ids:
                raise ExecutorFailed("WINDOW_IDENTITY_MISMATCH")
            if not isinstance(allowed_gens, list) and not isinstance(allowed_ids, list):
                raise ExecutorFailed("WINDOW_CONSENT_SCOPE_MISSING")

        if operation in ("project_discover", "build_recipe") or operation in _NATIVE_WORKSPACE_READONLY_OPS:
            ws_id = str(args.get("workspaceId") or "")
            allowed_ws = scope_json.get("allowedWorkspaceIds")
            if not ws_id or not isinstance(allowed_ws, list) or ws_id not in allowed_ws:
                raise ExecutorFailed("WORKSPACE_NOT_PERMITTED")

        if operation in ("android_list_devices", "android_logcat_readonly", "android_install", "android_launch"):
            serial = str(args.get("serial") or "")
            pkg = str(args.get("packageId") or "")
            if operation != "android_list_devices":
                allowed_serials = scope_json.get("allowedSerials")
                allowed_pkgs = scope_json.get("allowedPackages")
                if not isinstance(allowed_serials, list) or serial not in allowed_serials:
                    raise ExecutorFailed("ADB_SERIAL_NOT_PERMITTED")
                if not isinstance(allowed_pkgs, list) or pkg not in allowed_pkgs:
                    raise ExecutorFailed("ADB_PACKAGE_NOT_PERMITTED")
            if operation == "android_install":
                approved_digests = scope_json.get("approvedApkDigests")
                apk_sha = str(args.get("apkSha256") or "")
                if not isinstance(approved_digests, dict) or approved_digests.get(pkg) != apk_sha:
                    raise ExecutorFailed("APK_DIGEST_NOT_APPROVED")

        if operation in ("chrome_tab_inspect", "chrome_action"):
            origin = str(args.get("origin") or "")
            tab_id = str(args.get("tabId") or "")
            allowed_origins = scope_json.get("allowedOrigins")
            allowed_tabs = scope_json.get("allowedTabs")
            if not isinstance(allowed_origins, list) or origin not in allowed_origins:
                raise ExecutorFailed("CHROME_ORIGIN_NOT_PERMITTED")
            if isinstance(allowed_tabs, list) and tab_id not in allowed_tabs:
                raise ExecutorFailed("CHROME_TAB_NOT_PERMITTED")

    def _admit_and_mint_tx(
        self,
        ctx: dict[str, Any],
        args: dict[str, Any],
    ) -> tuple[str, str, str, dict[str, Any], bytes | None]:
        claim = Claim(
            tenant_id=str(ctx["tenant_id"]),
            owner_user_id=str(ctx["owner_user_id"]),
            task_id=str(ctx["task_id"]),
            run_id=str(ctx["run_id"]),
            lease_epoch=int(ctx["lease_epoch"]),
            goal_revision=int(ctx["goal_revision"]),
            worker_ref=str(ctx["worker_ref"]),
            restore_incarnation=int(ctx["restore_incarnation"]),
        )
        intent_id = str(ctx["intent_id"])
        attempt_id = str(ctx["attempt_id"])
        device_id = str(args["deviceId"])
        operation = str(args["operation"])
        cap_kind = _CAPABILITY_BY_OP.get(operation)
        if cap_kind is None:
            raise ExecutorFailed("UNKNOWN_DEVICE_OPERATION")
        _validate_typed_operation_payload(operation, args)

        now_ms = int(time.time() * 1000)
        raw_exp = args.get("expiresAtMs")
        if raw_exp is not None:
            exp_ms = int(str(raw_exp))
            if exp_ms <= now_ms:
                raise ExecutorFailed("EXPIRED_PERMIT")

        target_fp = sha256_hex(
            {
                "deviceId": device_id,
                "operation": operation,
                "windowIdentity": str(args.get("windowIdentity") or ""),
                "windowGeneration": str(args.get("windowGeneration") or ""),
                "workspaceId": str(args.get("workspaceId") or ""),
                "serial": str(args.get("serial") or ""),
                "packageId": str(args.get("packageId") or ""),
                "origin": str(args.get("origin") or ""),
                "tabId": str(args.get("tabId") or ""),
            }
        )
        args_sha = sha256_hex(args)

        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                control.check_current(c, claim)
            except control.ControlError as exc:
                raise ExecutorFailed(exc.code) from exc
            task = c.execute(
                "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (claim.tenant_id, claim.task_id, claim.owner_user_id),
            ).fetchone()
            if task is None:
                raise ExecutorFailed("SCOPE_REVOKED")
            workspace_id = str(task["workspace_id"])
            if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, workspace_id):
                raise ExecutorFailed("SCOPE_REVOKED")

            # R8-02: Canonical lock order (device_task_handoffs FOR SHARE -> device_identities FOR SHARE)
            handoff_revision: int | None = None
            has_ho_tbl = c.execute("SELECT to_regclass('agent.device_task_handoffs') AS reg", ()).fetchone()
            if has_ho_tbl and has_ho_tbl["reg"] is not None:
                ho = c.execute(
                    "SELECT active_device_id, handoff_revision, status, transfer_state"
                    " FROM agent.device_task_handoffs"
                    " WHERE tenant_id=%s AND task_id=%s FOR SHARE",
                    (claim.tenant_id, claim.task_id),
                ).fetchone()
                if ho is not None:
                    if str(ho["status"]) == "RECONCILIATION_REQUIRED" or str(
                        ho.get("transfer_state") or "COMMITTED"
                    ) in (
                        "PREPARING",
                        "TRANSFERRED",
                        "VERIFIED",
                        "UNKNOWN",
                    ):
                        raise ExecutorFailed("HANDOFF_IN_PROGRESS_OR_RECONCILIATION_REQUIRED")
                    if ho["active_device_id"] is not None and str(ho["active_device_id"]) != device_id:
                        raise ExecutorFailed("STALE_HANDOFF_DEVICE")
                    handoff_revision = int(ho["handoff_revision"])

            # R8-04: Production NEVER treats NULL presence_lease_expires_at as valid.
            lease_sql = (
                "(presence_lease_expires_at IS NOT NULL AND presence_lease_expires_at > clock_timestamp()) AS lease_valid"
                if config.profile() == "production"
                else "(presence_lease_expires_at IS NULL OR presence_lease_expires_at > clock_timestamp()) AS lease_valid"
            )
            dev = c.execute(
                f"SELECT *, {lease_sql}"
                " FROM agent.device_identities"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND device_id=%s FOR SHARE",
                (claim.tenant_id, claim.owner_user_id, workspace_id, device_id),
            ).fetchone()
            if dev is None:
                raise ExecutorFailed("DEVICE_NOT_FOUND")
            if dev["revoked"]:
                raise ExecutorFailed("DEVICE_REVOKED")
            if dev["emergency_stopped"]:
                raise ExecutorFailed("DEVICE_EMERGENCY_STOPPED")
            if dev["paused"]:
                raise ExecutorFailed("DEVICE_PAUSED")
            if not dev["online"] or not dev.get("lease_valid", True):
                raise ExecutorFailed("DEVICE_OFFLINE")
            # R8-04: Re-verify Cloud Consent ∩ Local Capability immediately before dispatch admission.
            adv_caps = set(dev.get("advertised_capabilities") or [])
            cap_rev = int(dev.get("capability_revision") or 0)
            if (
                (config.profile() == "production" or cap_rev > 0)
                and cap_kind not in adv_caps
                and operation not in adv_caps
            ):
                raise ExecutorFailed("DEVICE_CAPABILITY_NOT_ADVERTISED")

            bound_form = ctx.get("bound_form")
            if isinstance(bound_form, dict) and int(bound_form.get("deviceClaimEpoch", 0)) != int(
                dev["device_claim_epoch"]
            ):
                raise ExecutorFailed("DEVICE_CLAIM_EPOCH_STALE")

            consent = c.execute(
                "SELECT granted, target_scope_json, revoked_at, expires_at,"
                " coalesce(expires_at <= clock_timestamp(), false) AS expired"
                " FROM agent.device_consents"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s AND capability_kind=%s FOR SHARE",
                (claim.tenant_id, claim.owner_user_id, device_id, cap_kind),
            ).fetchone()
            if consent is None or not consent["granted"] or consent["revoked_at"] is not None or consent["expired"]:
                raise ExecutorFailed("DEVICE_CONSENT_REQUIRED")
            self._validate_consent_scope(operation, args, dict(consent["target_scope_json"] or {}))

            existing = c.execute(
                "SELECT status, receipt_ref FROM agent.device_dispatches"
                " WHERE tenant_id=%s AND tool_intent_id=%s AND attempt_id=%s",
                (claim.tenant_id, intent_id, attempt_id),
            ).fetchone()
            if existing is not None:
                raise ExecutorFailed("DISPATCH_REPLAY_REJECTED")

            grant_env, permit_env, permit_nonce = build_signed_grant_and_permit(
                self.signer,
                device_id=device_id,
                user_id=claim.owner_user_id,
                tenant_id=claim.tenant_id,
                workspace_id=workspace_id,
                run_id=claim.run_id,
                attempt_id=attempt_id,
                tool_intent_id=intent_id,
                operation=operation,
                window_identity=str(args.get("windowIdentity") or ""),
                window_generation=str(args.get("windowGeneration") or ""),
                args_digest=args_sha,
                device_claim_epoch=int(dev["device_claim_epoch"]),
                lease_epoch=claim.lease_epoch,
                goal_revision=claim.goal_revision,
                restore_incarnation=claim.restore_incarnation,
                connection_generation=int(dev["connection_generation"]),
                revocation_generation=int(dev["revocation_generation"]),
                now_ms=now_ms,
                handoff_revision=handoff_revision,
            )

            dispatch_id = uuid7()
            expires_at = datetime.now(tz=UTC) + timedelta(seconds=15)
            c.execute(
                "INSERT INTO agent.device_dispatches"
                " (tenant_id, id, owner_user_id, workspace_id, device_id, tool_intent_id, run_id, attempt_id,"
                "  device_claim_epoch, lease_epoch, operation, target_fingerprint, args_sha256, permit_nonce,"
                "  window_identity, window_generation, handoff_revision, status, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'PERMITTED',%s)",
                (
                    claim.tenant_id,
                    dispatch_id,
                    claim.owner_user_id,
                    workspace_id,
                    device_id,
                    intent_id,
                    claim.run_id,
                    attempt_id,
                    int(dev["device_claim_epoch"]),
                    claim.lease_epoch,
                    operation,
                    target_fp,
                    args_sha,
                    permit_nonce,
                    args.get("windowIdentity"),
                    args.get("windowGeneration"),
                    handoff_revision,
                    expires_at,
                ),
            )

            raw_pubkey = dev.get("public_key")
            device_pubkey = bytes(raw_pubkey) if isinstance(raw_pubkey, (bytes, bytearray, memoryview)) else None

        envelope = {
            "schemaVersion": "device-action/1",
            "dispatchId": dispatch_id,
            "deviceId": device_id,
            "toolIntentId": intent_id,
            "attemptId": attempt_id,
            "operation": operation,
            "argsSha256": args_sha,
            "arguments": args,
            "grant": grant_env,
            "startPermit": permit_env,
            **({"handoffRevision": handoff_revision} if handoff_revision is not None else {}),
        }
        return claim.tenant_id, claim.owner_user_id, dispatch_id, envelope, device_pubkey

    def _mark_dispatch_status(
        self,
        tenant_id: str,
        dispatch_id: str,
        status: str,
        *,
        receipt_ref: str | None = None,
        result_json: dict[str, Any] | None = None,
    ) -> None:
        with self.db.tx(tenant=tenant_id) as c:
            c.execute(
                "UPDATE agent.device_dispatches SET status=%s, receipt_ref=%s, result_json=%s, updated_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (
                    status,
                    receipt_ref,
                    json.dumps(result_json) if result_json is not None else None,
                    tenant_id,
                    dispatch_id,
                ),
            )

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        del permit
        if not self.dispatcher_wired:
            raise ExecutorFailed("DEVICE_REAL_DRIVERS_UNWIRED")
        allowed, reason = device_real_drivers_enabled()
        if not allowed:
            raise ExecutorFailed(reason)
        ctx = self.context.get(effect_key)
        if ctx is None:
            raise ExecutorFailed("NO_ADMISSION_CONTEXT")

        # R9-02: Execute approved CLOUD_FALLBACK / post-approval PAUSE_ASK_USER via real cloud executor + Root Run Budget
        bound_form = ctx.get("bound_form")
        if isinstance(bound_form, dict) and bound_form.get("routingTarget") in ("cloud_fallback", "pause_ask_user"):
            op_name = str(args.get("operation") or "")
            if args.get("requiresUsb") or op_name not in _CLOUD_CONVERTIBLE_OPS:
                raise ExecutorFailed("OPERATION_NOT_CLOUD_CONVERTIBLE")
            if self.cloud_fallback_handler is None:
                raise ExecutorFailed("CLOUD_FALLBACK_HANDLER_UNCONFIGURED")
            claim = Claim(
                tenant_id=str(ctx["tenant_id"]),
                owner_user_id=str(ctx["owner_user_id"]),
                task_id=str(ctx["task_id"]),
                run_id=str(ctx["run_id"]),
                lease_epoch=int(ctx["lease_epoch"]),
                goal_revision=int(ctx["goal_revision"]),
                worker_ref=str(ctx["worker_ref"]),
                restore_incarnation=int(ctx["restore_incarnation"]),
            )
            with self.db.tx(tenant=claim.tenant_id) as c:
                try:
                    run_row = control.check_current(c, claim)
                except control.ControlError as exc:
                    raise ExecutorFailed(exc.code) from exc
                # R9-02: Enforce Root Run Budget before cloud fallback execution.
                max_tool_calls = run_row.get("max_tool_calls")
                if max_tool_calls is not None:
                    used_calls_row = c.execute(
                        "SELECT count(*) AS cnt FROM agent.tool_intents WHERE tenant_id=%s AND run_id=%s AND id <> %s",
                        (claim.tenant_id, claim.run_id, str(ctx["intent_id"])),
                    ).fetchone()
                    if used_calls_row is not None and int(used_calls_row["cnt"]) >= int(max_tool_calls):
                        raise ExecutorFailed("RUN_TOOL_BUDGET_EXCEEDED")
                tok_budget = run_row.get("token_budget")
                if tok_budget is not None:
                    tok_used = int(run_row.get("tokens_used") or 0) + int(run_row.get("tokens_reserved") or 0)
                    if tok_used > int(tok_budget):
                        raise ExecutorFailed("RUN_TOKEN_BUDGET_EXCEEDED")
                ho_chk = c.execute(
                    "SELECT routing_policy, status, transfer_state FROM agent.device_task_handoffs"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND task_id=%s",
                    (claim.tenant_id, claim.owner_user_id, claim.task_id),
                ).fetchone()
                if ho_chk is None or str(ho_chk.get("routing_policy") or "") == RoutingPolicy.LOCAL_ONLY.value:
                    raise ExecutorFailed("LOCAL_ONLY_POLICY_FORBIDS_CLOUD_FALLBACK")
                if (
                    str(ho_chk.get("status") or "") == "RECONCILIATION_REQUIRED"
                    or str(ho_chk.get("transfer_state") or "") == "UNKNOWN"
                ):
                    raise ExecutorFailed("UNRESOLVED_UNKNOWN_EFFECT_BLOCKS_CLOUD_FALLBACK")
                if str(ho_chk.get("transfer_state") or "COMMITTED") in ("PREPARING", "TRANSFERRED", "VERIFIED"):
                    raise ExecutorFailed("HANDOFF_IN_PROGRESS_BLOCKS_CLOUD_FALLBACK")
                if (
                    c.execute(
                        "SELECT 1 FROM agent.device_dispatches d"
                        " JOIN agent.tool_intents ti ON ti.tenant_id=d.tenant_id AND ti.id=d.tool_intent_id"
                        " WHERE d.tenant_id=%s AND ti.task_id=%s AND d.status IN ('UNKNOWN','DISPATCHED') LIMIT 1",
                        (claim.tenant_id, claim.task_id),
                    ).fetchone()
                    is not None
                    or c.execute(
                        "SELECT 1 FROM agent.tool_intents"
                        " WHERE tenant_id=%s AND task_id=%s AND status_code IN ('UNKNOWN','SENDING')"
                        " AND id <> %s LIMIT 1",
                        (claim.tenant_id, claim.task_id, str(ctx["intent_id"])),
                    ).fetchone()
                    is not None
                ):
                    raise ExecutorFailed("UNRESOLVED_UNKNOWN_EFFECT_BLOCKS_CLOUD_FALLBACK")
            cloud_res = self.cloud_fallback_handler(effect_key, args, ctx)
            if asyncio.iscoroutine(cloud_res):
                cloud_res = await cloud_res
            if not isinstance(cloud_res, dict):
                raise ExecutorFailed("CLOUD_FALLBACK_MISSING_CANONICAL_RECEIPT")
            real_receipt = cloud_res.get("receipt")
            if (
                not isinstance(real_receipt, str)
                or not real_receipt.strip()
                or real_receipt.startswith("cloud-fallback:")
                or real_receipt == effect_key
            ):
                raise ExecutorFailed("CLOUD_FALLBACK_MISSING_CANONICAL_RECEIPT")
            return {
                "receipt": real_receipt.strip()[:120],
                "routedTarget": "cloud_fallback",
                "cloudExecutor": str(cloud_res.get("cloudExecutor") or _CLOUD_CONVERTIBLE_OPS[op_name]),
                "routingReason": str(bound_form.get("routingReason") or ""),
                "result": cloud_res.get("result", cloud_res),
            }

        tenant_id, owner_user_id, dispatch_id, envelope, device_pubkey = await asyncio.to_thread(
            self._admit_and_mint_tx, ctx, args
        )
        device_id = str(envelope["deviceId"])
        require_sig = isinstance(self.dispatcher, RpcDeviceDispatcher) or config.profile() == "production"
        if require_sig and (device_pubkey is None or len(device_pubkey) != 32):
            await asyncio.to_thread(
                self._mark_dispatch_status,
                tenant_id,
                dispatch_id,
                "FAILED",
                result_json={"error": "DEVICE_RECEIPT_KEY_MISSING"},
            )
            raise ExecutorFailed("DEVICE_RECEIPT_KEY_MISSING")

        await asyncio.to_thread(self._mark_dispatch_status, tenant_id, dispatch_id, "DISPATCHED")
        sig_verified = False
        try:
            res = await self.dispatcher.dispatch_to_device(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                device_id=device_id,
                envelope=envelope,
            )
            has_sig = "receiptSignatureHex" in res or "receiptPayload" in res
            if has_sig or require_sig:
                if device_pubkey is None or len(device_pubkey) != 32:
                    raise DeviceOutcomeUnknown("DEVICE_RECEIPT_KEY_MISSING")
                verify_device_signed_receipt(
                    device_pubkey,
                    res,
                    expected_tenant_id=tenant_id,
                    expected_owner_user_id=owner_user_id,
                    expected_device_id=device_id,
                    expected_tool_intent_id=str(envelope["toolIntentId"]),
                    expected_dispatch_id=dispatch_id,
                    expected_operation=str(envelope["operation"]),
                    expected_args_sha256=str(envelope["argsSha256"]),
                    expected_handoff_revision=(
                        int(envelope["handoffRevision"]) if envelope.get("handoffRevision") is not None else None
                    ),
                )
                sig_verified = True
        except DeviceDispatchError as exc:
            await asyncio.to_thread(
                self._mark_dispatch_status,
                tenant_id,
                dispatch_id,
                "FAILED",
                result_json={"error": str(exc)[:100]},
            )
            raise ExecutorFailed(str(exc)[:100]) from exc
        except DeviceOutcomeUnknown as exc:
            await asyncio.to_thread(
                self._mark_dispatch_status,
                tenant_id,
                dispatch_id,
                "UNKNOWN",
                result_json={"note": str(exc)[:100]},
            )
            raise ExecutorUnknown(str(exc)[:100]) from exc
        except ConnectionRefusedError as exc:
            await asyncio.to_thread(
                self._mark_dispatch_status,
                tenant_id,
                dispatch_id,
                "FAILED",
                result_json={"error": "DEVICE_GATEWAY_UNAVAILABLE"},
            )
            raise ExecutorFailed("DEVICE_GATEWAY_UNAVAILABLE") from exc
        except (OSError, TimeoutError) as exc:
            await asyncio.to_thread(
                self._mark_dispatch_status,
                tenant_id,
                dispatch_id,
                "UNKNOWN",
                result_json={"note": f"DEVICE_GATEWAY_UNREACHABLE:{type(exc).__name__}"[:100]},
            )
            raise ExecutorUnknown("DEVICE_GATEWAY_UNREACHABLE") from exc

        receipt = str(res["receipt"])[:120]
        raw_result_val = res.get("result")
        raw_result: dict[str, Any] = raw_result_val if isinstance(raw_result_val, dict) else {}
        if str(args["operation"]) == "desktop_capture_roi":
            inline_b64 = raw_result.get("imagePngBase64")
            if isinstance(inline_b64, str) and len(inline_b64.encode("utf-8")) > _MAX_INLINE_SCREENSHOT_B64_BYTES:
                await asyncio.to_thread(
                    self._mark_dispatch_status,
                    tenant_id,
                    dispatch_id,
                    "UNKNOWN",
                    result_json={"note": "SCREENSHOT_INLINE_PAYLOAD_FORBIDDEN"},
                )
                raise ExecutorUnknown("SCREENSHOT_INLINE_PAYLOAD_FORBIDDEN")
        output: dict[str, Any] = {
            "receipt": receipt,
            "deviceId": device_id,
            "operation": str(args["operation"]),
            "untrustedDeviceData": True,
            "result": raw_result,
        }
        persisted_result = dict(output)
        persisted_result["dispatchId"] = dispatch_id
        persisted_result["signatureVerified"] = sig_verified
        if sig_verified:
            persisted_result["receiptPayload"] = res.get("receiptPayload")
            persisted_result["receiptSignatureHex"] = res.get("receiptSignatureHex")
        await asyncio.to_thread(
            self._mark_dispatch_status,
            tenant_id,
            dispatch_id,
            "COMPLETED",
            receipt_ref=receipt,
            result_json=persisted_result,
        )
        return output

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del permit
        if not self.dispatcher_wired:
            return None
        allowed, _ = device_real_drivers_enabled()
        if not allowed:
            return None
        tenant_id, _, intent_id = effect_key.partition(":")
        if not tenant_id or not intent_id:
            return None

        def _load() -> dict[str, Any] | None:
            with self.db.tx(tenant=tenant_id) as c:
                row = c.execute(
                    "SELECT id, owner_user_id, device_id, operation, args_sha256, status, receipt_ref, result_json"
                    " FROM agent.device_dispatches"
                    " WHERE tenant_id=%s AND tool_intent_id=%s ORDER BY created_at DESC LIMIT 1",
                    (tenant_id, intent_id),
                ).fetchone()
                if row is None:
                    return None
                dev = c.execute(
                    "SELECT public_key FROM agent.device_identities"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                    (tenant_id, str(row["owner_user_id"]), str(row["device_id"])),
                ).fetchone()
                out = dict(row)
                out["public_key"] = dev.get("public_key") if dev is not None else None
                return out

        row = await asyncio.to_thread(_load)
        if row is None:
            return None
        require_sig = isinstance(self.dispatcher, RpcDeviceDispatcher) or config.profile() == "production"
        expected_op = str(row.get("operation") or "")
        expected_digest = str(row.get("args_sha256") or "")
        raw_pubkey = row.get("public_key")
        device_pubkey = bytes(raw_pubkey) if isinstance(raw_pubkey, (bytes, bytearray, memoryview)) else None
        rj = row.get("result_json")
        if row["status"] == "COMPLETED" and valid_receipt(row.get("receipt_ref")):
            if not require_sig:
                return {"sent": True, "receipt": str(row["receipt_ref"])}
            if (
                device_pubkey is None
                or len(device_pubkey) != 32
                or not expected_op
                or not expected_digest
                or not isinstance(rj, dict)
                or rj.get("signatureVerified") is not True
                or str(rj.get("dispatchId") or "") != str(row["id"])
            ):
                return None
            try:
                verify_device_signed_receipt(
                    device_pubkey,
                    {**rj, "receipt": str(row["receipt_ref"])},
                    expected_tenant_id=tenant_id,
                    expected_owner_user_id=str(row["owner_user_id"]),
                    expected_device_id=str(row["device_id"]),
                    expected_tool_intent_id=intent_id,
                    expected_dispatch_id=str(row["id"]),
                    expected_operation=expected_op,
                    expected_args_sha256=expected_digest,
                )
            except DeviceOutcomeUnknown:
                return None
            return {"sent": True, "receipt": str(row["receipt_ref"])}
        if row["status"] in ("FAILED", "REJECTED"):
            return None
        rec = await self.dispatcher.lookup_receipt(
            tenant_id, str(row["owner_user_id"]), str(row["device_id"]), intent_id
        )
        if not isinstance(rec, dict) or not valid_receipt(rec.get("receipt")):
            return None
        if require_sig:
            if device_pubkey is None or len(device_pubkey) != 32 or not expected_op or not expected_digest:
                return None
            try:
                verify_device_signed_receipt(
                    device_pubkey,
                    rec,
                    expected_tenant_id=tenant_id,
                    expected_owner_user_id=str(row["owner_user_id"]),
                    expected_device_id=str(row["device_id"]),
                    expected_tool_intent_id=intent_id,
                    expected_dispatch_id=str(row["id"]),
                    expected_operation=expected_op,
                    expected_args_sha256=expected_digest,
                )
            except DeviceOutcomeUnknown:
                return None
            receipt = str(rec["receipt"])[:120]
            await asyncio.to_thread(
                self._mark_dispatch_status,
                tenant_id,
                str(row["id"]),
                "COMPLETED",
                receipt_ref=receipt,
                result_json={
                    "receipt": receipt,
                    "dispatchId": str(row["id"]),
                    "signatureVerified": True,
                    "receiptPayload": rec.get("receiptPayload"),
                    "receiptSignatureHex": rec.get("receiptSignatureHex"),
                },
            )
            return {"sent": True, "receipt": receipt}
        if rec.get("sent") is True:
            if rec.get("dispatchId") is not None and str(rec.get("dispatchId")) != str(row["id"]):
                return None
            return {"sent": True, "receipt": str(rec["receipt"])}
        return None
