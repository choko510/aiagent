//! Unified real-driver runtime coordinating `authority_gate` with Win32,
//! Cua MCP, Chrome Native Messaging, and Project/Build/ADB drivers.
//! Real drivers remain disabled by default (`RealDriverConfig::disabled()`).

use crate::authority_gate::{
    enforce_and_execute, sign_dispatch_receipt, DriverActionIntent, DriverExecutionOutcome,
    DriverOperation, DriverRuntimeStatus, EffectFencePort, GateError, SignedDispatchReceipt,
    SignedDriverEnvelope,
};
use crate::chrome_driver::{
    build_native_request, ChromeNativeHost, ChromeNativePolicy, ChromeTabBinding, ChromeTypedOp,
};
use crate::cua_driver::{
    validate_cua_target_and_call, CuaMcpSession, CuaPolicy, CuaTargetWindow, CuaTypedCall,
    DEFAULT_CUA_DEADLINE,
};
use crate::project_adb::{
    AdbAdapter, AdbConsent, ApkInstallRequest, BuildOutput, BuildRecipeKind, BuildToolchainPins,
    PinnedBinary, TrustedProjectRoot,
};
use crate::win32_driver::{
    capture_window_roi, enumerate_permitted_windows, CaptureConsent, CapturedRoi,
    DesktopInputConsent, RoiRect, Win32PermittedTargets, WindowInfo,
};
use crate::RealDriverConfig;
use aiagent_device_core::protocol::hex_digest;
use aiagent_device_exec::{
    execute_batch_blocking, execute_native_operation, BatchRequest, BatchResponse, CacheScopeKey,
    CancelToken, FileContentProvider, NativeOperation, NativeResult, ScopedWorkspaceCache,
    WorkspacePathFence,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DriverAvailability {
    Available,
    Unavailable { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverStatusReport {
    pub win32: DriverAvailability,
    pub cua: DriverAvailability,
    pub chrome: DriverAvailability,
    pub build: DriverAvailability,
    pub adb: DriverAvailability,
    pub native_exec: DriverAvailability,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedDispatchResult {
    pub outcome_status: String,
    pub result_json: Value,
    pub signed_receipt: SignedDispatchReceipt,
}

pub struct AdmittedDispatch<'a> {
    pub status: &'a DriverRuntimeStatus,
    pub intent: &'a DriverActionIntent,
    pub grant: &'a SignedDriverEnvelope,
    pub permit: &'a SignedDriverEnvelope,
    pub now_ms: u64,
}

/// Canonical verified arguments contract for a single typed native workspace operation.
/// Deserialized strictly from `DriverActionIntent::args_bytes` after SHA-256 + Ed25519 verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedNativeOperationArgs {
    pub workspace_id: String,
    pub native_payload: NativeOperation,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub operation: Option<DriverOperation>,
    #[serde(default)]
    pub expires_at_ms: Option<Value>,
}

/// Canonical verified arguments contract for a typed parallel native workspace batch.
/// Deserialized strictly from `DriverActionIntent::args_bytes` after SHA-256 + Ed25519 verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedNativeBatchArgs {
    pub workspace_id: String,
    pub native_payload: BatchRequest,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub operation: Option<DriverOperation>,
    #[serde(default)]
    pub expires_at_ms: Option<Value>,
}

/// Request passed to `ScreenshotArtifactUploader` to store a captured ROI PNG in the
/// canonical Artifact/Evidence Authority without bloating 64 KiB WSS frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScreenshotArtifactUploadRequest {
    pub tenant_id: String,
    pub owner_user_id: String,
    pub workspace_id: String,
    pub task_id: String,
    pub run_id: String,
    pub device_id: String,
    pub tool_intent_id: String,
    pub window_generation: String,
    pub width: u32,
    pub height: u32,
    pub media_type: String,
    pub sha256: String,
    pub png_bytes: Vec<u8>,
}

/// Compact canonical artifact reference returned over WSS `DISPATCH_RESULT` instead of
/// inline Base64 PNG payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenshotArtifactRef {
    pub artifact_id: String,
    pub sha256: String,
    pub media_type: String,
    pub byte_length: usize,
    pub scope: Value,
    pub receipt: String,
}

/// Pluggable canonical screenshot artifact uploader (HTTP/REST in production, in-memory/mock in tests).
pub trait ScreenshotArtifactUploader: Send + Sync {
    fn upload_screenshot(
        &self,
        req: &ScreenshotArtifactUploadRequest,
    ) -> Result<ScreenshotArtifactRef, String>;
}

pub struct RealDriverContext {
    pub config: RealDriverConfig,
    pub win32_targets: Win32PermittedTargets,
    pub capture_consent: CaptureConsent,
    pub desktop_input_consent: DesktopInputConsent,
    pub cua_policy: CuaPolicy,
    pub cua_binary: Option<PinnedBinary>,
    pub chrome_policy: ChromeNativePolicy,
    pub chrome_binary: Option<PinnedBinary>,
    pub build_workspace: Option<TrustedProjectRoot>,
    pub build_pins: BuildToolchainPins,
    pub adb_adapter: Option<AdbAdapter>,
    pub adb_consent: AdbConsent,
    pub workspace_cache: Arc<ScopedWorkspaceCache>,
    pub cancel_token: CancelToken,
    pub screenshot_uploader: Option<Arc<dyn ScreenshotArtifactUploader>>,
}

impl Default for RealDriverContext {
    fn default() -> Self {
        let config = RealDriverConfig::disabled();
        let cache = ScopedWorkspaceCache::new(
            config.native_exec.cache_enabled,
            config.native_exec.max_cache_bytes,
        );
        Self {
            config,
            win32_targets: Win32PermittedTargets::default(),
            capture_consent: CaptureConsent::default(),
            desktop_input_consent: DesktopInputConsent::default(),
            cua_policy: CuaPolicy::default(),
            cua_binary: None,
            chrome_policy: ChromeNativePolicy::default(),
            chrome_binary: None,
            build_workspace: None,
            build_pins: BuildToolchainPins::default(),
            adb_adapter: None,
            adb_consent: AdbConsent::default(),
            workspace_cache: cache,
            cancel_token: CancelToken::new(),
            screenshot_uploader: None,
        }
    }
}

/// Lock-free execution snapshot of `RealDriverContext` for running admitted read-only native
/// workspace operations/batches on a bounded background worker thread without holding the
/// `GatewayDispatchHandler` mutex.
#[derive(Clone)]
pub(crate) struct NativeExecSnapshot {
    config: RealDriverConfig,
    workspace: Option<(String, PathBuf)>,
    workspace_cache: Arc<ScopedWorkspaceCache>,
    cancel_token: CancelToken,
}

impl NativeExecSnapshot {
    fn prepare_native_workspace(
        &self,
        admitted: &DriverActionIntent,
        workspace_id: &str,
    ) -> Result<
        (
            String,
            Arc<WorkspacePathFence>,
            aiagent_device_exec::ScopedCacheProvider,
        ),
        GateError,
    > {
        if !self.config.is_active() {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if !self.config.native_exec.enabled {
            return Err(GateError::Disabled("NATIVE_EXEC_DISABLED"));
        }
        let (ws_id, root_path) = self
            .workspace
            .as_ref()
            .ok_or_else(|| GateError::DriverFailed("WORKSPACE_UNCONFIGURED".to_owned()))?;
        if ws_id != workspace_id || admitted.scope.workspace_id != workspace_id {
            return Err(GateError::ScopeMismatch("WORKSPACE_ID_MISMATCH"));
        }
        let path_fence = Arc::new(
            WorkspacePathFence::new(root_path)
                .map_err(|e| GateError::DriverFailed(e.to_string()))?,
        );
        let scope_key = CacheScopeKey {
            device_id: admitted.scope.device_id.clone(),
            owner_user_id: admitted.scope.user_id.clone(),
            tenant_id: admitted.scope.tenant_id.clone(),
            workspace_id: ws_id.clone(),
            workspace_root_identity: path_fence.root().to_string_lossy().into_owned(),
            policy_generation: admitted.scope.policy_revision.0,
        };
        let provider = self
            .workspace_cache
            .provider_for(scope_key, (*path_fence).clone());
        Ok((ws_id.clone(), path_fence, provider))
    }

    pub(crate) fn execute_admitted_native_intent(
        &self,
        admitted: &DriverActionIntent,
    ) -> Result<Value, GateError> {
        if !admitted.operation.is_native_workspace_readonly() {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        let raw = RealDriverContext::verify_intent_args_digest(admitted)?;
        if admitted.operation == DriverOperation::NativeBatchReadonly {
            let parsed: VerifiedNativeBatchArgs = serde_json::from_slice(raw)
                .map_err(|_| GateError::Invalid("INVALID_NATIVE_BATCH_PAYLOAD"))?;
            if let Some(ref dev_id) = parsed.device_id {
                if dev_id != &admitted.scope.device_id {
                    return Err(GateError::ScopeMismatch("DEVICE_ID_MISMATCH"));
                }
            }
            if let Some(op_field) = parsed.operation {
                if op_field != admitted.operation {
                    return Err(GateError::Invalid("OPERATION_MISMATCH"));
                }
            }
            let (ws_id, path_fence, provider) =
                self.prepare_native_workspace(admitted, &parsed.workspace_id)?;
            let provider_arc: Arc<dyn FileContentProvider> = Arc::new(provider);
            let cancel_clone = self.cancel_token.clone();
            let auth = Arc::new(move |_item: &aiagent_device_exec::BatchItem| {
                if cancel_clone.is_cancelled() {
                    return Err("LOCAL_STOP_OR_REVOKED".to_owned());
                }
                Ok(())
            });
            let resp = execute_batch_blocking(
                Arc::new(self.config.native_exec.clone()),
                path_fence,
                provider_arc,
                parsed.native_payload,
                Some(self.cancel_token.clone()),
                auth,
            )
            .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let val = serde_json::to_value(&resp)
                .map_err(|_| GateError::Invalid("RESULT_SERIALIZE_FAILED"))?;
            Ok(json!({
                "readOnly": true,
                "workspaceId": ws_id,
                "batch": val,
            }))
        } else {
            let parsed: VerifiedNativeOperationArgs = serde_json::from_slice(raw)
                .map_err(|_| GateError::Invalid("INVALID_NATIVE_OPERATION_PAYLOAD"))?;
            if let Some(ref dev_id) = parsed.device_id {
                if dev_id != &admitted.scope.device_id {
                    return Err(GateError::ScopeMismatch("DEVICE_ID_MISMATCH"));
                }
            }
            if let Some(op_field) = parsed.operation {
                if op_field != admitted.operation {
                    return Err(GateError::Invalid("OPERATION_MISMATCH"));
                }
            }
            verify_native_op_matches(admitted.operation, &parsed.native_payload)?;
            let (ws_id, path_fence, provider) =
                self.prepare_native_workspace(admitted, &parsed.workspace_id)?;
            let res = execute_native_operation(
                &self.config.native_exec,
                &path_fence,
                &provider,
                &parsed.native_payload,
                Some(&self.cancel_token),
            )
            .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let val = serde_json::to_value(&res)
                .map_err(|_| GateError::Invalid("RESULT_SERIALIZE_FAILED"))?;
            Ok(json!({
                "readOnly": true,
                "workspaceId": ws_id,
                "result": val,
            }))
        }
    }
}

impl RealDriverContext {
    pub fn availability_report(&self) -> DriverStatusReport {
        if !self.config.is_active() {
            let disabled = || DriverAvailability::Unavailable {
                reason: "REAL_DRIVERS_DISABLED".to_owned(),
            };
            return DriverStatusReport {
                win32: disabled(),
                cua: disabled(),
                chrome: disabled(),
                build: disabled(),
                adb: disabled(),
                native_exec: disabled(),
            };
        }
        let win32 = if cfg!(windows) {
            DriverAvailability::Available
        } else {
            DriverAvailability::Unavailable {
                reason: "WIN32_DRIVER_UNSUPPORTED_PLATFORM".to_owned(),
            }
        };
        let cua = match &self.cua_binary {
            Some(pin) => match pin.verify() {
                Ok(_) => DriverAvailability::Available,
                Err(e) => DriverAvailability::Unavailable {
                    reason: e.to_string(),
                },
            },
            None => DriverAvailability::Unavailable {
                reason: "CUA_BINARY_UNCONFIGURED".to_owned(),
            },
        };
        let chrome = match &self.chrome_binary {
            Some(pin) => match pin.verify() {
                Ok(_) => DriverAvailability::Available,
                Err(e) => DriverAvailability::Unavailable {
                    reason: e.to_string(),
                },
            },
            None => DriverAvailability::Unavailable {
                reason: "CHROME_HOST_UNCONFIGURED".to_owned(),
            },
        };
        let build = match &self.build_workspace {
            Some(ws) if ws.trusted_for_build => DriverAvailability::Available,
            Some(_) => DriverAvailability::Unavailable {
                reason: "WORKSPACE_NOT_TRUSTED_FOR_BUILD".to_owned(),
            },
            None => DriverAvailability::Unavailable {
                reason: "BUILD_WORKSPACE_UNCONFIGURED".to_owned(),
            },
        };
        let adb = match &self.adb_adapter {
            Some(adb) => match adb.adb_pin.verify() {
                Ok(_) => DriverAvailability::Available,
                Err(e) => DriverAvailability::Unavailable {
                    reason: e.to_string(),
                },
            },
            None => DriverAvailability::Unavailable {
                reason: "ADB_BINARY_UNCONFIGURED".to_owned(),
            },
        };
        let native_exec = if !self.config.native_exec.enabled {
            DriverAvailability::Unavailable {
                reason: "NATIVE_EXEC_DISABLED".to_owned(),
            }
        } else if self.build_workspace.is_none() {
            DriverAvailability::Unavailable {
                reason: "WORKSPACE_UNCONFIGURED".to_owned(),
            }
        } else {
            DriverAvailability::Available
        };
        DriverStatusReport {
            win32,
            cua,
            chrome,
            build,
            adb,
            native_exec,
        }
    }

    /// Dynamically derives currently usable capability names from opt-in flags,
    /// binary pin/digest verification, workspace scope, local consent, and readiness.
    /// Unavailable or unconsented capabilities are never advertised.
    pub fn advertised_capabilities(&self) -> Vec<&'static str> {
        let mut caps = Vec::new();
        if !self.config.is_active() || self.cancel_token.is_cancelled() {
            return caps;
        }
        if self.build_workspace.is_some() {
            caps.push("project_discover");
            if self.config.native_exec.enabled {
                caps.push("workspace_read_native");
            }
        }
        if cfg!(windows) {
            if self.capture_consent.allow_enumerate {
                caps.push("desktop_enumerate");
            }
            if self.capture_consent.allow_capture_roi {
                caps.push("desktop_capture_roi");
            }
            if self.desktop_input_consent.allow_input {
                caps.push("desktop_input");
            }
        }
        if self
            .cua_binary
            .as_ref()
            .is_some_and(|pin| pin.verify().is_ok())
            && !self
                .cua_policy
                .desktop_targets
                .allowed_process_names
                .is_empty()
        {
            caps.push("cua_inspect");
            caps.push("cua_action");
        }
        if !self.chrome_policy.user_cancelled
            && self
                .chrome_binary
                .as_ref()
                .is_some_and(|pin| pin.verify().is_ok())
            && !self.chrome_policy.allowed_extension_ids.is_empty()
            && !self.chrome_policy.allowed_origins.is_empty()
        {
            caps.push("chrome_inspect");
            if !self.chrome_policy.allowed_tabs.is_empty() {
                caps.push("chrome_action");
            }
        }
        let has_verified_build_pin = self
            .build_pins
            .cargo
            .as_ref()
            .is_some_and(|p| p.verify().is_ok())
            || self
                .build_pins
                .gradle
                .as_ref()
                .is_some_and(|p| p.verify().is_ok())
            || self
                .build_pins
                .git
                .as_ref()
                .is_some_and(|p| p.verify().is_ok());
        if self
            .build_workspace
            .as_ref()
            .is_some_and(|ws| ws.trusted_for_build)
            && has_verified_build_pin
        {
            caps.push("build_recipe");
        }
        if self
            .adb_adapter
            .as_ref()
            .is_some_and(|adb| adb.adb_pin.verify().is_ok())
        {
            if self.adb_consent.allow_list || self.adb_consent.allow_logcat {
                caps.push("android_adb");
                caps.push("android_adb_read");
            }
            if self.adb_consent.allow_install || self.adb_consent.allow_launch {
                if !caps.contains(&"android_adb") {
                    caps.push("android_adb");
                }
                caps.push("android_adb_write");
            }
        }
        caps
    }

    /// Immediately cancels in-flight native operations/batches and purges all cached workspace entries.
    /// Must be invoked on Local Stop, Emergency Stop, or Revoke.
    pub fn trigger_local_stop(&self) {
        self.cancel_token.cancel();
        self.workspace_cache.invalidate_all();
    }

    /// Immediately cancels in-flight native operations/batches and purges cached workspace entries
    /// on gateway disconnect so no background work survives an offline transition.
    pub fn trigger_disconnect(&self) {
        self.cancel_token.cancel();
        self.workspace_cache.invalidate_all();
    }

    /// Purges all cached workspace entries owned by `(tenant_id, owner_user_id)`.
    pub fn invalidate_owner_cache(&self, tenant_id: &str, owner_user_id: &str) {
        self.workspace_cache
            .invalidate_owner(tenant_id, owner_user_id);
    }

    /// Resets the cancellation token after a stop/disconnect has been explicitly cleared.
    pub fn reset_cancel_token(&mut self) {
        self.cancel_token = CancelToken::new();
    }

    /// Rebuilds the scoped workspace cache using the current `self.config.native_exec` cache settings.
    pub fn rebuild_workspace_cache(&mut self) {
        self.workspace_cache.invalidate_all();
        self.workspace_cache = ScopedWorkspaceCache::with_limits(
            self.config.native_exec.cache_enabled,
            self.config.native_exec.max_cache_bytes,
            self.config.native_exec.max_cache_entries,
            self.config.native_exec.watch_filesystem,
        );
    }

    fn verify_intent_args_digest(admitted: &DriverActionIntent) -> Result<&[u8], GateError> {
        let computed = hex_digest(&Sha256::digest(&admitted.args_bytes));
        if computed != admitted.args_digest {
            return Err(GateError::Invalid("ARGS_DIGEST_MISMATCH"));
        }
        Ok(&admitted.args_bytes)
    }

    fn prepare_native_workspace(
        &self,
        admitted: &DriverActionIntent,
        workspace_id: &str,
    ) -> Result<
        (
            String,
            Arc<WorkspacePathFence>,
            aiagent_device_exec::ScopedCacheProvider,
        ),
        GateError,
    > {
        if !self.config.is_active() {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if !self.config.native_exec.enabled {
            return Err(GateError::Disabled("NATIVE_EXEC_DISABLED"));
        }
        let ws = self
            .build_workspace
            .as_ref()
            .ok_or_else(|| GateError::DriverFailed("WORKSPACE_UNCONFIGURED".to_owned()))?;
        if ws.workspace_id != workspace_id || admitted.scope.workspace_id != workspace_id {
            return Err(GateError::ScopeMismatch("WORKSPACE_ID_MISMATCH"));
        }
        let path_fence = Arc::new(
            WorkspacePathFence::new(&ws.root_path)
                .map_err(|e| GateError::DriverFailed(e.to_string()))?,
        );
        let scope_key = CacheScopeKey {
            device_id: admitted.scope.device_id.clone(),
            owner_user_id: admitted.scope.user_id.clone(),
            tenant_id: admitted.scope.tenant_id.clone(),
            workspace_id: ws.workspace_id.clone(),
            workspace_root_identity: path_fence.root().to_string_lossy().into_owned(),
            policy_generation: admitted.scope.policy_revision.0,
        };
        let provider = self
            .workspace_cache
            .provider_for(scope_key, (*path_fence).clone());
        Ok((ws.workspace_id.clone(), path_fence, provider))
    }

    fn execute_admitted_native_readonly_inner(
        &self,
        admitted: &DriverActionIntent,
    ) -> Result<(String, NativeResult), GateError> {
        let raw = Self::verify_intent_args_digest(admitted)?;
        let parsed: VerifiedNativeOperationArgs = serde_json::from_slice(raw)
            .map_err(|_| GateError::Invalid("INVALID_NATIVE_OPERATION_PAYLOAD"))?;
        if let Some(ref dev_id) = parsed.device_id {
            if dev_id != &admitted.scope.device_id {
                return Err(GateError::ScopeMismatch("DEVICE_ID_MISMATCH"));
            }
        }
        if let Some(op_field) = parsed.operation {
            if op_field != admitted.operation {
                return Err(GateError::Invalid("OPERATION_MISMATCH"));
            }
        }
        verify_native_op_matches(admitted.operation, &parsed.native_payload)?;
        let (ws_id, path_fence, provider) =
            self.prepare_native_workspace(admitted, &parsed.workspace_id)?;
        let res = execute_native_operation(
            &self.config.native_exec,
            &path_fence,
            &provider,
            &parsed.native_payload,
            Some(&self.cancel_token),
        )
        .map_err(|e| GateError::DriverFailed(e.to_string()))?;
        Ok((ws_id, res))
    }

    fn execute_admitted_native_batch_inner(
        &self,
        admitted: &DriverActionIntent,
    ) -> Result<(String, BatchResponse), GateError> {
        if admitted.operation != DriverOperation::NativeBatchReadonly {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        let raw = Self::verify_intent_args_digest(admitted)?;
        let parsed: VerifiedNativeBatchArgs = serde_json::from_slice(raw)
            .map_err(|_| GateError::Invalid("INVALID_NATIVE_BATCH_PAYLOAD"))?;
        if let Some(ref dev_id) = parsed.device_id {
            if dev_id != &admitted.scope.device_id {
                return Err(GateError::ScopeMismatch("DEVICE_ID_MISMATCH"));
            }
        }
        if let Some(op_field) = parsed.operation {
            if op_field != admitted.operation {
                return Err(GateError::Invalid("OPERATION_MISMATCH"));
            }
        }
        let (ws_id, path_fence, provider) =
            self.prepare_native_workspace(admitted, &parsed.workspace_id)?;
        let provider_arc: Arc<dyn FileContentProvider> = Arc::new(provider);
        let cancel_clone = self.cancel_token.clone();
        let auth = Arc::new(move |_item: &aiagent_device_exec::BatchItem| {
            if cancel_clone.is_cancelled() {
                return Err("LOCAL_STOP_OR_REVOKED".to_owned());
            }
            Ok(())
        });
        let resp = execute_batch_blocking(
            Arc::new(self.config.native_exec.clone()),
            path_fence,
            provider_arc,
            parsed.native_payload,
            Some(self.cancel_token.clone()),
            auth,
        )
        .map_err(|e| GateError::DriverFailed(e.to_string()))?;
        Ok((ws_id, resp))
    }

    pub(crate) fn native_exec_snapshot(&self, cancel_token: CancelToken) -> NativeExecSnapshot {
        NativeExecSnapshot {
            config: self.config.clone(),
            workspace: self
                .build_workspace
                .as_ref()
                .map(|ws| (ws.workspace_id.clone(), ws.root_path.clone())),
            workspace_cache: Arc::clone(&self.workspace_cache),
            cancel_token,
        }
    }

    /// Executes a single typed read-only native workspace operation through `AuthorityGate`.
    /// Target workspace and operation are deserialized strictly from the signed intent's canonical args.
    pub fn execute_native_readonly<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
    ) -> Result<DriverExecutionOutcome<NativeResult>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if !self.config.native_exec.enabled {
            return Err(GateError::Disabled("NATIVE_EXEC_DISABLED"));
        }
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |admitted| {
                let (_ws_id, res) = self.execute_admitted_native_readonly_inner(admitted)?;
                Ok(res)
            },
        )
    }

    /// Executes a bounded parallel batch of typed read-only native operations through `AuthorityGate`.
    /// Target workspace and batch request are deserialized strictly from the signed intent's canonical args.
    pub fn execute_native_batch<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
    ) -> Result<DriverExecutionOutcome<BatchResponse>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if !self.config.native_exec.enabled {
            return Err(GateError::Disabled("NATIVE_EXEC_DISABLED"));
        }
        if dispatch.intent.operation != DriverOperation::NativeBatchReadonly {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |admitted| {
                let (_ws_id, resp) = self.execute_admitted_native_batch_inner(admitted)?;
                Ok(resp)
            },
        )
    }

    pub fn enumerate_windows<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
    ) -> Result<DriverExecutionOutcome<Vec<WindowInfo>>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if dispatch.intent.operation != DriverOperation::DesktopEnumerateWindows {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                enumerate_permitted_windows(&self.win32_targets, &self.capture_consent)
                    .map_err(|e| GateError::DriverFailed(e.to_string()))
            },
        )
    }

    pub fn capture_roi<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        roi: RoiRect,
    ) -> Result<DriverExecutionOutcome<CapturedRoi>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if dispatch.intent.operation != DriverOperation::DesktopCaptureRoi {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        let target_gen = dispatch
            .intent
            .window_binding
            .as_ref()
            .map(|w| w.window_generation.clone())
            .ok_or(GateError::WindowMismatch("WINDOW_BINDING_REQUIRED"))?;
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                capture_window_roi(&target_gen, roi, &self.win32_targets, &self.capture_consent)
                    .map_err(|e| GateError::DriverFailed(e.to_string()))
            },
        )
    }

    pub fn validate_cua_action<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        target: &CuaTargetWindow,
        call: &CuaTypedCall,
    ) -> Result<DriverExecutionOutcome<()>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                validate_cua_target_and_call(&self.cua_policy, target, call)
                    .map_err(|e| GateError::DriverFailed(e.to_string()))
            },
        )
    }

    pub fn run_cua_action<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        target: &CuaTargetWindow,
        call: &CuaTypedCall,
    ) -> Result<DriverExecutionOutcome<Value>, GateError> {
        if matches!(
            dispatch.intent.operation,
            DriverOperation::CuaInspect | DriverOperation::CuaGetWindowState
        ) && !call.is_read_only()
        {
            return Err(GateError::ScopeMismatch(
                "TYPED_OPERATION_AUTHORITY_MISMATCH: read-only CUA op cannot invoke write CuaTypedCall",
            ));
        }
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        let pin = self.cua_binary.as_ref().ok_or_else(|| {
            GateError::DriverFailed("DRIVER_UNAVAILABLE: CUA_BINARY_UNCONFIGURED".into())
        })?;
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                validate_cua_target_and_call(&self.cua_policy, target, call)
                    .map_err(|e| GateError::DriverFailed(e.to_string()))?;
                let mut session = CuaMcpSession::spawn_pinned_cancellable(
                    pin,
                    &["mcp"],
                    DEFAULT_CUA_DEADLINE,
                    Some(self.cancel_token.clone()),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })?;
                session
                    .execute_typed(&self.cua_policy, target, call)
                    .map_err(|e| {
                        if e.is_unknown() {
                            GateError::DriverUnknown(e.to_string())
                        } else {
                            GateError::DriverFailed(e.to_string())
                        }
                    })
            },
        )
    }

    pub fn prepare_chrome_action<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        binding: &ChromeTabBinding,
        op: &ChromeTypedOp,
    ) -> Result<DriverExecutionOutcome<Value>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                build_native_request(&self.chrome_policy, binding, op)
                    .map_err(|e| GateError::DriverFailed(e.to_string()))
            },
        )
    }

    pub fn run_chrome_action<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        binding: &ChromeTabBinding,
        op: &ChromeTypedOp,
        timeout: Duration,
    ) -> Result<DriverExecutionOutcome<Value>, GateError> {
        if matches!(
            dispatch.intent.operation,
            DriverOperation::ChromeInspect | DriverOperation::ChromeTabInspect
        ) && !matches!(op, ChromeTypedOp::Read { .. })
        {
            return Err(GateError::ScopeMismatch(
                "TYPED_OPERATION_AUTHORITY_MISMATCH: read-only Chrome op cannot invoke write ChromeTypedOp",
            ));
        }
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        let pin = self.chrome_binary.clone().ok_or_else(|| {
            GateError::DriverFailed("DRIVER_UNAVAILABLE: CHROME_HOST_UNCONFIGURED".into())
        })?;
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                let host = ChromeNativeHost::new(pin);
                host.invoke_typed_cancellable(
                    &self.chrome_policy,
                    binding,
                    op,
                    timeout,
                    Some(&self.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })
            },
        )
    }

    pub fn run_build_recipe<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        workspace_id: &str,
        recipe: BuildRecipeKind,
        timeout: Duration,
    ) -> Result<DriverExecutionOutcome<BuildOutput>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if dispatch.intent.operation != DriverOperation::BuildRecipe {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        let root = self.build_workspace.as_ref().ok_or_else(|| {
            GateError::DriverFailed("DRIVER_UNAVAILABLE: BUILD_WORKSPACE_UNCONFIGURED".into())
        })?;
        if root.workspace_id != workspace_id {
            return Err(GateError::ScopeMismatch("BUILD_WORKSPACE_ID_MISMATCH"));
        }
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                crate::project_adb::run_fixed_build_recipe_cancellable(
                    root,
                    &self.build_pins,
                    recipe,
                    timeout,
                    Some(&self.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })
            },
        )
    }

    pub fn run_adb_list<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        cwd: &Path,
        timeout: Duration,
    ) -> Result<DriverExecutionOutcome<Vec<String>>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if dispatch.intent.operation != DriverOperation::AndroidList {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        let adb = self.adb_adapter.as_ref().ok_or_else(|| {
            GateError::DriverFailed("DRIVER_UNAVAILABLE: ADB_BINARY_UNCONFIGURED".into())
        })?;
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                adb.list_permitted_devices_cancellable(
                    &self.adb_consent,
                    cwd,
                    timeout,
                    Some(&self.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })
            },
        )
    }

    pub fn run_adb_install<E: EffectFencePort>(
        &self,
        fence: &mut E,
        dispatch: &AdmittedDispatch<'_>,
        req: &ApkInstallRequest<'_>,
    ) -> Result<DriverExecutionOutcome<BuildOutput>, GateError> {
        if !self.config.is_active() || !dispatch.status.real_drivers_enabled {
            return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
        }
        if dispatch.intent.operation != DriverOperation::AndroidInstall {
            return Err(GateError::Invalid("OPERATION_MISMATCH"));
        }
        let root = self.build_workspace.as_ref().ok_or_else(|| {
            GateError::DriverFailed("DRIVER_UNAVAILABLE: BUILD_WORKSPACE_UNCONFIGURED".into())
        })?;
        let adb = self.adb_adapter.as_ref().ok_or_else(|| {
            GateError::DriverFailed("DRIVER_UNAVAILABLE: ADB_BINARY_UNCONFIGURED".into())
        })?;
        enforce_and_execute(
            dispatch.status,
            fence,
            dispatch.intent,
            dispatch.grant,
            dispatch.permit,
            dispatch.now_ms,
            |_| {
                adb.install_verified_apk_cancellable(
                    &self.adb_consent,
                    root,
                    req,
                    Some(&self.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })
            },
        )
    }

    pub fn sign_outcome(
        signing_key: &SigningKey,
        dispatch_id: &str,
        intent: &DriverActionIntent,
        outcome: &DriverExecutionOutcome<Value>,
        receipt_id: &str,
    ) -> Result<SignedDispatchResult, GateError> {
        let (status_str, result_json) = match outcome {
            DriverExecutionOutcome::Completed(val) => ("COMPLETED", val.clone()),
            DriverExecutionOutcome::AlreadyCompletedLocal => {
                ("COMPLETED", json!({"replayed": true}))
            }
        };
        let encoded = serde_json::to_vec(&result_json)
            .map_err(|_| GateError::Invalid("RESULT_SERIALIZE_FAILED"))?;
        let signed_receipt = sign_dispatch_receipt(
            signing_key,
            dispatch_id,
            intent,
            status_str,
            receipt_id,
            &encoded,
        )?;
        Ok(SignedDispatchResult {
            outcome_status: status_str.to_owned(),
            result_json,
            signed_receipt,
        })
    }
}

pub(crate) fn verify_native_op_matches(
    driver_op: DriverOperation,
    native_op: &NativeOperation,
) -> Result<(), GateError> {
    let ok = matches!(
        (driver_op, native_op),
        (
            DriverOperation::NativeReadFile,
            NativeOperation::ReadFile(_)
        ) | (
            DriverOperation::NativeReadFileRange,
            NativeOperation::ReadFileRange(_)
        ) | (
            DriverOperation::NativeSearchText,
            NativeOperation::SearchText(_)
        ) | (
            DriverOperation::NativeFindFiles,
            NativeOperation::FindFiles(_)
        ) | (
            DriverOperation::NativeListDirectory,
            NativeOperation::ListDirectory(_)
        ) | (
            DriverOperation::NativeFileMetadata,
            NativeOperation::FileMetadata(_)
        ) | (
            DriverOperation::NativeCountLines,
            NativeOperation::CountLines(_)
        ) | (
            DriverOperation::NativeDiskUsage,
            NativeOperation::DiskUsage(_)
        ) | (
            DriverOperation::NativeSortLines,
            NativeOperation::SortLines(_)
        ) | (
            DriverOperation::NativeUniqueLines,
            NativeOperation::UniqueLines(_)
        ) | (
            DriverOperation::NativeCompareFiles,
            NativeOperation::CompareFiles(_)
        )
    );
    if ok {
        Ok(())
    } else {
        Err(GateError::Invalid("NATIVE_OPERATION_MISMATCH"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority_gate::{
        verify_dispatch_receipt, DriverAuthorityPayload, DriverScopeBinding, InMemoryJournalFence,
    };
    use aiagent_device_core::protocol::Epoch;
    use tempfile::tempdir;

    #[test]
    fn reports_per_driver_unavailable_and_binds_signed_receipts() {
        let mut ctx = RealDriverContext::default();
        let disabled_report = ctx.availability_report();
        assert!(matches!(
            disabled_report.win32,
            DriverAvailability::Unavailable { .. }
        ));
        assert!(matches!(
            disabled_report.cua,
            DriverAvailability::Unavailable { .. }
        ));
        assert!(matches!(
            disabled_report.adb,
            DriverAvailability::Unavailable { .. }
        ));

        ctx.config.enabled = true;
        let enabled_report = ctx.availability_report();
        if cfg!(windows) {
            assert_eq!(enabled_report.win32, DriverAvailability::Available);
        }
        assert_eq!(
            enabled_report.cua,
            DriverAvailability::Unavailable {
                reason: "CUA_BINARY_UNCONFIGURED".to_owned()
            }
        );
        assert_eq!(
            enabled_report.chrome,
            DriverAvailability::Unavailable {
                reason: "CHROME_HOST_UNCONFIGURED".to_owned()
            }
        );
        assert_eq!(
            enabled_report.build,
            DriverAvailability::Unavailable {
                reason: "BUILD_WORKSPACE_UNCONFIGURED".to_owned()
            }
        );
        assert_eq!(
            enabled_report.adb,
            DriverAvailability::Unavailable {
                reason: "ADB_BINARY_UNCONFIGURED".to_owned()
            }
        );

        let dir = tempdir().unwrap();
        let untrusted =
            TrustedProjectRoot::open_permitted("ws-1".into(), dir.path(), false).unwrap();
        ctx.build_workspace = Some(untrusted);
        assert_eq!(
            ctx.availability_report().build,
            DriverAvailability::Unavailable {
                reason: "WORKSPACE_NOT_TRUSTED_FOR_BUILD".to_owned()
            }
        );

        let server_key = SigningKey::from_bytes(&[11u8; 32]);
        let device_key = SigningKey::from_bytes(&[22u8; 32]);
        let scope = DriverScopeBinding {
            device_id: "dev-1".into(),
            user_id: "user-1".into(),
            tenant_id: "tenant-1".into(),
            workspace_id: "ws-1".into(),
            device_identity_id: "ident-1".into(),
            os_user: "sid-1".into(),
            run_id: "run-1".into(),
            task_id: "task-1".into(),
            attempt_id: "att-1".into(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            goal_revision: Epoch(1),
            restore_incarnation: Epoch(0),
            connection_generation: Epoch(1),
            policy_revision: Epoch(1),
            revocation_generation: Epoch(0),
        };
        let intent = DriverActionIntent::new(
            "intent-rt-1".into(),
            scope.clone(),
            None,
            DriverOperation::BuildRecipe,
            br#"{"workspaceId":"ws-1","recipe":"cargo_check"}"#.to_vec(),
        );
        let grant_payload = DriverAuthorityPayload {
            kind: "CLOUD_GRANT".into(),
            device_id: scope.device_id.clone(),
            user_id: scope.user_id.clone(),
            tenant_id: scope.tenant_id.clone(),
            workspace_id: scope.workspace_id.clone(),
            run_id: scope.run_id.clone(),
            attempt_id: scope.attempt_id.clone(),
            tool_intent_id: intent.tool_intent_id.clone(),
            operation: DriverOperation::BuildRecipe,
            window_identity: String::new(),
            window_generation: String::new(),
            args_digest: intent.args_digest.clone(),
            device_claim_epoch: scope.device_claim_epoch,
            lease_epoch: scope.lease_epoch,
            goal_revision: scope.goal_revision,
            restore_incarnation: scope.restore_incarnation,
            connection_generation: scope.connection_generation,
            policy_revision: scope.policy_revision,
            revocation_generation: scope.revocation_generation,
            issued_at_ms: Epoch(1_000),
            expires_at_ms: Epoch(61_000),
            grant_nonce: "a".repeat(64),
            permit_nonce: None,
            handoff_revision: None,
        };
        let permit_payload = DriverAuthorityPayload {
            kind: "START_PERMIT".into(),
            expires_at_ms: Epoch(11_000),
            permit_nonce: Some("b".repeat(64)),
            ..grant_payload.clone()
        };
        let status = DriverRuntimeStatus {
            real_drivers_enabled: true,
            online: true,
            paused: false,
            stopped: false,
            emergency_stopped: false,
            revoked: false,
            server_verifying_key: server_key.verifying_key().to_bytes(),
            active_scope: scope,
        };
        let dispatch = AdmittedDispatch {
            status: &status,
            intent: &intent,
            grant: &SignedDriverEnvelope::sign_for_tests(&server_key, &grant_payload).unwrap(),
            permit: &SignedDriverEnvelope::sign_for_tests(&server_key, &permit_payload).unwrap(),
            now_ms: 2_000,
        };
        let mut fence = InMemoryJournalFence::default();
        // Mismatched workspace fails closed before touching build pins.
        let ws_err = ctx
            .run_build_recipe(
                &mut fence,
                &dispatch,
                "ws-other",
                BuildRecipeKind::CargoCheck,
                Duration::from_secs(1),
            )
            .unwrap_err();
        assert!(matches!(ws_err, GateError::ScopeMismatch(_)));

        let signed = RealDriverContext::sign_outcome(
            &device_key,
            "disp-rt-1",
            &intent,
            &DriverExecutionOutcome::Completed(json!({"windows": []})),
            "devrec-rt-1",
        )
        .unwrap();
        let verified = verify_dispatch_receipt(
            device_key.verifying_key().to_bytes(),
            &signed.signed_receipt,
        )
        .unwrap();
        assert_eq!(verified.dispatch_id, "disp-rt-1");
        assert_eq!(verified.tool_intent_id, "intent-rt-1");
    }

    #[test]
    fn native_exec_default_off_admitted_execution_local_stop_and_op_spoof_rejection() {
        use aiagent_device_exec::{BatchItem, BatchStatus, ReadFileRequest};

        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "alpha\nbeta\n").unwrap();

        let mut ctx = RealDriverContext::default();
        ctx.config.enabled = true;
        ctx.build_workspace = Some(
            TrustedProjectRoot::open_permitted("ws-native".into(), dir.path(), false).unwrap(),
        );

        // Default-OFF: native_exec is unavailable even when real drivers are enabled
        assert_eq!(
            ctx.availability_report().native_exec,
            DriverAvailability::Unavailable {
                reason: "NATIVE_EXEC_DISABLED".to_owned()
            }
        );

        let server_key = SigningKey::from_bytes(&[44u8; 32]);
        let scope = DriverScopeBinding {
            device_id: "dev-n1".into(),
            user_id: "user-n1".into(),
            tenant_id: "tenant-n1".into(),
            workspace_id: "ws-native".into(),
            device_identity_id: "ident-n1".into(),
            os_user: "sid-n1".into(),
            run_id: "run-n1".into(),
            task_id: "task-n1".into(),
            attempt_id: "att-n1".into(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            goal_revision: Epoch(1),
            restore_incarnation: Epoch(0),
            connection_generation: Epoch(1),
            policy_revision: Epoch(1),
            revocation_generation: Epoch(0),
        };
        let status = DriverRuntimeStatus {
            real_drivers_enabled: true,
            online: true,
            paused: false,
            stopped: false,
            emergency_stopped: false,
            revoked: false,
            server_verifying_key: server_key.verifying_key().to_bytes(),
            active_scope: scope.clone(),
        };

        let mk_dispatch = |intent_id: &str, op: DriverOperation, nonce: &str, args_val: Value| {
            let args_bytes = crate::authority_gate::canonical_json_bytes(&args_val).unwrap();
            let intent =
                DriverActionIntent::new(intent_id.into(), scope.clone(), None, op, args_bytes);
            let grant_pl = DriverAuthorityPayload {
                kind: "CLOUD_GRANT".into(),
                device_id: scope.device_id.clone(),
                user_id: scope.user_id.clone(),
                tenant_id: scope.tenant_id.clone(),
                workspace_id: scope.workspace_id.clone(),
                run_id: scope.run_id.clone(),
                attempt_id: scope.attempt_id.clone(),
                tool_intent_id: intent.tool_intent_id.clone(),
                operation: op,
                window_identity: String::new(),
                window_generation: String::new(),
                args_digest: intent.args_digest.clone(),
                device_claim_epoch: scope.device_claim_epoch,
                lease_epoch: scope.lease_epoch,
                goal_revision: scope.goal_revision,
                restore_incarnation: scope.restore_incarnation,
                connection_generation: scope.connection_generation,
                policy_revision: scope.policy_revision,
                revocation_generation: scope.revocation_generation,
                issued_at_ms: Epoch(1_000),
                expires_at_ms: Epoch(61_000),
                grant_nonce: nonce.repeat(64),
                permit_nonce: None,
                handoff_revision: None,
            };
            let permit_pl = DriverAuthorityPayload {
                kind: "START_PERMIT".into(),
                expires_at_ms: Epoch(11_000),
                permit_nonce: Some(format!("{}{}", nonce, "e".repeat(63))),
                ..grant_pl.clone()
            };
            let grant = SignedDriverEnvelope::sign_for_tests(&server_key, &grant_pl).unwrap();
            let permit = SignedDriverEnvelope::sign_for_tests(&server_key, &permit_pl).unwrap();
            (intent, grant, permit)
        };

        let read_op = NativeOperation::ReadFile(ReadFileRequest {
            path: "hello.txt".into(),
            max_bytes: None,
            encoding: None,
        });
        let read_args = json!({
            "workspaceId": "ws-native",
            "nativePayload": read_op,
        });

        let mut fence = InMemoryJournalFence::default();
        let (intent0, grant0, permit0) = mk_dispatch(
            "intent-n0",
            DriverOperation::NativeReadFile,
            "1",
            read_args.clone(),
        );
        let err_disabled = ctx
            .execute_native_readonly(
                &mut fence,
                &AdmittedDispatch {
                    status: &status,
                    intent: &intent0,
                    grant: &grant0,
                    permit: &permit0,
                    now_ms: 2_000,
                },
            )
            .unwrap_err();
        assert!(matches!(
            err_disabled,
            GateError::Disabled("NATIVE_EXEC_DISABLED")
        ));

        // Enable native_exec + cache
        ctx.config.native_exec.enabled = true;
        ctx.config.native_exec.cache_enabled = true;
        ctx.rebuild_workspace_cache();
        assert_eq!(
            ctx.availability_report().native_exec,
            DriverAvailability::Available
        );

        // Operation mismatch (grant for FileMetadata, canonical payload for ReadFile) -> rejected!
        let (intent_spoof, grant_spoof, permit_spoof) = mk_dispatch(
            "intent-spoof",
            DriverOperation::NativeFileMetadata,
            "2",
            read_args.clone(),
        );
        let err_spoof = ctx
            .execute_native_readonly(
                &mut fence,
                &AdmittedDispatch {
                    status: &status,
                    intent: &intent_spoof,
                    grant: &grant_spoof,
                    permit: &permit_spoof,
                    now_ms: 2_000,
                },
            )
            .unwrap_err();
        assert!(matches!(
            err_spoof,
            GateError::Invalid("NATIVE_OPERATION_MISMATCH")
        ));

        // R4: Unknown extra field in signed args -> rejected by deny_unknown_fields!
        let bad_args = json!({
            "workspaceId": "ws-native",
            "nativePayload": read_op,
            "injectedExtra": true,
        });
        let (intent_bad, grant_bad, permit_bad) = mk_dispatch(
            "intent-bad-field",
            DriverOperation::NativeReadFile,
            "6",
            bad_args,
        );
        let err_bad = ctx
            .execute_native_readonly(
                &mut fence,
                &AdmittedDispatch {
                    status: &status,
                    intent: &intent_bad,
                    grant: &grant_bad,
                    permit: &permit_bad,
                    now_ms: 2_000,
                },
            )
            .unwrap_err();
        assert!(matches!(
            err_bad,
            GateError::Invalid("INVALID_NATIVE_OPERATION_PAYLOAD")
        ));

        // R4: Tampered args_bytes after signing -> rejected by digest verification!
        let (mut intent_tampered, grant_t, permit_t) = mk_dispatch(
            "intent-tampered",
            DriverOperation::NativeReadFile,
            "7",
            read_args.clone(),
        );
        intent_tampered.args_bytes =
            br#"{"workspaceId":"ws-native","nativePayload":{"op":"read_file","path":"evil.txt"}}"#
                .to_vec();
        let err_tampered = ctx
            .execute_native_readonly(
                &mut fence,
                &AdmittedDispatch {
                    status: &status,
                    intent: &intent_tampered,
                    grant: &grant_t,
                    permit: &permit_t,
                    now_ms: 2_000,
                },
            )
            .unwrap_err();
        assert!(matches!(
            err_tampered,
            GateError::Invalid("ARGS_DIGEST_MISMATCH")
        ));

        // Valid admitted ReadFile executes and populates scoped cache
        let (intent1, grant1, permit1) = mk_dispatch(
            "intent-n1",
            DriverOperation::NativeReadFile,
            "3",
            read_args.clone(),
        );
        let out = ctx
            .execute_native_readonly(
                &mut fence,
                &AdmittedDispatch {
                    status: &status,
                    intent: &intent1,
                    grant: &grant1,
                    permit: &permit1,
                    now_ms: 2_000,
                },
            )
            .unwrap();
        match out {
            DriverExecutionOutcome::Completed(NativeResult::ReadFile(r)) => {
                assert_eq!(r.content, "alpha\nbeta\n");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(ctx.workspace_cache.stats().entries >= 1);

        // Batch execution through AuthorityGate (strictly from signed canonical args)
        let batch_req = BatchRequest {
            items: vec![BatchItem {
                id: "b1".into(),
                operation: read_op.clone(),
                after: vec![],
                timeout_ms: None,
                target_lock_key: None,
            }],
            max_concurrency: Some(2),
            fail_fast: false,
        };
        let batch_args = json!({
            "workspaceId": "ws-native",
            "nativePayload": batch_req,
        });
        let (intent_b, grant_b, permit_b) = mk_dispatch(
            "intent-nb1",
            DriverOperation::NativeBatchReadonly,
            "4",
            batch_args,
        );
        let batch_out = ctx
            .execute_native_batch(
                &mut fence,
                &AdmittedDispatch {
                    status: &status,
                    intent: &intent_b,
                    grant: &grant_b,
                    permit: &permit_b,
                    now_ms: 2_000,
                },
            )
            .unwrap();
        match batch_out {
            DriverExecutionOutcome::Completed(resp) => {
                assert_eq!(resp.status, BatchStatus::Completed);
                assert_eq!(resp.succeeded, 1);
            }
            other => panic!("unexpected batch outcome: {other:?}"),
        }

        // Local Stop cancels token AND invalidates cache immediately
        ctx.trigger_local_stop();
        assert!(ctx.cancel_token.is_cancelled());
        assert_eq!(ctx.workspace_cache.stats().entries, 0);

        let (intent2, grant2, permit2) =
            mk_dispatch("intent-n2", DriverOperation::NativeReadFile, "5", read_args);
        let stopped_err = ctx
            .execute_native_readonly(
                &mut fence,
                &AdmittedDispatch {
                    status: &status,
                    intent: &intent2,
                    grant: &grant2,
                    permit: &permit2,
                    now_ms: 2_000,
                },
            )
            .unwrap_err();
        assert!(matches!(stopped_err, GateError::DriverFailed(_)));
    }
}
