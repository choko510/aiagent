//! Authenticated WSS `DISPATCH` / `RECEIPT_QUERY` handler binding server
//! `CLOUD_GRANT` + `START_PERMIT` envelopes to `authority_gate` and DPAPI receipt signing.

use crate::authority_gate::{
    admit_and_begin, finish_admitted, AdmitOutcome, DispatchReceiptPayload, DriverActionIntent,
    DriverExecutionOutcome, DriverOperation, DriverRuntimeStatus, DriverScopeBinding,
    EffectFencePort, GateError, SignedDriverEnvelope, WindowBinding,
};
use crate::chrome_driver::{ChromeNativeHost, ChromeNativePolicy, ChromeTabBinding, ChromeTypedOp};
use crate::cua_driver::{
    validate_cua_target_and_call, CuaMcpSession, CuaPolicy, CuaTargetWindow, CuaTypedCall,
    DEFAULT_CUA_DEADLINE,
};
use crate::project_adb::{
    run_fixed_build_recipe_cancellable, AdbAdapter, AdbConsent, ApkInstallRequest, BuildRecipeKind,
    BuildToolchainPins, PinnedBinary, TrustedProjectRoot,
};
use crate::runtime::{
    NativeExecSnapshot, RealDriverContext, ScreenshotArtifactUploadRequest,
    ScreenshotArtifactUploader,
};
use crate::win32_driver::{
    base64_encode, capture_window_roi, encode_bgra_to_png, send_scoped_window_input,
    CaptureConsent, DesktopInputAction, DesktopInputConsent, RoiRect, Win32DriverError,
    Win32PermittedTargets,
};
use crate::RealDriverConfig;
use aiagent_device_core::identity::DeviceIdentity;
use aiagent_device_core::journal::EffectState;
use aiagent_device_core::protocol::{hex_digest, Epoch};
use aiagent_device_exec::{CancelToken, ScopedWorkspaceCache};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
#[cfg(all(feature = "integration-fixture", debug_assertions))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const MAX_CACHED_RECEIPTS: usize = 512;

fn decode_hex_exact<const N: usize>(hex_str: &str) -> Result<[u8; N], GateError> {
    if hex_str.len() != N * 2 {
        return Err(GateError::Invalid("INVALID_HEX_LENGTH"));
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
            .map_err(|_| GateError::Invalid("INVALID_HEX"))?;
    }
    Ok(out)
}

fn parse_signed_envelope(val: Option<&Value>) -> Result<SignedDriverEnvelope, GateError> {
    let obj = val
        .and_then(Value::as_object)
        .ok_or(GateError::Invalid("MISSING_ENVELOPE"))?;
    let payload = obj
        .get("payload")
        .and_then(Value::as_str)
        .ok_or(GateError::Invalid("MISSING_ENVELOPE_PAYLOAD"))?;
    let sig_hex = obj
        .get("signatureHex")
        .and_then(Value::as_str)
        .ok_or(GateError::Invalid("MISSING_ENVELOPE_SIG"))?;
    let signature = decode_hex_exact::<64>(sig_hex)?;
    Ok(SignedDriverEnvelope {
        raw_payload: payload.as_bytes().to_vec(),
        signature,
    })
}

fn non_empty_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, GateError> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty() && s.len() <= 256 && s.trim() == *s && !s.chars().any(char::is_control)
        })
        .ok_or(GateError::Invalid("INVALID_DISPATCH_FIELD"))
}

/// Lock-free live control handle for cancelling in-flight native work and updating
/// runtime liveness flags (`Local Stop`, `Revoke`, `Disconnect`, `Pause`) even while
/// a dispatch call is actively executing on another thread.
#[derive(Clone)]
pub struct GatewayControlHandle {
    live_cancel: Arc<Mutex<CancelToken>>,
    live_cache: Arc<Mutex<Arc<ScopedWorkspaceCache>>>,
    stopped: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    online: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    user_paused: Arc<AtomicBool>,
    state_notify: Arc<tokio::sync::Notify>,
}

impl GatewayControlHandle {
    fn from_parts(status: &DriverRuntimeStatus, ctx: &RealDriverContext) -> Self {
        Self {
            live_cancel: Arc::new(Mutex::new(ctx.cancel_token.clone())),
            live_cache: Arc::new(Mutex::new(Arc::clone(&ctx.workspace_cache))),
            stopped: Arc::new(AtomicBool::new(status.stopped || status.emergency_stopped)),
            revoked: Arc::new(AtomicBool::new(status.revoked)),
            online: Arc::new(AtomicBool::new(status.online)),
            paused: Arc::new(AtomicBool::new(status.paused)),
            user_paused: Arc::new(AtomicBool::new(status.paused)),
            state_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Returns the shared `tokio::sync::Notify` triggered on control state transitions
    /// (stop, revoke, disconnect, pause) so the WSS runtime wakes immediately without idle polling.
    pub fn state_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.state_notify)
    }

    /// Immediately cancels any in-flight native execution, purges the active workspace cache,
    /// and latches the live stopped flag without blocking on the dispatch mutex.
    pub fn trigger_local_stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.paused.store(true, Ordering::SeqCst);
        if let Ok(tok) = self.live_cancel.lock() {
            tok.cancel();
        }
        if let Ok(cache) = self.live_cache.lock() {
            cache.invalidate_all();
        }
        self.state_notify.notify_waiters();
    }

    /// Immediately cancels any in-flight native execution, purges the active workspace cache,
    /// and latches the permanent revoked flag without blocking on the dispatch mutex.
    pub fn trigger_revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
        self.stopped.store(true, Ordering::SeqCst);
        self.paused.store(true, Ordering::SeqCst);
        self.online.store(false, Ordering::SeqCst);
        if let Ok(tok) = self.live_cancel.lock() {
            tok.cancel();
        }
        if let Ok(cache) = self.live_cache.lock() {
            cache.invalidate_all();
        }
        self.state_notify.notify_waiters();
    }

    /// Immediately cancels any in-flight native execution, purges the active workspace cache,
    /// and marks the gateway link offline without blocking on the dispatch mutex.
    pub fn trigger_disconnect(&self) {
        self.online.store(false, Ordering::SeqCst);
        self.paused.store(true, Ordering::SeqCst);
        if let Ok(tok) = self.live_cancel.lock() {
            tok.cancel();
        }
        if let Ok(cache) = self.live_cache.lock() {
            cache.invalidate_all();
        }
        self.state_notify.notify_waiters();
    }

    /// Updates the live pause flag; pausing immediately cancels in-flight native work
    /// and invalidates the active workspace cache. Unpausing is refused while stopped,
    /// revoked, or offline.
    pub fn set_paused(&self, paused: bool) {
        if paused {
            self.user_paused.store(true, Ordering::SeqCst);
            self.paused.store(true, Ordering::SeqCst);
            if let Ok(tok) = self.live_cancel.lock() {
                tok.cancel();
            }
            if let Ok(cache) = self.live_cache.lock() {
                cache.invalidate_all();
            }
        } else if let Ok(_guard) = self.live_cancel.lock() {
            self.user_paused.store(false, Ordering::SeqCst);
            if self.online.load(Ordering::SeqCst)
                && !self.stopped.load(Ordering::SeqCst)
                && !self.revoked.load(Ordering::SeqCst)
            {
                self.paused.store(false, Ordering::SeqCst);
            }
        }
        self.state_notify.notify_waiters();
    }

    /// Atomically swaps in a fresh `CancelToken` and clears `paused` only if the handle
    /// is still online and neither stopped nor revoked under the cancel lock.
    fn try_resume_with_token(&self, token: CancelToken) -> bool {
        if let Ok(mut guard) = self.live_cancel.lock() {
            if !self.online.load(Ordering::SeqCst)
                || self.stopped.load(Ordering::SeqCst)
                || self.revoked.load(Ordering::SeqCst)
            {
                guard.cancel();
                self.paused.store(true, Ordering::SeqCst);
                return false;
            }
            *guard = token;
            self.user_paused.store(false, Ordering::SeqCst);
            self.paused.store(false, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    pub fn is_user_paused(&self) -> bool {
        self.user_paused.load(Ordering::SeqCst)
    }

    pub fn live_cancel_token(&self) -> CancelToken {
        self.live_cancel
            .lock()
            .map(|t| t.clone())
            .unwrap_or_else(|_| {
                let c = CancelToken::new();
                c.cancel();
                c
            })
    }

    /// Returns true only when the authenticated gateway link is online and not paused,
    /// stopped, revoked, or cancelled.
    pub fn is_online_and_active(&self) -> bool {
        let not_cancelled = self
            .live_cancel
            .lock()
            .map(|t| !t.is_cancelled())
            .unwrap_or(false);
        self.online.load(Ordering::SeqCst)
            && !self.stopped.load(Ordering::SeqCst)
            && !self.revoked.load(Ordering::SeqCst)
            && !self.paused.load(Ordering::SeqCst)
            && not_cancelled
    }

    pub fn is_cancelled(&self) -> bool {
        self.live_cancel
            .lock()
            .map(|t| t.is_cancelled())
            .unwrap_or(true)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    pub fn is_stopped_or_revoked(&self) -> bool {
        self.is_stopped() || self.is_revoked()
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::SeqCst)
    }

    fn swap_cache(&self, cache: Arc<ScopedWorkspaceCache>) {
        if let Ok(mut guard) = self.live_cache.lock() {
            *guard = cache;
        }
    }
}

/// Identity and receipt-signing interface required by `GatewayDispatchHandler`.
/// Implemented for `DeviceIdentity` in production and by test signers in cross-platform E2E tests.
pub trait DispatchIdentity {
    fn device_id(&self) -> &str;
    fn owner_user_id(&self) -> &str;
    fn tenant_id(&self) -> &str;
    fn device_identity_id(&self) -> &str;
    fn os_user_sid(&self) -> &str;
    fn revocation_generation(&self) -> u64;
    fn sign_receipt_bytes(&self, payload: &[u8]) -> [u8; 64];
}

impl DispatchIdentity for DeviceIdentity {
    fn device_id(&self) -> &str {
        DeviceIdentity::device_id(self)
    }

    fn owner_user_id(&self) -> &str {
        DeviceIdentity::owner_user_id(self)
    }

    fn tenant_id(&self) -> &str {
        DeviceIdentity::tenant_id(self)
    }

    fn device_identity_id(&self) -> &str {
        DeviceIdentity::device_identity_id(self)
    }

    fn os_user_sid(&self) -> &str {
        DeviceIdentity::os_user_sid(self)
    }

    fn revocation_generation(&self) -> u64 {
        DeviceIdentity::revocation_generation(self)
    }

    fn sign_receipt_bytes(&self, payload: &[u8]) -> [u8; 64] {
        DeviceIdentity::sign_receipt_bytes(self, payload)
    }
}

/// Lock-free execution snapshot captured at dispatch admission time so background
/// execution workers can run without holding the `GatewayDispatchHandler` mutex.
#[derive(Clone)]
struct DispatchExecSnapshot {
    config: RealDriverConfig,
    win32_targets: Win32PermittedTargets,
    capture_consent: CaptureConsent,
    desktop_input_consent: DesktopInputConsent,
    cua_policy: CuaPolicy,
    cua_binary: Option<PinnedBinary>,
    chrome_policy: ChromeNativePolicy,
    chrome_binary: Option<PinnedBinary>,
    workspace_id: Option<String>,
    workspace_root_path: Option<PathBuf>,
    workspace_trusted_for_build: bool,
    build_pins: BuildToolchainPins,
    adb_pin: Option<PinnedBinary>,
    adb_consent: AdbConsent,
    native_snapshot: NativeExecSnapshot,
    cancel_token: CancelToken,
    screenshot_uploader: Option<Arc<dyn ScreenshotArtifactUploader>>,
}

impl DispatchExecSnapshot {
    fn from_context(ctx: &RealDriverContext, cancel_token: CancelToken) -> Self {
        Self {
            config: ctx.config.clone(),
            win32_targets: ctx.win32_targets.clone(),
            capture_consent: ctx.capture_consent.clone(),
            desktop_input_consent: ctx.desktop_input_consent.clone(),
            cua_policy: ctx.cua_policy.clone(),
            cua_binary: ctx.cua_binary.clone(),
            chrome_policy: ctx.chrome_policy.clone(),
            chrome_binary: ctx.chrome_binary.clone(),
            workspace_id: ctx.build_workspace.as_ref().map(|w| w.workspace_id.clone()),
            workspace_root_path: ctx.build_workspace.as_ref().map(|w| w.root_path.clone()),
            workspace_trusted_for_build: ctx
                .build_workspace
                .as_ref()
                .is_some_and(|w| w.trusted_for_build),
            build_pins: ctx.build_pins.clone(),
            adb_pin: ctx.adb_adapter.as_ref().map(|a| a.adb_pin.clone()),
            adb_consent: ctx.adb_consent.clone(),
            native_snapshot: ctx.native_exec_snapshot(cancel_token.clone()),
            cancel_token,
            screenshot_uploader: ctx.screenshot_uploader.clone(),
        }
    }
}

/// An admitted, journal-begun (`EffectState::Started`) dispatch ready to execute on a
/// dedicated background worker thread without holding the `GatewayDispatchHandler` mutex.
pub struct PreparedDispatch {
    dispatch_id: String,
    tool_intent_id: String,
    session_generation: u64,
    handoff_revision: Option<u64>,
    intent: DriverActionIntent,
    snapshot: DispatchExecSnapshot,
    #[cfg(all(feature = "integration-fixture", debug_assertions))]
    test_exec_delay_ms: u64,
}

impl PreparedDispatch {
    pub fn dispatch_id(&self) -> &str {
        &self.dispatch_id
    }

    pub fn tool_intent_id(&self) -> &str {
        &self.tool_intent_id
    }

    pub fn session_generation(&self) -> u64 {
        self.session_generation
    }

    pub fn cancel_token(&self) -> CancelToken {
        self.snapshot.cancel_token.clone()
    }
}

/// Result of the short-locked pre-execution admission step (`prepare_dispatch`).
pub enum DispatchPrepOutcome {
    /// Completed immediately (pre-send rejection or already-completed replay).
    Immediate(Value),
    /// Admitted and recorded `InFlight` in the journal; must be executed by a worker
    /// and finalized via `finalize_prepared_dispatch` or `abandon_inflight_dispatch`.
    Admitted(Box<PreparedDispatch>),
}

pub struct GatewayDispatchHandler<E: EffectFencePort> {
    pub status: DriverRuntimeStatus,
    pub context: RealDriverContext,
    pub fence: E,
    control: GatewayControlHandle,
    receipts: HashMap<String, Value>,
    receipt_order: VecDeque<String>,
    #[cfg(all(feature = "integration-fixture", debug_assertions))]
    test_exec_delay_ms: Arc<AtomicU64>,
}

impl<E: EffectFencePort> GatewayDispatchHandler<E> {
    pub fn new(status: DriverRuntimeStatus, context: RealDriverContext, fence: E) -> Self {
        let control = GatewayControlHandle::from_parts(&status, &context);
        Self {
            status,
            context,
            fence,
            control,
            receipts: HashMap::new(),
            receipt_order: VecDeque::new(),
            #[cfg(all(feature = "integration-fixture", debug_assertions))]
            test_exec_delay_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    #[cfg(all(feature = "integration-fixture", debug_assertions))]
    pub fn set_test_exec_delay_ms(&self, delay_ms: u64) {
        self.test_exec_delay_ms.store(delay_ms, Ordering::SeqCst);
    }

    /// Returns a lock-free control handle that can abort in-flight work even while
    /// `handle_dispatch` is executing.
    pub fn control_handle(&self) -> GatewayControlHandle {
        self.control.clone()
    }

    /// Synchronizes any out-of-band atomic control signals (`Local Stop`, `Revoke`,
    /// `Disconnect`, `Pause`) into `self.status`.
    pub fn sync_live_status(&mut self) {
        if self.control.revoked.load(Ordering::SeqCst) {
            self.status.revoked = true;
            self.status.stopped = true;
            self.status.paused = true;
            self.status.online = false;
        }
        if self.control.stopped.load(Ordering::SeqCst) {
            self.status.stopped = true;
            self.status.paused = true;
        }
        if !self.control.online.load(Ordering::SeqCst) {
            self.status.online = false;
            self.status.paused = true;
        }
        if self.control.paused.load(Ordering::SeqCst) {
            self.status.paused = true;
        }
    }

    pub fn update_connection_generation(&mut self, generation: u64) {
        self.status.active_scope.connection_generation = Epoch(generation);
    }

    /// Marks the runtime online for a newly authenticated WSS session `generation`.
    /// Never resurrects a stopped or revoked device (fail-closed).
    /// When `clear_transient_pause` is true and the device is not stopped/revoked,
    /// restores a fresh `CancelToken` and clears transient disconnect pause.
    pub fn mark_reconnected(&mut self, generation: u64, clear_transient_pause: bool) -> bool {
        self.sync_live_status();
        if self.status.stopped || self.status.revoked || self.status.emergency_stopped {
            return false;
        }
        self.status.active_scope.connection_generation = Epoch(generation);
        self.status.online = true;
        self.control.online.store(true, Ordering::SeqCst);
        if clear_transient_pause && !self.control.is_user_paused() {
            let fresh = CancelToken::new();
            if self.control.try_resume_with_token(fresh.clone()) {
                self.context.cancel_token = fresh;
                self.status.paused = false;
            } else {
                self.sync_live_status();
                return false;
            }
        }
        true
    }

    /// Enforces immediate Local Stop: marks runtime stopped, cancels in-flight native work,
    /// and purges all scoped workspace cache entries.
    pub fn trigger_local_stop(&mut self) {
        self.status.stopped = true;
        self.status.paused = true;
        self.context.trigger_local_stop();
        self.control.trigger_local_stop();
    }

    /// Enforces immediate Revoke: marks runtime revoked, cancels in-flight native work,
    /// and purges all scoped workspace cache entries.
    pub fn trigger_revoke(&mut self) {
        self.status.revoked = true;
        self.status.stopped = true;
        self.status.paused = true;
        self.status.online = false;
        self.context.trigger_local_stop();
        self.control.trigger_revoke();
    }

    /// Enforces immediate Disconnect cleanup: marks runtime offline, cancels in-flight native work,
    /// and purges all scoped workspace cache entries.
    pub fn trigger_disconnect(&mut self) {
        self.status.online = false;
        self.status.paused = true;
        self.context.trigger_disconnect();
        self.control.trigger_disconnect();
    }

    /// Pauses execution and cancels in-flight native work.
    pub fn set_paused(&mut self, paused: bool) {
        if paused {
            self.status.paused = true;
            self.context.trigger_local_stop();
            self.control.set_paused(true);
        } else {
            self.sync_live_status();
            if self.status.online
                && !self.status.stopped
                && !self.status.revoked
                && !self.status.emergency_stopped
            {
                let fresh = CancelToken::new();
                if self.control.try_resume_with_token(fresh.clone()) {
                    self.context.cancel_token = fresh;
                    self.status.paused = false;
                } else {
                    self.sync_live_status();
                }
            }
        }
    }

    /// Updates native workspace configuration on the live runtime context and refreshes
    /// the scoped in-memory cache handle.
    pub fn update_native_exec_config(
        &mut self,
        enabled: bool,
        workspace: Option<TrustedProjectRoot>,
        cache_enabled: bool,
        max_cache_bytes: Option<usize>,
    ) {
        let mut next = self.context.config.native_exec.clone();
        next.enabled = enabled;
        next.cache_enabled = cache_enabled;
        if let Some(cap) = max_cache_bytes {
            next.max_cache_bytes = cap;
        }
        self.update_native_exec_config_full(next, workspace);
    }

    /// Updates the complete `NativeExecConfig` and permitted workspace root on the live runtime
    /// context, invalidating and rebuilding the scoped workspace cache on every change.
    pub fn update_native_exec_config_full(
        &mut self,
        config: aiagent_device_exec::NativeExecConfig,
        workspace: Option<TrustedProjectRoot>,
    ) {
        self.context.workspace_cache.invalidate_all();
        self.context.build_workspace = workspace;
        self.context.config.native_exec = config;
        self.context.rebuild_workspace_cache();
        self.control
            .swap_cache(Arc::clone(&self.context.workspace_cache));
    }

    /// Dynamically computes currently usable capabilities based on live connection,
    /// authorization/control state, permitted workspace, and active execution engine.
    /// Unavailable capabilities are never advertised.
    pub fn advertised_capabilities(&self) -> Vec<&'static str> {
        let runtime_ready = self.status.real_drivers_enabled
            && self.status.online
            && !self.status.paused
            && !self.status.stopped
            && !self.status.emergency_stopped
            && !self.status.revoked
            && self.control.is_online_and_active()
            && !self.context.cancel_token.is_cancelled()
            && self.context.config.is_active();
        if !runtime_ready {
            return Vec::new();
        }
        self.context.advertised_capabilities()
    }

    /// Convenience JSON-string entrypoint for callers (such as `src-tauri`) that do not depend
    /// directly on `serde_json`.
    pub fn handle_dispatch_json_str<I: DispatchIdentity>(
        &mut self,
        identity: &I,
        envelope_json: &str,
        now_ms: u64,
    ) -> String {
        match serde_json::from_str::<Value>(envelope_json) {
            Ok(env) => self.handle_dispatch(identity, &env, now_ms).to_string(),
            Err(_) => json!({
                "version": "1.2",
                "kind": "DISPATCH_RESULT",
                "dispatchId": "",
                "toolIntentId": "",
                "status": "REJECTED_PRE_SEND",
                "error": "INVALID_DISPATCH_JSON",
            })
            .to_string(),
        }
    }

    /// Convenience JSON-string entrypoint for `RECEIPT_QUERY`.
    pub fn handle_receipt_query_json_str(&self, tool_intent_id: &str) -> String {
        self.handle_receipt_query(tool_intent_id).to_string()
    }

    fn record_cached_receipt(&mut self, tool_intent_id: &str, receipt_frame: Value) {
        if !self.receipts.contains_key(tool_intent_id) {
            if self.receipt_order.len() >= MAX_CACHED_RECEIPTS {
                if let Some(oldest) = self.receipt_order.pop_front() {
                    self.receipts.remove(&oldest);
                }
            }
            self.receipt_order.push_back(tool_intent_id.to_owned());
        }
        self.receipts
            .insert(tool_intent_id.to_owned(), receipt_frame);
    }

    pub fn handle_receipt_query(&self, tool_intent_id: &str) -> Value {
        if let Some(cached) = self.receipts.get(tool_intent_id) {
            return cached.clone();
        }
        match self.fence.state(tool_intent_id) {
            Ok(Some(EffectState::Unknown | EffectState::Started | EffectState::CompletedLocal))
            | Err(_) => json!({
                "version": "1.2",
                "kind": "RECEIPT_RESULT",
                "toolIntentId": tool_intent_id,
                "sent": false,
                "status": "UNKNOWN",
            }),
            Ok(None | Some(EffectState::Failed)) => json!({
                "version": "1.2",
                "kind": "RECEIPT_RESULT",
                "toolIntentId": tool_intent_id,
                "sent": false,
            }),
        }
    }

    fn sign_and_cache_completed<I: DispatchIdentity>(
        &mut self,
        identity: &I,
        dispatch_id: &str,
        intent: &DriverActionIntent,
        handoff_revision: Option<u64>,
        result_json: Value,
    ) -> Result<Value, GateError> {
        let encoded_res = serde_json::to_vec(&result_json)
            .map_err(|_| GateError::Invalid("RESULT_SERIALIZE_FAILED"))?;
        let receipt_id = format!("devrec:{dispatch_id}")
            .chars()
            .take(120)
            .collect::<String>();
        let receipt_payload = DispatchReceiptPayload {
            version: "1.0".to_owned(),
            dispatch_id: dispatch_id.to_owned(),
            tool_intent_id: intent.tool_intent_id.clone(),
            attempt_id: intent.scope.attempt_id.clone(),
            device_id: intent.scope.device_id.clone(),
            tenant_id: intent.scope.tenant_id.clone(),
            owner_user_id: intent.scope.user_id.clone(),
            operation: intent.operation.as_str().to_owned(),
            args_sha256: intent.args_digest.clone(),
            device_claim_epoch: intent.scope.device_claim_epoch.to_string(),
            connection_generation: intent.scope.connection_generation.to_string(),
            status: "COMPLETED".to_owned(),
            receipt: receipt_id.clone(),
            result_sha256: hex_digest(&Sha256::digest(&encoded_res)),
            handoff_revision,
        };
        let payload_json = serde_json::to_string(&receipt_payload)
            .map_err(|_| GateError::Invalid("RECEIPT_SERIALIZE_FAILED"))?;
        let sig = identity.sign_receipt_bytes(payload_json.as_bytes());
        let sig_hex = hex_digest(&sig);
        let receipt_query_res = json!({
            "version": "1.2",
            "kind": "RECEIPT_RESULT",
            "toolIntentId": intent.tool_intent_id,
            "dispatchId": dispatch_id,
            "sent": true,
            "status": "COMPLETED",
            "receipt": receipt_id,
            "receiptPayload": payload_json,
            "receiptSignatureHex": sig_hex,
        });
        self.record_cached_receipt(&intent.tool_intent_id, receipt_query_res);
        Ok(json!({
            "version": "1.2",
            "kind": "DISPATCH_RESULT",
            "dispatchId": dispatch_id,
            "toolIntentId": intent.tool_intent_id,
            "status": "COMPLETED",
            "receipt": receipt_id,
            "receiptPayload": payload_json,
            "receiptSignatureHex": sig_hex,
            "result": result_json,
        }))
    }

    fn format_gate_error(dispatch_id: &str, tool_intent_id: &str, err: GateError) -> Value {
        match err {
            GateError::DriverUnknown(msg) => json!({
                "version": "1.2",
                "kind": "DISPATCH_RESULT",
                "dispatchId": dispatch_id,
                "toolIntentId": tool_intent_id,
                "status": "UNKNOWN",
                "error": msg,
            }),
            GateError::UnknownRequiresReconfirmation(code) => json!({
                "version": "1.2",
                "kind": "DISPATCH_RESULT",
                "dispatchId": dispatch_id,
                "toolIntentId": tool_intent_id,
                "status": "UNKNOWN",
                "error": code,
            }),
            other => json!({
                "version": "1.2",
                "kind": "DISPATCH_RESULT",
                "dispatchId": dispatch_id,
                "toolIntentId": tool_intent_id,
                "status": "REJECTED_PRE_SEND",
                "error": other.to_string(),
            }),
        }
    }

    /// Phase 1 (short lock): Verifies signatures, scope, epochs, args digest, and journal fence,
    /// recording `EffectState::Started` and returning a lock-free `PreparedDispatch` for worker
    /// execution. Pre-send rejections and already-completed replays return `Immediate(Value)`.
    pub fn prepare_dispatch<I: DispatchIdentity>(
        &mut self,
        identity: &I,
        envelope: &Value,
        now_ms: u64,
    ) -> DispatchPrepOutcome {
        let dispatch_id = envelope
            .get("dispatchId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let tool_intent_id = envelope
            .get("toolIntentId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        match self.prepare_dispatch_inner(identity, envelope, now_ms) {
            Ok(DispatchPrepOutcome::Immediate(val)) => DispatchPrepOutcome::Immediate(val),
            Ok(DispatchPrepOutcome::Admitted(prepared)) => DispatchPrepOutcome::Admitted(prepared),
            Err(err) => DispatchPrepOutcome::Immediate(Self::format_gate_error(
                &dispatch_id,
                &tool_intent_id,
                err,
            )),
        }
    }

    fn prepare_dispatch_inner<I: DispatchIdentity>(
        &mut self,
        identity: &I,
        envelope: &Value,
        now_ms: u64,
    ) -> Result<DispatchPrepOutcome, GateError> {
        self.sync_live_status();
        if envelope.get("schemaVersion").and_then(Value::as_str) != Some("device-action/1") {
            return Err(GateError::Invalid("UNSUPPORTED_SCHEMA_VERSION"));
        }
        let dispatch_id = non_empty_str(envelope, "dispatchId")?;
        let device_id = non_empty_str(envelope, "deviceId")?;
        let tool_intent_id = non_empty_str(envelope, "toolIntentId")?;
        let attempt_id = non_empty_str(envelope, "attemptId")?;
        let op_val = envelope
            .get("operation")
            .ok_or(GateError::Invalid("MISSING_OPERATION"))?;
        let operation: DriverOperation = serde_json::from_value(op_val.clone())
            .map_err(|_| GateError::Invalid("UNKNOWN_OPERATION"))?;
        let args_sha = non_empty_str(envelope, "argsSha256")?;
        let arguments = envelope
            .get("arguments")
            .ok_or(GateError::Invalid("MISSING_ARGUMENTS"))?;

        let grant_env = parse_signed_envelope(envelope.get("grant"))?;
        let permit_env = parse_signed_envelope(envelope.get("startPermit"))?;

        // Verify grant signature & freshness first so untrusted envelopes cannot mutate scope.
        let grant_decoded = grant_env.verify_and_decode(
            self.status.server_verifying_key,
            "CLOUD_GRANT",
            now_ms,
            120_000,
        )?;
        if device_id != identity.device_id()
            || grant_decoded.device_id != identity.device_id()
            || grant_decoded.tenant_id != identity.tenant_id()
            || grant_decoded.user_id != identity.owner_user_id()
        {
            return Err(GateError::ScopeMismatch("DEVICE_IDENTITY_MISMATCH"));
        }
        if grant_decoded.connection_generation != self.status.active_scope.connection_generation {
            return Err(GateError::ScopeMismatch("CONNECTION_GENERATION_MISMATCH"));
        }
        if grant_decoded.revocation_generation.0 < identity.revocation_generation()
            || grant_decoded.revocation_generation != self.status.active_scope.revocation_generation
        {
            return Err(GateError::ScopeMismatch("REVOCATION_GENERATION_MISMATCH"));
        }
        if grant_decoded.device_claim_epoch.0 < self.status.active_scope.device_claim_epoch.0 {
            return Err(GateError::ScopeMismatch("DEVICE_CLAIM_EPOCH_STALE"));
        }

        // Bind per-intent dynamic run/attempt/lease epochs while anchoring immutable device/connection fences.
        let intent_scope = DriverScopeBinding {
            device_id: identity.device_id().to_owned(),
            user_id: identity.owner_user_id().to_owned(),
            tenant_id: identity.tenant_id().to_owned(),
            workspace_id: grant_decoded.workspace_id.clone(),
            device_identity_id: identity.device_identity_id().to_owned(),
            os_user: identity.os_user_sid().to_owned(),
            run_id: grant_decoded.run_id.clone(),
            task_id: self.status.active_scope.task_id.clone(),
            attempt_id: attempt_id.to_owned(),
            device_claim_epoch: grant_decoded.device_claim_epoch,
            lease_epoch: grant_decoded.lease_epoch,
            goal_revision: grant_decoded.goal_revision,
            restore_incarnation: grant_decoded.restore_incarnation,
            connection_generation: self.status.active_scope.connection_generation,
            policy_revision: grant_decoded.policy_revision,
            revocation_generation: self.status.active_scope.revocation_generation,
        };
        let mut live_status = self.status.clone();
        live_status.active_scope = intent_scope.clone();

        let window_binding = if !grant_decoded.window_identity.is_empty()
            || !grant_decoded.window_generation.is_empty()
        {
            Some(WindowBinding {
                window_identity: grant_decoded.window_identity.clone(),
                window_generation: grant_decoded.window_generation.clone(),
            })
        } else {
            None
        };

        let intent = DriverActionIntent::from_wire_arguments(
            tool_intent_id.to_owned(),
            intent_scope,
            window_binding,
            operation,
            arguments,
            args_sha,
        )?;

        match admit_and_begin(
            &live_status,
            &mut self.fence,
            &intent,
            &grant_env,
            &permit_env,
            now_ms,
        )? {
            AdmitOutcome::AlreadyCompletedLocal => {
                let res = self.sign_and_cache_completed(
                    identity,
                    dispatch_id,
                    &intent,
                    grant_decoded.handoff_revision,
                    json!({"replayed": true}),
                )?;
                Ok(DispatchPrepOutcome::Immediate(res))
            }
            AdmitOutcome::StartedNew => {
                let dispatch_cancel = self.control.live_cancel_token().child();
                let snapshot = DispatchExecSnapshot::from_context(&self.context, dispatch_cancel);
                Ok(DispatchPrepOutcome::Admitted(Box::new(PreparedDispatch {
                    dispatch_id: dispatch_id.to_owned(),
                    tool_intent_id: intent.tool_intent_id.clone(),
                    session_generation: self.status.active_scope.connection_generation.0,
                    handoff_revision: grant_decoded.handoff_revision,
                    intent,
                    snapshot,
                    #[cfg(all(feature = "integration-fixture", debug_assertions))]
                    test_exec_delay_ms: self.test_exec_delay_ms.load(Ordering::SeqCst),
                })))
            }
        }
    }

    /// Phase 3 (short lock): Commits the worker execution result to `LocalJournal` and enforces
    /// signed-Receipt vs `UNKNOWN` consistency. Any in-flight cancellation, stop, revoke, pause,
    /// disconnect, or session generation change forces `EffectState::Unknown` with no receipt.
    pub fn finalize_prepared_dispatch<I: DispatchIdentity>(
        &mut self,
        identity: &I,
        prepared: PreparedDispatch,
        exec_result: Result<Value, GateError>,
        active_generation: u64,
    ) -> Value {
        self.sync_live_status();
        let interrupted = prepared.snapshot.cancel_token.is_cancelled()
            || self.status.stopped
            || self.status.revoked
            || self.status.emergency_stopped
            || self.status.paused
            || !self.status.online
            || self.status.active_scope.connection_generation.0 != prepared.session_generation
            || active_generation != prepared.session_generation;

        let effective_result = if interrupted {
            Err(GateError::DriverUnknown(
                "EXECUTION_CANCELLED_OR_SUPERSEDED".into(),
            ))
        } else {
            exec_result
        };

        match finish_admitted(&mut self.fence, &prepared.tool_intent_id, effective_result) {
            Ok(outcome) => {
                let result_json = match outcome {
                    DriverExecutionOutcome::Completed(val) => val,
                    DriverExecutionOutcome::AlreadyCompletedLocal => json!({"replayed": true}),
                };
                match self.sign_and_cache_completed(
                    identity,
                    &prepared.dispatch_id,
                    &prepared.intent,
                    prepared.handoff_revision,
                    result_json,
                ) {
                    Ok(val) => val,
                    Err(err) => Self::format_gate_error(
                        &prepared.dispatch_id,
                        &prepared.tool_intent_id,
                        err,
                    ),
                }
            }
            Err(err) => {
                Self::format_gate_error(&prepared.dispatch_id, &prepared.tool_intent_id, err)
            }
        }
    }

    /// Transitions an abandoned or superseded in-flight dispatch from `EffectState::Started`
    /// to `EffectState::Unknown` without emitting or caching a signed receipt.
    pub fn abandon_inflight_dispatch(&mut self, tool_intent_id: &str) {
        if let Ok(Some(EffectState::Started)) = self.fence.state(tool_intent_id) {
            let _ = self.fence.finish(tool_intent_id, EffectState::Unknown);
        }
    }

    pub fn handle_dispatch<I: DispatchIdentity>(
        &mut self,
        identity: &I,
        envelope: &Value,
        now_ms: u64,
    ) -> Value {
        match self.prepare_dispatch(identity, envelope, now_ms) {
            DispatchPrepOutcome::Immediate(val) => val,
            DispatchPrepOutcome::Admitted(prepared) => {
                let active_gen = prepared.session_generation;
                let exec_result = execute_prepared_dispatch(&prepared);
                self.finalize_prepared_dispatch(identity, *prepared, exec_result, active_gen)
            }
        }
    }
}

/// Phase 2 (lock-free): Executes an admitted `PreparedDispatch` on a worker thread without
/// holding `GatewayDispatchHandler`'s mutex.
pub fn execute_prepared_dispatch(prepared: &PreparedDispatch) -> Result<Value, GateError> {
    if prepared.snapshot.cancel_token.is_cancelled() {
        return Err(GateError::DriverUnknown(
            "EXECUTION_CANCELLED_IN_FLIGHT".into(),
        ));
    }
    #[cfg(all(feature = "integration-fixture", debug_assertions))]
    if prepared.test_exec_delay_ms > 0 {
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(prepared.test_exec_delay_ms);
        while std::time::Instant::now() < deadline {
            if prepared.snapshot.cancel_token.is_cancelled() {
                return Err(GateError::DriverUnknown(
                    "EXECUTION_CANCELLED_IN_FLIGHT".into(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    if prepared.snapshot.cancel_token.is_cancelled() {
        return Err(GateError::DriverUnknown(
            "EXECUTION_CANCELLED_IN_FLIGHT".into(),
        ));
    }
    let res = execute_readonly_or_scoped_snapshot(&prepared.snapshot, &prepared.intent);
    if prepared.snapshot.cancel_token.is_cancelled() {
        return Err(GateError::DriverUnknown(
            "EXECUTION_CANCELLED_IN_FLIGHT".into(),
        ));
    }
    res
}

#[cfg(test)]
fn execute_readonly_or_scoped(
    ctx: &RealDriverContext,
    intent: &DriverActionIntent,
) -> Result<Value, GateError> {
    let snap = DispatchExecSnapshot::from_context(ctx, ctx.cancel_token.clone());
    execute_readonly_or_scoped_snapshot(&snap, intent)
}

fn execute_readonly_or_scoped_snapshot(
    snap: &DispatchExecSnapshot,
    intent: &DriverActionIntent,
) -> Result<Value, GateError> {
    if !snap.config.is_active() {
        return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
    }
    match intent.operation {
        DriverOperation::DesktopEnumerateWindows => {
            let windows = crate::win32_driver::enumerate_permitted_windows(
                &snap.win32_targets,
                &snap.capture_consent,
            )
            .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            Ok(json!({
                "readOnly": true,
                "windows": windows,
            }))
        }
        DriverOperation::ProjectDiscover => {
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let ws_id = parsed_args
                .get("workspaceId")
                .and_then(Value::as_str)
                .ok_or(GateError::ScopeMismatch("BUILD_WORKSPACE_ID_REQUIRED"))?;
            let configured_id = snap
                .workspace_id
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            if configured_id != ws_id {
                return Err(GateError::ScopeMismatch("BUILD_WORKSPACE_ID_MISMATCH"));
            }
            let root_path = snap
                .workspace_root_path
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            let mut root = TrustedProjectRoot::open_permitted(
                configured_id.to_owned(),
                root_path,
                snap.workspace_trusted_for_build,
            )
            .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let candidates = root
                .discover_projects()
                .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let candidate_json: Vec<Value> = candidates
                .into_iter()
                .map(|c| {
                    json!({
                        "candidateId": c.candidate_id,
                        "generation": c.generation,
                        "freshnessSeconds": c.freshness_seconds,
                        "kinds": c.kinds.iter().map(|k| format!("{k:?}")).collect::<Vec<_>>(),
                        "gitDetected": c.git_detected,
                        "dirtyState": c.dirty_state,
                    })
                })
                .collect();
            Ok(json!({
                "readOnly": true,
                "workspaceId": configured_id,
                "trustedForBuild": snap.workspace_trusted_for_build,
                "candidates": candidate_json,
            }))
        }
        DriverOperation::DesktopCaptureRoi => {
            let target_gen = intent
                .window_binding
                .as_ref()
                .map(|w| w.window_generation.as_str())
                .ok_or(GateError::WindowMismatch("WINDOW_BINDING_REQUIRED"))?;
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let roi_val = parsed_args.get("roi").unwrap_or(&parsed_args);
            let roi = RoiRect {
                x: roi_val.get("x").and_then(Value::as_u64).unwrap_or(0) as u32,
                y: roi_val.get("y").and_then(Value::as_u64).unwrap_or(0) as u32,
                width: roi_val
                    .get("width")
                    .and_then(Value::as_u64)
                    .ok_or(GateError::Invalid("ROI_DIMENSIONS_REQUIRED"))?
                    as u32,
                height: roi_val
                    .get("height")
                    .and_then(Value::as_u64)
                    .ok_or(GateError::Invalid("ROI_DIMENSIONS_REQUIRED"))?
                    as u32,
            };
            if !snap.capture_consent.allow_save || !snap.capture_consent.allow_cloud_send {
                return Err(GateError::DriverFailed(
                    "CAPTURE_SAVE_AND_SEND_CONSENT_REQUIRED".into(),
                ));
            }
            let captured =
                capture_window_roi(target_gen, roi, &snap.win32_targets, &snap.capture_consent)
                    .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let png_bytes = encode_bgra_to_png(roi.width, roi.height, &captured.bgra_pixels)
                .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            if png_bytes.len() > 4 * 1024 * 1024 {
                return Err(GateError::DriverFailed("ROI_PNG_EXCEEDS_MAX_BYTES".into()));
            }
            let image_sha256 = hex_digest(&Sha256::digest(&png_bytes));
            if let Some(uploader) = &snap.screenshot_uploader {
                if snap.cancel_token.is_cancelled() {
                    return Err(GateError::DriverUnknown(
                        "CAPTURE_CANCELLED_BEFORE_UPLOAD".into(),
                    ));
                }
                let upload_req = ScreenshotArtifactUploadRequest {
                    tenant_id: intent.scope.tenant_id.clone(),
                    owner_user_id: intent.scope.user_id.clone(),
                    workspace_id: intent.scope.workspace_id.clone(),
                    task_id: intent.scope.task_id.clone(),
                    run_id: intent.scope.run_id.clone(),
                    device_id: intent.scope.device_id.clone(),
                    tool_intent_id: intent.tool_intent_id.clone(),
                    window_generation: captured.window_generation.clone(),
                    width: roi.width,
                    height: roi.height,
                    media_type: "image/png".to_owned(),
                    sha256: image_sha256.clone(),
                    png_bytes: png_bytes.clone(),
                };
                let artifact_ref = uploader.upload_screenshot(&upload_req).map_err(|e| {
                    GateError::DriverFailed(format!("SCREENSHOT_ARTIFACT_UPLOAD_FAILED: {e}"))
                })?;
                if artifact_ref.artifact_id.trim().is_empty()
                    || !artifact_ref.sha256.eq_ignore_ascii_case(&image_sha256)
                    || artifact_ref.byte_length != png_bytes.len()
                    || artifact_ref.media_type != "image/png"
                {
                    return Err(GateError::DriverFailed(
                        "SCREENSHOT_ARTIFACT_REF_INTEGRITY_MISMATCH".into(),
                    ));
                }
                let result_val = json!({
                    "readOnly": true,
                    "windowGeneration": captured.window_generation,
                    "dpi": captured.dpi,
                    "width": roi.width,
                    "height": roi.height,
                    "frameSha256": captured.frame_sha256,
                    "byteLen": captured.bgra_pixels.len(),
                    "artifactId": artifact_ref.artifact_id,
                    "sha256": artifact_ref.sha256,
                    "mediaType": artifact_ref.media_type,
                    "byteLength": artifact_ref.byte_length,
                    "scope": artifact_ref.scope,
                    "receipt": artifact_ref.receipt,
                });
                let encoded_len = serde_json::to_vec(&result_val)
                    .map(|v| v.len())
                    .unwrap_or(usize::MAX);
                if encoded_len >= 64 * 1024 {
                    return Err(GateError::DriverFailed(
                        "SCREENSHOT_ARTIFACT_REF_EXCEEDS_WSS_LIMIT".into(),
                    ));
                }
                return Ok(result_val);
            }
            // Never stuff large PNGs (> 24 KiB raw / > 32 KiB base64) into a 64 KiB WSS frame.
            const MAX_INLINE_ROI_PNG_BYTES: usize = 24 * 1024;
            if png_bytes.len() > MAX_INLINE_ROI_PNG_BYTES {
                return Err(GateError::DriverFailed(
                    "SCREENSHOT_ARTIFACT_TRANSPORT_REQUIRED".into(),
                ));
            }
            let image_png_base64 = base64_encode(&png_bytes);
            Ok(json!({
                "readOnly": true,
                "windowGeneration": captured.window_generation,
                "dpi": captured.dpi,
                "width": roi.width,
                "height": roi.height,
                "frameSha256": captured.frame_sha256,
                "byteLen": captured.bgra_pixels.len(),
                "imageMediaType": "image/png",
                "imageSha256": image_sha256,
                "imageByteLen": png_bytes.len(),
                "imagePngBase64": image_png_base64,
            }))
        }
        DriverOperation::DesktopInput => {
            let target_gen = intent
                .window_binding
                .as_ref()
                .map(|w| w.window_generation.as_str())
                .ok_or(GateError::WindowMismatch("WINDOW_BINDING_REQUIRED"))?;
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let action_val = parsed_args.get("inputAction").unwrap_or(&parsed_args);
            let action: DesktopInputAction = serde_json::from_value(action_val.clone())
                .map_err(|_| GateError::Invalid("INVALID_DESKTOP_INPUT_ACTION"))?;
            if snap.cancel_token.is_cancelled() {
                return Err(GateError::DriverUnknown(
                    "EXECUTION_CANCELLED_IN_FLIGHT".into(),
                ));
            }
            let receipt = send_scoped_window_input(
                target_gen,
                &action,
                &snap.win32_targets,
                &snap.desktop_input_consent,
            )
            .map_err(|e| match e {
                Win32DriverError::EffectUnknown(code) => GateError::DriverUnknown(code.to_owned()),
                other => GateError::DriverFailed(other.to_string()),
            })?;
            Ok(json!({
                "windowGeneration": receipt.window_generation,
                "actionKind": receipt.action_kind,
                "foregroundVerified": receipt.foreground_verified,
            }))
        }
        DriverOperation::CuaInspect
        | DriverOperation::CuaGetWindowState
        | DriverOperation::CuaAction => {
            let pin = snap.cua_binary.as_ref().ok_or_else(|| {
                GateError::DriverFailed("DRIVER_UNAVAILABLE: CUA_BINARY_UNCONFIGURED".into())
            })?;
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let target: CuaTargetWindow = serde_json::from_value(
                parsed_args
                    .get("target")
                    .cloned()
                    .ok_or(GateError::Invalid("CUA_TARGET_REQUIRED"))?,
            )
            .map_err(|_| GateError::Invalid("INVALID_CUA_TARGET"))?;
            let call: CuaTypedCall = serde_json::from_value(
                parsed_args
                    .get("call")
                    .cloned()
                    .ok_or(GateError::Invalid("CUA_CALL_REQUIRED"))?,
            )
            .map_err(|_| GateError::Invalid("INVALID_CUA_CALL"))?;
            if matches!(
                intent.operation,
                DriverOperation::CuaInspect | DriverOperation::CuaGetWindowState
            ) && !call.is_read_only()
            {
                return Err(GateError::Invalid(
                    "CUA_READONLY_OP_CANNOT_EXECUTE_WRITE_CALL",
                ));
            }
            if let Some(wb) = &intent.window_binding {
                if wb.window_generation != target.window_generation {
                    return Err(GateError::WindowMismatch("CUA_WINDOW_GENERATION_MISMATCH"));
                }
            }
            validate_cua_target_and_call(&snap.cua_policy, &target, &call)
                .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let mut session = CuaMcpSession::spawn_pinned_cancellable(
                pin,
                &["mcp"],
                DEFAULT_CUA_DEADLINE,
                Some(snap.cancel_token.clone()),
            )
            .map_err(|e| {
                if e.is_unknown() {
                    GateError::DriverUnknown(e.to_string())
                } else {
                    GateError::DriverFailed(e.to_string())
                }
            })?;
            let output = session
                .execute_typed(&snap.cua_policy, &target, &call)
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })?;
            Ok(json!({
                "driver": "cua_mcp",
                "tool": call.tool_name(),
                "result": output,
            }))
        }
        DriverOperation::ChromeInspect
        | DriverOperation::ChromeTabInspect
        | DriverOperation::ChromeAction => {
            let pin = snap.chrome_binary.clone().ok_or_else(|| {
                GateError::DriverFailed("DRIVER_UNAVAILABLE: CHROME_HOST_UNCONFIGURED".into())
            })?;
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let binding: ChromeTabBinding = serde_json::from_value(
                parsed_args
                    .get("binding")
                    .cloned()
                    .ok_or(GateError::Invalid("CHROME_TAB_BINDING_REQUIRED"))?,
            )
            .map_err(|_| GateError::Invalid("INVALID_CHROME_TAB_BINDING"))?;
            let op: ChromeTypedOp = serde_json::from_value(
                parsed_args
                    .get("chromeOp")
                    .cloned()
                    .ok_or(GateError::Invalid("CHROME_OP_REQUIRED"))?,
            )
            .map_err(|_| GateError::Invalid("INVALID_CHROME_OP"))?;
            if matches!(
                intent.operation,
                DriverOperation::ChromeInspect | DriverOperation::ChromeTabInspect
            ) && !matches!(op, ChromeTypedOp::Read { .. })
            {
                return Err(GateError::Invalid("CHROME_INSPECT_MUST_BE_READONLY"));
            }
            let host = ChromeNativeHost::new(pin);
            let output = host
                .invoke_typed_cancellable(
                    &snap.chrome_policy,
                    &binding,
                    &op,
                    std::time::Duration::from_secs(10),
                    Some(&snap.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })?;
            Ok(json!({
                "driver": "chrome_native",
                "origin": binding.origin,
                "tabId": binding.tab_id,
                "result": output,
            }))
        }
        DriverOperation::BuildRecipe => {
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let ws_id = parsed_args
                .get("workspaceId")
                .and_then(Value::as_str)
                .ok_or(GateError::ScopeMismatch("BUILD_WORKSPACE_ID_REQUIRED"))?;
            let configured_id = snap
                .workspace_id
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            if configured_id != ws_id {
                return Err(GateError::ScopeMismatch("BUILD_WORKSPACE_ID_MISMATCH"));
            }
            let root_path = snap
                .workspace_root_path
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            let recipe_str = parsed_args
                .get("recipe")
                .and_then(Value::as_str)
                .ok_or(GateError::Invalid("BUILD_RECIPE_REQUIRED"))?;
            let recipe = match recipe_str {
                "cargo_check" => BuildRecipeKind::CargoCheck,
                "cargo_test" => BuildRecipeKind::CargoTest,
                "gradle_assemble_debug" => BuildRecipeKind::GradleAssembleDebug,
                "gradle_test_debug" => BuildRecipeKind::GradleTestDebug,
                "git_status_readonly" => BuildRecipeKind::GitStatusReadOnly,
                _ => return Err(GateError::Invalid("BUILD_RECIPE_NOT_ALLOWLISTED")),
            };
            let root = TrustedProjectRoot::open_permitted(
                configured_id.to_owned(),
                root_path,
                snap.workspace_trusted_for_build,
            )
            .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let out = run_fixed_build_recipe_cancellable(
                &root,
                &snap.build_pins,
                recipe,
                std::time::Duration::from_secs(60),
                Some(&snap.cancel_token),
            )
            .map_err(|e| {
                if e.is_unknown() {
                    GateError::DriverUnknown(e.to_string())
                } else {
                    GateError::DriverFailed(e.to_string())
                }
            })?;
            Ok(json!({
                "workspaceId": configured_id,
                "recipe": recipe_str,
                "exitCode": out.exit_code,
                "stdout": out.stdout,
                "stderr": out.stderr,
                "truncated": out.truncated,
            }))
        }
        DriverOperation::AndroidList | DriverOperation::AndroidListDevices => {
            let adb_pin = snap
                .adb_pin
                .clone()
                .ok_or_else(|| GateError::DriverFailed("ADB_BINARY_UNCONFIGURED".into()))?;
            let root_path = snap
                .workspace_root_path
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            let adb = AdbAdapter { adb_pin };
            let serials = adb
                .list_permitted_devices_cancellable(
                    &snap.adb_consent,
                    root_path,
                    std::time::Duration::from_secs(5),
                    Some(&snap.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })?;
            Ok(json!({
                "readOnly": true,
                "serials": serials,
            }))
        }
        DriverOperation::AndroidLogcat | DriverOperation::AndroidLogcatReadonly => {
            let adb_pin = snap
                .adb_pin
                .clone()
                .ok_or_else(|| GateError::DriverFailed("ADB_BINARY_UNCONFIGURED".into()))?;
            let root_path = snap
                .workspace_root_path
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let serial = non_empty_str(&parsed_args, "serial")?;
            let package_id = non_empty_str(&parsed_args, "packageId")?;
            let adb = AdbAdapter { adb_pin };
            let out = adb
                .read_bounded_logcat_cancellable(
                    &snap.adb_consent,
                    root_path,
                    serial,
                    package_id,
                    std::time::Duration::from_secs(10),
                    Some(&snap.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })?;
            Ok(json!({
                "readOnly": true,
                "serial": serial,
                "exitCode": out.exit_code,
                "stdout": out.stdout,
                "truncated": out.truncated,
            }))
        }
        DriverOperation::AndroidInstall => {
            let adb_pin = snap
                .adb_pin
                .clone()
                .ok_or_else(|| GateError::DriverFailed("ADB_BINARY_UNCONFIGURED".into()))?;
            let configured_id = snap
                .workspace_id
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            let root_path = snap
                .workspace_root_path
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let serial = non_empty_str(&parsed_args, "serial")?;
            let package_id = non_empty_str(&parsed_args, "packageId")?;
            let apk_rel = non_empty_str(&parsed_args, "apkRelativePath")?;
            let apk_sha256 = non_empty_str(&parsed_args, "apkSha256")?;
            let root = TrustedProjectRoot::open_permitted(
                configured_id.to_owned(),
                root_path,
                snap.workspace_trusted_for_build,
            )
            .map_err(|e| GateError::DriverFailed(e.to_string()))?;
            let adb = AdbAdapter { adb_pin };
            let apk_full = root_path.join(apk_rel);
            let req = ApkInstallRequest {
                serial,
                package_id,
                apk_path: &apk_full,
                expected_apk_sha256: apk_sha256,
                timeout: std::time::Duration::from_secs(60),
            };
            let out = adb
                .install_verified_apk_cancellable(
                    &snap.adb_consent,
                    &root,
                    &req,
                    Some(&snap.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })?;
            Ok(json!({
                "serial": serial,
                "packageId": package_id,
                "exitCode": out.exit_code,
                "stdout": out.stdout,
                "stderr": out.stderr,
                "truncated": out.truncated,
            }))
        }
        DriverOperation::AndroidLaunch => {
            let adb_pin = snap
                .adb_pin
                .clone()
                .ok_or_else(|| GateError::DriverFailed("ADB_BINARY_UNCONFIGURED".into()))?;
            let root_path = snap
                .workspace_root_path
                .as_deref()
                .ok_or_else(|| GateError::DriverFailed("BUILD_WORKSPACE_UNCONFIGURED".into()))?;
            let parsed_args: Value = serde_json::from_slice(&intent.args_bytes)
                .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
            let serial = non_empty_str(&parsed_args, "serial")?;
            let package_id = non_empty_str(&parsed_args, "packageId")?;
            let activity = non_empty_str(&parsed_args, "activity")?;
            let adb = AdbAdapter { adb_pin };
            let out = adb
                .launch_permitted_activity_cancellable(
                    &snap.adb_consent,
                    root_path,
                    serial,
                    package_id,
                    activity,
                    std::time::Duration::from_secs(15),
                    Some(&snap.cancel_token),
                )
                .map_err(|e| {
                    if e.is_unknown() {
                        GateError::DriverUnknown(e.to_string())
                    } else {
                        GateError::DriverFailed(e.to_string())
                    }
                })?;
            Ok(json!({
                "serial": serial,
                "packageId": package_id,
                "activity": activity,
                "exitCode": out.exit_code,
                "stdout": out.stdout,
                "stderr": out.stderr,
                "truncated": out.truncated,
            }))
        }
        op if op.is_native_workspace_readonly() => {
            snap.native_snapshot.execute_admitted_native_intent(intent)
        }
        _ => Err(GateError::DriverFailed(
            "UNSUPPORTED_OR_DISALLOWED_DRIVER".into(),
        )),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::authority_gate::{
        canonical_json_bytes, verify_dispatch_receipt, DriverAuthorityPayload,
        InMemoryJournalFence, SignedDispatchReceipt,
    };
    use aiagent_device_core::identity::{IdentityBinding, IdentityStore};
    use ed25519_dalek::SigningKey;
    use tempfile::tempdir;

    #[test]
    fn handles_readonly_dispatch_signed_receipt_and_rejects_stale_or_tampered() {
        let dir = tempdir().unwrap();
        aiagent_device_core::security::restrict_path_owner_only(dir.path(), true).unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let binding = IdentityBinding::current_user(
            "01940000-0000-7000-8000-0000000000a1",
            "01940000-0000-7000-8000-000000000011",
            "01940000-0000-7000-8000-000000000021",
            "01940000-0000-7000-8000-000000000031",
            "https://127.0.0.1",
            0,
        )
        .unwrap();
        let identity = store.create(binding).unwrap();

        let server_key = SigningKey::from_bytes(&[33u8; 32]);
        let scope = DriverScopeBinding {
            device_id: identity.device_id().to_owned(),
            user_id: identity.owner_user_id().to_owned(),
            tenant_id: identity.tenant_id().to_owned(),
            workspace_id: "01940000-0000-7000-8000-000000000041".to_owned(),
            device_identity_id: identity.device_identity_id().to_owned(),
            os_user: identity.os_user_sid().to_owned(),
            run_id: "run-1".to_owned(),
            task_id: "task-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            goal_revision: Epoch(1),
            restore_incarnation: Epoch(0),
            connection_generation: Epoch(2),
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
        let mut ctx = RealDriverContext::default();
        ctx.config.enabled = true;
        ctx.capture_consent.allow_enumerate = true;
        ctx.win32_targets.allow_process("notepad.exe").unwrap();

        let mut handler = GatewayDispatchHandler::new(status, ctx, InMemoryJournalFence::default());

        let args =
            json!({"deviceId": identity.device_id(), "operation": "desktop_enumerate_windows"});
        let args_sha = hex_digest(&Sha256::digest(canonical_json_bytes(&args).unwrap()));
        let grant_pl = DriverAuthorityPayload {
            kind: "CLOUD_GRANT".to_owned(),
            device_id: scope.device_id.clone(),
            user_id: scope.user_id.clone(),
            tenant_id: scope.tenant_id.clone(),
            workspace_id: scope.workspace_id.clone(),
            run_id: scope.run_id.clone(),
            attempt_id: scope.attempt_id.clone(),
            tool_intent_id: "intent-gw-1".to_owned(),
            operation: DriverOperation::DesktopEnumerateWindows,
            window_identity: String::new(),
            window_generation: String::new(),
            args_digest: args_sha.clone(),
            device_claim_epoch: scope.device_claim_epoch,
            lease_epoch: scope.lease_epoch,
            goal_revision: scope.goal_revision,
            restore_incarnation: scope.restore_incarnation,
            connection_generation: Epoch(2),
            policy_revision: scope.policy_revision,
            revocation_generation: Epoch(0),
            issued_at_ms: Epoch(10_000),
            expires_at_ms: Epoch(40_000),
            grant_nonce: "1".repeat(64),
            permit_nonce: None,
            handoff_revision: None,
        };
        let permit_pl = DriverAuthorityPayload {
            kind: "START_PERMIT".to_owned(),
            expires_at_ms: Epoch(20_000),
            permit_nonce: Some("2".repeat(64)),
            ..grant_pl.clone()
        };
        let grant_env = SignedDriverEnvelope::sign_for_tests(&server_key, &grant_pl).unwrap();
        let permit_env = SignedDriverEnvelope::sign_for_tests(&server_key, &permit_pl).unwrap();

        let mk_env = |conn_args: &Value| {
            json!({
                "schemaVersion": "device-action/1",
                "dispatchId": "disp-gw-1",
                "deviceId": identity.device_id(),
                "toolIntentId": "intent-gw-1",
                "attemptId": "att-1",
                "operation": "desktop_enumerate_windows",
                "argsSha256": args_sha,
                "arguments": conn_args,
                "grant": {
                    "payload": String::from_utf8(grant_env.raw_payload.clone()).unwrap(),
                    "signatureHex": hex_digest(&grant_env.signature),
                },
                "startPermit": {
                    "payload": String::from_utf8(permit_env.raw_payload.clone()).unwrap(),
                    "signatureHex": hex_digest(&permit_env.signature),
                }
            })
        };

        // 1. Tampered arguments rejected pre-send without touching journal
        let tampered_args = json!({"deviceId": identity.device_id(), "operation": "desktop_input"});
        let bad = handler.handle_dispatch(&identity, &mk_env(&tampered_args), 11_000);
        assert_eq!(bad["status"], "REJECTED_PRE_SEND");
        assert_eq!(bad["error"], "ARGS_DIGEST_MISMATCH");

        // 2. Valid read-only dispatch executes and emits verifiable Ed25519 receipt
        let ok = handler.handle_dispatch(&identity, &mk_env(&args), 11_000);
        assert_eq!(ok["status"], "COMPLETED", "res={ok}");
        let verified = verify_dispatch_receipt(
            identity.public_key(),
            &SignedDispatchReceipt {
                receipt_id: ok["receipt"].as_str().unwrap().to_owned(),
                payload_json: ok["receiptPayload"].as_str().unwrap().to_owned(),
                signature_hex: ok["receiptSignatureHex"].as_str().unwrap().to_owned(),
            },
        )
        .unwrap();
        assert_eq!(verified.operation, "desktop_enumerate_windows");
        assert_eq!(verified.args_sha256, args_sha);

        // 3. RECEIPT_QUERY returns cached signed receipt without re-executing
        let queried = handler.handle_receipt_query("intent-gw-1");
        assert_eq!(queried["sent"], true);
        assert_eq!(queried["receipt"], ok["receipt"]);

        // 4. Reconnect advances connection_generation -> old generation grant rejected
        handler.update_connection_generation(3);
        let stale = handler.handle_dispatch(&identity, &mk_env(&args), 11_000);
        assert_eq!(stale["status"], "REJECTED_PRE_SEND");
        assert_eq!(stale["error"], "CONNECTION_GENERATION_MISMATCH");

        // 5. Stop blocks dispatch pre-send
        handler.status.stopped = true;
        let stopped = handler.handle_dispatch(&identity, &mk_env(&args), 11_000);
        assert_eq!(stopped["status"], "REJECTED_PRE_SEND");
    }
}

#[cfg(test)]
mod portable_native_dispatch_tests {
    use super::*;
    use crate::project_adb::TrustedProjectRoot;
    use tempfile::tempdir;

    fn sample_scope(ws_id: &str) -> DriverScopeBinding {
        DriverScopeBinding {
            device_id: "dev-gw-1".into(),
            user_id: "user-gw-1".into(),
            tenant_id: "tenant-gw-1".into(),
            workspace_id: ws_id.into(),
            device_identity_id: "ident-gw-1".into(),
            os_user: "sid-gw-1".into(),
            run_id: "run-gw-1".into(),
            task_id: "task-gw-1".into(),
            attempt_id: "att-gw-1".into(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            goal_revision: Epoch(1),
            restore_incarnation: Epoch(0),
            connection_generation: Epoch(1),
            policy_revision: Epoch(1),
            revocation_generation: Epoch(0),
        }
    }

    #[test]
    fn gateway_executes_typed_native_read_and_batch_and_blocks_spoof_or_disabled() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("doc.txt"), "line1\nline2\n").unwrap();

        let mut ctx = RealDriverContext::default();
        ctx.config.enabled = true;
        ctx.build_workspace =
            Some(TrustedProjectRoot::open_permitted("ws-gw".into(), dir.path(), false).unwrap());

        let args = json!({
            "workspaceId": "ws-gw",
            "nativePayload": {
                "op": "read_file",
                "path": "doc.txt"
            }
        });
        let intent = DriverActionIntent::new(
            "intent-gw-n1".into(),
            sample_scope("ws-gw"),
            None,
            DriverOperation::NativeReadFile,
            serde_json::to_vec(&args).unwrap(),
        );

        // Disabled by default -> fail-closed
        let err = execute_readonly_or_scoped(&ctx, &intent).unwrap_err();
        assert!(matches!(err, GateError::Disabled("NATIVE_EXEC_DISABLED")));

        // Enable native_exec + cache
        ctx.config.native_exec.enabled = true;
        ctx.config.native_exec.cache_enabled = true;
        ctx.rebuild_workspace_cache();

        let ok = execute_readonly_or_scoped(&ctx, &intent).unwrap();
        assert_eq!(ok["readOnly"], true);
        assert_eq!(ok["result"]["content"], "line1\nline2\n");

        // Spoofed operation (grant says NativeFileMetadata, payload says read_file) -> rejected
        let spoof_intent = DriverActionIntent::new(
            "intent-gw-spoof".into(),
            sample_scope("ws-gw"),
            None,
            DriverOperation::NativeFileMetadata,
            serde_json::to_vec(&args).unwrap(),
        );
        let err_spoof = execute_readonly_or_scoped(&ctx, &spoof_intent).unwrap_err();
        assert!(matches!(
            err_spoof,
            GateError::Invalid("NATIVE_OPERATION_MISMATCH")
        ));

        // Batch dispatch
        let batch_args = json!({
            "workspaceId": "ws-gw",
            "nativePayload": {
                "items": [
                    { "id": "i1", "operation": { "op": "count_lines", "path": "doc.txt" } },
                    { "id": "i2", "operation": { "op": "file_metadata", "path": "doc.txt" }, "after": ["i1"] }
                ]
            }
        });
        let batch_intent = DriverActionIntent::new(
            "intent-gw-b1".into(),
            sample_scope("ws-gw"),
            None,
            DriverOperation::NativeBatchReadonly,
            serde_json::to_vec(&batch_args).unwrap(),
        );
        let batch_ok = execute_readonly_or_scoped(&ctx, &batch_intent).unwrap();
        assert_eq!(batch_ok["batch"]["status"], "completed");
        assert_eq!(batch_ok["batch"]["succeeded"], 2);
    }
}

#[cfg(test)]
mod r9_worker_consistency_tests {
    use super::*;
    use crate::authority_gate::{
        canonical_json_bytes, DriverAuthorityPayload, InMemoryJournalFence,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::tempdir;

    struct TestSigner {
        key: SigningKey,
        device_id: String,
        owner: String,
        tenant: String,
        identity_id: String,
        os_user: String,
    }

    impl DispatchIdentity for TestSigner {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn owner_user_id(&self) -> &str {
            &self.owner
        }
        fn tenant_id(&self) -> &str {
            &self.tenant
        }
        fn device_identity_id(&self) -> &str {
            &self.identity_id
        }
        fn os_user_sid(&self) -> &str {
            &self.os_user
        }
        fn revocation_generation(&self) -> u64 {
            0
        }
        fn sign_receipt_bytes(&self, payload: &[u8]) -> [u8; 64] {
            let mut msg = Vec::with_capacity(26 + payload.len());
            msg.extend_from_slice(b"aiagent-device-receipt-v1\0");
            msg.extend_from_slice(payload);
            self.key.sign(&msg).to_bytes()
        }
    }

    fn mk_signed_env(
        server_key: &SigningKey,
        id: &TestSigner,
        ws_id: &str,
        dispatch_id: &str,
        intent_id: &str,
        gen: u64,
        now_ms: u64,
    ) -> Value {
        let args = json!({
            "workspaceId": ws_id,
            "nativePayload": {"op": "read_file", "path": "a.txt"},
        });
        let args_bytes = canonical_json_bytes(&args).unwrap();
        let args_sha = hex_digest(&Sha256::digest(&args_bytes));
        let grant_pl = DriverAuthorityPayload {
            kind: "CLOUD_GRANT".into(),
            device_id: id.device_id.clone(),
            user_id: id.owner.clone(),
            tenant_id: id.tenant.clone(),
            workspace_id: ws_id.into(),
            run_id: "run-1".into(),
            attempt_id: "att-1".into(),
            tool_intent_id: intent_id.into(),
            operation: DriverOperation::NativeReadFile,
            args_digest: args_sha.clone(),
            window_identity: String::new(),
            window_generation: String::new(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            goal_revision: Epoch(1),
            restore_incarnation: Epoch(0),
            connection_generation: Epoch(gen),
            policy_revision: Epoch(1),
            revocation_generation: Epoch(0),
            issued_at_ms: Epoch(now_ms - 1_000),
            expires_at_ms: Epoch(now_ms + 10_000),
            grant_nonce: hex_digest(&Sha256::digest(format!("gn-{dispatch_id}").as_bytes())),
            permit_nonce: None,
            handoff_revision: None,
        };
        let mut permit_pl = grant_pl.clone();
        permit_pl.kind = "START_PERMIT".into();
        permit_pl.permit_nonce = Some(hex_digest(&Sha256::digest(
            format!("pn-{dispatch_id}").as_bytes(),
        )));
        let grant_env = SignedDriverEnvelope::sign_for_tests(server_key, &grant_pl).unwrap();
        let permit_env = SignedDriverEnvelope::sign_for_tests(server_key, &permit_pl).unwrap();
        json!({
            "schemaVersion": "device-action/1",
            "dispatchId": dispatch_id,
            "deviceId": id.device_id,
            "toolIntentId": intent_id,
            "attemptId": "att-1",
            "operation": "native_read_file",
            "arguments": args,
            "argsSha256": args_sha,
            "grant": {
                "payload": String::from_utf8(grant_env.raw_payload).unwrap(),
                "signatureHex": hex_digest(&grant_env.signature),
            },
            "startPermit": {
                "payload": String::from_utf8(permit_env.raw_payload).unwrap(),
                "signatureHex": hex_digest(&permit_env.signature),
            },
        })
    }

    fn mk_handler(
        server_key: &SigningKey,
        id: &TestSigner,
        ws_id: &str,
        ws_root: &std::path::Path,
    ) -> GatewayDispatchHandler<InMemoryJournalFence> {
        let mut ctx = RealDriverContext::default();
        ctx.config.enabled = true;
        ctx.config.native_exec.enabled = true;
        ctx.build_workspace =
            Some(TrustedProjectRoot::open_permitted(ws_id.into(), ws_root, false).unwrap());
        ctx.rebuild_workspace_cache();
        let status = DriverRuntimeStatus {
            real_drivers_enabled: true,
            online: true,
            paused: false,
            stopped: false,
            emergency_stopped: false,
            revoked: false,
            server_verifying_key: server_key.verifying_key().to_bytes(),
            active_scope: DriverScopeBinding {
                device_id: id.device_id.clone(),
                user_id: id.owner.clone(),
                tenant_id: id.tenant.clone(),
                workspace_id: ws_id.into(),
                device_identity_id: id.identity_id.clone(),
                os_user: id.os_user.clone(),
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
            },
        };
        GatewayDispatchHandler::new(status, ctx, InMemoryJournalFence::default())
    }

    #[test]
    fn inflight_cancel_and_generation_supersede_force_unknown_without_receipt() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "hello r9\n").unwrap();
        let server_key = SigningKey::from_bytes(&[11u8; 32]);
        let signer = TestSigner {
            key: SigningKey::from_bytes(&[22u8; 32]),
            device_id: "dev-r9".into(),
            owner: "owner-r9".into(),
            tenant: "tenant-r9".into(),
            identity_id: "id-r9".into(),
            os_user: "user-r9".into(),
        };
        let mut handler = mk_handler(&server_key, &signer, "ws-r9", dir.path());
        let control = handler.control_handle();

        // 1. Admit intent-cancel, then cancel in-flight before worker completes.
        let env1 = mk_signed_env(
            &server_key,
            &signer,
            "ws-r9",
            "d-1",
            "intent-cancel",
            1,
            10_000,
        );
        let prepared = match handler.prepare_dispatch(&signer, &env1, 10_000) {
            DispatchPrepOutcome::Admitted(p) => p,
            DispatchPrepOutcome::Immediate(v) => panic!("expected Admitted, got {v}"),
        };
        // Receipt query while InFlight must report UNKNOWN (sent: false).
        let q_inflight = handler.handle_receipt_query("intent-cancel");
        assert_eq!(q_inflight["sent"], json!(false));
        assert_eq!(q_inflight["status"], json!("UNKNOWN"));

        control.trigger_disconnect();
        assert!(prepared.cancel_token().is_cancelled());
        let exec_res = execute_prepared_dispatch(&prepared);
        assert!(exec_res.is_err());
        let fin = handler.finalize_prepared_dispatch(&signer, *prepared, exec_res, 1);
        assert_eq!(fin["status"], json!("UNKNOWN"));
        assert!(fin.get("receiptSignatureHex").is_none());
        assert_eq!(
            handler.fence.state("intent-cancel").unwrap(),
            Some(EffectState::Unknown)
        );
        let q_after = handler.handle_receipt_query("intent-cancel");
        assert_eq!(q_after["sent"], json!(false));
        assert_eq!(q_after["status"], json!("UNKNOWN"));

        // 2. Reconnect to generation 2; admit intent-gen2, then supersede to generation 3 before finalize.
        assert!(handler.mark_reconnected(2, true));
        let env2 = mk_signed_env(
            &server_key,
            &signer,
            "ws-r9",
            "d-2",
            "intent-gen2",
            2,
            10_000,
        );
        let prepared2 = match handler.prepare_dispatch(&signer, &env2, 10_000) {
            DispatchPrepOutcome::Admitted(p) => p,
            DispatchPrepOutcome::Immediate(v) => panic!("expected Admitted, got {v}"),
        };
        // Even if worker produced Ok(val), generation mismatch at finalize MUST force UNKNOWN & no receipt.
        let ok_res = execute_prepared_dispatch(&prepared2);
        assert!(ok_res.is_ok());
        assert!(handler.mark_reconnected(3, true));
        let fin2 = handler.finalize_prepared_dispatch(&signer, *prepared2, ok_res, 3);
        assert_eq!(fin2["status"], json!("UNKNOWN"));
        assert!(fin2.get("receiptSignatureHex").is_none());
        assert_eq!(
            handler.fence.state("intent-gen2").unwrap(),
            Some(EffectState::Unknown)
        );

        // 3. Replaying an UNKNOWN intent on a newer generation changes the journal fingerprint
        //    and must be rejected pre-send (INTENT_CONFLICT, never re-executed, no receipt).
        let env2_replay = mk_signed_env(
            &server_key,
            &signer,
            "ws-r9",
            "d-2b",
            "intent-gen2",
            3,
            10_000,
        );
        let replay = handler.handle_dispatch(&signer, &env2_replay, 10_000);
        assert_eq!(replay["status"], json!("REJECTED_PRE_SEND"));
        assert_eq!(replay["error"], json!("INTENT_CONFLICT"));
        assert!(replay.get("receiptSignatureHex").is_none());

        // 4. Replaying an UNKNOWN intent with the exact same generation/fingerprint must return
        //    UNKNOWN (UNKNOWN_EFFECT_REQUIRES_CONFIRMATION, never re-executed, no receipt).
        let env3 = mk_signed_env(
            &server_key,
            &signer,
            "ws-r9",
            "d-3",
            "intent-same-gen-unknown",
            3,
            10_000,
        );
        let prepared3 = match handler.prepare_dispatch(&signer, &env3, 10_000) {
            DispatchPrepOutcome::Admitted(p) => p,
            DispatchPrepOutcome::Immediate(v) => panic!("expected Admitted, got {v}"),
        };
        handler.abandon_inflight_dispatch("intent-same-gen-unknown");
        drop(prepared3);
        let replay_same = handler.handle_dispatch(&signer, &env3, 10_000);
        assert_eq!(replay_same["status"], json!("UNKNOWN"));
        assert_eq!(
            replay_same["error"],
            json!("UNKNOWN_EFFECT_REQUIRES_CONFIRMATION")
        );
        assert!(replay_same.get("receiptSignatureHex").is_none());
    }

    #[test]
    fn camp_j_r3_project_discover_executes_real_discovery_and_denies_unconfigured_drivers() {
        let tmp = std::env::temp_dir().join(format!(
            "campj_r3_proj_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proj = tmp.join("demo-rust-app");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

        let scope = DriverScopeBinding {
            device_id: "dev-campj-1".into(),
            user_id: "user-campj-1".into(),
            tenant_id: "tenant-campj-1".into(),
            workspace_id: "ws-campj".into(),
            device_identity_id: "ident-campj-1".into(),
            os_user: "sid-campj-1".into(),
            run_id: "run-campj-1".into(),
            task_id: "task-campj-1".into(),
            attempt_id: "att-campj-1".into(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            goal_revision: Epoch(1),
            restore_incarnation: Epoch(0),
            connection_generation: Epoch(1),
            policy_revision: Epoch(1),
            revocation_generation: Epoch(0),
        };
        let mut ctx = RealDriverContext::default();
        ctx.config.enabled = true;
        ctx.build_workspace =
            Some(TrustedProjectRoot::open_permitted("ws-campj".into(), &tmp, false).unwrap());

        // 1. ProjectDiscover executes real TrustedProjectRoot::discover_projects
        let disc_args = serde_json::to_vec(&json!({"workspaceId": "ws-campj"})).unwrap();
        let disc_intent = DriverActionIntent::new(
            "ti-disc-1".into(),
            scope.clone(),
            None,
            DriverOperation::ProjectDiscover,
            disc_args,
        );
        let disc_res = execute_readonly_or_scoped(&ctx, &disc_intent).expect("discover ok");
        assert_eq!(disc_res["readOnly"], json!(true));
        assert_eq!(disc_res["workspaceId"], json!("ws-campj"));
        let candidates = disc_res["candidates"].as_array().expect("candidates array");
        assert!(
            !candidates.is_empty(),
            "expected discovered project candidates, got {disc_res}"
        );

        // 2. DesktopInput without explicit local consent fails closed (never fake success)
        let input_args = serde_json::to_vec(&json!({
            "targetWindow": {
                "hwnd": 1234,
                "pid": 5678,
                "processName": "notepad.exe",
                "title": "Untitled - Notepad",
                "className": "Notepad",
                "isForeground": true
            },
            "inputAction": {"kind": "click", "x": 10, "y": 20}
        }))
        .unwrap();
        let input_intent = DriverActionIntent::new(
            "ti-inp-1".into(),
            scope.clone(),
            None,
            DriverOperation::DesktopInput,
            input_args,
        );
        // 2a. Missing window_binding fails closed with WindowMismatch
        let err_wb = execute_readonly_or_scoped(&ctx, &input_intent).unwrap_err();
        assert!(
            matches!(err_wb, GateError::WindowMismatch("WINDOW_BINDING_REQUIRED")),
            "expected WindowMismatch without window binding, got {err_wb:?}"
        );

        // 2b. With window_binding present but no explicit local consent, fails closed
        let input_intent_bound = DriverActionIntent::new(
            "ti-inp-2".into(),
            scope.clone(),
            Some(crate::authority_gate::WindowBinding {
                window_identity: "hwnd:1234".into(),
                window_generation: "1".into(),
            }),
            DriverOperation::DesktopInput,
            input_intent.args_bytes.clone(),
        );
        let err = execute_readonly_or_scoped(&ctx, &input_intent_bound).unwrap_err();
        assert!(
            matches!(err, GateError::DriverFailed(_)),
            "expected fail-closed DriverFailed without consent, got {err:?}"
        );

        // 3. Even with consent granted, non-Windows host fails closed with UnsupportedPlatform (no fake success)
        #[cfg(not(target_os = "windows"))]
        {
            ctx.desktop_input_consent.allow_input = true;
            ctx.win32_targets.allow_process("notepad.exe").unwrap();
            let err_nonwin = execute_readonly_or_scoped(&ctx, &input_intent_bound).unwrap_err();
            assert!(
                matches!(err_nonwin, GateError::DriverFailed(_)),
                "expected fail-closed DriverFailed on non-Windows, got {err_nonwin:?}"
            );
        }

        // 4. Unconfigured CUA / Chrome / ADB / BuildRecipe drivers fail closed with explicit opt-in/config errors
        for op in [
            DriverOperation::CuaAction,
            DriverOperation::ChromeAction,
            DriverOperation::BuildRecipe,
            DriverOperation::AndroidListDevices,
            DriverOperation::AndroidInstall,
        ] {
            let empty_args = serde_json::to_vec(&json!({})).unwrap();
            let intent = DriverActionIntent::new(
                format!("ti-unconf-{op:?}"),
                scope.clone(),
                None,
                op,
                empty_args,
            );
            assert!(
                execute_readonly_or_scoped(&ctx, &intent).is_err(),
                "unconfigured {op:?} must fail closed"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod r8_authority_and_safety_tests {
    use super::*;
    use crate::authority_gate::{
        canonical_json_bytes, verify_dispatch_receipt, DriverAuthorityPayload,
        InMemoryJournalFence, SignedDispatchReceipt,
    };
    use crate::win32_driver::{
        encode_bgra_to_png, verify_input_post_send, verify_input_preconditions,
        DesktopInputSafetySnapshot, Win32DriverError,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::tempdir;

    struct R8Signer {
        key: SigningKey,
        device_id: String,
    }

    impl DispatchIdentity for R8Signer {
        fn device_id(&self) -> &str {
            &self.device_id
        }
        fn owner_user_id(&self) -> &str {
            "user-r8"
        }
        fn tenant_id(&self) -> &str {
            "tenant-r8"
        }
        fn device_identity_id(&self) -> &str {
            "ident-r8"
        }
        fn os_user_sid(&self) -> &str {
            "sid-r8"
        }
        fn revocation_generation(&self) -> u64 {
            0
        }
        fn sign_receipt_bytes(&self, payload: &[u8]) -> [u8; 64] {
            let mut msg = Vec::with_capacity(26 + payload.len());
            msg.extend_from_slice(b"aiagent-device-receipt-v1\0");
            msg.extend_from_slice(payload);
            self.key.sign(&msg).to_bytes()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_r8_env(
        server_key: &SigningKey,
        signer: &R8Signer,
        op: DriverOperation,
        op_str: &str,
        args: &Value,
        grant_handoff_rev: Option<u64>,
        permit_handoff_rev: Option<u64>,
        intent_id: &str,
    ) -> Value {
        let args_bytes = canonical_json_bytes(args).unwrap();
        let args_sha = hex_digest(&Sha256::digest(&args_bytes));
        let grant_pl = DriverAuthorityPayload {
            kind: "CLOUD_GRANT".into(),
            device_id: signer.device_id.clone(),
            user_id: signer.owner_user_id().into(),
            tenant_id: signer.tenant_id().into(),
            workspace_id: "ws-r8".into(),
            run_id: "run-r8".into(),
            attempt_id: "att-r8".into(),
            tool_intent_id: intent_id.into(),
            operation: op,
            args_digest: args_sha.clone(),
            window_identity: String::new(),
            window_generation: String::new(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(1),
            goal_revision: Epoch(1),
            restore_incarnation: Epoch(0),
            connection_generation: Epoch(1),
            policy_revision: Epoch(1),
            revocation_generation: Epoch(0),
            issued_at_ms: Epoch(10_000),
            expires_at_ms: Epoch(50_000),
            grant_nonce: hex_digest(&Sha256::digest(format!("gn-{intent_id}").as_bytes())),
            permit_nonce: None,
            handoff_revision: grant_handoff_rev,
        };
        let mut permit_pl = grant_pl.clone();
        permit_pl.kind = "START_PERMIT".into();
        permit_pl.permit_nonce = Some(hex_digest(&Sha256::digest(
            format!("pn-{intent_id}").as_bytes(),
        )));
        permit_pl.expires_at_ms = Epoch(20_000);
        permit_pl.handoff_revision = permit_handoff_rev;
        let grant_env = SignedDriverEnvelope::sign_for_tests(server_key, &grant_pl).unwrap();
        let permit_env = SignedDriverEnvelope::sign_for_tests(server_key, &permit_pl).unwrap();
        json!({
            "schemaVersion": "device-action/1",
            "dispatchId": format!("disp-{intent_id}"),
            "deviceId": signer.device_id,
            "toolIntentId": intent_id,
            "attemptId": "att-r8",
            "operation": op_str,
            "arguments": args,
            "argsSha256": args_sha,
            "grant": {
                "payload": String::from_utf8(grant_env.raw_payload).unwrap(),
                "signatureHex": hex_digest(&grant_env.signature),
            },
            "startPermit": {
                "payload": String::from_utf8(permit_env.raw_payload).unwrap(),
                "signatureHex": hex_digest(&permit_env.signature),
            },
        })
    }

    #[test]
    fn r8_01_cua_readonly_operations_reject_write_payloads_pre_send_without_journal_effect() {
        let server_key = SigningKey::from_bytes(&[71u8; 32]);
        let signer = R8Signer {
            key: SigningKey::from_bytes(&[72u8; 32]),
            device_id: "dev-r8-1".into(),
        };
        let scope = DriverScopeBinding {
            device_id: signer.device_id.clone(),
            user_id: signer.owner_user_id().into(),
            tenant_id: signer.tenant_id().into(),
            workspace_id: "ws-r8".into(),
            device_identity_id: signer.device_identity_id().into(),
            os_user: signer.os_user_sid().into(),
            run_id: "run-r8".into(),
            task_id: "task-r8".into(),
            attempt_id: "att-r8".into(),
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
            active_scope: scope,
        };
        let mut ctx = RealDriverContext::default();
        ctx.config.enabled = true;
        let mut handler = GatewayDispatchHandler::new(status, ctx, InMemoryJournalFence::default());

        let write_calls = [
            json!({"op": "click", "window_generation": "wg-1", "element_ref": "btn-ok"}),
            json!({"op": "type_text", "window_generation": "wg-1", "element_ref": "input-1", "text": "hello"}),
            json!({"op": "scroll", "window_generation": "wg-1", "delta_y": -120}),
            json!({"op": "press_key", "window_generation": "wg-1", "key": "Enter"}),
        ];
        for (idx, call) in write_calls.iter().enumerate() {
            let args = json!({
                "target": {
                    "appId": "notepad",
                    "processName": "notepad.exe",
                    "windowGeneration": "wg-1",
                    "browserLike": false,
                    "deliveryMode": "native"
                },
                "call": call,
            });
            for (op, op_str) in [
                (DriverOperation::CuaInspect, "cua_inspect"),
                (DriverOperation::CuaGetWindowState, "cua_get_window_state"),
            ] {
                let intent_id = format!("intent-cua-ro-{op_str}-{idx}");
                let env = mk_r8_env(
                    &server_key,
                    &signer,
                    op,
                    op_str,
                    &args,
                    Some(1),
                    Some(1),
                    &intent_id,
                );
                let res = handler.handle_dispatch(&signer, &env, 12_000);
                assert_eq!(res["status"], "REJECTED_PRE_SEND", "res={res}");
                assert!(
                    res["error"]
                        .as_str()
                        .unwrap_or("")
                        .contains("CUA_READONLY_OP_CANNOT_EXECUTE_WRITE_CALL"),
                    "unexpected error: {res}"
                );
                assert_eq!(handler.fence.state(&intent_id).unwrap(), None);
            }
        }
    }

    #[test]
    fn r8_02_handoff_revision_propagates_to_receipt_and_rejects_mismatch() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("note.txt"), "handoff-ok\n").unwrap();
        let server_key = SigningKey::from_bytes(&[73u8; 32]);
        let signer = R8Signer {
            key: SigningKey::from_bytes(&[74u8; 32]),
            device_id: "dev-r8-2".into(),
        };
        let scope = DriverScopeBinding {
            device_id: signer.device_id.clone(),
            user_id: signer.owner_user_id().into(),
            tenant_id: signer.tenant_id().into(),
            workspace_id: "ws-r8".into(),
            device_identity_id: signer.device_identity_id().into(),
            os_user: signer.os_user_sid().into(),
            run_id: "run-r8".into(),
            task_id: "task-r8".into(),
            attempt_id: "att-r8".into(),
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
            active_scope: scope,
        };
        let mut ctx = RealDriverContext::default();
        ctx.config.enabled = true;
        ctx.config.native_exec.enabled = true;
        ctx.build_workspace =
            Some(TrustedProjectRoot::open_permitted("ws-r8".into(), dir.path(), false).unwrap());
        let mut handler = GatewayDispatchHandler::new(status, ctx, InMemoryJournalFence::default());

        let args = json!({
            "workspaceId": "ws-r8",
            "nativePayload": {"op": "read_file", "path": "note.txt"},
        });
        // Mismatched handoff_revision between CLOUD_GRANT and START_PERMIT -> rejected pre-send
        let bad_env = mk_r8_env(
            &server_key,
            &signer,
            DriverOperation::NativeReadFile,
            "native_read_file",
            &args,
            Some(3),
            Some(2),
            "intent-ho-mismatch",
        );
        let bad = handler.handle_dispatch(&signer, &bad_env, 12_000);
        assert_eq!(bad["status"], "REJECTED_PRE_SEND", "bad={bad}");

        // Matching handoff_revision=3 -> propagated into signed receipt
        let ok_env = mk_r8_env(
            &server_key,
            &signer,
            DriverOperation::NativeReadFile,
            "native_read_file",
            &args,
            Some(3),
            Some(3),
            "intent-ho-ok",
        );
        let ok = handler.handle_dispatch(&signer, &ok_env, 12_000);
        assert_eq!(ok["status"], "COMPLETED", "ok={ok}");
        let verified = verify_dispatch_receipt(
            signer.key.verifying_key().to_bytes(),
            &SignedDispatchReceipt {
                receipt_id: ok["receipt"].as_str().unwrap().to_owned(),
                payload_json: ok["receiptPayload"].as_str().unwrap().to_owned(),
                signature_hex: ok["receiptSignatureHex"].as_str().unwrap().to_owned(),
            },
        )
        .unwrap();
        assert_eq!(verified.handoff_revision, Some(3));
    }

    #[test]
    fn r8_06_win32_input_preconditions_and_partial_or_changed_target_unknown() {
        use crate::win32_driver::{WindowInfo, WindowRect, WindowSensitivity};

        let mut permitted = Win32PermittedTargets::default();
        permitted.allow_process("notepad.exe").unwrap();
        let consent = DesktopInputConsent { allow_input: true };
        let base_win = WindowInfo {
            hwnd: 1001,
            pid: 4242,
            tid: 1,
            process_name: "notepad.exe".into(),
            executable_path: Some("C:\\Windows\\System32\\notepad.exe".into()),
            class_name: "Notepad".into(),
            title: "notes.txt - Notepad".into(),
            rect: WindowRect {
                left: 0,
                top: 0,
                right: 800,
                bottom: 600,
            },
            dpi: 96,
            monitor_id: "monitor-1".into(),
            is_foreground: true,
            is_visible: true,
            is_minimized: false,
            display_affinity: 0,
            process_start_time_100ns: 100,
            window_generation: "gen-notepad-1".into(),
            sensitivity: WindowSensitivity::Permitted,
        };
        let click = DesktopInputAction::Click { x: 100, y: 100 };
        let healthy = DesktopInputSafetySnapshot {
            desktop_name: "Default".into(),
            target_window: base_win.clone(),
            foreground_hwnd: 1001,
            point_owner_root_hwnd: Some(1001),
        };
        assert!(verify_input_preconditions(
            "gen-notepad-1",
            &click,
            &permitted,
            &consent,
            &healthy
        )
        .is_ok());

        // Secure desktop / UAC / Lock screen -> rejected fail-closed
        let mut secure = healthy.clone();
        secure.desktop_name = "Winlogon".into();
        assert!(matches!(
            verify_input_preconditions("gen-notepad-1", &click, &permitted, &consent, &secure),
            Err(Win32DriverError::NonInteractiveSession(
                "SECURE_OR_LOCKED_DESKTOP"
            ))
        ));

        // Sensitive window (e.g. password manager / elevated) -> rejected fail-closed
        let mut sensitive = healthy.clone();
        sensitive.target_window.process_name = "1password.exe".into();
        assert!(matches!(
            verify_input_preconditions("gen-notepad-1", &click, &permitted, &consent, &sensitive),
            Err(Win32DriverError::BlockedTarget(
                "TARGET_WINDOW_SENSITIVE_OR_BLOCKED"
            ))
        ));

        // Occluded by another top-level window -> rejected fail-closed
        let mut occluded = healthy.clone();
        occluded.point_owner_root_hwnd = Some(9999);
        assert!(matches!(
            verify_input_preconditions("gen-notepad-1", &click, &permitted, &consent, &occluded),
            Err(Win32DriverError::BlockedTarget("TARGET_WINDOW_OCCLUDED"))
        ));

        // Partial SendInput -> EffectUnknown (distinct from Failed)
        let partial =
            verify_input_post_send(4, 2, &base_win, "Default", &base_win, 1001, &permitted)
                .unwrap_err();
        assert!(partial.is_unknown());
        assert_eq!(
            partial,
            Win32DriverError::EffectUnknown("PARTIAL_SEND_INPUT")
        );

        // Post-send foreground/target change -> EffectUnknown
        let changed =
            verify_input_post_send(4, 4, &base_win, "Default", &base_win, 2002, &permitted)
                .unwrap_err();
        assert!(changed.is_unknown());
        assert_eq!(
            changed,
            Win32DriverError::EffectUnknown("TARGET_CHANGED_AFTER_INPUT")
        );

        // Post-send desktop switch (e.g. UAC appeared) -> EffectUnknown
        let desktop_changed =
            verify_input_post_send(4, 4, &base_win, "Winlogon", &base_win, 1001, &permitted)
                .unwrap_err();
        assert!(desktop_changed.is_unknown());
        assert_eq!(
            desktop_changed,
            Win32DriverError::EffectUnknown("DESKTOP_CHANGED_AFTER_INPUT")
        );
    }

    #[test]
    fn r8_07_png_encoder_and_dynamic_capability_advertisement() {
        // 2x2 BGRA image -> valid PNG signature + IHDR + IEND
        let bgra = vec![
            0, 0, 255, 255, 0, 255, 0, 255, 255, 0, 0, 255, 255, 255, 255, 255,
        ];
        let png = encode_bgra_to_png(2, 2, &bgra).unwrap();
        assert_eq!(&png[0..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&png[12..16], b"IHDR");

        let dir = tempdir().unwrap();
        let mut ctx = RealDriverContext::default();
        assert!(ctx.advertised_capabilities().is_empty());

        ctx.config.enabled = true;
        ctx.build_workspace =
            Some(TrustedProjectRoot::open_permitted("ws-cap".into(), dir.path(), true).unwrap());
        // Unconfigured toolchain pin must not advertise build_recipe (R9-05)
        assert!(!ctx.advertised_capabilities().contains(&"build_recipe"));
        let fake_git = dir.path().join("git_bin");
        std::fs::write(&fake_git, b"git-placeholder-binary").unwrap();
        let git_sha = crate::project_adb::sha256_file_bounded(&fake_git, 1024).unwrap();
        ctx.build_pins.git = Some(PinnedBinary {
            path: fake_git,
            expected_sha256: git_sha,
        });
        assert!(ctx.advertised_capabilities().contains(&"build_recipe"));

        // Untrusted workspace drops build_recipe immediately
        ctx.build_workspace =
            Some(TrustedProjectRoot::open_permitted("ws-cap".into(), dir.path(), false).unwrap());
        assert!(!ctx.advertised_capabilities().contains(&"build_recipe"));

        // Stop/cancel drops all capabilities
        ctx.config.native_exec.enabled = true;
        assert!(ctx
            .advertised_capabilities()
            .contains(&"workspace_read_native"));
        ctx.trigger_local_stop();
        assert!(ctx.advertised_capabilities().is_empty());
    }
}
