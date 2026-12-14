//! Action Intent, cryptographic Grant / StartPermit enforcement, and single-use
//! journal fencing for real local device drivers.

use aiagent_device_core::journal::{BeginResult, EffectState, LocalJournal};
use aiagent_device_core::protocol::{hex_digest, Epoch, Scope};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

const DRIVER_AUTHORITY_DOMAIN: &[u8] = b"aiagent-device-driver-authority-v1\0";
const RECEIPT_DOMAIN: &[u8] = b"aiagent-device-receipt-v1\0";
const MAX_CLOCK_SKEW_MS: u64 = 5_000;
const MAX_GRANT_TTL_MS: u64 = 120_000;
const MAX_PERMIT_TTL_MS: u64 = 15_000;
const MAX_ARGS_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverOperation {
    DesktopEnumerateWindows,
    DesktopCaptureRoi,
    DesktopInput,
    CuaInspect,
    CuaGetWindowState,
    CuaAction,
    ChromeInspect,
    ChromeTabInspect,
    ChromeAction,
    ProjectDiscover,
    BuildRecipe,
    AndroidList,
    AndroidListDevices,
    AndroidInstall,
    AndroidLaunch,
    AndroidLogcat,
    AndroidLogcatReadonly,
    NativeReadFile,
    NativeReadFileRange,
    NativeSearchText,
    NativeFindFiles,
    NativeListDirectory,
    NativeFileMetadata,
    NativeCountLines,
    NativeDiskUsage,
    NativeSortLines,
    NativeUniqueLines,
    NativeCompareFiles,
    NativeBatchReadonly,
}

impl DriverOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DesktopEnumerateWindows => "desktop_enumerate_windows",
            Self::DesktopCaptureRoi => "desktop_capture_roi",
            Self::DesktopInput => "desktop_input",
            Self::CuaInspect => "cua_inspect",
            Self::CuaGetWindowState => "cua_get_window_state",
            Self::CuaAction => "cua_action",
            Self::ChromeInspect => "chrome_inspect",
            Self::ChromeTabInspect => "chrome_tab_inspect",
            Self::ChromeAction => "chrome_action",
            Self::ProjectDiscover => "project_discover",
            Self::BuildRecipe => "build_recipe",
            Self::AndroidList => "android_list",
            Self::AndroidListDevices => "android_list_devices",
            Self::AndroidInstall => "android_install",
            Self::AndroidLaunch => "android_launch",
            Self::AndroidLogcat => "android_logcat",
            Self::AndroidLogcatReadonly => "android_logcat_readonly",
            Self::NativeReadFile => "native_read_file",
            Self::NativeReadFileRange => "native_read_file_range",
            Self::NativeSearchText => "native_search_text",
            Self::NativeFindFiles => "native_find_files",
            Self::NativeListDirectory => "native_list_directory",
            Self::NativeFileMetadata => "native_file_metadata",
            Self::NativeCountLines => "native_count_lines",
            Self::NativeDiskUsage => "native_disk_usage",
            Self::NativeSortLines => "native_sort_lines",
            Self::NativeUniqueLines => "native_unique_lines",
            Self::NativeCompareFiles => "native_compare_files",
            Self::NativeBatchReadonly => "native_batch_readonly",
        }
    }

    pub fn requires_window_binding(self) -> bool {
        matches!(
            self,
            Self::DesktopCaptureRoi
                | Self::DesktopInput
                | Self::CuaInspect
                | Self::CuaGetWindowState
                | Self::CuaAction
        )
    }

    pub fn is_readonly(self) -> bool {
        matches!(
            self,
            Self::DesktopEnumerateWindows
                | Self::DesktopCaptureRoi
                | Self::CuaInspect
                | Self::CuaGetWindowState
                | Self::ChromeInspect
                | Self::ChromeTabInspect
                | Self::ProjectDiscover
                | Self::AndroidList
                | Self::AndroidListDevices
                | Self::AndroidLogcat
                | Self::AndroidLogcatReadonly
                | Self::NativeReadFile
                | Self::NativeReadFileRange
                | Self::NativeSearchText
                | Self::NativeFindFiles
                | Self::NativeListDirectory
                | Self::NativeFileMetadata
                | Self::NativeCountLines
                | Self::NativeDiskUsage
                | Self::NativeSortLines
                | Self::NativeUniqueLines
                | Self::NativeCompareFiles
                | Self::NativeBatchReadonly
        )
    }

    pub fn is_native_workspace_readonly(self) -> bool {
        matches!(
            self,
            Self::NativeReadFile
                | Self::NativeReadFileRange
                | Self::NativeSearchText
                | Self::NativeFindFiles
                | Self::NativeListDirectory
                | Self::NativeFileMetadata
                | Self::NativeCountLines
                | Self::NativeDiskUsage
                | Self::NativeSortLines
                | Self::NativeUniqueLines
                | Self::NativeCompareFiles
                | Self::NativeBatchReadonly
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowBinding {
    pub window_identity: String,
    pub window_generation: String,
}

impl WindowBinding {
    pub fn is_valid(&self) -> bool {
        valid_non_empty(&self.window_identity, 256) && valid_non_empty(&self.window_generation, 256)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DriverScopeBinding {
    pub device_id: String,
    pub user_id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub device_identity_id: String,
    pub os_user: String,
    pub run_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub device_claim_epoch: Epoch,
    pub lease_epoch: Epoch,
    pub goal_revision: Epoch,
    pub restore_incarnation: Epoch,
    pub connection_generation: Epoch,
    pub policy_revision: Epoch,
    pub revocation_generation: Epoch,
}

impl DriverScopeBinding {
    pub fn is_valid(&self) -> bool {
        [
            &self.device_id,
            &self.user_id,
            &self.tenant_id,
            &self.workspace_id,
            &self.device_identity_id,
            &self.os_user,
            &self.run_id,
            &self.task_id,
            &self.attempt_id,
        ]
        .iter()
        .all(|v| valid_non_empty(v, 256))
    }

    pub fn to_core_scope(&self) -> Scope {
        Scope {
            os_user: self.os_user.clone(),
            tenant_id: self.tenant_id.clone(),
            owner_user_id: self.user_id.clone(),
            device_identity_id: self.device_identity_id.clone(),
            device_id: self.device_id.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DriverAuthorityPayload {
    pub kind: String,
    pub device_id: String,
    pub user_id: String,
    pub tenant_id: String,
    pub workspace_id: String,
    pub run_id: String,
    pub attempt_id: String,
    pub tool_intent_id: String,
    pub operation: DriverOperation,
    pub window_identity: String,
    pub window_generation: String,
    pub args_digest: String,
    pub device_claim_epoch: Epoch,
    pub lease_epoch: Epoch,
    pub goal_revision: Epoch,
    pub restore_incarnation: Epoch,
    pub connection_generation: Epoch,
    pub policy_revision: Epoch,
    pub revocation_generation: Epoch,
    pub issued_at_ms: Epoch,
    pub expires_at_ms: Epoch,
    pub grant_nonce: String,
    pub permit_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_revision: Option<u64>,
}

impl DriverAuthorityPayload {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, GateError> {
        serde_json::to_vec(self).map_err(|_| GateError::Invalid("AUTHORITY_SERIALIZE_FAILED"))
    }
}

#[derive(Clone, Debug)]
pub struct SignedDriverEnvelope {
    pub raw_payload: Vec<u8>,
    pub signature: [u8; 64],
}

impl SignedDriverEnvelope {
    pub fn sign_for_tests(
        signing_key: &ed25519_dalek::SigningKey,
        payload: &DriverAuthorityPayload,
    ) -> Result<Self, GateError> {
        use ed25519_dalek::Signer;
        let raw_payload = payload.canonical_bytes()?;
        let mut msg = Vec::with_capacity(DRIVER_AUTHORITY_DOMAIN.len() + raw_payload.len());
        msg.extend_from_slice(DRIVER_AUTHORITY_DOMAIN);
        msg.extend_from_slice(&raw_payload);
        let signature = signing_key.sign(&msg).to_bytes();
        Ok(Self {
            raw_payload,
            signature,
        })
    }

    pub fn verify_and_decode(
        &self,
        verifying_key_bytes: [u8; 32],
        expected_kind: &str,
        now_ms: u64,
        max_ttl_ms: u64,
    ) -> Result<DriverAuthorityPayload, GateError> {
        if self.raw_payload.len() > 16 * 1024 {
            return Err(GateError::Invalid("AUTHORITY_TOO_LARGE"));
        }
        let key = VerifyingKey::from_bytes(&verifying_key_bytes)
            .map_err(|_| GateError::Signature("INVALID_SIGNING_KEY"))?;
        if key.is_weak() {
            return Err(GateError::Signature("WEAK_SIGNING_KEY"));
        }
        let mut msg = Vec::with_capacity(DRIVER_AUTHORITY_DOMAIN.len() + self.raw_payload.len());
        msg.extend_from_slice(DRIVER_AUTHORITY_DOMAIN);
        msg.extend_from_slice(&self.raw_payload);
        key.verify_strict(&msg, &Signature::from_bytes(&self.signature))
            .map_err(|_| GateError::Signature("BAD_AUTHORITY_SIGNATURE"))?;

        let payload: DriverAuthorityPayload = serde_json::from_slice(&self.raw_payload)
            .map_err(|_| GateError::Invalid("MALFORMED_AUTHORITY_JSON"))?;
        if payload.kind != expected_kind {
            return Err(GateError::Invalid("AUTHORITY_KIND_MISMATCH"));
        }
        if !valid_hex64_nonzero(&payload.args_digest) || !valid_hex64_nonzero(&payload.grant_nonce)
        {
            return Err(GateError::Invalid("INVALID_NONCE_OR_DIGEST"));
        }
        if expected_kind == "START_PERMIT" {
            match payload.permit_nonce.as_deref() {
                Some(n) if valid_hex64_nonzero(n) => {}
                _ => return Err(GateError::Invalid("MISSING_OR_INVALID_PERMIT_NONCE")),
            }
        } else if payload.permit_nonce.is_some() {
            return Err(GateError::Invalid("UNEXPECTED_PERMIT_NONCE_ON_GRANT"));
        }

        let issued = payload.issued_at_ms.0;
        let expires = payload.expires_at_ms.0;
        if issued > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
            || expires <= now_ms
            || expires <= issued
            || expires - issued > max_ttl_ms
        {
            return Err(GateError::Expired("AUTHORITY_EXPIRED"));
        }
        Ok(payload)
    }
}

#[derive(Clone, Debug)]
pub struct DriverActionIntent {
    pub tool_intent_id: String,
    pub scope: DriverScopeBinding,
    pub window_binding: Option<WindowBinding>,
    pub operation: DriverOperation,
    pub args_bytes: Vec<u8>,
    pub args_digest: String,
}

fn canonicalize_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), canonicalize_json_value(v));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

pub fn canonical_json_bytes(value: &serde_json::Value) -> Result<Vec<u8>, GateError> {
    let normalized = canonicalize_json_value(value);
    serde_json::to_vec(&normalized).map_err(|_| GateError::Invalid("ARGS_SERIALIZE_FAILED"))
}

impl DriverActionIntent {
    pub fn new(
        tool_intent_id: String,
        scope: DriverScopeBinding,
        window_binding: Option<WindowBinding>,
        operation: DriverOperation,
        args_bytes: Vec<u8>,
    ) -> Self {
        let args_digest = hex_digest(&Sha256::digest(&args_bytes));
        Self {
            tool_intent_id,
            scope,
            window_binding,
            operation,
            args_bytes,
            args_digest,
        }
    }

    pub fn from_wire_arguments(
        tool_intent_id: String,
        scope: DriverScopeBinding,
        window_binding: Option<WindowBinding>,
        operation: DriverOperation,
        arguments: &serde_json::Value,
        expected_args_sha256: &str,
    ) -> Result<Self, GateError> {
        let args_bytes = canonical_json_bytes(arguments)?;
        let intent = Self::new(tool_intent_id, scope, window_binding, operation, args_bytes);
        if intent.args_digest != expected_args_sha256 {
            return Err(GateError::Invalid("ARGS_DIGEST_MISMATCH"));
        }
        Ok(intent)
    }

    pub fn journal_fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"aiagent-device-driver-intent-v1");
        let win_id = self
            .window_binding
            .as_ref()
            .map_or("", |w| w.window_identity.as_str());
        let win_gen = self
            .window_binding
            .as_ref()
            .map_or("", |w| w.window_generation.as_str());
        for part in [
            self.scope.tenant_id.as_str(),
            self.scope.user_id.as_str(),
            self.scope.workspace_id.as_str(),
            self.scope.device_id.as_str(),
            self.scope.run_id.as_str(),
            self.scope.attempt_id.as_str(),
            self.tool_intent_id.as_str(),
            self.operation.as_str(),
            win_id,
            win_gen,
            self.args_digest.as_str(),
            &self.scope.device_claim_epoch.to_string(),
            &self.scope.lease_epoch.to_string(),
            &self.scope.goal_revision.to_string(),
            &self.scope.restore_incarnation.to_string(),
            &self.scope.connection_generation.to_string(),
            &self.scope.policy_revision.to_string(),
            &self.scope.revocation_generation.to_string(),
        ] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        hex_digest(&h.finalize())
    }
}

#[derive(Clone, Debug)]
pub struct DriverRuntimeStatus {
    pub real_drivers_enabled: bool,
    pub online: bool,
    pub paused: bool,
    pub stopped: bool,
    pub emergency_stopped: bool,
    pub revoked: bool,
    pub server_verifying_key: [u8; 32],
    pub active_scope: DriverScopeBinding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    Disabled(&'static str),
    Offline(&'static str),
    StoppedOrRevoked(&'static str),
    Paused(&'static str),
    Invalid(&'static str),
    Signature(&'static str),
    ScopeMismatch(&'static str),
    WindowMismatch(&'static str),
    Expired(&'static str),
    Replay(&'static str),
    IntentConflict(&'static str),
    UnknownRequiresReconfirmation(&'static str),
    Storage(&'static str),
    DriverFailed(String),
    DriverUnknown(String),
}

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled(c)
            | Self::Offline(c)
            | Self::StoppedOrRevoked(c)
            | Self::Paused(c)
            | Self::Invalid(c)
            | Self::Signature(c)
            | Self::ScopeMismatch(c)
            | Self::WindowMismatch(c)
            | Self::Expired(c)
            | Self::Replay(c)
            | Self::IntentConflict(c)
            | Self::UnknownRequiresReconfirmation(c)
            | Self::Storage(c) => write!(f, "{c}"),
            Self::DriverFailed(msg) | Self::DriverUnknown(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for GateError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverExecutionOutcome<T> {
    Completed(T),
    AlreadyCompletedLocal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnknownResolution {
    ConfirmedApplied,
    ConfirmedNotApplied,
}

/// Abstract durable effect fence so both the real encrypted `LocalJournal` and
/// deterministic in-memory/sandbox test doubles enforce identical invariants.
pub trait EffectFencePort {
    fn precheck(
        &self,
        intent_id: &str,
        fingerprint: &str,
        attempt_id: &str,
        grant_nonce: &str,
    ) -> Result<Option<BeginResult>, String>;

    fn begin(
        &mut self,
        intent_id: &str,
        fingerprint: &str,
        attempt_id: &str,
        grant_nonce: &str,
        permit_nonce: &str,
    ) -> Result<BeginResult, String>;

    fn check_before_delivery(&self, intent_id: &str) -> Result<(), String>;
    fn finish(&mut self, intent_id: &str, state: EffectState) -> Result<(), String>;
    fn state(&self, intent_id: &str) -> Result<Option<EffectState>, String>;
}

pub struct LocalJournalFence {
    journal: LocalJournal,
}

impl LocalJournalFence {
    pub fn new(journal: LocalJournal) -> Self {
        Self { journal }
    }

    pub fn inner(&self) -> &LocalJournal {
        &self.journal
    }

    pub fn inner_mut(&mut self) -> &mut LocalJournal {
        &mut self.journal
    }
}

impl EffectFencePort for LocalJournalFence {
    fn precheck(
        &self,
        intent_id: &str,
        fingerprint: &str,
        attempt_id: &str,
        grant_nonce: &str,
    ) -> Result<Option<BeginResult>, String> {
        self.journal
            .precheck(intent_id, fingerprint, attempt_id, grant_nonce)
    }

    fn begin(
        &mut self,
        intent_id: &str,
        fingerprint: &str,
        attempt_id: &str,
        grant_nonce: &str,
        permit_nonce: &str,
    ) -> Result<BeginResult, String> {
        self.journal.begin(
            intent_id,
            fingerprint,
            attempt_id,
            grant_nonce,
            permit_nonce,
        )
    }

    fn check_before_delivery(&self, intent_id: &str) -> Result<(), String> {
        self.journal.check_before_delivery(intent_id)
    }

    fn finish(&mut self, intent_id: &str, state: EffectState) -> Result<(), String> {
        self.journal.finish(intent_id, state)
    }

    fn state(&self, intent_id: &str) -> Result<Option<EffectState>, String> {
        self.journal.state(intent_id)
    }
}

/// Deterministic fence for unit tests where OS ACL/reparse sandbox restrictions
/// prevent creating on-disk `LocalJournal` key files. Mirrors `LocalJournal`'s
/// exact crash/restart `Started -> Unknown` and single-use nonce semantics.
#[derive(Default)]
pub struct InMemoryJournalFence {
    stopped: bool,
    revoked: bool,
    effects: HashMap<String, (String, String, EffectState)>,
    used_grants: HashSet<String>,
    used_permits: HashSet<String>,
    unresolved_confirmations: HashMap<String, UnknownResolution>,
}

impl InMemoryJournalFence {
    pub fn set_stopped(&mut self, stopped: bool) {
        self.stopped = stopped;
    }

    pub fn set_revoked(&mut self, revoked: bool) {
        self.revoked = revoked;
        if revoked {
            self.stopped = true;
        }
    }

    /// Simulates reopening the journal after a crash/restart: any in-flight `Started`
    /// entry transitions to `Unknown` and MUST NOT be auto-retried.
    pub fn simulate_restart(&mut self) {
        for (_, _, st) in self.effects.values_mut() {
            if *st == EffectState::Started {
                *st = EffectState::Unknown;
            }
        }
    }

    pub fn unknown_intents(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .effects
            .iter()
            .filter_map(|(id, (_, _, st))| {
                if matches!(st, EffectState::Unknown | EffectState::Started) {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        out.sort();
        out
    }

    /// Explicit owner/user resolution for an `UNKNOWN` operation; never auto-retried.
    pub fn confirm_unknown(
        &mut self,
        intent_id: &str,
        resolution: UnknownResolution,
    ) -> Result<(), &'static str> {
        let Some((_, _, st)) = self.effects.get_mut(intent_id) else {
            return Err("UNKNOWN_INTENT_NOT_FOUND");
        };
        if !matches!(st, EffectState::Unknown | EffectState::Started) {
            return Err("INTENT_NOT_UNKNOWN");
        }
        *st = match resolution {
            UnknownResolution::ConfirmedApplied => EffectState::CompletedLocal,
            UnknownResolution::ConfirmedNotApplied => EffectState::Failed,
        };
        self.unresolved_confirmations
            .insert(intent_id.to_owned(), resolution);
        Ok(())
    }
}

impl EffectFencePort for InMemoryJournalFence {
    fn precheck(
        &self,
        intent_id: &str,
        fingerprint: &str,
        attempt_id: &str,
        grant_nonce: &str,
    ) -> Result<Option<BeginResult>, String> {
        if self.stopped || self.revoked {
            return Err("LOCAL_STOP_OR_REVOKED".into());
        }
        if let Some((fp, att, st)) = self.effects.get(intent_id) {
            if fp != fingerprint || att != attempt_id {
                return Ok(Some(BeginResult::IntentConflict));
            }
            return Ok(Some(BeginResult::Replay(*st)));
        }
        if self.used_grants.contains(grant_nonce) {
            return Ok(Some(BeginResult::GrantReused));
        }
        Ok(None)
    }

    fn begin(
        &mut self,
        intent_id: &str,
        fingerprint: &str,
        attempt_id: &str,
        grant_nonce: &str,
        permit_nonce: &str,
    ) -> Result<BeginResult, String> {
        if let Some(hit) = self.precheck(intent_id, fingerprint, attempt_id, grant_nonce)? {
            return Ok(hit);
        }
        if self.used_permits.contains(permit_nonce) {
            return Ok(BeginResult::PermitReused);
        }
        self.used_grants.insert(grant_nonce.to_owned());
        self.used_permits.insert(permit_nonce.to_owned());
        self.effects.insert(
            intent_id.to_owned(),
            (
                fingerprint.to_owned(),
                attempt_id.to_owned(),
                EffectState::Started,
            ),
        );
        Ok(BeginResult::StartedNew)
    }

    fn check_before_delivery(&self, intent_id: &str) -> Result<(), String> {
        if self.stopped || self.revoked {
            return Err("LOCAL_STOP_OR_REVOKED".into());
        }
        match self.effects.get(intent_id) {
            Some((_, _, EffectState::Started)) => Ok(()),
            _ => Err("INTENT_NOT_STARTED".into()),
        }
    }

    fn finish(&mut self, intent_id: &str, state: EffectState) -> Result<(), String> {
        let Some((_, _, current)) = self.effects.get_mut(intent_id) else {
            return Err("MISSING_INTENT".into());
        };
        if *current != EffectState::Started {
            return Err("INTENT_ALREADY_SETTLED".into());
        }
        *current = state;
        Ok(())
    }

    fn state(&self, intent_id: &str) -> Result<Option<EffectState>, String> {
        Ok(self.effects.get(intent_id).map(|(_, _, st)| *st))
    }
}

/// Validates every cryptographic, scope, freshness, window-generation, and
/// single-use journal fence before invoking a local driver closure.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdmitOutcome {
    StartedNew,
    AlreadyCompletedLocal,
}

/// Pre-send authority check ensuring outer read-only `DriverOperation`s can never
/// carry inner write payloads (`CuaTypedCall::Click`/`TypeText`/`Scroll`/`PressKey`
/// or non-`Read` `ChromeTypedOp`), eliminating any possibility of side effects.
pub fn validate_typed_operation_payload(
    operation: DriverOperation,
    args_bytes: &[u8],
) -> Result<(), GateError> {
    if !matches!(
        operation,
        DriverOperation::CuaInspect
            | DriverOperation::CuaGetWindowState
            | DriverOperation::ChromeInspect
            | DriverOperation::ChromeTabInspect
    ) {
        return Ok(());
    }
    let parsed: serde_json::Value = serde_json::from_slice(args_bytes)
        .map_err(|_| GateError::Invalid("INVALID_ARGUMENTS_JSON"))?;
    match operation {
        DriverOperation::CuaInspect | DriverOperation::CuaGetWindowState => {
            if let Some(call_val) = parsed.get("call") {
                let call: crate::cua_driver::CuaTypedCall =
                    serde_json::from_value(call_val.clone())
                        .map_err(|_| GateError::Invalid("INVALID_CUA_CALL"))?;
                if !call.is_read_only() {
                    return Err(GateError::Invalid(
                        "CUA_READONLY_OP_CANNOT_EXECUTE_WRITE_CALL",
                    ));
                }
            }
        }
        DriverOperation::ChromeInspect | DriverOperation::ChromeTabInspect => {
            if let Some(op_val) = parsed.get("chromeOp") {
                let op: crate::chrome_driver::ChromeTypedOp =
                    serde_json::from_value(op_val.clone())
                        .map_err(|_| GateError::Invalid("INVALID_CHROME_OP"))?;
                if !matches!(op, crate::chrome_driver::ChromeTypedOp::Read { .. }) {
                    return Err(GateError::Invalid("CHROME_INSPECT_MUST_BE_READONLY"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn admit_and_begin<E: EffectFencePort>(
    status: &DriverRuntimeStatus,
    fence: &mut E,
    intent: &DriverActionIntent,
    grant_env: &SignedDriverEnvelope,
    permit_env: &SignedDriverEnvelope,
    now_ms: u64,
) -> Result<AdmitOutcome, GateError> {
    if !status.real_drivers_enabled {
        return Err(GateError::Disabled("REAL_DRIVERS_DISABLED"));
    }
    if status.stopped || status.revoked || status.emergency_stopped {
        return Err(GateError::StoppedOrRevoked("LOCAL_STOP_OR_REVOKED"));
    }
    if status.paused {
        return Err(GateError::Paused("LOCAL_PAUSED"));
    }
    if !status.online {
        return Err(GateError::Offline("DEVICE_OFFLINE"));
    }

    if !valid_non_empty(&intent.tool_intent_id, 256)
        || !intent.scope.is_valid()
        || intent.args_bytes.len() > MAX_ARGS_BYTES
    {
        return Err(GateError::Invalid("INVALID_ACTION_INTENT"));
    }
    let computed_args_digest = hex_digest(&Sha256::digest(&intent.args_bytes));
    if computed_args_digest != intent.args_digest {
        return Err(GateError::Invalid("ARGS_DIGEST_MISMATCH"));
    }
    validate_typed_operation_payload(intent.operation, &intent.args_bytes)?;
    if intent.operation.requires_window_binding() {
        let Some(wb) = &intent.window_binding else {
            return Err(GateError::WindowMismatch("WINDOW_BINDING_REQUIRED"));
        };
        if !wb.is_valid() {
            return Err(GateError::WindowMismatch("INVALID_WINDOW_BINDING"));
        }
    }

    if intent.scope != status.active_scope {
        return Err(GateError::ScopeMismatch("ACTIVE_SCOPE_OR_EPOCH_MISMATCH"));
    }

    let grant = grant_env.verify_and_decode(
        status.server_verifying_key,
        "CLOUD_GRANT",
        now_ms,
        MAX_GRANT_TTL_MS,
    )?;
    let permit = grant_env_and_permit(
        status.server_verifying_key,
        &grant,
        permit_env,
        intent,
        now_ms,
    )?;

    let fingerprint = intent.journal_fingerprint();
    let precheck = fence
        .precheck(
            &intent.tool_intent_id,
            &fingerprint,
            &intent.scope.attempt_id,
            &grant.grant_nonce,
        )
        .map_err(|e| map_fence_err(&e))?;
    if let Some(hit) = precheck {
        return match handle_begin_hit::<()>(hit)? {
            DriverExecutionOutcome::AlreadyCompletedLocal => {
                Ok(AdmitOutcome::AlreadyCompletedLocal)
            }
            DriverExecutionOutcome::Completed(()) => Ok(AdmitOutcome::StartedNew),
        };
    }

    let begin = fence
        .begin(
            &intent.tool_intent_id,
            &fingerprint,
            &intent.scope.attempt_id,
            &grant.grant_nonce,
            permit
                .permit_nonce
                .as_deref()
                .ok_or(GateError::Invalid("MISSING_PERMIT_NONCE"))?,
        )
        .map_err(|e| map_fence_err(&e))?;
    match begin {
        BeginResult::StartedNew => {}
        other => {
            return match handle_begin_hit::<()>(other)? {
                DriverExecutionOutcome::AlreadyCompletedLocal => {
                    Ok(AdmitOutcome::AlreadyCompletedLocal)
                }
                DriverExecutionOutcome::Completed(()) => Ok(AdmitOutcome::StartedNew),
            };
        }
    }

    if status.stopped
        || status.revoked
        || status.emergency_stopped
        || status.paused
        || !status.online
        || fence.check_before_delivery(&intent.tool_intent_id).is_err()
    {
        let _ = fence.finish(&intent.tool_intent_id, EffectState::Failed);
        return Err(GateError::StoppedOrRevoked(
            "STOP_OR_OFFLINE_BEFORE_DELIVERY",
        ));
    }

    Ok(AdmitOutcome::StartedNew)
}

pub(crate) fn finish_admitted<T, E: EffectFencePort>(
    fence: &mut E,
    tool_intent_id: &str,
    exec_result: Result<T, GateError>,
) -> Result<DriverExecutionOutcome<T>, GateError> {
    match exec_result {
        Ok(value) => {
            if fence
                .finish(tool_intent_id, EffectState::CompletedLocal)
                .is_err()
            {
                return Err(GateError::DriverUnknown(
                    "JOURNAL_FINISH_FAILED_EFFECT_UNKNOWN".into(),
                ));
            }
            Ok(DriverExecutionOutcome::Completed(value))
        }
        Err(GateError::DriverUnknown(msg)) => {
            let _ = fence.finish(tool_intent_id, EffectState::Unknown);
            Err(GateError::DriverUnknown(msg))
        }
        Err(err) => {
            if fence.finish(tool_intent_id, EffectState::Failed).is_err() {
                return Err(GateError::DriverUnknown(
                    "JOURNAL_FINISH_FAILED_EFFECT_UNKNOWN".into(),
                ));
            }
            Err(err)
        }
    }
}

pub fn enforce_and_execute<F, T, E>(
    status: &DriverRuntimeStatus,
    fence: &mut E,
    intent: &DriverActionIntent,
    grant_env: &SignedDriverEnvelope,
    permit_env: &SignedDriverEnvelope,
    now_ms: u64,
    exec_fn: F,
) -> Result<DriverExecutionOutcome<T>, GateError>
where
    E: EffectFencePort,
    F: FnOnce(&DriverActionIntent) -> Result<T, GateError>,
{
    match admit_and_begin(status, fence, intent, grant_env, permit_env, now_ms)? {
        AdmitOutcome::AlreadyCompletedLocal => Ok(DriverExecutionOutcome::AlreadyCompletedLocal),
        AdmitOutcome::StartedNew => {
            let res = exec_fn(intent);
            finish_admitted(fence, &intent.tool_intent_id, res)
        }
    }
}

fn grant_env_and_permit(
    verifying_key: [u8; 32],
    grant: &DriverAuthorityPayload,
    permit_env: &SignedDriverEnvelope,
    intent: &DriverActionIntent,
    now_ms: u64,
) -> Result<DriverAuthorityPayload, GateError> {
    let permit =
        permit_env.verify_and_decode(verifying_key, "START_PERMIT", now_ms, MAX_PERMIT_TTL_MS)?;

    if permit.expires_at_ms.0 > grant.expires_at_ms.0
        || permit.issued_at_ms.0 < grant.issued_at_ms.0
    {
        return Err(GateError::Expired("PERMIT_EXCEEDS_GRANT_LIFETIME"));
    }
    if permit.grant_nonce != grant.grant_nonce {
        return Err(GateError::ScopeMismatch("PERMIT_GRANT_NONCE_MISMATCH"));
    }
    if permit.handoff_revision != grant.handoff_revision {
        return Err(GateError::ScopeMismatch("HANDOFF_REVISION_MISMATCH"));
    }

    let intent_win_id = intent
        .window_binding
        .as_ref()
        .map_or("", |w| w.window_identity.as_str());
    let intent_win_gen = intent
        .window_binding
        .as_ref()
        .map_or("", |w| w.window_generation.as_str());

    for item in [grant, &permit] {
        if item.device_id != intent.scope.device_id
            || item.user_id != intent.scope.user_id
            || item.tenant_id != intent.scope.tenant_id
            || item.workspace_id != intent.scope.workspace_id
            || item.run_id != intent.scope.run_id
            || item.attempt_id != intent.scope.attempt_id
            || item.tool_intent_id != intent.tool_intent_id
            || item.operation != intent.operation
            || item.args_digest != intent.args_digest
            || item.device_claim_epoch != intent.scope.device_claim_epoch
            || item.lease_epoch != intent.scope.lease_epoch
            || item.goal_revision != intent.scope.goal_revision
            || item.restore_incarnation != intent.scope.restore_incarnation
            || item.connection_generation != intent.scope.connection_generation
            || item.policy_revision != intent.scope.policy_revision
            || item.revocation_generation != intent.scope.revocation_generation
        {
            return Err(GateError::ScopeMismatch("AUTHORITY_SCOPE_OR_ARGS_MISMATCH"));
        }
        if item.window_identity != intent_win_id || item.window_generation != intent_win_gen {
            return Err(GateError::WindowMismatch("AUTHORITY_WINDOW_MISMATCH"));
        }
    }
    Ok(permit)
}

fn handle_begin_hit<T>(hit: BeginResult) -> Result<DriverExecutionOutcome<T>, GateError> {
    match hit {
        BeginResult::Replay(EffectState::CompletedLocal) => {
            Ok(DriverExecutionOutcome::AlreadyCompletedLocal)
        }
        BeginResult::Replay(EffectState::Failed) => Err(GateError::DriverFailed(
            "PREVIOUSLY_FAILED_NOT_RETRIED".into(),
        )),
        BeginResult::Replay(EffectState::Started | EffectState::Unknown) => Err(
            GateError::UnknownRequiresReconfirmation("UNKNOWN_EFFECT_REQUIRES_CONFIRMATION"),
        ),
        BeginResult::IntentConflict => Err(GateError::IntentConflict("INTENT_CONFLICT")),
        BeginResult::GrantReused | BeginResult::PermitReused => {
            Err(GateError::Replay("NONCE_REPLAY_REJECTED"))
        }
        BeginResult::StartedNew => unreachable!("handled by caller"),
    }
}

fn map_fence_err(msg: &str) -> GateError {
    if msg == "LOCAL_STOP_OR_REVOKED" {
        GateError::StoppedOrRevoked("LOCAL_STOP_OR_REVOKED")
    } else {
        GateError::Storage("JOURNAL_STORAGE_ERROR")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DispatchReceiptPayload {
    pub version: String,
    pub dispatch_id: String,
    pub tool_intent_id: String,
    pub attempt_id: String,
    pub device_id: String,
    pub tenant_id: String,
    pub owner_user_id: String,
    pub operation: String,
    pub args_sha256: String,
    pub device_claim_epoch: String,
    pub connection_generation: String,
    pub status: String,
    pub receipt: String,
    pub result_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_revision: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedDispatchReceipt {
    pub receipt_id: String,
    pub payload_json: String,
    pub signature_hex: String,
}

pub fn sign_dispatch_receipt(
    signing_key: &SigningKey,
    dispatch_id: &str,
    intent: &DriverActionIntent,
    status: &str,
    receipt_id: &str,
    result_bytes: &[u8],
) -> Result<SignedDispatchReceipt, GateError> {
    sign_dispatch_receipt_with_handoff(
        signing_key,
        dispatch_id,
        intent,
        status,
        receipt_id,
        result_bytes,
        None,
    )
}

pub fn sign_dispatch_receipt_with_handoff(
    signing_key: &SigningKey,
    dispatch_id: &str,
    intent: &DriverActionIntent,
    status: &str,
    receipt_id: &str,
    result_bytes: &[u8],
    handoff_revision: Option<u64>,
) -> Result<SignedDispatchReceipt, GateError> {
    if !valid_non_empty(dispatch_id, 128)
        || !valid_non_empty(receipt_id, 120)
        || !matches!(
            status,
            "COMPLETED" | "REJECTED_PRE_SEND" | "FAILED" | "UNKNOWN"
        )
    {
        return Err(GateError::Invalid("INVALID_RECEIPT_FIELDS"));
    }
    let payload = DispatchReceiptPayload {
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
        status: status.to_owned(),
        receipt: receipt_id.to_owned(),
        result_sha256: hex_digest(&Sha256::digest(result_bytes)),
        handoff_revision,
    };
    let payload_json = serde_json::to_string(&payload)
        .map_err(|_| GateError::Invalid("RECEIPT_SERIALIZE_FAILED"))?;
    let mut msg = Vec::with_capacity(RECEIPT_DOMAIN.len() + payload_json.len());
    msg.extend_from_slice(RECEIPT_DOMAIN);
    msg.extend_from_slice(payload_json.as_bytes());
    let sig = signing_key.sign(&msg).to_bytes();
    Ok(SignedDispatchReceipt {
        receipt_id: receipt_id.to_owned(),
        payload_json,
        signature_hex: hex_digest(&sig),
    })
}

pub fn verify_dispatch_receipt(
    verifying_key_bytes: [u8; 32],
    signed: &SignedDispatchReceipt,
) -> Result<DispatchReceiptPayload, GateError> {
    if signed.payload_json.len() > 8192 || signed.signature_hex.len() != 128 {
        return Err(GateError::Signature("INVALID_RECEIPT_SIGNATURE_FORMAT"));
    }
    let mut sig_bytes = [0u8; 64];
    for (i, b) in sig_bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&signed.signature_hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| GateError::Signature("INVALID_RECEIPT_SIGNATURE_HEX"))?;
    }
    let key = VerifyingKey::from_bytes(&verifying_key_bytes)
        .map_err(|_| GateError::Signature("INVALID_DEVICE_VERIFYING_KEY"))?;
    if key.is_weak() {
        return Err(GateError::Signature("WEAK_DEVICE_VERIFYING_KEY"));
    }
    let mut msg = Vec::with_capacity(RECEIPT_DOMAIN.len() + signed.payload_json.len());
    msg.extend_from_slice(RECEIPT_DOMAIN);
    msg.extend_from_slice(signed.payload_json.as_bytes());
    key.verify_strict(&msg, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| GateError::Signature("BAD_RECEIPT_SIGNATURE"))?;
    let parsed: DispatchReceiptPayload = serde_json::from_str(&signed.payload_json)
        .map_err(|_| GateError::Invalid("MALFORMED_RECEIPT_JSON"))?;
    if parsed.version != "1.0"
        || parsed.receipt != signed.receipt_id
        || !valid_non_empty(&parsed.operation, 64)
        || !valid_hex64_nonzero(&parsed.args_sha256)
    {
        return Err(GateError::Invalid("RECEIPT_PAYLOAD_MISMATCH"));
    }
    Ok(parsed)
}

pub(crate) fn valid_non_empty(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_hex64_nonzero(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && value.bytes().any(|b| b != b'0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn test_scope() -> DriverScopeBinding {
        DriverScopeBinding {
            device_id: "dev-1".into(),
            user_id: "user-1".into(),
            tenant_id: "tenant-1".into(),
            workspace_id: "ws-1".into(),
            device_identity_id: "ident-1".into(),
            os_user: "sid-1".into(),
            run_id: "run-1".into(),
            task_id: "task-1".into(),
            attempt_id: "attempt-1".into(),
            device_claim_epoch: Epoch(1),
            lease_epoch: Epoch(2),
            goal_revision: Epoch(3),
            restore_incarnation: Epoch(1),
            connection_generation: Epoch(5),
            policy_revision: Epoch(1),
            revocation_generation: Epoch(0),
        }
    }

    fn test_payload(
        kind: &str,
        intent: &DriverActionIntent,
        issued_ms: u64,
        expires_ms: u64,
        grant_nonce: &str,
        permit_nonce: Option<&str>,
    ) -> DriverAuthorityPayload {
        let (wid, wgen) = intent.window_binding.as_ref().map_or(("", ""), |w| {
            (w.window_identity.as_str(), w.window_generation.as_str())
        });
        DriverAuthorityPayload {
            kind: kind.into(),
            device_id: intent.scope.device_id.clone(),
            user_id: intent.scope.user_id.clone(),
            tenant_id: intent.scope.tenant_id.clone(),
            workspace_id: intent.scope.workspace_id.clone(),
            run_id: intent.scope.run_id.clone(),
            attempt_id: intent.scope.attempt_id.clone(),
            tool_intent_id: intent.tool_intent_id.clone(),
            operation: intent.operation,
            window_identity: wid.into(),
            window_generation: wgen.into(),
            args_digest: intent.args_digest.clone(),
            device_claim_epoch: intent.scope.device_claim_epoch,
            lease_epoch: intent.scope.lease_epoch,
            goal_revision: intent.scope.goal_revision,
            restore_incarnation: intent.scope.restore_incarnation,
            connection_generation: intent.scope.connection_generation,
            policy_revision: intent.scope.policy_revision,
            revocation_generation: intent.scope.revocation_generation,
            issued_at_ms: Epoch(issued_ms),
            expires_at_ms: Epoch(expires_ms),
            grant_nonce: grant_nonce.into(),
            permit_nonce: permit_nonce.map(str::to_owned),
            handoff_revision: None,
        }
    }

    fn make_status(key: &SigningKey) -> DriverRuntimeStatus {
        DriverRuntimeStatus {
            real_drivers_enabled: true,
            online: true,
            paused: false,
            stopped: false,
            emergency_stopped: false,
            revoked: false,
            server_verifying_key: key.verifying_key().to_bytes(),
            active_scope: test_scope(),
        }
    }

    #[test]
    fn enforces_binding_expiry_replay_stop_disconnect_and_unknown_non_retry() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let scope = test_scope();
        let intent = DriverActionIntent::new(
            "intent-1".into(),
            scope.clone(),
            Some(WindowBinding {
                window_identity: "win:100".into(),
                window_generation: "win32:100:42:1".into(),
            }),
            DriverOperation::DesktopCaptureRoi,
            br#"{"x":0,"y":0,"width":10,"height":10}"#.to_vec(),
        );
        let g_nonce = "a".repeat(64);
        let p_nonce = "b".repeat(64);
        let grant = SignedDriverEnvelope::sign_for_tests(
            &key,
            &test_payload("CLOUD_GRANT", &intent, 1_000, 30_000, &g_nonce, None),
        )
        .unwrap();
        let permit = SignedDriverEnvelope::sign_for_tests(
            &key,
            &test_payload(
                "START_PERMIT",
                &intent,
                2_000,
                10_000,
                &g_nonce,
                Some(&p_nonce),
            ),
        )
        .unwrap();
        let status = make_status(&key);
        let mut fence = InMemoryJournalFence::default();

        // 1. Default disabled must fail closed.
        let mut disabled = status.clone();
        disabled.real_drivers_enabled = false;
        assert!(matches!(
            enforce_and_execute(
                &disabled,
                &mut fence,
                &intent,
                &grant,
                &permit,
                3_000,
                |_| Ok(1)
            ),
            Err(GateError::Disabled(_))
        ));

        // 2. Offline / disconnected must reject.
        let mut offline = status.clone();
        offline.online = false;
        assert!(matches!(
            enforce_and_execute(
                &offline,
                &mut fence,
                &intent,
                &grant,
                &permit,
                3_000,
                |_| Ok(1)
            ),
            Err(GateError::Offline(_))
        ));

        // 3. Expired permit must reject.
        assert!(matches!(
            enforce_and_execute(
                &status,
                &mut fence,
                &intent,
                &grant,
                &permit,
                10_000,
                |_| Ok(1)
            ),
            Err(GateError::Expired(_))
        ));

        // 4. Window generation mismatch must reject.
        let mut bad_win = intent.clone();
        bad_win.window_binding = Some(WindowBinding {
            window_identity: "win:100".into(),
            window_generation: "win32:100:99:1".into(),
        });
        assert!(matches!(
            enforce_and_execute(
                &status,
                &mut fence,
                &bad_win,
                &grant,
                &permit,
                3_000,
                |_| Ok(1)
            ),
            Err(GateError::WindowMismatch(_))
        ));

        // 5. Valid execution succeeds once; replay of same grant nonce with a new intent_id is blocked.
        let res = enforce_and_execute(&status, &mut fence, &intent, &grant, &permit, 3_000, |_| {
            Ok("captured")
        })
        .unwrap();
        assert_eq!(res, DriverExecutionOutcome::Completed("captured"));

        // Same intent returns AlreadyCompletedLocal without re-running closure.
        let mut calls = 0;
        let replay_same =
            enforce_and_execute(&status, &mut fence, &intent, &grant, &permit, 3_000, |_| {
                calls += 1;
                Ok("again")
            })
            .unwrap();
        assert_eq!(replay_same, DriverExecutionOutcome::AlreadyCompletedLocal);
        assert_eq!(calls, 0);

        // Reusing grant_nonce for a new intent_id fails as Replay.
        let intent2 = DriverActionIntent::new(
            "intent-2".into(),
            scope.clone(),
            intent.window_binding.clone(),
            DriverOperation::DesktopCaptureRoi,
            intent.args_bytes.clone(),
        );
        let g2 = SignedDriverEnvelope::sign_for_tests(
            &key,
            &test_payload("CLOUD_GRANT", &intent2, 1_000, 30_000, &g_nonce, None),
        )
        .unwrap();
        let p2 = SignedDriverEnvelope::sign_for_tests(
            &key,
            &test_payload(
                "START_PERMIT",
                &intent2,
                2_000,
                10_000,
                &g_nonce,
                Some(&"c".repeat(64)),
            ),
        )
        .unwrap();
        assert!(matches!(
            enforce_and_execute(&status, &mut fence, &intent2, &g2, &p2, 3_000, |_| Ok(1)),
            Err(GateError::Replay(_))
        ));

        // 6. UNKNOWN effect on crash/uncertain delivery MUST NOT auto-retry on restart.
        let intent3 = DriverActionIntent::new(
            "intent-3".into(),
            scope,
            intent.window_binding.clone(),
            DriverOperation::DesktopInput,
            br#"{"click":1}"#.to_vec(),
        );
        let g3 = SignedDriverEnvelope::sign_for_tests(
            &key,
            &test_payload(
                "CLOUD_GRANT",
                &intent3,
                1_000,
                30_000,
                &"d".repeat(64),
                None,
            ),
        )
        .unwrap();
        let p3 = SignedDriverEnvelope::sign_for_tests(
            &key,
            &test_payload(
                "START_PERMIT",
                &intent3,
                2_000,
                10_000,
                &"d".repeat(64),
                Some(&"e".repeat(64)),
            ),
        )
        .unwrap();
        let err = enforce_and_execute(&status, &mut fence, &intent3, &g3, &p3, 3_000, |_| {
            Err::<(), _>(GateError::DriverUnknown("LOST_ACK".into()))
        })
        .unwrap_err();
        assert!(matches!(err, GateError::DriverUnknown(_)));
        fence.simulate_restart();
        assert_eq!(fence.unknown_intents(), vec!["intent-3".to_string()]);
        let retry_err =
            enforce_and_execute(&status, &mut fence, &intent3, &g3, &p3, 3_000, |_| Ok(()))
                .unwrap_err();
        assert!(matches!(
            retry_err,
            GateError::UnknownRequiresReconfirmation(_)
        ));

        // Explicit user confirmation clears UNKNOWN without retrying execution.
        fence
            .confirm_unknown("intent-3", UnknownResolution::ConfirmedNotApplied)
            .unwrap();
        assert!(fence.unknown_intents().is_empty());

        // 7. Emergency stop / revocation rejects immediately.
        let mut stopped = status.clone();
        stopped.emergency_stopped = true;
        assert!(matches!(
            enforce_and_execute(&stopped, &mut fence, &intent3, &g3, &p3, 3_000, |_| Ok(())),
            Err(GateError::StoppedOrRevoked(_))
        ));

        // 8. Signed dispatch receipts bind dispatch/intent/device/status and reject tampering.
        let device_key = SigningKey::from_bytes(&[99u8; 32]);
        let receipt = sign_dispatch_receipt(
            &device_key,
            "disp-100",
            &intent3,
            "COMPLETED",
            "devrec-disp-100",
            br#"{"ok":true}"#,
        )
        .unwrap();
        let verified =
            verify_dispatch_receipt(device_key.verifying_key().to_bytes(), &receipt).unwrap();
        assert_eq!(verified.dispatch_id, "disp-100");
        assert_eq!(verified.tool_intent_id, "intent-3");
        assert_eq!(verified.status, "COMPLETED");

        let wrong_key = SigningKey::from_bytes(&[100u8; 32]);
        assert!(matches!(
            verify_dispatch_receipt(wrong_key.verifying_key().to_bytes(), &receipt),
            Err(GateError::Signature(_))
        ));

        let mut tampered = receipt.clone();
        tampered.payload_json = tampered.payload_json.replace("disp-100", "disp-999");
        assert!(matches!(
            verify_dispatch_receipt(device_key.verifying_key().to_bytes(), &tampered),
            Err(GateError::Signature(_))
        ));
    }
}
