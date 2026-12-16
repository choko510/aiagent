//! Typed route constants, path builders, and request/response DTOs for all
//! AI Customization Platform 2.0 `/v1/ui/v2/*` endpoints, aligned 100% with
//! `backend/packages/api/src/aiagent_api/ui_customization_v2_routes.py`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

// ============================================================================
// Canonical `/v1/ui/v2/*` Route Constants & Path Builders
// ============================================================================

pub const ROUTE_UI_V2_STATE: &str = "/v1/ui/v2/state";
pub const ROUTE_UI_V2_REFERENCE_EXTENSIONS: &str = "/v1/ui/v2/reference-extensions";
pub const ROUTE_UI_V2_RELEASES: &str = "/v1/ui/v2/releases";
pub const ROUTE_UI_V2_INSTALLATIONS: &str = "/v1/ui/v2/state";
pub const ROUTE_UI_V2_COMPOSE: &str = "/v1/ui/v2/compose/preview";
pub const ROUTE_UI_V2_COMPOSE_PREVIEW: &str = "/v1/ui/v2/compose/preview";
pub const ROUTE_UI_V2_ACTIVATE: &str = "/v1/ui/v2/releases/{release_id}/activate";
pub const ROUTE_UI_V2_PROMOTE_LKG: &str = "/v1/ui/v2/lkg/promote";
pub const ROUTE_UI_V2_ROLLBACK: &str = "/v1/ui/v2/rollback";
pub const ROUTE_UI_V2_STUDIO_GENERATE: &str = "/v1/ui/v2/studio/generate";
pub const ROUTE_UI_V2_STUDIO_PATCH: &str = "/v1/ui/v2/studio/patch";
pub const ROUTE_UI_V2_IMPORT: &str = "/v1/ui/v2/releases/import";
pub const ROUTE_UI_V2_DEVICES_SYNC: &str = "/v1/ui/v2/devices/sync";
pub const ROUTE_UI_V2_MARKETPLACE_PUBLISH: &str = "/v1/ui/v2/marketplace/publish";
pub const ROUTE_UI_V2_MARKETPLACE_PACKAGES: &str = "/v1/ui/v2/marketplace/packages";
pub const ROUTE_UI_V2_CAPABILITIES_EXECUTE: &str = "/v1/ui/v2/capabilities/execute";
pub const ROUTE_UI_V2_CAPABILITIES_CONFIRM: &str = "/v1/ui/v2/capabilities/confirm";
pub const ROUTE_UI_V2_CAPABILITIES_RECONCILE: &str = "/v1/ui/v2/capabilities/reconcile";
pub const ROUTE_UI_V2_CAPABILITIES_RECEIPT_PREFIX: &str = "/v1/ui/v2/capabilities/receipts";
pub const ROUTE_IDEMPOTENCY_RECEIPT_PREFIX: &str = "/v1/idempotency/receipts";
pub const CAPABILITY_RECEIPT_OPERATION_NAME: &str = "ui.v2.capability";

#[must_use]
pub fn route_ui_v2_release_approve(release_id: &str) -> String {
    format!("/v1/ui/v2/releases/{release_id}/approve")
}

#[must_use]
pub fn route_ui_v2_release_activate(release_id: &str) -> String {
    format!("/v1/ui/v2/releases/{release_id}/activate")
}

#[must_use]
pub fn route_ui_v2_extension_disable(ext_id: &str) -> String {
    format!("/v1/ui/v2/extensions/{ext_id}/disable")
}

#[must_use]
pub fn route_ui_v2_release_disable(ext_id: &str) -> String {
    route_ui_v2_extension_disable(ext_id)
}

#[must_use]
pub fn route_ui_v2_extension_quarantine(ext_id: &str) -> String {
    format!("/v1/ui/v2/extensions/{ext_id}/quarantine")
}

#[must_use]
pub fn route_ui_v2_release_quarantine(ext_id: &str) -> String {
    route_ui_v2_extension_quarantine(ext_id)
}

#[must_use]
pub fn route_ui_v2_extension_uninstall(ext_id: &str) -> String {
    format!("/v1/ui/v2/extensions/{ext_id}/uninstall")
}

#[must_use]
pub fn route_ui_v2_releases_for_extension(extension_id: Option<&str>) -> String {
    match extension_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ext) => format!("{ROUTE_UI_V2_RELEASES}?extensionId={ext}"),
        None => ROUTE_UI_V2_RELEASES.to_string(),
    }
}

#[must_use]
pub fn route_ui_v2_marketplace_packages(visibility: Option<&str>) -> String {
    match visibility.map(str::trim).filter(|s| !s.is_empty()) {
        Some(vis) => format!("{ROUTE_UI_V2_MARKETPLACE_PACKAGES}?visibility={vis}"),
        None => ROUTE_UI_V2_MARKETPLACE_PACKAGES.to_string(),
    }
}

/// Builds `GET /v1/ui/v2/capabilities/receipts/{operation_key}?extensionId={extension_id}`.
pub fn route_ui_v2_capability_receipt(
    operation_key: &str,
    extension_id: &str,
) -> Result<String, String> {
    let key = crate::routes::validate_segment(operation_key)
        .map_err(|e| format!("invalid operation_key: {e}"))?;
    let ext = crate::routes::validate_segment(extension_id)
        .map_err(|e| format!("invalid extension_id: {e}"))?;
    Ok(format!(
        "{ROUTE_UI_V2_CAPABILITIES_RECEIPT_PREFIX}/{key}?extensionId={ext}"
    ))
}

#[must_use]
pub fn route_ui_v2_release_revoke(release_id: &str) -> String {
    format!("/v1/ui/v2/releases/{release_id}/revoke")
}

#[must_use]
pub fn route_ui_v2_release_export(release_id: &str) -> String {
    format!("/v1/ui/v2/releases/{release_id}/export")
}

#[must_use]
pub fn route_ui_v2_sync_device(_device_id: &str) -> String {
    ROUTE_UI_V2_DEVICES_SYNC.to_string()
}

#[must_use]
pub fn route_ui_v2_kv_list(ext_id: &str) -> String {
    format!("/v1/ui/v2/kv/{ext_id}")
}

#[must_use]
pub fn route_ui_v2_extension_storage_key(ext_id: &str, key: &str) -> String {
    format!("/v1/ui/v2/kv/{ext_id}/{key}")
}

#[must_use]
pub fn route_ui_v2_marketplace_install(package_id: &str) -> String {
    format!("/v1/ui/v2/marketplace/packages/{package_id}/install")
}

/// Builds `GET /v1/idempotency/receipts/{operation_key}?operationName=ui.v2.capability&extensionId={extension_id}`.
///
/// Fails closed if `operation_key` or `extension_id` is empty or contains invalid path/query characters.
pub fn route_capability_idempotency_receipt(
    operation_key: &str,
    extension_id: &str,
) -> Result<String, String> {
    let key = crate::routes::validate_segment(operation_key)
        .map_err(|e| format!("invalid operation_key: {e}"))?;
    let ext = crate::routes::validate_segment(extension_id)
        .map_err(|e| format!("invalid extension_id: {e}"))?;
    Ok(crate::routes::idempotency_receipt_with_extension(
        key,
        CAPABILITY_RECEIPT_OPERATION_NAME,
        ext,
    ))
}

// ============================================================================
// Platform 2.0 DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceConfigHeadDto {
    pub config_revision: u64,
    pub revocation_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lkg_snapshot_id: Option<String>,
    pub host_policy_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionInstallationDto {
    pub extension_id: String,
    pub package_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_release_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lkg_release_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_release_id: Option<String>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_version: Option<String>,
    #[serde(default)]
    pub auto_update_policy: String,
    #[serde(default)]
    pub install_source: String,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
    #[serde(default)]
    pub crash_count: u32,
    #[serde(default)]
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigSnapshotDto {
    pub id: String,
    pub parent_revision: u64,
    pub config_revision: u64,
    pub snapshot_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_release_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_sha256: Option<String>,
    #[serde(default)]
    pub active_releases: Vec<Value>,
    #[serde(default)]
    pub composition_plan: Value,
    #[serde(default)]
    pub diagnostics: Vec<CompositionDiagnosticDto>,
    pub host_policy_version: String,
    pub revocation_epoch: u64,
    pub status: String,
    pub is_lkg: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompositionDiagnosticDto {
    pub severity: String,
    pub category: String,
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_resolution: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformV2StateDto {
    pub head: WorkspaceConfigHeadDto,
    #[serde(default)]
    pub installations: Vec<ExtensionInstallationDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_snapshot: Option<ConfigSnapshotDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lkg_snapshot: Option<ConfigSnapshotDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeV2Request {
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport_width_px: Option<u32>,
    #[serde(default)]
    pub release_ids: Vec<String>,
    #[serde(default)]
    pub exclusive_owners: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeV2Response {
    pub config_revision: u64,
    pub snapshot_sha256: String,
    pub can_auto_activate: bool,
    pub has_blocked: bool,
    pub has_user_decision: bool,
    #[serde(default)]
    pub diagnostics: Vec<CompositionDiagnosticDto>,
    #[serde(default)]
    pub composition_plan: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivateV2Request {
    pub expected_artifact_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_config_revision: Option<u64>,
    #[serde(default)]
    pub exclusive_owners: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromoteLkgV2Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_config_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackV2Request {
    pub confirm_reauth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_config_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioV2GenerateRequest {
    pub package_kind: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_capabilities: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioV2PatchRequest {
    pub base_release_id: String,
    pub expected_base_artifact_sha256: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_capabilities: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioV2GenerateResponse {
    pub draft_id: String,
    pub release_id: String,
    pub extension_id: String,
    pub version: String,
    pub status: String,
    pub artifact_sha256: String,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<CompositionDiagnosticDto>,
    pub manifest: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseApproveV2Request {
    pub expected_artifact_sha256: String,
    #[serde(default)]
    pub approved_capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseReasonV2Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_config_revision: Option<u64>,
    #[serde(default)]
    pub reason: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallExtensionV2Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_config_revision: Option<u64>,
    #[serde(default)]
    pub force: bool,
    #[serde(default = "default_true")]
    pub purge_storage: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Default for UninstallExtensionV2Request {
    fn default() -> Self {
        Self {
            expected_config_revision: None,
            force: false,
            purge_storage: true,
            reason: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallExtensionV2Response {
    pub uninstalled: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_release_id: Option<String>,
    pub config_revision: u64,
    pub revocation_epoch: u64,
    #[serde(default)]
    pub cascade_disabled: Vec<String>,
    #[serde(default = "default_true")]
    pub purged_storage: bool,
    #[serde(default)]
    pub purged_storage_keys: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<ConfigSnapshotDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketplacePublishV2Request {
    pub release_id: String,
    pub visibility: String,
    pub license: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityReconcileV2Request {
    pub extension_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub mark_not_executed_if_absent: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseExportV2Response {
    pub extension_id: String,
    pub version: String,
    pub package_kind: String,
    pub artifact_sha256: String,
    pub manifest: Value,
}

fn default_import_schema_version() -> u32 {
    2
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportExtensionV2Request {
    #[serde(default = "default_import_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub package_kind: String,
    pub manifest: Value,
    #[serde(default, alias = "expectedArtifactSha256")]
    pub artifact_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSyncV2Request {
    pub device_id: String,
    pub platform: String,
    pub applied_config_revision: u64,
    pub applied_revocation_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_snapshot_id: Option<String>,
    pub safe_mode_active: bool,
    #[serde(default)]
    pub device_overrides: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSyncV2Response {
    pub device_id: String,
    pub desired_config_revision: u64,
    pub desired_revocation_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_snapshot: Option<ConfigSnapshotDto>,
    #[serde(default)]
    pub revoked_release_ids: Vec<String>,
    #[serde(default)]
    pub revoked_artifact_hashes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionStoragePutRequest {
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionStorageEntryDto {
    pub extension_id: String,
    pub storage_key: String,
    pub value: Value,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketplacePackageV2Dto {
    pub id: String,
    pub extension_id: String,
    pub version: String,
    pub package_kind: String,
    pub visibility: String,
    pub publisher: String,
    pub license: String,
    pub artifact_sha256: String,
    #[serde(default)]
    pub manifest: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityExecuteV2Request {
    pub extension_id: String,
    pub release_sha256: String,
    pub capability_id: String,
    #[serde(default)]
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_epoch: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_binding_sha256: Option<String>,
}

/// Alias for [`CapabilityExecuteV2Request`] used across shared client crates.
pub type CapabilityExecuteRequest = CapabilityExecuteV2Request;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityExecuteV2Response {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub retry_allowed: bool,
}

/// Single structured field rendered inside a Trusted Shell human-readable confirmation preview (R12-01).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConfirmationPreviewField {
    pub label: String,
    pub value: String,
}

/// Human-readable consent preview shown in Trusted Shell confirmation dialogs (R12-01).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConfirmationPreview {
    pub action_title: String,
    pub summary: String,
    pub target: String,
    pub destination: String,
    pub side_effects: Vec<String>,
    pub risk_level: String,
    pub structured_fields: Vec<ConfirmationPreviewField>,
    pub capability_id: String,
    pub extension_id: String,
    pub payload_sha256: String,
}

/// Server-issued challenge returned with HTTP 409 `USER_CONFIRMATION_REQUIRED` when a
/// mutating capability requires explicit Trusted Shell user confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityConfirmChallenge {
    pub challenge_id: String,
    pub extension_id: String,
    pub capability_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<String>,
    pub artifact_sha256: String,
    pub payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_epoch: Option<i64>,
    pub expires_at: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_preview: Option<ConfirmationPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_session_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Request sent to `POST /v1/ui/v2/capabilities/confirm` only after the user explicitly
/// clicks Confirm in the Trusted Shell modal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityConfirmRequest {
    pub challenge_id: String,
    pub extension_id: String,
    pub capability_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<String>,
    pub artifact_sha256: String,
    pub payload_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_epoch: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

impl From<&CapabilityConfirmChallenge> for CapabilityConfirmRequest {
    fn from(ch: &CapabilityConfirmChallenge) -> Self {
        Self {
            challenge_id: ch.challenge_id.clone(),
            extension_id: ch.extension_id.clone(),
            capability_id: ch.capability_id.clone(),
            release_id: ch.release_id.clone(),
            artifact_sha256: ch.artifact_sha256.clone(),
            payload_sha256: ch.payload_sha256.clone(),
            config_revision: ch.config_revision,
            revocation_epoch: ch.revocation_epoch,
            operation_id: ch.operation_id.clone(),
        }
    }
}

/// Single-use confirmation token returned by `POST /v1/ui/v2/capabilities/confirm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityConfirmResponse {
    pub confirmation_token: String,
    pub challenge_id: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_preview: Option<ConfirmationPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_session_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Typed result of `POST /v1/ui/v2/capabilities/execute`, cleanly separating completed
/// executions from HTTP 409 `USER_CONFIRMATION_REQUIRED` challenges.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CapabilityExecuteOutcome {
    Executed(CapabilityExecuteV2Response),
    ConfirmationRequired(CapabilityConfirmChallenge),
}

/// Serialized HTTP request descriptor for `POST /v1/ui/v2/capabilities/confirm` usable across
/// Desktop, Web, Android, and iOS transport layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityConfirmHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body_json: String,
}

/// Builds a `POST /v1/ui/v2/capabilities/confirm` HTTP request with CSRF and optional
/// `Idempotency-Key` headers.
pub fn build_confirm_capability_request(
    req: &CapabilityConfirmRequest,
    csrf_token: Option<&str>,
    idempotency_key: Option<&str>,
) -> Result<CapabilityConfirmHttpRequest, String> {
    if req.challenge_id.trim().is_empty()
        || req.extension_id.trim().is_empty()
        || req.capability_id.trim().is_empty()
    {
        return Err("challengeId, extensionId, and capabilityId are required".to_string());
    }
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    headers.insert("Accept".to_string(), "application/json".to_string());
    if let Some(csrf) = csrf_token.map(str::trim).filter(|s| !s.is_empty()) {
        headers.insert("X-CSRF-Token".to_string(), csrf.to_string());
    }
    if let Some(idem) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
        headers.insert("Idempotency-Key".to_string(), idem.to_string());
    }
    let body_json = serde_json::to_string(req).map_err(|e| e.to_string())?;
    Ok(CapabilityConfirmHttpRequest {
        method: "POST".to_string(),
        path: ROUTE_UI_V2_CAPABILITIES_CONFIRM.to_string(),
        headers,
        body_json,
    })
}

/// Builds a `GET /v1/idempotency/receipts/{operation_key}?operationName=ui.v2.capability&extensionId={extension_id}`
/// HTTP request descriptor for reconciling an uncertain capability execution outcome (R12-03 / R12-Final).
///
/// Fails closed if either `operation_key` or `extension_id` is empty or contains invalid characters.
pub fn build_capability_receipt_request(
    operation_key: &str,
    extension_id: &str,
) -> Result<CapabilityConfirmHttpRequest, String> {
    let path = route_capability_idempotency_receipt(operation_key, extension_id)?;
    let mut headers = BTreeMap::new();
    headers.insert("Accept".to_string(), "application/json".to_string());
    Ok(CapabilityConfirmHttpRequest {
        method: "GET".to_string(),
        path,
        headers,
        body_json: String::new(),
    })
}

/// Verified outcome of a `ui.v2.capability` idempotency receipt response (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedCapabilityReceiptOutcome {
    CommittedSuccess {
        http_status: Option<u16>,
        resource_id: Option<String>,
    },
    CommittedFailure {
        http_status: Option<u16>,
        reason: String,
    },
    ReconciledNotExecuted {
        reason: String,
    },
    InProgress,
    OutcomeUnknown {
        reason: String,
    },
    NotFoundOrExpired {
        status: String,
    },
}

/// Strictly verifies a `ui.v2.capability` receipt JSON payload against expected `operationKey`
/// and `extensionId` before any client settles an unresolved capability operation (R12-Final).
pub fn verify_capability_receipt_json(
    receipt: &Value,
    expected_operation_key: &str,
    expected_extension_id: &str,
) -> Result<VerifiedCapabilityReceiptOutcome, String> {
    let exp_key = expected_operation_key.trim();
    let exp_ext = expected_extension_id.trim();
    if exp_key.is_empty() || exp_ext.is_empty() {
        return Err("expected operation_key and extension_id must not be empty".to_string());
    }

    let op_name = receipt
        .get("operationName")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if op_name != CAPABILITY_RECEIPT_OPERATION_NAME {
        return Err(format!(
            "receipt operationName mismatch: expected '{CAPABILITY_RECEIPT_OPERATION_NAME}', got '{op_name}'"
        ));
    }

    let op_key = receipt
        .get("operationKey")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if op_key != exp_key {
        return Err(format!(
            "receipt operationKey mismatch: expected '{exp_key}', got '{op_key}'"
        ));
    }

    let status = receipt
        .get("status")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_default();
    let outcome_classification = receipt
        .get("outcomeClassification")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let receipt_ext = receipt
        .get("extensionId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let authoritative_proof = receipt
        .get("authoritativeProof")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let http_status = receipt
        .get("httpStatus")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok());
    let resource_id = receipt
        .get("resourceId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(ext) = receipt_ext
        && ext != exp_ext
    {
        return Err(format!(
            "receipt extensionId mismatch: expected '{exp_ext}', got '{ext}'"
        ));
    }

    match status.as_str() {
        "COMMITTED" => {
            if !authoritative_proof {
                return Err("receipt COMMITTED without authoritativeProof=true".to_string());
            }
            if receipt_ext != Some(exp_ext) {
                return Err(format!(
                    "receipt COMMITTED missing matching extensionId '{exp_ext}'"
                ));
            }
            match outcome_classification.as_deref() {
                Some("OUTCOME_UNKNOWN") => Ok(VerifiedCapabilityReceiptOutcome::OutcomeUnknown {
                    reason: "receipt outcomeClassification is OUTCOME_UNKNOWN".to_string(),
                }),
                Some("COMMITTED_FAILURE") => {
                    Ok(VerifiedCapabilityReceiptOutcome::CommittedFailure {
                        http_status,
                        reason: "receipt outcomeClassification is COMMITTED_FAILURE".to_string(),
                    })
                }
                Some("IN_PROGRESS") => Ok(VerifiedCapabilityReceiptOutcome::InProgress),
                None => Err("receipt COMMITTED missing outcomeClassification".to_string()),
                Some("COMMITTED_SUCCESS") => {
                    if let Some(code) = http_status {
                        if code >= 400 {
                            return Ok(VerifiedCapabilityReceiptOutcome::CommittedFailure {
                                http_status: Some(code),
                                reason: format!("receipt reported terminal failure HTTP {code}"),
                            });
                        }
                        if !(200..=299).contains(&code) {
                            return Ok(VerifiedCapabilityReceiptOutcome::OutcomeUnknown {
                                reason: format!("receipt reported non-2xx HTTP {code}"),
                            });
                        }
                    }
                    Ok(VerifiedCapabilityReceiptOutcome::CommittedSuccess {
                        http_status,
                        resource_id,
                    })
                }
                Some(other) => Err(format!("unrecognized outcomeClassification '{other}'")),
            }
        }
        "RECONCILED_NOT_EXECUTED" => {
            if !authoritative_proof {
                return Err(
                    "receipt RECONCILED_NOT_EXECUTED without authoritativeProof=true".to_string(),
                );
            }
            if receipt_ext != Some(exp_ext) {
                return Err(format!(
                    "receipt RECONCILED_NOT_EXECUTED missing matching extensionId '{exp_ext}'"
                ));
            }
            Ok(VerifiedCapabilityReceiptOutcome::ReconciledNotExecuted {
                reason: "receipt confirmed operation was not executed".to_string(),
            })
        }
        "IN_PROGRESS" => Ok(VerifiedCapabilityReceiptOutcome::InProgress),
        "OUTCOME_UNKNOWN" => Ok(VerifiedCapabilityReceiptOutcome::OutcomeUnknown {
            reason: "receipt status is OUTCOME_UNKNOWN".to_string(),
        }),
        "NOT_FOUND" | "EXPIRED" => {
            Ok(VerifiedCapabilityReceiptOutcome::NotFoundOrExpired { status })
        }
        other => Err(format!("unrecognized receipt status '{other}'")),
    }
}

/// Parses an HTTP 409 `USER_CONFIRMATION_REQUIRED` JSON error body into a
/// [`CapabilityConfirmChallenge`]. Supports both top-level and `detail`/`error`-nested shapes.
/// Extracts a normalized error code from FastAPI (`{"detail": {"error": ...}}`) or
/// top-level (`{"error": ...}` / `{"code": ...}`) JSON error payloads.
#[must_use]
pub fn extract_v2_error_code(body: &str) -> Option<String> {
    let parsed: Value = serde_json::from_str(body).ok()?;
    let container = parsed
        .get("detail")
        .filter(|v| v.is_object())
        .or_else(|| parsed.get("error").filter(|v| v.is_object()))
        .unwrap_or(&parsed);
    container
        .get("error")
        .and_then(Value::as_str)
        .or_else(|| container.get("code").and_then(Value::as_str))
        .or_else(|| parsed.get("code").and_then(Value::as_str))
        .or_else(|| parsed.get("error").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Parses an HTTP 409 `USER_CONFIRMATION_REQUIRED` / `CONFIRMATION_REQUIRED` JSON error body
/// into a [`CapabilityConfirmChallenge`]. Supports both top-level and `detail`/`error`-nested shapes.
#[must_use]
pub fn parse_confirmation_challenge_from_error(
    status: u16,
    body: &str,
) -> Option<CapabilityConfirmChallenge> {
    if status != 409 {
        return None;
    }
    let parsed: Value = serde_json::from_str(body).ok()?;
    let container = parsed
        .get("detail")
        .filter(|v| v.is_object())
        .or_else(|| parsed.get("error").filter(|v| v.is_object()))
        .unwrap_or(&parsed);
    let code = container
        .get("error")
        .and_then(Value::as_str)
        .or_else(|| container.get("code").and_then(Value::as_str))
        .or_else(|| parsed.get("code").and_then(Value::as_str))
        .or_else(|| parsed.get("error").and_then(Value::as_str))?;
    if code != "USER_CONFIRMATION_REQUIRED" && code != "CONFIRMATION_REQUIRED" {
        return None;
    }
    let challenge_val = container
        .get("confirmationChallenge")
        .or_else(|| parsed.get("confirmationChallenge"))?;
    serde_json::from_value::<CapabilityConfirmChallenge>(challenge_val.clone()).ok()
}

/// Strict error-code classification for HTTP 409 responses from `POST /v1/ui/v2/capabilities/execute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2Capability409Classification {
    /// Non-executed challenge requiring explicit Trusted Shell confirmation before retry.
    ConfirmationRequired(Box<CapabilityConfirmChallenge>),
    /// Ambiguous / in-progress / outcome-unknown / unrecognized 409: MUST preserve unresolved lock.
    PreserveLockUnknown {
        code: Option<String>,
        reason: String,
    },
    /// Definitive conflict where no ambiguous in-flight side effect remains.
    DefinitiveFailure { code: String, reason: String },
}

/// Classifies an HTTP 409 response from `POST /v1/ui/v2/capabilities/execute` fail-closed.
///
/// `IDEMPOTENCY_IN_PROGRESS`, `IDEMPOTENCY_OUTCOME_UNKNOWN`, `STALE_EXECUTION_LEASE`,
/// malformed confirmation challenges, and missing/unrecognized error codes all map to
/// [`V2Capability409Classification::PreserveLockUnknown`] so callers never release an
/// unresolved persistence lock blindly.
#[must_use]
pub fn classify_v2_capability_409_error(body: &str) -> V2Capability409Classification {
    if let Some(challenge) = parse_confirmation_challenge_from_error(409, body) {
        return V2Capability409Classification::ConfirmationRequired(Box::new(challenge));
    }
    let Some(code) = extract_v2_error_code(body) else {
        return V2Capability409Classification::PreserveLockUnknown {
            code: None,
            reason: "capability-execute HTTP 409 missing structured error code (fail-closed lock preserved)".to_owned(),
        };
    };
    match code.as_str() {
        "IDEMPOTENCY_IN_PROGRESS" | "IDEMPOTENCY_OUTCOME_UNKNOWN" | "STALE_EXECUTION_LEASE" => {
            V2Capability409Classification::PreserveLockUnknown {
                reason: format!(
                    "capability-execute HTTP 409 {code}: unresolved lock preserved until receipt reconciliation"
                ),
                code: Some(code),
            }
        }
        "USER_CONFIRMATION_REQUIRED" | "CONFIRMATION_REQUIRED" => {
            V2Capability409Classification::PreserveLockUnknown {
                reason: format!(
                    "capability-execute HTTP 409 {code} had invalid/missing confirmationChallenge (fail-closed lock preserved)"
                ),
                code: Some(code),
            }
        }
        "IDEMPOTENCY_KEY_CONFLICT"
        | "IDEMPOTENCY_RECONCILED_NOT_EXECUTED"
        | "IDEMPOTENCY_OPERATION_FAILED"
        | "CONFIRMATION_INVALID"
        | "CONFIRMATION_ALREADY_USED"
        | "CONFIRMATION_EXPIRED"
        | "CONFIRMATION_SESSION_MISMATCH"
        | "ARTIFACT_DIGEST_MISMATCH"
        | "REVOCATION_EPOCH_MISMATCH"
        | "CONFIG_REVISION_CONFLICT"
        | "NO_ACTIVE_SNAPSHOT"
        | "APPROVAL_REQUIRED"
        | "CAPABILITY_PERMISSION_DENIED"
        | "EXTENSION_REVOKED"
        | "EXTENSION_DISABLED" => V2Capability409Classification::DefinitiveFailure {
            reason: format!("capability-execute conflict (HTTP 409 {code})"),
            code,
        },
        _ => V2Capability409Classification::PreserveLockUnknown {
            reason: format!(
                "capability-execute HTTP 409 unrecognized code '{code}' (fail-closed lock preserved)"
            ),
            code: Some(code),
        },
    }
}

/// Validates an HTTP 2xx JSON response from `POST /v1/ui/v2/capabilities/execute` before
/// settling an idempotent operation as `Succeeded`.
///
/// Verifies:
/// 1. Top-level JSON object schema with an explicit success indicator (`ok: true` or
///    canonical success `status`) and no non-empty `error` field.
/// 2. Structured object payload under `result` or `output`.
/// 3. Strict operation identity match (`extensionId`, `capabilityId`, and for side effects
///    `operationId` / `idempotencyKey` matching `expected_operation_id`).
pub fn validate_v2_capability_2xx_response(
    expected_extension_id: &str,
    expected_capability_id: &str,
    expected_operation_id: Option<&str>,
    is_side_effect: bool,
    val: &Value,
) -> Result<(), String> {
    let Some(obj) = val.as_object() else {
        return Err("capability-execute 2xx response must be a JSON object".to_owned());
    };
    if let Some(err_val) = obj.get("error")
        && !err_val.is_null()
        && err_val.as_str().is_none_or(|s| !s.trim().is_empty())
    {
        return Err("capability-execute 2xx response contained non-empty error field".to_owned());
    }

    let ok_flag = match obj.get("ok") {
        Some(Value::Bool(true)) => Some(true),
        Some(Value::Bool(false)) => {
            return Err("capability-execute 2xx response reported ok=false".to_owned());
        }
        Some(_) => {
            return Err("capability-execute 2xx response had non-boolean ok field".to_owned());
        }
        None => None,
    };

    let status_ok = match obj.get("status") {
        Some(Value::String(s)) => {
            let norm = s.trim().to_ascii_lowercase();
            if matches!(norm.as_str(), "ok" | "succeeded" | "executed" | "completed") {
                Some(true)
            } else {
                return Err(format!(
                    "capability-execute 2xx response reported non-success status '{s}'"
                ));
            }
        }
        Some(_) => {
            return Err("capability-execute 2xx response had non-string status field".to_owned());
        }
        None => None,
    };

    if ok_flag != Some(true) && status_ok != Some(true) {
        return Err(
            "capability-execute 2xx response missing explicit success state (ok=true or success status)"
                .to_owned(),
        );
    }

    let payload_obj = obj.get("result").or_else(|| obj.get("output"));
    if !payload_obj.is_some_and(Value::is_object) {
        return Err(
            "capability-execute 2xx response missing structured object result/output".to_owned(),
        );
    }

    let resp_ext = obj
        .get("extensionId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "capability-execute 2xx response missing extensionId identity".to_owned())?;
    if resp_ext != expected_extension_id.trim() {
        return Err(format!(
            "capability-execute 2xx response extensionId mismatch (expected '{}', got '{resp_ext}')",
            expected_extension_id.trim()
        ));
    }

    let resp_cap = obj
        .get("capabilityId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "capability-execute 2xx response missing capabilityId identity".to_owned()
        })?;
    if resp_cap != expected_capability_id.trim() {
        return Err(format!(
            "capability-execute 2xx response capabilityId mismatch (expected '{}', got '{resp_cap}')",
            expected_capability_id.trim()
        ));
    }

    if is_side_effect
        && let Some(expected_op) = expected_operation_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let resp_op = obj
            .get("operationId")
            .or_else(|| obj.get("idempotencyKey"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "capability-execute 2xx side-effect response missing operationId identity"
                    .to_owned()
            })?;
        if resp_op != expected_op {
            return Err(format!(
                "capability-execute 2xx response operationId mismatch (expected '{expected_op}', got '{resp_op}')"
            ));
        }
    }

    Ok(())
}

// ============================================================================
// Native HTTP Transport Client for `/v1/ui/v2/*` (Non-WASM, Desktop/Native)
// ============================================================================

#[cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]
pub mod native_client {
    use super::*;
    use crate::auth::{AuthCredentials, ProductClientConfig};
    use crate::error::{TransportError, redact_secret_text};
    use crate::product_http::validate_product_endpoint_path;
    use reqwest::Method;
    use reqwest::blocking::Client;
    use reqwest::header::{
        ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderMap, HeaderName, HeaderValue,
    };
    use serde::de::DeserializeOwned;
    use std::sync::RwLock;

    /// Real HTTP client for AI Customization Platform 2.0 `/v1/ui/v2/*` endpoints.
    ///
    /// Designed to be driven from a background worker thread (e.g. Desktop `ProductBridge`)
    /// so egui UI frames never block on network I/O. Enforces origin validation, strict
    /// endpoint path validation, CSRF headers on mutations, Idempotency-Key propagation,
    /// and fail-closed redirect blocking.
    pub struct CustomizationV2HttpClient {
        config: ProductClientConfig,
        http: Client,
        credentials: RwLock<AuthCredentials>,
    }

    impl std::fmt::Debug for CustomizationV2HttpClient {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CustomizationV2HttpClient")
                .field("config", &self.config)
                .finish()
        }
    }

    impl CustomizationV2HttpClient {
        pub fn new(
            config: ProductClientConfig,
            credentials: AuthCredentials,
        ) -> Result<Self, TransportError> {
            let http = Client::builder()
                .timeout(config.overall_timeout)
                .redirect(reqwest::redirect::Policy::none())
                .use_rustls_tls()
                .build()
                .map_err(|e| TransportError::Protocol(redact_secret_text(&e.to_string())))?;
            Ok(Self {
                config,
                http,
                credentials: RwLock::new(credentials),
            })
        }

        pub fn set_credentials(&self, credentials: AuthCredentials) {
            if let Ok(mut guard) = self.credentials.write() {
                *guard = credentials;
            }
        }

        /// Executes an authenticated `/v1/ui/v2/*` HTTP request with explicit method, path,
        /// optional JSON body, and optional `Idempotency-Key`, returning `(status, body_text)`.
        pub fn execute_raw_v2_request(
            &self,
            method: &str,
            path: &str,
            body_json: Option<&str>,
            idempotency_key: Option<&str>,
        ) -> Result<(u16, String), TransportError> {
            let parsed_method = Method::from_bytes(method.trim().as_bytes())
                .map_err(|_| TransportError::Protocol(format!("invalid HTTP method: {method}")))?;
            let url = self.config.origin.url_for(path);
            let headers = self.build_headers(&parsed_method, idempotency_key)?;
            let mut req = self.http.request(parsed_method, &url).headers(headers);
            if let Some(body) = body_json {
                req = req
                    .header(CONTENT_TYPE, "application/json")
                    .body(body.to_owned());
            }
            let resp = req
                .send()
                .map_err(|e| TransportError::Protocol(redact_secret_text(&e.to_string())))?;
            let status = resp.status().as_u16();
            let text = resp.text().unwrap_or_default();
            Ok((status, text))
        }

        fn build_headers(
            &self,
            method: &Method,
            idempotency_key: Option<&str>,
        ) -> Result<HeaderMap, TransportError> {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            let creds = self
                .credentials
                .read()
                .map_err(|_| TransportError::Protocol("credentials lock poisoned".to_string()))?;
            let is_mutating = matches!(
                *method,
                Method::POST | Method::PUT | Method::PATCH | Method::DELETE
            );
            match &*creds {
                AuthCredentials::None => {}
                AuthCredentials::Bearer(bearer) => {
                    let val = HeaderValue::from_str(&format!("Bearer {}", bearer.expose()))
                        .map_err(|_| {
                            TransportError::Protocol("invalid bearer header".to_string())
                        })?;
                    headers.insert(AUTHORIZATION, val);
                }
                AuthCredentials::SessionCookie { cookie, csrf_token } => {
                    let val = HeaderValue::from_str(cookie.expose()).map_err(|_| {
                        TransportError::Protocol("invalid cookie header".to_string())
                    })?;
                    headers.insert(COOKIE, val);
                    if is_mutating && let Some(csrf) = csrf_token {
                        let val = HeaderValue::from_str(csrf.expose()).map_err(|_| {
                            TransportError::Protocol("invalid csrf header".to_string())
                        })?;
                        headers.insert(HeaderName::from_static("x-csrf-token"), val);
                    }
                }
            }
            if is_mutating && let Some(idem) = idempotency_key {
                let val = HeaderValue::from_str(idem).map_err(|_| {
                    TransportError::Protocol("invalid idempotency-key header".to_string())
                })?;
                headers.insert(HeaderName::from_static("idempotency-key"), val);
            }
            Ok(headers)
        }

        fn request_json<B: Serialize, T: DeserializeOwned>(
            &self,
            method: Method,
            endpoint: &str,
            body: Option<&B>,
            idempotency_key: Option<&str>,
        ) -> Result<T, TransportError> {
            validate_product_endpoint_path(endpoint)?;
            let url = self.config.origin.url_for(endpoint);
            let headers = self.build_headers(&method, idempotency_key)?;
            let mut req = self.http.request(method, &url).headers(headers);
            if let Some(payload) = body {
                let bytes = serde_json::to_vec(payload)
                    .map_err(|e| TransportError::Protocol(redact_secret_text(&e.to_string())))?;
                req = req.header(CONTENT_TYPE, "application/json").body(bytes);
            }
            let resp = req
                .send()
                .map_err(|e| TransportError::Io(redact_secret_text(&e.to_string())))?;
            let status = resp.status().as_u16();
            let resp_bytes = resp
                .bytes()
                .map_err(|e| TransportError::Io(redact_secret_text(&e.to_string())))?;
            if !(200..300).contains(&status) {
                let raw = String::from_utf8_lossy(&resp_bytes);
                let code = extract_v2_error_code(&raw);
                let message = redact_secret_text(&raw);
                return Err(TransportError::HttpStatus {
                    status,
                    code,
                    message,
                });
            }
            serde_json::from_slice::<T>(&resp_bytes)
                .map_err(|e| TransportError::Parse(redact_secret_text(&e.to_string())))
        }

        pub fn get_state(&self) -> Result<Value, TransportError> {
            self.request_json::<(), Value>(Method::GET, ROUTE_UI_V2_STATE, None, None)
        }

        pub fn studio_generate(
            &self,
            req: &StudioV2GenerateRequest,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_STUDIO_GENERATE,
                Some(req),
                idempotency_key,
            )
        }

        pub fn studio_patch(
            &self,
            req: &StudioV2PatchRequest,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_STUDIO_PATCH,
                Some(req),
                idempotency_key,
            )
        }

        pub fn compose_preview(&self, req: &ComposeV2Request) -> Result<Value, TransportError> {
            self.request_json(Method::POST, ROUTE_UI_V2_COMPOSE_PREVIEW, Some(req), None)
        }

        pub fn approve_release(
            &self,
            release_id: &str,
            req: &ReleaseApproveV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_release_approve(release_id);
            self.request_json(Method::POST, &path, Some(req), idempotency_key)
        }

        pub fn activate_release(
            &self,
            release_id: &str,
            req: &ActivateV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_release_activate(release_id);
            self.request_json(Method::POST, &path, Some(req), idempotency_key)
        }

        pub fn disable_extension(
            &self,
            extension_id: &str,
            req: &ReleaseReasonV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_extension_disable(extension_id);
            self.request_json(Method::POST, &path, Some(req), idempotency_key)
        }

        pub fn quarantine_extension(
            &self,
            extension_id: &str,
            req: &ReleaseReasonV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_extension_quarantine(extension_id);
            self.request_json(Method::POST, &path, Some(req), idempotency_key)
        }

        pub fn revoke_release(
            &self,
            release_id: &str,
            req: &ReleaseReasonV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_release_revoke(release_id);
            self.request_json(Method::POST, &path, Some(req), idempotency_key)
        }

        pub fn promote_lkg(
            &self,
            req: &PromoteLkgV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_PROMOTE_LKG,
                Some(req),
                idempotency_key,
            )
        }

        pub fn rollback(
            &self,
            req: &RollbackV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_ROLLBACK,
                Some(req),
                idempotency_key,
            )
        }

        pub fn sync_device(&self, req: &DeviceSyncV2Request) -> Result<Value, TransportError> {
            self.request_json(Method::POST, ROUTE_UI_V2_DEVICES_SYNC, Some(req), None)
        }

        pub fn list_marketplace(&self) -> Result<Value, TransportError> {
            self.request_json::<(), Value>(
                Method::GET,
                ROUTE_UI_V2_MARKETPLACE_PACKAGES,
                None,
                None,
            )
        }

        pub fn install_marketplace(
            &self,
            package_id: &str,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_marketplace_install(package_id);
            let empty = serde_json::json!({});
            self.request_json(Method::POST, &path, Some(&empty), idempotency_key)
        }

        pub fn execute_capability(
            &self,
            req: &CapabilityExecuteV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<CapabilityExecuteV2Response, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_CAPABILITIES_EXECUTE,
                Some(req),
                idempotency_key,
            )
        }

        pub fn execute_capability_checked(
            &self,
            req: &CapabilityExecuteV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<CapabilityExecuteOutcome, TransportError> {
            validate_product_endpoint_path(ROUTE_UI_V2_CAPABILITIES_EXECUTE)?;
            let url = self.config.origin.url_for(ROUTE_UI_V2_CAPABILITIES_EXECUTE);
            let headers = self.build_headers(&Method::POST, idempotency_key)?;
            let bytes = serde_json::to_vec(req)
                .map_err(|e| TransportError::Protocol(redact_secret_text(&e.to_string())))?;
            let resp = self
                .http
                .request(Method::POST, &url)
                .headers(headers)
                .header(CONTENT_TYPE, "application/json")
                .body(bytes)
                .send()
                .map_err(|e| TransportError::Io(redact_secret_text(&e.to_string())))?;
            let status = resp.status().as_u16();
            let resp_bytes = resp
                .bytes()
                .map_err(|e| TransportError::Io(redact_secret_text(&e.to_string())))?;
            if status == 409 {
                let raw = String::from_utf8_lossy(&resp_bytes);
                if let Some(challenge) = parse_confirmation_challenge_from_error(status, &raw) {
                    return Ok(CapabilityExecuteOutcome::ConfirmationRequired(challenge));
                }
            }
            if !(200..300).contains(&status) {
                let message = redact_secret_text(&String::from_utf8_lossy(&resp_bytes));
                return Err(TransportError::HttpStatus {
                    status,
                    code: None,
                    message,
                });
            }
            let parsed = serde_json::from_slice::<CapabilityExecuteV2Response>(&resp_bytes)
                .map_err(|e| TransportError::Parse(redact_secret_text(&e.to_string())))?;
            Ok(CapabilityExecuteOutcome::Executed(parsed))
        }

        pub fn confirm_capability(
            &self,
            req: &CapabilityConfirmRequest,
            idempotency_key: Option<&str>,
        ) -> Result<CapabilityConfirmResponse, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_CAPABILITIES_CONFIRM,
                Some(req),
                idempotency_key,
            )
        }

        pub fn get_capability_receipt(
            &self,
            operation_key: &str,
            extension_id: &str,
        ) -> Result<Value, TransportError> {
            let req = build_capability_receipt_request(operation_key, extension_id)
                .map_err(TransportError::Protocol)?;
            self.request_json::<(), Value>(Method::GET, &req.path, None, None)
        }

        pub fn list_reference_extensions(&self) -> Result<Value, TransportError> {
            self.request_json::<(), Value>(
                Method::GET,
                ROUTE_UI_V2_REFERENCE_EXTENSIONS,
                None,
                None,
            )
        }

        pub fn list_releases(&self, extension_id: Option<&str>) -> Result<Value, TransportError> {
            let path = route_ui_v2_releases_for_extension(extension_id);
            self.request_json::<(), Value>(Method::GET, &path, None, None)
        }

        pub fn create_release(
            &self,
            payload: &Value,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_RELEASES,
                Some(payload),
                idempotency_key,
            )
        }

        pub fn uninstall_extension(
            &self,
            extension_id: &str,
            req: &UninstallExtensionV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_extension_uninstall(extension_id);
            self.request_json(Method::POST, &path, Some(req), idempotency_key)
        }

        pub fn export_release(&self, release_id: &str) -> Result<Value, TransportError> {
            let path = route_ui_v2_release_export(release_id);
            self.request_json::<(), Value>(Method::GET, &path, None, None)
        }

        pub fn import_release(
            &self,
            req: &ImportExtensionV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(Method::POST, ROUTE_UI_V2_IMPORT, Some(req), idempotency_key)
        }

        pub fn kv_list(&self, extension_id: &str) -> Result<Value, TransportError> {
            let path = route_ui_v2_kv_list(extension_id);
            self.request_json::<(), Value>(Method::GET, &path, None, None)
        }

        pub fn kv_get(&self, extension_id: &str, key: &str) -> Result<Value, TransportError> {
            let path = route_ui_v2_extension_storage_key(extension_id, key);
            self.request_json::<(), Value>(Method::GET, &path, None, None)
        }

        pub fn kv_put(
            &self,
            extension_id: &str,
            key: &str,
            req: &ExtensionStoragePutRequest,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_extension_storage_key(extension_id, key);
            self.request_json(Method::PUT, &path, Some(req), idempotency_key)
        }

        pub fn kv_delete(
            &self,
            extension_id: &str,
            key: &str,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_extension_storage_key(extension_id, key);
            self.request_json::<(), Value>(Method::DELETE, &path, None, idempotency_key)
        }

        pub fn publish_marketplace(
            &self,
            req: &MarketplacePublishV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_MARKETPLACE_PUBLISH,
                Some(req),
                idempotency_key,
            )
        }

        pub fn list_marketplace_filtered(
            &self,
            visibility: Option<&str>,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_marketplace_packages(visibility);
            self.request_json::<(), Value>(Method::GET, &path, None, None)
        }

        pub fn get_v2_capability_receipt(
            &self,
            operation_key: &str,
            extension_id: &str,
        ) -> Result<Value, TransportError> {
            let path = route_ui_v2_capability_receipt(operation_key, extension_id)
                .map_err(TransportError::Protocol)?;
            self.request_json::<(), Value>(Method::GET, &path, None, None)
        }

        pub fn reconcile_capability(
            &self,
            req: &CapabilityReconcileV2Request,
            idempotency_key: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.request_json(
                Method::POST,
                ROUTE_UI_V2_CAPABILITIES_RECONCILE,
                Some(req),
                idempotency_key,
            )
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]
pub use native_client::CustomizationV2HttpClient;

#[cfg(test)]
mod w5_ic_tests {
    use super::*;

    #[test]
    fn uninstall_and_v2_route_builders_match_backend_contract() {
        assert_eq!(
            route_ui_v2_extension_uninstall("ext.quick-prompts"),
            "/v1/ui/v2/extensions/ext.quick-prompts/uninstall"
        );
        assert_eq!(
            ROUTE_UI_V2_CAPABILITIES_RECONCILE,
            "/v1/ui/v2/capabilities/reconcile"
        );
        assert_eq!(
            route_ui_v2_capability_receipt("op-123", "ext.quick-prompts").unwrap(),
            "/v1/ui/v2/capabilities/receipts/op-123?extensionId=ext.quick-prompts"
        );
        assert!(route_ui_v2_capability_receipt("../bad", "ext.a").is_err());
        assert_eq!(
            route_ui_v2_releases_for_extension(Some("ext.a")),
            "/v1/ui/v2/releases?extensionId=ext.a"
        );
        assert_eq!(
            route_ui_v2_releases_for_extension(None),
            "/v1/ui/v2/releases"
        );
        assert_eq!(
            route_ui_v2_marketplace_packages(Some("public")),
            "/v1/ui/v2/marketplace/packages?visibility=public"
        );
        assert_eq!(
            route_ui_v2_marketplace_packages(None),
            "/v1/ui/v2/marketplace/packages"
        );
        assert_eq!(
            route_ui_v2_extension_storage_key("ext.a", "prefs"),
            "/v1/ui/v2/kv/ext.a/prefs"
        );
        assert_eq!(
            route_ui_v2_release_export("rel-1"),
            "/v1/ui/v2/releases/rel-1/export"
        );
    }

    #[test]
    fn uninstall_and_reconcile_dtos_serialize_camel_case() {
        let req = UninstallExtensionV2Request {
            expected_config_revision: Some(5),
            force: true,
            purge_storage: true,
            reason: Some("cleanup".to_string()),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["expectedConfigRevision"], 5);
        assert_eq!(json["force"], true);
        assert_eq!(json["purgeStorage"], true);
        assert_eq!(json["reason"], "cleanup");

        let rec = CapabilityReconcileV2Request {
            extension_id: "ext.quick-prompts".to_string(),
            operation_id: Some("op-99".to_string()),
            idempotency_key: None,
            mark_not_executed_if_absent: false,
        };
        let rec_json = serde_json::to_value(&rec).unwrap();
        assert_eq!(rec_json["extensionId"], "ext.quick-prompts");
        assert_eq!(rec_json["operationId"], "op-99");
        assert_eq!(rec_json["markNotExecutedIfAbsent"], false);
    }
}
