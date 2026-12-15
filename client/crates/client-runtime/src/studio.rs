use client_transport::{
    ProductClient, StudioGenerateRequest, StudioGenerateResponse, StudioLifecycleRequest,
    StudioPreviewRequest, StudioPreviewResponse, StudioReleaseActionResponse,
    StudioRollbackRequest, StudioStateDto, TransportError,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// OS-independent Studio lifecycle commands executed against the Product API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StudioRuntimeCommand {
    RefreshState,
    Generate(StudioGenerateRequest),
    Preview(StudioPreviewRequest),
    Approve {
        release_id: String,
        expected_artifact_sha256: Option<String>,
    },
    Install {
        release_id: String,
        expected_artifact_sha256: Option<String>,
    },
    Activate {
        release_id: String,
        expected_artifact_sha256: Option<String>,
    },
    Revoke {
        release_id: String,
        expected_artifact_sha256: Option<String>,
    },
    Rollback {
        confirm_reauth: bool,
        target_release_id: Option<String>,
    },
}

/// Typed result of a [`StudioRuntimeCommand`].
#[derive(Debug, Clone, PartialEq)]
pub enum StudioRuntimeOutcome {
    StateRefreshed(Box<StudioStateDto>),
    Generated(StudioGenerateResponse),
    Previewed(StudioPreviewResponse),
    Approved(StudioReleaseActionResponse),
    Installed(StudioReleaseActionResponse),
    Activated(StudioReleaseActionResponse),
    Revoked(StudioReleaseActionResponse),
    RolledBack(StudioReleaseActionResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StudioRuntimeError {
    ReauthRequired,
    InvalidReleaseId,
    DigestMismatch { expected: String, actual: String },
    Transport(TransportError),
}

impl fmt::Display for StudioRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReauthRequired => {
                write!(f, "confirm_reauth=true is required for Studio LKG rollback")
            }
            Self::InvalidReleaseId => write!(f, "release_id must not be empty"),
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "artifact SHA-256 digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Transport(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for StudioRuntimeError {}

impl From<TransportError> for StudioRuntimeError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

fn verify_expected_digest(
    expected: Option<&str>,
    resp: &StudioReleaseActionResponse,
) -> Result<(), StudioRuntimeError> {
    if let Some(exp) = expected
        && !exp.trim().is_empty()
        && let Some(actual) = resp
            .release
            .as_ref()
            .and_then(|r| r.artifact_sha256.as_deref())
        && actual != exp
    {
        return Err(StudioRuntimeError::DigestMismatch {
            expected: exp.to_string(),
            actual: actual.to_string(),
        });
    }
    Ok(())
}

/// Executes a [`StudioRuntimeCommand`] against [`ProductClient`], enforcing
/// `confirm_reauth=true` on LKG rollback, non-empty `release_id`, and
/// `expected_artifact_sha256` digest verification.
pub fn execute_studio_runtime_command(
    client: &ProductClient,
    command: &StudioRuntimeCommand,
) -> Result<StudioRuntimeOutcome, StudioRuntimeError> {
    match command {
        StudioRuntimeCommand::RefreshState => Ok(StudioRuntimeOutcome::StateRefreshed(Box::new(
            client.get_studio_state()?,
        ))),
        StudioRuntimeCommand::Generate(req) => Ok(StudioRuntimeOutcome::Generated(
            client.studio_generate(req)?,
        )),
        StudioRuntimeCommand::Preview(req) => {
            Ok(StudioRuntimeOutcome::Previewed(client.studio_preview(req)?))
        }
        StudioRuntimeCommand::Approve {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            let resp = client.studio_approve(release_id, &req)?;
            verify_expected_digest(expected_artifact_sha256.as_deref(), &resp)?;
            Ok(StudioRuntimeOutcome::Approved(resp))
        }
        StudioRuntimeCommand::Install {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            let resp = client.studio_install(release_id, &req)?;
            verify_expected_digest(expected_artifact_sha256.as_deref(), &resp)?;
            Ok(StudioRuntimeOutcome::Installed(resp))
        }
        StudioRuntimeCommand::Activate {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            let resp = client.studio_activate(release_id, &req)?;
            verify_expected_digest(expected_artifact_sha256.as_deref(), &resp)?;
            Ok(StudioRuntimeOutcome::Activated(resp))
        }
        StudioRuntimeCommand::Revoke {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            let resp = client.studio_revoke(release_id, &req)?;
            verify_expected_digest(expected_artifact_sha256.as_deref(), &resp)?;
            Ok(StudioRuntimeOutcome::Revoked(resp))
        }
        StudioRuntimeCommand::Rollback {
            confirm_reauth,
            target_release_id,
        } => {
            if !confirm_reauth {
                return Err(StudioRuntimeError::ReauthRequired);
            }
            let req = StudioRollbackRequest {
                confirm_reauth: true,
                target_release_id: target_release_id.clone(),
            };
            Ok(StudioRuntimeOutcome::RolledBack(
                client.studio_rollback(&req)?,
            ))
        }
    }
}

// ============================================================================
// AI Customization Platform 2.0 (`/v1/ui/v2/*`) Runtime Command Layer
// ============================================================================

use client_transport::customization_v2::{
    ActivateV2Request, CapabilityConfirmRequest, CapabilityConfirmResponse,
    CapabilityExecuteOutcome, CapabilityExecuteV2Request, CapabilityReconcileV2Request,
    ComposeV2Request, DeviceSyncV2Request, ExtensionStoragePutRequest, ImportExtensionV2Request,
    MarketplacePublishV2Request, PromoteLkgV2Request, ReleaseApproveV2Request,
    ReleaseReasonV2Request, RollbackV2Request, StudioV2GenerateRequest, StudioV2PatchRequest,
    UninstallExtensionV2Request,
};
use serde_json::Value;

/// Full Platform 2.0 (`/v1/ui/v2/*`) runtime command set covering all lifecycle,
/// KV storage, device sync, marketplace, and capability reconciliation endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StudioV2RuntimeCommand {
    GetState,
    ListReferenceExtensions,
    ListReleases {
        extension_id: Option<String>,
    },
    CreateRelease {
        payload: Value,
        idempotency_key: Option<String>,
    },
    StudioGenerate {
        req: StudioV2GenerateRequest,
        idempotency_key: Option<String>,
    },
    StudioPatch {
        req: StudioV2PatchRequest,
        idempotency_key: Option<String>,
    },
    ComposePreview(ComposeV2Request),
    ApproveRelease {
        release_id: String,
        req: ReleaseApproveV2Request,
        idempotency_key: Option<String>,
    },
    ActivateRelease {
        release_id: String,
        req: ActivateV2Request,
        idempotency_key: Option<String>,
    },
    DisableExtension {
        extension_id: String,
        req: ReleaseReasonV2Request,
        idempotency_key: Option<String>,
    },
    QuarantineExtension {
        extension_id: String,
        req: ReleaseReasonV2Request,
        idempotency_key: Option<String>,
    },
    UninstallExtension {
        extension_id: String,
        req: UninstallExtensionV2Request,
        idempotency_key: Option<String>,
    },
    RevokeRelease {
        release_id: String,
        req: ReleaseReasonV2Request,
        idempotency_key: Option<String>,
    },
    ExportRelease {
        release_id: String,
    },
    ImportRelease {
        req: ImportExtensionV2Request,
        idempotency_key: Option<String>,
    },
    PromoteLkg {
        req: PromoteLkgV2Request,
        idempotency_key: Option<String>,
    },
    Rollback {
        req: RollbackV2Request,
        idempotency_key: Option<String>,
    },
    SyncDevice(DeviceSyncV2Request),
    KvList {
        extension_id: String,
    },
    KvGet {
        extension_id: String,
        key: String,
    },
    KvPut {
        extension_id: String,
        key: String,
        req: ExtensionStoragePutRequest,
        idempotency_key: Option<String>,
    },
    KvDelete {
        extension_id: String,
        key: String,
        idempotency_key: Option<String>,
    },
    MarketplacePublish {
        req: MarketplacePublishV2Request,
        idempotency_key: Option<String>,
    },
    MarketplaceList {
        visibility: Option<String>,
    },
    MarketplaceInstall {
        package_id: String,
        idempotency_key: Option<String>,
    },
    CapabilityExecute {
        req: CapabilityExecuteV2Request,
        idempotency_key: Option<String>,
    },
    CapabilityConfirm {
        req: CapabilityConfirmRequest,
        idempotency_key: Option<String>,
    },
    CapabilityReceipt {
        operation_key: String,
        extension_id: String,
    },
    CapabilityReconcile {
        req: CapabilityReconcileV2Request,
        idempotency_key: Option<String>,
    },
}

/// Typed result of executing a [`StudioV2RuntimeCommand`].
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum StudioV2RuntimeOutcome {
    Json(Value),
    CapabilityExecuted(CapabilityExecuteOutcome),
    CapabilityConfirmed(CapabilityConfirmResponse),
}

/// Transport abstraction for `/v1/ui/v2/*` endpoints, implemented by
/// `CustomizationV2HttpClient` on native targets and mockable in tests.
pub trait StudioV2Transport {
    fn get_state(&self) -> Result<Value, TransportError>;
    fn list_reference_extensions(&self) -> Result<Value, TransportError>;
    fn list_releases(&self, extension_id: Option<&str>) -> Result<Value, TransportError>;
    fn create_release(
        &self,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn studio_generate(
        &self,
        req: &StudioV2GenerateRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn studio_patch(
        &self,
        req: &StudioV2PatchRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn compose_preview(&self, req: &ComposeV2Request) -> Result<Value, TransportError>;
    fn approve_release(
        &self,
        release_id: &str,
        req: &ReleaseApproveV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn activate_release(
        &self,
        release_id: &str,
        req: &ActivateV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn disable_extension(
        &self,
        extension_id: &str,
        req: &ReleaseReasonV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn quarantine_extension(
        &self,
        extension_id: &str,
        req: &ReleaseReasonV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn uninstall_extension(
        &self,
        extension_id: &str,
        req: &UninstallExtensionV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn revoke_release(
        &self,
        release_id: &str,
        req: &ReleaseReasonV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn export_release(&self, release_id: &str) -> Result<Value, TransportError>;
    fn import_release(
        &self,
        req: &ImportExtensionV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn promote_lkg(
        &self,
        req: &PromoteLkgV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn rollback(
        &self,
        req: &RollbackV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn sync_device(&self, req: &DeviceSyncV2Request) -> Result<Value, TransportError>;
    fn kv_list(&self, extension_id: &str) -> Result<Value, TransportError>;
    fn kv_get(&self, extension_id: &str, key: &str) -> Result<Value, TransportError>;
    fn kv_put(
        &self,
        extension_id: &str,
        key: &str,
        req: &ExtensionStoragePutRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn kv_delete(
        &self,
        extension_id: &str,
        key: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn publish_marketplace(
        &self,
        req: &MarketplacePublishV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn list_marketplace_filtered(&self, visibility: Option<&str>) -> Result<Value, TransportError>;
    fn install_marketplace(
        &self,
        package_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
    fn execute_capability_checked(
        &self,
        req: &CapabilityExecuteV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<CapabilityExecuteOutcome, TransportError>;
    fn confirm_capability(
        &self,
        req: &CapabilityConfirmRequest,
        idempotency_key: Option<&str>,
    ) -> Result<CapabilityConfirmResponse, TransportError>;
    fn get_v2_capability_receipt(
        &self,
        operation_key: &str,
        extension_id: &str,
    ) -> Result<Value, TransportError>;
    fn reconcile_capability(
        &self,
        req: &CapabilityReconcileV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError>;
}

#[cfg(not(target_arch = "wasm32"))]
impl StudioV2Transport for client_transport::customization_v2::CustomizationV2HttpClient {
    fn get_state(&self) -> Result<Value, TransportError> {
        self.get_state()
    }
    fn list_reference_extensions(&self) -> Result<Value, TransportError> {
        self.list_reference_extensions()
    }
    fn list_releases(&self, extension_id: Option<&str>) -> Result<Value, TransportError> {
        self.list_releases(extension_id)
    }
    fn create_release(
        &self,
        payload: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.create_release(payload, idempotency_key)
    }
    fn studio_generate(
        &self,
        req: &StudioV2GenerateRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.studio_generate(req, idempotency_key)
    }
    fn studio_patch(
        &self,
        req: &StudioV2PatchRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.studio_patch(req, idempotency_key)
    }
    fn compose_preview(&self, req: &ComposeV2Request) -> Result<Value, TransportError> {
        self.compose_preview(req)
    }
    fn approve_release(
        &self,
        release_id: &str,
        req: &ReleaseApproveV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.approve_release(release_id, req, idempotency_key)
    }
    fn activate_release(
        &self,
        release_id: &str,
        req: &ActivateV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.activate_release(release_id, req, idempotency_key)
    }
    fn disable_extension(
        &self,
        extension_id: &str,
        req: &ReleaseReasonV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.disable_extension(extension_id, req, idempotency_key)
    }
    fn quarantine_extension(
        &self,
        extension_id: &str,
        req: &ReleaseReasonV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.quarantine_extension(extension_id, req, idempotency_key)
    }
    fn uninstall_extension(
        &self,
        extension_id: &str,
        req: &UninstallExtensionV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.uninstall_extension(extension_id, req, idempotency_key)
    }
    fn revoke_release(
        &self,
        release_id: &str,
        req: &ReleaseReasonV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.revoke_release(release_id, req, idempotency_key)
    }
    fn export_release(&self, release_id: &str) -> Result<Value, TransportError> {
        self.export_release(release_id)
    }
    fn import_release(
        &self,
        req: &ImportExtensionV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.import_release(req, idempotency_key)
    }
    fn promote_lkg(
        &self,
        req: &PromoteLkgV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.promote_lkg(req, idempotency_key)
    }
    fn rollback(
        &self,
        req: &RollbackV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.rollback(req, idempotency_key)
    }
    fn sync_device(&self, req: &DeviceSyncV2Request) -> Result<Value, TransportError> {
        self.sync_device(req)
    }
    fn kv_list(&self, extension_id: &str) -> Result<Value, TransportError> {
        self.kv_list(extension_id)
    }
    fn kv_get(&self, extension_id: &str, key: &str) -> Result<Value, TransportError> {
        self.kv_get(extension_id, key)
    }
    fn kv_put(
        &self,
        extension_id: &str,
        key: &str,
        req: &ExtensionStoragePutRequest,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.kv_put(extension_id, key, req, idempotency_key)
    }
    fn kv_delete(
        &self,
        extension_id: &str,
        key: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.kv_delete(extension_id, key, idempotency_key)
    }
    fn publish_marketplace(
        &self,
        req: &MarketplacePublishV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.publish_marketplace(req, idempotency_key)
    }
    fn list_marketplace_filtered(&self, visibility: Option<&str>) -> Result<Value, TransportError> {
        self.list_marketplace_filtered(visibility)
    }
    fn install_marketplace(
        &self,
        package_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.install_marketplace(package_id, idempotency_key)
    }
    fn execute_capability_checked(
        &self,
        req: &CapabilityExecuteV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<CapabilityExecuteOutcome, TransportError> {
        self.execute_capability_checked(req, idempotency_key)
    }
    fn confirm_capability(
        &self,
        req: &CapabilityConfirmRequest,
        idempotency_key: Option<&str>,
    ) -> Result<CapabilityConfirmResponse, TransportError> {
        self.confirm_capability(req, idempotency_key)
    }
    fn get_v2_capability_receipt(
        &self,
        operation_key: &str,
        extension_id: &str,
    ) -> Result<Value, TransportError> {
        self.get_v2_capability_receipt(operation_key, extension_id)
    }
    fn reconcile_capability(
        &self,
        req: &CapabilityReconcileV2Request,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        self.reconcile_capability(req, idempotency_key)
    }
}

/// Executes any Platform 2.0 (`/v1/ui/v2/*`) command with fail-closed client guards.
pub fn execute_studio_v2_runtime_command<T: StudioV2Transport + ?Sized>(
    transport: &T,
    command: &StudioV2RuntimeCommand,
) -> Result<StudioV2RuntimeOutcome, StudioRuntimeError> {
    match command {
        StudioV2RuntimeCommand::GetState => {
            Ok(StudioV2RuntimeOutcome::Json(transport.get_state()?))
        }
        StudioV2RuntimeCommand::ListReferenceExtensions => Ok(StudioV2RuntimeOutcome::Json(
            transport.list_reference_extensions()?,
        )),
        StudioV2RuntimeCommand::ListReleases { extension_id } => Ok(StudioV2RuntimeOutcome::Json(
            transport.list_releases(extension_id.as_deref())?,
        )),
        StudioV2RuntimeCommand::CreateRelease {
            payload,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::Json(
            transport.create_release(payload, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::StudioGenerate {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::Json(
            transport.studio_generate(req, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::StudioPatch {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::Json(
            transport.studio_patch(req, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::ComposePreview(req) => Ok(StudioV2RuntimeOutcome::Json(
            transport.compose_preview(req)?,
        )),
        StudioV2RuntimeCommand::ApproveRelease {
            release_id,
            req,
            idempotency_key,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(transport.approve_release(
                release_id,
                req,
                idempotency_key.as_deref(),
            )?))
        }
        StudioV2RuntimeCommand::ActivateRelease {
            release_id,
            req,
            idempotency_key,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(transport.activate_release(
                release_id,
                req,
                idempotency_key.as_deref(),
            )?))
        }
        StudioV2RuntimeCommand::DisableExtension {
            extension_id,
            req,
            idempotency_key,
        } => {
            if extension_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(transport.disable_extension(
                extension_id,
                req,
                idempotency_key.as_deref(),
            )?))
        }
        StudioV2RuntimeCommand::QuarantineExtension {
            extension_id,
            req,
            idempotency_key,
        } => {
            if extension_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.quarantine_extension(extension_id, req, idempotency_key.as_deref())?,
            ))
        }
        StudioV2RuntimeCommand::UninstallExtension {
            extension_id,
            req,
            idempotency_key,
        } => {
            if extension_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.uninstall_extension(extension_id, req, idempotency_key.as_deref())?,
            ))
        }
        StudioV2RuntimeCommand::RevokeRelease {
            release_id,
            req,
            idempotency_key,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(transport.revoke_release(
                release_id,
                req,
                idempotency_key.as_deref(),
            )?))
        }
        StudioV2RuntimeCommand::ExportRelease { release_id } => {
            if release_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.export_release(release_id)?,
            ))
        }
        StudioV2RuntimeCommand::ImportRelease {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::Json(
            transport.import_release(req, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::PromoteLkg {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::Json(
            transport.promote_lkg(req, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::Rollback {
            req,
            idempotency_key,
        } => {
            if !req.confirm_reauth {
                return Err(StudioRuntimeError::ReauthRequired);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.rollback(req, idempotency_key.as_deref())?,
            ))
        }
        StudioV2RuntimeCommand::SyncDevice(req) => {
            Ok(StudioV2RuntimeOutcome::Json(transport.sync_device(req)?))
        }
        StudioV2RuntimeCommand::KvList { extension_id } => {
            if extension_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.kv_list(extension_id)?,
            ))
        }
        StudioV2RuntimeCommand::KvGet { extension_id, key } => {
            if extension_id.trim().is_empty() || key.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.kv_get(extension_id, key)?,
            ))
        }
        StudioV2RuntimeCommand::KvPut {
            extension_id,
            key,
            req,
            idempotency_key,
        } => {
            if extension_id.trim().is_empty() || key.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(transport.kv_put(
                extension_id,
                key,
                req,
                idempotency_key.as_deref(),
            )?))
        }
        StudioV2RuntimeCommand::KvDelete {
            extension_id,
            key,
            idempotency_key,
        } => {
            if extension_id.trim().is_empty() || key.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(transport.kv_delete(
                extension_id,
                key,
                idempotency_key.as_deref(),
            )?))
        }
        StudioV2RuntimeCommand::MarketplacePublish {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::Json(
            transport.publish_marketplace(req, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::MarketplaceList { visibility } => Ok(StudioV2RuntimeOutcome::Json(
            transport.list_marketplace_filtered(visibility.as_deref())?,
        )),
        StudioV2RuntimeCommand::MarketplaceInstall {
            package_id,
            idempotency_key,
        } => {
            if package_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.install_marketplace(package_id, idempotency_key.as_deref())?,
            ))
        }
        StudioV2RuntimeCommand::CapabilityExecute {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::CapabilityExecuted(
            transport.execute_capability_checked(req, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::CapabilityConfirm {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::CapabilityConfirmed(
            transport.confirm_capability(req, idempotency_key.as_deref())?,
        )),
        StudioV2RuntimeCommand::CapabilityReceipt {
            operation_key,
            extension_id,
        } => {
            if operation_key.trim().is_empty() || extension_id.trim().is_empty() {
                return Err(StudioRuntimeError::InvalidReleaseId);
            }
            Ok(StudioV2RuntimeOutcome::Json(
                transport.get_v2_capability_receipt(operation_key, extension_id)?,
            ))
        }
        StudioV2RuntimeCommand::CapabilityReconcile {
            req,
            idempotency_key,
        } => Ok(StudioV2RuntimeOutcome::Json(
            transport.reconcile_capability(req, idempotency_key.as_deref())?,
        )),
    }
}

#[cfg(test)]
mod v2_runtime_tests {
    use super::*;
    use std::cell::RefCell;

    struct MockV2Transport {
        calls: RefCell<Vec<String>>,
    }

    impl MockV2Transport {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
            }
        }
        fn record(&self, name: &str) -> Result<Value, TransportError> {
            self.calls.borrow_mut().push(name.to_string());
            Ok(serde_json::json!({"ok": true, "op": name}))
        }
    }

    impl StudioV2Transport for MockV2Transport {
        fn get_state(&self) -> Result<Value, TransportError> {
            self.record("get_state")
        }
        fn list_reference_extensions(&self) -> Result<Value, TransportError> {
            self.record("list_reference_extensions")
        }
        fn list_releases(&self, ext: Option<&str>) -> Result<Value, TransportError> {
            self.record(&format!("list_releases:{ext:?}"))
        }
        fn create_release(&self, _: &Value, _: Option<&str>) -> Result<Value, TransportError> {
            self.record("create_release")
        }
        fn studio_generate(
            &self,
            _: &StudioV2GenerateRequest,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record("studio_generate")
        }
        fn studio_patch(
            &self,
            _: &StudioV2PatchRequest,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record("studio_patch")
        }
        fn compose_preview(&self, _: &ComposeV2Request) -> Result<Value, TransportError> {
            self.record("compose_preview")
        }
        fn approve_release(
            &self,
            id: &str,
            _: &ReleaseApproveV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record(&format!("approve_release:{id}"))
        }
        fn activate_release(
            &self,
            id: &str,
            _: &ActivateV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record(&format!("activate_release:{id}"))
        }
        fn disable_extension(
            &self,
            id: &str,
            _: &ReleaseReasonV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record(&format!("disable_extension:{id}"))
        }
        fn quarantine_extension(
            &self,
            id: &str,
            _: &ReleaseReasonV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record(&format!("quarantine_extension:{id}"))
        }
        fn uninstall_extension(
            &self,
            id: &str,
            _: &UninstallExtensionV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record(&format!("uninstall_extension:{id}"))
        }
        fn revoke_release(
            &self,
            id: &str,
            _: &ReleaseReasonV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record(&format!("revoke_release:{id}"))
        }
        fn export_release(&self, id: &str) -> Result<Value, TransportError> {
            self.record(&format!("export_release:{id}"))
        }
        fn import_release(
            &self,
            _: &ImportExtensionV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record("import_release")
        }
        fn promote_lkg(
            &self,
            _: &PromoteLkgV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record("promote_lkg")
        }
        fn rollback(
            &self,
            _: &RollbackV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record("rollback")
        }
        fn sync_device(&self, _: &DeviceSyncV2Request) -> Result<Value, TransportError> {
            self.record("sync_device")
        }
        fn kv_list(&self, id: &str) -> Result<Value, TransportError> {
            self.record(&format!("kv_list:{id}"))
        }
        fn kv_get(&self, id: &str, k: &str) -> Result<Value, TransportError> {
            self.record(&format!("kv_get:{id}/{k}"))
        }
        fn kv_put(
            &self,
            id: &str,
            k: &str,
            _: &ExtensionStoragePutRequest,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record(&format!("kv_put:{id}/{k}"))
        }
        fn kv_delete(&self, id: &str, k: &str, _: Option<&str>) -> Result<Value, TransportError> {
            self.record(&format!("kv_delete:{id}/{k}"))
        }
        fn publish_marketplace(
            &self,
            _: &MarketplacePublishV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record("publish_marketplace")
        }
        fn list_marketplace_filtered(&self, v: Option<&str>) -> Result<Value, TransportError> {
            self.record(&format!("list_marketplace:{v:?}"))
        }
        fn install_marketplace(&self, id: &str, _: Option<&str>) -> Result<Value, TransportError> {
            self.record(&format!("install_marketplace:{id}"))
        }
        fn execute_capability_checked(
            &self,
            _: &CapabilityExecuteV2Request,
            _: Option<&str>,
        ) -> Result<CapabilityExecuteOutcome, TransportError> {
            self.calls
                .borrow_mut()
                .push("execute_capability".to_string());
            Ok(CapabilityExecuteOutcome::Executed(
                client_transport::customization_v2::CapabilityExecuteV2Response {
                    status: "ok".to_string(),
                    output: Some(serde_json::json!({})),
                    error: None,
                    retry_allowed: false,
                },
            ))
        }
        fn confirm_capability(
            &self,
            req: &CapabilityConfirmRequest,
            _: Option<&str>,
        ) -> Result<CapabilityConfirmResponse, TransportError> {
            self.calls
                .borrow_mut()
                .push("confirm_capability".to_string());
            Ok(CapabilityConfirmResponse {
                confirmation_token: "tok".to_string(),
                challenge_id: req.challenge_id.clone(),
                expires_at: "2026-12-15T12:00:00Z".to_string(),
                confirmation_preview: None,
                auth_session_binding: None,
                operation_id: req.operation_id.clone(),
            })
        }
        fn get_v2_capability_receipt(&self, op: &str, ext: &str) -> Result<Value, TransportError> {
            self.record(&format!("receipt:{op}:{ext}"))
        }
        fn reconcile_capability(
            &self,
            _: &CapabilityReconcileV2Request,
            _: Option<&str>,
        ) -> Result<Value, TransportError> {
            self.record("reconcile_capability")
        }
    }

    #[test]
    fn v2_runtime_wires_uninstall_kv_marketplace_reconcile_and_enforces_reauth() {
        let mock = MockV2Transport::new();

        // Rollback without confirm_reauth fails closed
        let err = execute_studio_v2_runtime_command(
            &mock,
            &StudioV2RuntimeCommand::Rollback {
                req: RollbackV2Request {
                    confirm_reauth: false,
                    target_revision: None,
                    expected_config_revision: Some(2),
                },
                idempotency_key: None,
            },
        )
        .unwrap_err();
        assert_eq!(err, StudioRuntimeError::ReauthRequired);

        // Uninstall, KV, Export, Import, Marketplace, Receipt, Reconcile all dispatch cleanly
        let cmds = vec![
            StudioV2RuntimeCommand::UninstallExtension {
                extension_id: "ext.quick-prompts".to_string(),
                req: UninstallExtensionV2Request::default(),
                idempotency_key: Some("idem-1".to_string()),
            },
            StudioV2RuntimeCommand::KvGet {
                extension_id: "ext.quick-prompts".to_string(),
                key: "prefs".to_string(),
            },
            StudioV2RuntimeCommand::KvPut {
                extension_id: "ext.quick-prompts".to_string(),
                key: "prefs".to_string(),
                req: ExtensionStoragePutRequest {
                    value: serde_json::json!({"a": 1}),
                    expected_revision: None,
                },
                idempotency_key: None,
            },
            StudioV2RuntimeCommand::KvDelete {
                extension_id: "ext.quick-prompts".to_string(),
                key: "prefs".to_string(),
                idempotency_key: None,
            },
            StudioV2RuntimeCommand::ExportRelease {
                release_id: "rel-1".to_string(),
            },
            StudioV2RuntimeCommand::ImportRelease {
                req: ImportExtensionV2Request {
                    package_kind: "client-ui".to_string(),
                    manifest: serde_json::json!({}),
                    schema_version: 2,
                    extension_id: None,
                    version: None,
                    artifact_sha256: String::new(),
                },
                idempotency_key: None,
            },
            StudioV2RuntimeCommand::MarketplacePublish {
                req: MarketplacePublishV2Request {
                    release_id: "rel-1".to_string(),
                    visibility: "public".to_string(),
                    license: "MIT".to_string(),
                },
                idempotency_key: None,
            },
            StudioV2RuntimeCommand::MarketplaceList {
                visibility: Some("public".to_string()),
            },
            StudioV2RuntimeCommand::MarketplaceInstall {
                package_id: "pkg-1".to_string(),
                idempotency_key: None,
            },
            StudioV2RuntimeCommand::CapabilityReceipt {
                operation_key: "op-1".to_string(),
                extension_id: "ext.quick-prompts".to_string(),
            },
            StudioV2RuntimeCommand::CapabilityReconcile {
                req: CapabilityReconcileV2Request {
                    extension_id: "ext.quick-prompts".to_string(),
                    operation_id: Some("op-1".to_string()),
                    idempotency_key: None,
                    mark_not_executed_if_absent: false,
                },
                idempotency_key: None,
            },
        ];

        for cmd in &cmds {
            assert!(execute_studio_v2_runtime_command(&mock, cmd).is_ok());
        }
        let calls = mock.calls.borrow();
        assert!(calls.contains(&"uninstall_extension:ext.quick-prompts".to_string()));
        assert!(calls.contains(&"kv_get:ext.quick-prompts/prefs".to_string()));
        assert!(calls.contains(&"kv_put:ext.quick-prompts/prefs".to_string()));
        assert!(calls.contains(&"kv_delete:ext.quick-prompts/prefs".to_string()));
        assert!(calls.contains(&"export_release:rel-1".to_string()));
        assert!(calls.contains(&"import_release".to_string()));
        assert!(calls.contains(&"publish_marketplace".to_string()));
        assert!(calls.contains(&r#"list_marketplace:Some("public")"#.to_string()));
        assert!(calls.contains(&"install_marketplace:pkg-1".to_string()));
        assert!(calls.contains(&"receipt:op-1:ext.quick-prompts".to_string()));
        assert!(calls.contains(&"reconcile_capability".to_string()));
    }
}
