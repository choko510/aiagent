use client_theme::sha256::sha256_hex;
use client_theme::{ThemeSnapshot, parse_and_validate_theme};
use client_ui_model::{CanonicalUiSurfaceV1, validate_surface_str};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum bounded repair attempts matching backend `ui_customization.py`.
pub const MAX_STUDIO_REPAIR_ATTEMPTS: u8 = 3;

/// Supported Tier 1 customization package kinds.
/// Dynamic WASM / `mcp-html` are intentionally absent (CUI-T18 fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StudioPackageKind {
    ClientTheme,
    ClientUi,
    EphemeralReply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StudioReleaseStatus {
    Draft,
    Generating,
    Repairing { attempt: u8, max_attempts: u8 },
    PreviewReady,
    Approved,
    Installed,
    Active,
    Disabled,
    Quarantined,
    Revoked,
}

#[derive(Debug, Clone)]
pub struct StudioDraft {
    pub draft_id: String,
    pub package_kind: StudioPackageKind,
    pub prompt: String,
    pub raw_json: Option<String>,
    pub artifact_sha256: Option<String>,
    pub requested_capabilities: Vec<String>,
    pub repair_attempts: u8,
    pub max_repair_attempts: u8,
    pub validation_errors: Vec<String>,
    pub preview_theme: Option<ThemeSnapshot>,
    pub preview_surface: Option<CanonicalUiSurfaceV1>,
    pub status: StudioReleaseStatus,
    pub approved: bool,
    /// Must remain `false` until explicit user approval and verified digest match.
    pub persisted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioReleaseRecord {
    pub release_id: String,
    pub package_kind: StudioPackageKind,
    pub artifact_sha256: String,
    pub status: StudioReleaseStatus,
    pub capabilities: Vec<String>,
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StudioError {
    NoActiveDraft,
    ValidationFailed(Vec<String>),
    RepairBudgetExhausted { max_attempts: u8 },
    DigestMismatch { expected: String, actual: String },
    ApprovalRequiredBeforePersist,
    ReleaseRevoked { release_id: String },
    ReauthRequiredForRollback,
}

impl fmt::Display for StudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveDraft => f.write_str("no active studio draft"),
            Self::ValidationFailed(errs) => {
                write!(f, "studio validation failed: {}", errs.join("; "))
            }
            Self::RepairBudgetExhausted { max_attempts } => {
                write!(
                    f,
                    "studio repair budget exhausted ({max_attempts} attempts)"
                )
            }
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "artifact sha256 mismatch: expected {expected}, got {actual}"
                )
            }
            Self::ApprovalRequiredBeforePersist => {
                f.write_str("explicit user approval is required before persisting a studio draft")
            }
            Self::ReleaseRevoked { release_id } => {
                write!(f, "studio release '{release_id}' has been revoked")
            }
            Self::ReauthRequiredForRollback => {
                f.write_str("explicit re-authentication confirmation is required for rollback")
            }
        }
    }
}

impl std::error::Error for StudioError {}

/// AI Customization Studio client state machine (draft -> generate -> repair -> digest -> preview -> approve -> activate -> revoke/rollback/LKG).
#[derive(Debug, Clone)]
pub struct StudioState {
    /// Enabled by default when `unlock_all_enabled()` is true; fail-closed otherwise.
    pub wasm_enabled: bool,
    pub revocation_epoch: u64,
    pub current_draft: Option<StudioDraft>,
    pub active_theme_release: Option<StudioReleaseRecord>,
    pub lkg_theme_release: Option<StudioReleaseRecord>,
    pub active_widget_releases: Vec<StudioReleaseRecord>,
    pub quarantined_release_ids: Vec<String>,
    pub revoked_release_ids: Vec<String>,
    pub max_memory_bytes: u64,
    pub max_fuel: u64,
}

impl Default for StudioState {
    fn default() -> Self {
        Self {
            wasm_enabled: crate::unlock_all_enabled(),
            revocation_epoch: 0,
            current_draft: None,
            active_theme_release: None,
            lkg_theme_release: None,
            active_widget_releases: Vec::new(),
            quarantined_release_ids: Vec::new(),
            revoked_release_ids: Vec::new(),
            max_memory_bytes: 33_554_432,
            max_fuel: 10_000_000,
        }
    }
}

impl StudioState {
    /// Enforce bounded WASM memory and instruction fuel limits.
    pub fn validate_wasm_budget(&self, memory_bytes: u64, fuel: u64) -> Result<(), String> {
        if !self.wasm_enabled {
            return Err("wasm_disabled".to_owned());
        }
        if memory_bytes > self.max_memory_bytes {
            return Err(format!(
                "wasm_memory_limit_exceeded:{memory_bytes}>{}",
                self.max_memory_bytes
            ));
        }
        if fuel > self.max_fuel {
            return Err(format!("wasm_fuel_limit_exceeded:{fuel}>{}", self.max_fuel));
        }
        Ok(())
    }

    pub fn start_draft(
        &mut self,
        draft_id: String,
        package_kind: StudioPackageKind,
        prompt: String,
    ) {
        self.current_draft = Some(StudioDraft {
            draft_id,
            package_kind,
            prompt,
            raw_json: None,
            artifact_sha256: None,
            requested_capabilities: Vec::new(),
            repair_attempts: 0,
            max_repair_attempts: MAX_STUDIO_REPAIR_ATTEMPTS,
            validation_errors: Vec::new(),
            preview_theme: None,
            preview_surface: None,
            status: StudioReleaseStatus::Draft,
            approved: false,
            persisted: false,
        });
    }

    /// Validates a generated candidate JSON, computes its SHA-256 digest, and prepares
    /// an in-memory preview without persisting or activating it.
    pub fn apply_generated_candidate(&mut self, raw_json: String) -> Result<String, StudioError> {
        let draft = self
            .current_draft
            .as_mut()
            .ok_or(StudioError::NoActiveDraft)?;
        let digest = sha256_hex(raw_json.as_bytes());
        draft.raw_json = Some(raw_json.clone());
        draft.artifact_sha256 = Some(digest.clone());
        draft.approved = false;
        draft.persisted = false;
        draft.validation_errors.clear();
        draft.preview_theme = None;
        draft.preview_surface = None;

        match draft.package_kind {
            StudioPackageKind::ClientTheme => match parse_and_validate_theme(&raw_json) {
                Ok(snapshot) => {
                    draft.preview_theme = Some(snapshot);
                    draft.status = StudioReleaseStatus::PreviewReady;
                    Ok(digest)
                }
                Err(err) => {
                    draft.validation_errors.push(format!("{err:?}"));
                    draft.status = StudioReleaseStatus::Draft;
                    Err(StudioError::ValidationFailed(
                        draft.validation_errors.clone(),
                    ))
                }
            },
            StudioPackageKind::ClientUi | StudioPackageKind::EphemeralReply => {
                let validation = validate_surface_str(&raw_json);
                if validation.valid
                    && let Some(surface) = validation.value
                {
                    draft.preview_surface = Some(surface);
                    draft.status = StudioReleaseStatus::PreviewReady;
                    Ok(digest)
                } else {
                    let msg = match (validation.reject_code, validation.message) {
                        (Some(code), Some(m)) => format!("{code:?}: {m}"),
                        (Some(code), None) => format!("{code:?}"),
                        (None, Some(m)) => m,
                        (None, None) => "unknown surface validation failure".to_owned(),
                    };
                    draft.validation_errors.push(msg);
                    draft.status = StudioReleaseStatus::Draft;
                    Err(StudioError::ValidationFailed(
                        draft.validation_errors.clone(),
                    ))
                }
            }
        }
    }

    /// Applies a bounded repair attempt (max 3 attempts).
    pub fn apply_repair_candidate(&mut self, raw_json: String) -> Result<String, StudioError> {
        let draft = self
            .current_draft
            .as_mut()
            .ok_or(StudioError::NoActiveDraft)?;
        if draft.repair_attempts >= draft.max_repair_attempts {
            return Err(StudioError::RepairBudgetExhausted {
                max_attempts: draft.max_repair_attempts,
            });
        }
        draft.repair_attempts += 1;
        draft.status = StudioReleaseStatus::Repairing {
            attempt: draft.repair_attempts,
            max_attempts: draft.max_repair_attempts,
        };
        self.apply_generated_candidate(raw_json)
    }

    /// Explicitly approves the current draft after verifying the SHA-256 digest matches.
    pub fn approve_draft(&mut self, expected_sha256: &str) -> Result<String, StudioError> {
        let draft = self
            .current_draft
            .as_mut()
            .ok_or(StudioError::NoActiveDraft)?;
        if !draft.validation_errors.is_empty() || draft.status != StudioReleaseStatus::PreviewReady
        {
            return Err(StudioError::ValidationFailed(
                if draft.validation_errors.is_empty() {
                    vec!["draft is not in preview_ready state".to_owned()]
                } else {
                    draft.validation_errors.clone()
                },
            ));
        }
        let actual = draft
            .artifact_sha256
            .clone()
            .ok_or(StudioError::NoActiveDraft)?;
        if actual != expected_sha256 {
            return Err(StudioError::DigestMismatch {
                expected: expected_sha256.to_owned(),
                actual,
            });
        }
        draft.approved = true;
        draft.status = StudioReleaseStatus::Approved;
        Ok(actual)
    }

    /// Enforces the invariant that drafts cannot be persisted prior to explicit approval.
    pub fn mark_persisted(&mut self) -> Result<(String, String), StudioError> {
        let draft = self
            .current_draft
            .as_mut()
            .ok_or(StudioError::NoActiveDraft)?;
        if !draft.approved || draft.status != StudioReleaseStatus::Approved {
            return Err(StudioError::ApprovalRequiredBeforePersist);
        }
        let digest = draft
            .artifact_sha256
            .clone()
            .ok_or(StudioError::NoActiveDraft)?;
        draft.persisted = true;
        draft.status = StudioReleaseStatus::Installed;
        Ok((draft.draft_id.clone(), digest))
    }

    #[must_use]
    pub fn can_persist_current_draft(&self) -> bool {
        self.current_draft.as_ref().is_some_and(|d| {
            d.approved
                && d.status == StudioReleaseStatus::Approved
                && d.artifact_sha256.is_some()
                && d.validation_errors.is_empty()
        })
    }

    pub fn activate_release(
        &mut self,
        mut release: StudioReleaseRecord,
    ) -> Result<(), StudioError> {
        if self.revoked_release_ids.contains(&release.release_id) {
            return Err(StudioError::ReleaseRevoked {
                release_id: release.release_id,
            });
        }
        release.status = StudioReleaseStatus::Active;
        match release.package_kind {
            StudioPackageKind::ClientTheme => {
                if let Some(prev) = self.active_theme_release.take() {
                    self.lkg_theme_release = Some(prev);
                }
                self.active_theme_release = Some(release);
            }
            StudioPackageKind::ClientUi | StudioPackageKind::EphemeralReply => {
                self.active_widget_releases
                    .retain(|r| r.release_id != release.release_id);
                self.active_widget_releases.push(release);
            }
        }
        Ok(())
    }

    /// Revokes a release, bumping `revocation_epoch` and removing it from active slots.
    pub fn revoke_release(&mut self, release_id: &str) -> u64 {
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        if !self.revoked_release_ids.iter().any(|id| id == release_id) {
            self.revoked_release_ids.push(release_id.to_owned());
        }
        if self
            .active_theme_release
            .as_ref()
            .is_some_and(|r| r.release_id == release_id)
        {
            self.active_theme_release = self.lkg_theme_release.clone();
        }
        self.active_widget_releases
            .retain(|r| r.release_id != release_id);
        self.revocation_epoch
    }

    /// Quarantines the active theme and falls back to LKG (or builtin if none).
    pub fn quarantine_active_theme(&mut self) -> Option<StudioReleaseRecord> {
        if let Some(active) = self.active_theme_release.take() {
            self.quarantined_release_ids.push(active.release_id);
            self.active_theme_release = self.lkg_theme_release.clone();
        }
        self.active_theme_release.clone()
    }

    /// Rolls back the active theme to LKG; requires explicit `confirm_reauth == true`.
    pub fn rollback_to_lkg(
        &mut self,
        confirm_reauth: bool,
    ) -> Result<Option<StudioReleaseRecord>, StudioError> {
        if !confirm_reauth {
            return Err(StudioError::ReauthRequiredForRollback);
        }
        self.active_theme_release = self.lkg_theme_release.clone();
        Ok(self.active_theme_release.clone())
    }

    pub fn purge(&mut self) {
        self.current_draft = None;
        self.active_theme_release = None;
        self.lkg_theme_release = None;
        self.active_widget_releases.clear();
        self.quarantined_release_ids.clear();
        self.revoked_release_ids.clear();
    }
}
