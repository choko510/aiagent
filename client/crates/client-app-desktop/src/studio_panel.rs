use client_render_egui::to_color32;
use client_theme::{ProtectedShellInvariants, ThemeSnapshot, sha256::sha256_hex};
use client_transport::{
    ProductClient, StudioGenerateRequest, StudioGenerateResponse, StudioLifecycleRequest,
    StudioPreviewRequest, StudioPreviewResponse, StudioReleaseActionResponse, StudioReleaseDto,
    StudioRollbackRequest, StudioStateDto, TransportError,
};
use egui::{CornerRadius, Frame, Margin, Rect, RichText, Stroke};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub const DEFAULT_MAX_REPAIR_ATTEMPTS: u8 = 3;
pub const TEMPLATE_FALLBACK_LABEL: &str = "テンプレート生成（LLM 未使用）";
pub const READ_ONLY_PREVIEW_NOTICE: &str =
    "READ-ONLY PREVIEW — 承認前（未承認）のため提案された Space / Channel は永続化されません";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum StudioPackageKind {
    #[default]
    ClientTheme,
    UiWidget,
}

impl StudioPackageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientTheme => "client-theme",
            Self::UiWidget => "ui_widget",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ClientTheme => "Client Theme (Tier 0)",
            Self::UiWidget => "UI Widget (Tier 1)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IrGenerationPhase {
    #[default]
    Idle,
    Generating,
    Repairing {
        attempt: u8,
        max_attempts: u8,
    },
    Ready,
    BudgetExhausted,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedIrProgress {
    pub phase: IrGenerationPhase,
    pub repair_attempts: u8,
    pub max_repair_attempts: u8,
    pub last_error: Option<String>,
}

impl Default for BoundedIrProgress {
    fn default() -> Self {
        Self {
            phase: IrGenerationPhase::Idle,
            repair_attempts: 0,
            max_repair_attempts: DEFAULT_MAX_REPAIR_ATTEMPTS,
            last_error: None,
        }
    }
}

impl BoundedIrProgress {
    pub fn begin_generation(&mut self) {
        self.phase = IrGenerationPhase::Generating;
        self.repair_attempts = 0;
        self.last_error = None;
    }

    pub fn record_repair_attempt(
        &mut self,
        error: impl Into<String>,
    ) -> Result<u8, StudioPanelError> {
        let err_msg = error.into();
        if self.repair_attempts >= self.max_repair_attempts {
            self.phase = IrGenerationPhase::BudgetExhausted;
            self.last_error = Some(err_msg);
            return Err(StudioPanelError::RepairBudgetExhausted {
                max_attempts: self.max_repair_attempts,
            });
        }
        self.repair_attempts += 1;
        self.phase = IrGenerationPhase::Repairing {
            attempt: self.repair_attempts,
            max_attempts: self.max_repair_attempts,
        };
        self.last_error = Some(err_msg);
        Ok(self.repair_attempts)
    }

    pub fn mark_ready(&mut self) {
        self.phase = IrGenerationPhase::Ready;
        self.last_error = None;
    }

    pub fn mark_failed(&mut self, error: impl Into<String>) {
        let msg = error.into();
        self.phase = IrGenerationPhase::Failed(msg.clone());
        self.last_error = Some(msg);
    }

    pub fn status_text(&self) -> String {
        match &self.phase {
            IrGenerationPhase::Idle => "待機中 (Idle)".to_string(),
            IrGenerationPhase::Generating => "生成中 (Generating bounded IR)...".to_string(),
            IrGenerationPhase::Repairing {
                attempt,
                max_attempts,
            } => format!("修復中 (Repair attempt {attempt}/{max_attempts})"),
            IrGenerationPhase::Ready => format!(
                "準備完了 (Ready, repairs: {}/{})",
                self.repair_attempts, self.max_repair_attempts
            ),
            IrGenerationPhase::BudgetExhausted => format!(
                "修復上限到達 (Budget exhausted: {}/{})",
                self.repair_attempts, self.max_repair_attempts
            ),
            IrGenerationPhase::Failed(err) => format!("失敗 (Failed): {err}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StudioPanelError {
    ApprovalRequired,
    ReauthRequired,
    InvalidReleaseId,
    DigestMismatch { expected: String, actual: String },
    RepairBudgetExhausted { max_attempts: u8 },
    Transport(String),
}

impl fmt::Display for StudioPanelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApprovalRequired => {
                write!(f, "Explicit approval is required before persistence")
            }
            Self::ReauthRequired => {
                write!(f, "confirm_reauth=true is required for Studio rollback")
            }
            Self::InvalidReleaseId => write!(f, "release_id must not be empty"),
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "SHA-256 digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::RepairBudgetExhausted { max_attempts } => {
                write!(
                    f,
                    "Bounded IR repair budget exhausted ({max_attempts} attempts)"
                )
            }
            Self::Transport(msg) => write!(f, "Studio Gateway RPC error: {msg}"),
        }
    }
}

impl std::error::Error for StudioPanelError {}

impl From<TransportError> for StudioPanelError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StudioCommand {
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

#[derive(Debug, Clone, PartialEq)]
pub enum StudioCommandOutcome {
    StateRefreshed(Box<StudioStateDto>),
    Generated(StudioGenerateResponse),
    Previewed(StudioPreviewResponse),
    Approved(StudioReleaseActionResponse),
    Installed(StudioReleaseActionResponse),
    Activated(StudioReleaseActionResponse),
    Revoked(StudioReleaseActionResponse),
    RolledBack(StudioReleaseActionResponse),
}

pub trait StudioGatewayClient {
    fn get_studio_state(&self) -> Result<StudioStateDto, TransportError>;
    fn studio_generate(
        &self,
        req: &StudioGenerateRequest,
    ) -> Result<StudioGenerateResponse, TransportError>;
    fn studio_preview(
        &self,
        req: &StudioPreviewRequest,
    ) -> Result<StudioPreviewResponse, TransportError>;
    fn studio_approve(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError>;
    fn studio_install(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError>;
    fn studio_activate(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError>;
    fn studio_revoke(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError>;
    fn studio_rollback(
        &self,
        req: &StudioRollbackRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError>;
}

impl StudioGatewayClient for ProductClient {
    fn get_studio_state(&self) -> Result<StudioStateDto, TransportError> {
        ProductClient::get_studio_state(self)
    }

    fn studio_generate(
        &self,
        req: &StudioGenerateRequest,
    ) -> Result<StudioGenerateResponse, TransportError> {
        ProductClient::studio_generate(self, req)
    }

    fn studio_preview(
        &self,
        req: &StudioPreviewRequest,
    ) -> Result<StudioPreviewResponse, TransportError> {
        ProductClient::studio_preview(self, req)
    }

    fn studio_approve(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        ProductClient::studio_approve(self, release_id, req)
    }

    fn studio_install(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        ProductClient::studio_install(self, release_id, req)
    }

    fn studio_activate(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        ProductClient::studio_activate(self, release_id, req)
    }

    fn studio_revoke(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        ProductClient::studio_revoke(self, release_id, req)
    }

    fn studio_rollback(
        &self,
        req: &StudioRollbackRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        ProductClient::studio_rollback(self, req)
    }
}

/// Executes a `StudioCommand` against the #166 Gateway RPC endpoints (`/v1/ui/studio/*`).
/// Enforces fail-closed client guards before issuing network calls (e.g. `confirm_reauth` on rollback).
pub fn execute_studio_command<C: StudioGatewayClient + ?Sized>(
    client: &C,
    cmd: &StudioCommand,
) -> Result<StudioCommandOutcome, StudioPanelError> {
    match cmd {
        StudioCommand::RefreshState => Ok(StudioCommandOutcome::StateRefreshed(Box::new(
            client.get_studio_state()?,
        ))),
        StudioCommand::Generate(req) => Ok(StudioCommandOutcome::Generated(
            client.studio_generate(req)?,
        )),
        StudioCommand::Preview(req) => {
            Ok(StudioCommandOutcome::Previewed(client.studio_preview(req)?))
        }
        StudioCommand::Approve {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioPanelError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            Ok(StudioCommandOutcome::Approved(
                client.studio_approve(release_id, &req)?,
            ))
        }
        StudioCommand::Install {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioPanelError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            Ok(StudioCommandOutcome::Installed(
                client.studio_install(release_id, &req)?,
            ))
        }
        StudioCommand::Activate {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioPanelError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            Ok(StudioCommandOutcome::Activated(
                client.studio_activate(release_id, &req)?,
            ))
        }
        StudioCommand::Revoke {
            release_id,
            expected_artifact_sha256,
        } => {
            if release_id.trim().is_empty() {
                return Err(StudioPanelError::InvalidReleaseId);
            }
            let req = StudioLifecycleRequest {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
            };
            Ok(StudioCommandOutcome::Revoked(
                client.studio_revoke(release_id, &req)?,
            ))
        }
        StudioCommand::Rollback {
            confirm_reauth,
            target_release_id,
        } => {
            if !*confirm_reauth {
                return Err(StudioPanelError::ReauthRequired);
            }
            let req = StudioRollbackRequest {
                confirm_reauth: true,
                target_release_id: target_release_id.clone(),
            };
            Ok(StudioCommandOutcome::RolledBack(
                client.studio_rollback(&req)?,
            ))
        }
    }
}

/// Returns `true` when the generation response came from a template fallback rather than an LLM.
pub fn is_template_fallback(resp: &StudioGenerateResponse) -> bool {
    !resp.ai_generated
        || resp.generation_mode.as_deref() == Some("template")
        || resp.fallback_reason.is_some()
}

/// Produces an honest provenance label. Template fallbacks are explicitly labeled
/// `"テンプレート生成（LLM 未使用）"` and never spoof an LLM model.
pub fn generation_provenance_label(resp: &StudioGenerateResponse) -> String {
    if is_template_fallback(resp) {
        match resp
            .fallback_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(reason) => format!("{TEMPLATE_FALLBACK_LABEL}: {reason}"),
            None => TEMPLATE_FALLBACK_LABEL.to_string(),
        }
    } else {
        let model = resp
            .model_used
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("llm");
        format!("LLM 生成 ({model})")
    }
}

/// Computes the canonical SHA-256 hex digest of a JSON artifact, or returns the server-supplied digest.
pub fn resolve_release_sha256(release: &StudioReleaseDto) -> String {
    if let Some(sha) = release
        .artifact_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return sha.to_string();
    }
    let serialized = serde_json::to_vec(&release.artifact).unwrap_or_default();
    sha256_hex(&serialized)
}

pub fn verify_release_digest(
    release: &StudioReleaseDto,
    expected_sha256: &str,
) -> Result<(), StudioPanelError> {
    let actual = resolve_release_sha256(release);
    if actual != expected_sha256 {
        return Err(StudioPanelError::DigestMismatch {
            expected: expected_sha256.to_string(),
            actual,
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct StudioPanelTelemetry {
    pub emitted_commands: Vec<StudioCommand>,
    pub rendered_digest_text: Option<String>,
    pub rendered_provenance_label: Option<String>,
    pub rendered_preview_read_only_badge: bool,
    pub rendered_lkg_badge: bool,
    pub quarantine_count: usize,
    pub rollback_dialog_open: bool,
    pub approve_button_rect: Option<Rect>,
    pub rollback_button_rect: Option<Rect>,
}

pub struct StudioPanelState {
    pub studio_state: StudioStateDto,
    pub prompt_input: String,
    pub package_kind: StudioPackageKind,
    pub model_input: String,
    pub generation_mode_input: String,
    pub preview_space_id_input: String,
    pub ir_progress: BoundedIrProgress,
    pub last_generate: Option<StudioGenerateResponse>,
    pub last_preview: Option<StudioPreviewResponse>,
    pub persisted_spaces: Vec<String>,
    pub persisted_channels: Vec<String>,
    pub proposal_approved: bool,
    pub proposal_persisted: bool,
    pub rollback_dialog_open: bool,
    pub rollback_confirm_reauth_checked: bool,
    pub rollback_target_release_id: String,
    pub status_banner: Option<String>,
    pub error_banner: Option<String>,
}

impl Default for StudioPanelState {
    fn default() -> Self {
        Self {
            studio_state: StudioStateDto::default(),
            prompt_input: String::new(),
            package_kind: StudioPackageKind::ClientTheme,
            model_input: String::new(),
            generation_mode_input: "auto".to_string(),
            preview_space_id_input: String::new(),
            ir_progress: BoundedIrProgress::default(),
            last_generate: None,
            last_preview: None,
            persisted_spaces: Vec::new(),
            persisted_channels: Vec::new(),
            proposal_approved: false,
            proposal_persisted: false,
            rollback_dialog_open: false,
            rollback_confirm_reauth_checked: false,
            rollback_target_release_id: String::new(),
            status_banner: None,
            error_banner: None,
        }
    }
}

impl StudioPanelState {
    pub fn apply_generate_response(&mut self, resp: StudioGenerateResponse) {
        self.ir_progress.mark_ready();
        self.proposal_approved = false;
        self.proposal_persisted = false;
        self.status_banner = Some(generation_provenance_label(&resp));
        self.error_banner = None;
        self.last_generate = Some(resp);
    }

    /// Stores a read-only space/channel proposal preview.
    /// Invariant: NEVER mutates `persisted_spaces` or `persisted_channels` before explicit approval.
    pub fn apply_preview_response(&mut self, resp: StudioPreviewResponse) {
        self.proposal_approved = false;
        self.proposal_persisted = false;
        self.last_preview = Some(resp);
        self.error_banner = None;
        self.status_banner = Some(READ_ONLY_PREVIEW_NOTICE.to_string());
    }

    pub fn can_persist_proposal(&self) -> bool {
        self.proposal_approved && !self.proposal_persisted
    }

    /// Explicitly marks the current preview proposal as approved after user confirmation.
    pub fn approve_preview_proposal(&mut self) {
        if self.last_preview.is_some() {
            self.proposal_approved = true;
        }
    }

    /// Persists proposed Space/Channel names ONLY if explicitly approved.
    /// Fails closed with `StudioPanelError::ApprovalRequired` if unapproved.
    pub fn persist_approved_proposal(&mut self) -> Result<(), StudioPanelError> {
        if !self.proposal_approved {
            return Err(StudioPanelError::ApprovalRequired);
        }
        let Some(preview) = &self.last_preview else {
            return Err(StudioPanelError::ApprovalRequired);
        };
        for space_name in extract_proposal_names(&preview.proposal, "spaces") {
            if !self.persisted_spaces.contains(&space_name) {
                self.persisted_spaces.push(space_name);
            }
        }
        for channel_name in extract_proposal_names(&preview.proposal, "channels") {
            if !self.persisted_channels.contains(&channel_name) {
                self.persisted_channels.push(channel_name);
            }
        }
        self.proposal_persisted = true;
        Ok(())
    }

    pub fn apply_outcome(&mut self, outcome: StudioCommandOutcome) {
        match outcome {
            StudioCommandOutcome::StateRefreshed(state) => {
                self.studio_state = *state;
            }
            StudioCommandOutcome::Generated(resp) => {
                self.apply_generate_response(resp);
            }
            StudioCommandOutcome::Previewed(resp) => {
                self.apply_preview_response(resp);
            }
            StudioCommandOutcome::Approved(action) => {
                self.update_release_from_action("承認完了 (Approved)", action);
            }
            StudioCommandOutcome::Installed(action) => {
                self.update_release_from_action("インストール完了 (Installed)", action);
            }
            StudioCommandOutcome::Activated(action) => {
                self.update_release_from_action("有効化完了 (Activated)", action);
            }
            StudioCommandOutcome::Revoked(action) => {
                self.update_release_from_action("失効完了 (Revoked)", action);
            }
            StudioCommandOutcome::RolledBack(action) => {
                self.rollback_dialog_open = false;
                self.rollback_confirm_reauth_checked = false;
                self.update_release_from_action("ロールバック完了 (Rolled back to LKG)", action);
            }
        }
    }

    fn update_release_from_action(&mut self, label: &str, action: StudioReleaseActionResponse) {
        if let Some(epoch) = action.revocation_epoch {
            self.studio_state.revocation_epoch = epoch;
        }
        if let Some(rel) = action.release {
            if let Some(gen_resp) = &mut self.last_generate {
                gen_resp.release = Some(rel.clone());
            }
            if rel.status.eq_ignore_ascii_case("active")
                && (rel.package_kind == "client-theme" || rel.package_kind == "client_theme")
            {
                self.studio_state.active_theme_release = Some(rel);
            }
        }
        self.status_banner = Some(label.to_string());
        self.error_banner = None;
    }

    pub fn render(
        &mut self,
        ui: &mut egui::Ui,
        theme: &ThemeSnapshot,
        invariants: &ProtectedShellInvariants,
    ) -> StudioPanelTelemetry {
        let mut telemetry = StudioPanelTelemetry {
            quarantine_count: self.studio_state.quarantine_events.len(),
            rollback_dialog_open: self.rollback_dialog_open,
            ..Default::default()
        };

        let surface_bg = to_color32(theme.palette.surface);
        let text_primary = to_color32(theme.palette.text);
        let text_muted = to_color32(theme.palette.muted);
        let border = to_color32(theme.palette.border);
        let pal = invariants.palette;

        ui.horizontal(|ui| {
            ui.heading(RichText::new("AI Customization Studio").color(text_primary));
            if ui.button("状態更新 (Refresh)").clicked() {
                telemetry.emitted_commands.push(StudioCommand::RefreshState);
            }
        });

        if let Some(err) = &self.error_banner {
            Frame::new()
                .fill(to_color32(pal.stop_bg))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.label(RichText::new(err).color(to_color32(pal.stop_fg)));
                });
        }
        if let Some(status) = &self.status_banner {
            Frame::new()
                .fill(to_color32(pal.auth_bg))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.label(RichText::new(status).color(to_color32(pal.auth_fg)));
                });
        }

        ui.add_space(6.0);

        // 1. Generation & Bounded IR Repair Progress
        Frame::new()
            .fill(surface_bg)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("1. Bounded IR 生成 / プレビュー")
                        .strong()
                        .color(text_primary),
                );
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.package_kind,
                        StudioPackageKind::ClientTheme,
                        StudioPackageKind::ClientTheme.label(),
                    );
                    ui.selectable_value(
                        &mut self.package_kind,
                        StudioPackageKind::UiWidget,
                        StudioPackageKind::UiWidget.label(),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Prompt:").color(text_muted));
                    ui.text_edit_singleline(&mut self.prompt_input);
                });
                ui.horizontal(|ui| {
                    if ui.button("生成 (studio_generate)").clicked() {
                        self.ir_progress.begin_generation();
                        telemetry.emitted_commands.push(StudioCommand::Generate(
                            StudioGenerateRequest {
                                package_kind: self.package_kind.as_str().to_string(),
                                prompt: self.prompt_input.clone(),
                                generation_mode: if self.generation_mode_input.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.generation_mode_input.clone())
                                },
                                model: if self.model_input.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.model_input.clone())
                                },
                                requested_capabilities: Vec::new(),
                            },
                        ));
                    }
                    if ui
                        .button("Space/Channel プレビュー (studio_preview)")
                        .clicked()
                    {
                        telemetry.emitted_commands.push(StudioCommand::Preview(
                            StudioPreviewRequest {
                                prompt: self.prompt_input.clone(),
                                space_id: if self.preview_space_id_input.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.preview_space_id_input.clone())
                                },
                                model: if self.model_input.trim().is_empty() {
                                    None
                                } else {
                                    Some(self.model_input.clone())
                                },
                            },
                        ));
                    }
                });
                ui.label(
                    RichText::new(format!("IR 進捗: {}", self.ir_progress.status_text()))
                        .size(12.0)
                        .color(text_muted),
                );
            });

        ui.add_space(6.0);

        // 2. Candidate Release / Provenance / SHA-256 Digest / Explicit Approval
        if let Some(gen_resp) = &self.last_generate {
            let provenance = generation_provenance_label(gen_resp);
            telemetry.rendered_provenance_label = Some(provenance.clone());

            Frame::new()
                .fill(surface_bg)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("2. 生成候補 & SHA-256 ダイジェスト")
                            .strong()
                            .color(text_primary),
                    );
                    ui.label(RichText::new(format!("生成元: {provenance}")).color(text_primary));

                    if let Some(rel) = &gen_resp.release {
                        let sha = resolve_release_sha256(rel);
                        telemetry.rendered_digest_text = Some(sha.clone());
                        ui.label(
                            RichText::new(format!(
                                "Release: {} ({} v{}, status: {})",
                                rel.id, rel.extension_id, rel.version, rel.status
                            ))
                            .color(text_primary),
                        );
                        ui.label(
                            RichText::new(format!("SHA-256: {sha}"))
                                .monospace()
                                .size(11.5)
                                .color(text_muted),
                        );
                        ui.horizontal(|ui| {
                            let approve_resp = ui.button("明示承認 (Approve)");
                            telemetry.approve_button_rect = Some(approve_resp.rect);
                            if approve_resp.clicked() {
                                telemetry.emitted_commands.push(StudioCommand::Approve {
                                    release_id: rel.id.clone(),
                                    expected_artifact_sha256: Some(sha.clone()),
                                });
                            }
                            if ui.button("インストール (Install)").clicked() {
                                telemetry.emitted_commands.push(StudioCommand::Install {
                                    release_id: rel.id.clone(),
                                    expected_artifact_sha256: Some(sha.clone()),
                                });
                            }
                            if ui.button("有効化 (Activate)").clicked() {
                                telemetry.emitted_commands.push(StudioCommand::Activate {
                                    release_id: rel.id.clone(),
                                    expected_artifact_sha256: Some(sha.clone()),
                                });
                            }
                            if ui.button("失効 (Revoke)").clicked() {
                                telemetry.emitted_commands.push(StudioCommand::Revoke {
                                    release_id: rel.id.clone(),
                                    expected_artifact_sha256: Some(sha),
                                });
                            }
                        });
                    }
                });
            ui.add_space(6.0);
        }

        // 3. Read-Only Preview (AI-proposed Space/Channel is NEVER persisted before approval)
        if let Some(preview) = &self.last_preview {
            telemetry.rendered_preview_read_only_badge = true;
            Frame::new()
                .fill(surface_bg)
                .stroke(Stroke::new(1.5, to_color32(pal.focus_ring)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(READ_ONLY_PREVIEW_NOTICE)
                            .strong()
                            .color(to_color32(pal.focus_ring)),
                    );
                    let spaces = extract_proposal_names(&preview.proposal, "spaces");
                    let channels = extract_proposal_names(&preview.proposal, "channels");
                    ui.label(
                        RichText::new(format!(
                            "提案 Spaces: {} | 提案 Channels: {} | 永続化済み: {}",
                            if spaces.is_empty() {
                                "(none)".to_string()
                            } else {
                                spaces.join(", ")
                            },
                            if channels.is_empty() {
                                "(none)".to_string()
                            } else {
                                channels.join(", ")
                            },
                            if self.proposal_persisted {
                                "Yes"
                            } else {
                                "No (未保存)"
                            }
                        ))
                        .color(text_primary),
                    );
                });
            ui.add_space(6.0);
        }

        // 4. LKG / Quarantine / Revocation / Rollback
        Frame::new()
            .fill(surface_bg)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("3. LKG / Quarantine / Revoke / Rollback")
                        .strong()
                        .color(text_primary),
                );
                ui.label(
                    RichText::new(format!(
                        "Revocation Epoch: {} | WASM Tier 2: {}",
                        self.studio_state.revocation_epoch,
                        if self.studio_state.policy.wasm_enabled {
                            "Enabled"
                        } else {
                            "Disabled"
                        }
                    ))
                    .color(text_muted),
                );
                if let Some(active) = &self.studio_state.active_theme_release {
                    ui.label(
                        RichText::new(format!(
                            "Active Theme: {} (v{}, LKG={})",
                            active.id, active.version, active.is_lkg
                        ))
                        .color(text_primary),
                    );
                }
                if let Some(lkg) = &self.studio_state.lkg_theme_release {
                    telemetry.rendered_lkg_badge = true;
                    ui.label(
                        RichText::new(format!(
                            "LKG (Last Known Good): {} ({} v{})",
                            lkg.id, lkg.extension_id, lkg.version
                        ))
                        .color(text_primary),
                    );
                }
                if !self.studio_state.quarantine_events.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "Quarantine イベント ({} 件):",
                            self.studio_state.quarantine_events.len()
                        ))
                        .color(text_primary),
                    );
                    for ev in &self.studio_state.quarantine_events {
                        ui.label(
                            RichText::new(format!(
                                "- {} ({}) crashes={} reason={}",
                                ev.release_id,
                                ev.extension_id,
                                ev.crash_count,
                                ev.reason.as_deref().unwrap_or("unknown")
                            ))
                            .size(11.5)
                            .color(text_muted),
                        );
                    }
                }

                let rb_btn = ui.button("LKG へロールバック (Rollback)");
                telemetry.rollback_button_rect = Some(rb_btn.rect);
                if rb_btn.clicked() {
                    self.rollback_dialog_open = true;
                    self.rollback_confirm_reauth_checked = false;
                }
            });

        // 5. confirm_reauth Rollback Confirmation Dialog
        if self.rollback_dialog_open {
            telemetry.rollback_dialog_open = true;
            egui::Window::new("ロールバック再認証確認 (confirm_reauth)")
                .collapsible(false)
                .resizable(false)
                .show(ui.ctx(), |ui| {
                    ui.label("LKG へのロールバックには再認証確認 (confirm_reauth) が必須です。");
                    ui.checkbox(
                        &mut self.rollback_confirm_reauth_checked,
                        "再認証を確認しました (confirm_reauth = true)",
                    );
                    ui.horizontal(|ui| {
                        ui.label("Target Release ID (任意):");
                        ui.text_edit_singleline(&mut self.rollback_target_release_id);
                    });
                    ui.horizontal(|ui| {
                        if ui.button("キャンセル").clicked() {
                            self.rollback_dialog_open = false;
                            self.rollback_confirm_reauth_checked = false;
                        }
                        let confirm_resp = ui.add_enabled(
                            self.rollback_confirm_reauth_checked,
                            egui::Button::new("ロールバック実行"),
                        );
                        if confirm_resp.clicked() && self.rollback_confirm_reauth_checked {
                            let target = self.rollback_target_release_id.trim();
                            telemetry.emitted_commands.push(StudioCommand::Rollback {
                                confirm_reauth: true,
                                target_release_id: if target.is_empty() {
                                    None
                                } else {
                                    Some(target.to_string())
                                },
                            });
                        }
                    });
                });
        }

        telemetry
    }
}

fn extract_proposal_names(proposal: &Value, key: &str) -> Vec<String> {
    let Some(arr) = proposal.get(key).and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            item.as_str()
                .map(ToString::to_string)
                .or_else(|| {
                    item.get("name")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .or_else(|| {
                    item.get("id")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
        })
        .collect()
}

// =========================================================================
// Platform 2.0: Studio 2.0, Extension Manager & Safe Mode / Bisect Controls
// =========================================================================

use client_core::{
    CompatibilityDiagnostic, CompatibilityEngine, CompositionContext, CompositionPlan,
    DiagnosticSeverity, ExtensionCandidate, all_reference_extension_candidates,
};
use client_render_egui::{
    SurfaceV2RenderState, render_protected_shell_v2_chrome, render_surface_v2,
};
use client_theme::recovery::{
    BisectSessionStep, BisectUserVerdict, DiagnosticProbeSignals, InteractiveBisectSession,
    evaluate_diagnostic_probe,
};
use client_theme::{
    BisectOutcome, ConfigElement, ConfigSnapshotLkg, DdminOutcome, DeltaDebugger,
    EffectiveColorScheme, ExtensionBisect, ExtensionCandidate as RecoveryBisectCandidate,
    ProbeResult, ResolvedThemeV2, RevocationTombstoneStore, SemanticTokensV2, ThemeLayerPatchV2,
    WholeConfigSafeStart, resolve_theme_v2,
};
use client_ui_model::{ManifestV2, validate_manifest_v2_str};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StudioV2Phase {
    Idle,
    DraftGenerated,
    Patched,
    Previewing,
    Approved,
    ValidationFailed,
}

#[derive(Debug, Clone)]
pub struct StudioV2Draft {
    pub prompt: String,
    pub raw_manifest_json: String,
    pub artifact_sha256: String,
    pub validated_manifest: Option<ManifestV2>,
    pub validation_errors: Vec<String>,
    pub phase: StudioV2Phase,
    pub approved_digest: Option<String>,
}

/// Non-blocking Platform 2.0 backend command dispatched from the Desktop egui UI thread
/// onto the background `ProductBridge` worker thread (`mpsc` channel).
/// OS platform identifier sent to `/v1/ui/v2/devices/sync` (valid: windows|web|android|ios).
pub const DESKTOP_SYNC_OS_PLATFORM: &str = "windows";
/// Runtime platform identifier sent to `/v1/ui/v2/compose/preview` (valid: desktop_egui|web_wasm_dom|android|ios).
pub const DESKTOP_COMPOSE_RUNTIME_PLATFORM: &str = "desktop_egui";

/// Pending forced-uninstall confirmation state after a 409 `EXTENSION_HAS_DEPENDENTS` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingForceUninstall {
    pub extension_id: String,
    pub dependents: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum StudioV2Command {
    FetchState,
    Generate {
        package_kind: String,
        prompt: String,
        target_slot: Option<String>,
        idempotency_key: String,
    },
    PatchCas {
        base_release_id: String,
        expected_base_artifact_sha256: String,
        prompt: String,
        idempotency_key: String,
    },
    Approve {
        release_id: String,
        expected_artifact_sha256: String,
        approved_capabilities: Vec<String>,
        idempotency_key: String,
    },
    Activate {
        release_id: String,
        expected_artifact_sha256: String,
        expected_config_revision: u64,
        idempotency_key: String,
    },
    DisableExtension {
        extension_id: String,
        expected_config_revision: u64,
        idempotency_key: String,
    },
    QuarantineExtension {
        extension_id: String,
        reason: String,
        expected_config_revision: u64,
        idempotency_key: String,
    },
    RevokeRelease {
        release_id: String,
        reason: String,
        expected_config_revision: u64,
        idempotency_key: String,
    },
    PromoteLkg {
        expected_config_revision: u64,
        idempotency_key: String,
    },
    Rollback {
        confirm_reauth: bool,
        target_revision: Option<i64>,
        expected_config_revision: u64,
        idempotency_key: String,
    },
    SyncDevice {
        device_id: String,
        applied_config_revision: u64,
        applied_revocation_epoch: u64,
        safe_mode_active: bool,
    },
    InstallMarketplace {
        package_id: String,
        idempotency_key: String,
    },
    ExecuteCapability {
        extension_id: String,
        release_sha256: String,
        capability_id: String,
        config_revision: Option<i64>,
        revocation_epoch: Option<i64>,
        payload: serde_json::Value,
        confirmation_token: Option<String>,
        idempotency_key: String,
        message_scope_key: Option<client_ui_model::MessageExtensionScopeKey>,
    },
    ConfirmCapability {
        challenge: client_transport::customization_v2::CapabilityConfirmChallenge,
        original_payload: serde_json::Value,
        original_idempotency_key: String,
        confirm_idempotency_key: String,
        message_scope_key: Option<client_ui_model::MessageExtensionScopeKey>,
        confirmation_generation: Option<u64>,
        operation_id: Option<String>,
    },
    FetchCapabilityReceipt {
        operation_key: String,
        extension_id: String,
    },
    ListMarketplace {
        query: Option<String>,
        trust_tier: Option<String>,
    },
    UninstallExtension {
        extension_id: String,
        purge_storage: bool,
        force: bool,
        expected_config_revision: u64,
        idempotency_key: String,
    },
    ExportRelease {
        release_id: String,
    },
    ImportRelease {
        bundle_json: serde_json::Value,
        idempotency_key: String,
    },
    ComposePreview {
        release_id: String,
        platform: String,
    },
    ListReferenceExtensions,
    ListReleases {
        extension_id: Option<String>,
    },
    CreateRelease {
        payload: serde_json::Value,
        idempotency_key: String,
    },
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
        value: serde_json::Value,
        expected_revision: Option<u64>,
        idempotency_key: String,
    },
    KvDelete {
        extension_id: String,
        key: String,
        idempotency_key: String,
    },
    PublishMarketplace {
        release_id: String,
        visibility: String,
        license: String,
        idempotency_key: String,
    },
    ReconcileCapabilities {
        extension_id: String,
        operation_id: Option<String>,
        idempotency_key: String,
        mark_not_executed_if_absent: bool,
    },
}

/// Live Marketplace package entry rendered in Desktop Studio 2.0 (SPEC-GAP-0093).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopMarketplacePackageItem {
    pub package_id: String,
    pub extension_id: String,
    pub display_name: String,
    pub version: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub tier: u8,
    #[serde(default)]
    pub publisher: String,
    #[serde(default)]
    pub signed: bool,
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub release_id: Option<String>,
}

/// Pending capability confirmation awaiting explicit user approval in Desktop Trusted Shell (R11-01 + R12-01/03).
#[derive(Debug, Clone, PartialEq)]
pub struct DesktopPendingCapabilityConfirmation {
    pub challenge: client_transport::customization_v2::CapabilityConfirmChallenge,
    pub original_payload: serde_json::Value,
    pub original_idempotency_key: String,
    pub message_scope_key: Option<client_ui_model::MessageExtensionScopeKey>,
    pub operation_id: String,
    pub confirmation_generation: u64,
    pub in_flight: bool,
}

impl DesktopPendingCapabilityConfirmation {
    /// Returns the human-readable confirmation preview from the server challenge, or builds a
    /// safe pure-Rust fallback preview so the user never sees a bare SHA-256 digest alone (R12-01).
    #[must_use]
    pub fn resolved_preview(&self) -> client_core::ConfirmationPreview {
        if let Some(p) = &self.challenge.confirmation_preview {
            let mut preview = client_core::ConfirmationPreview {
                action_title: p.action_title.clone(),
                summary: p.summary.clone(),
                target: p.target.clone(),
                destination: p.destination.clone(),
                side_effects: p.side_effects.clone(),
                risk_level: p.risk_level.clone(),
                structured_fields: p
                    .structured_fields
                    .iter()
                    .map(|f| client_core::ConfirmationPreviewField {
                        label: f.label.clone(),
                        value: f.value.clone(),
                    })
                    .collect(),
                capability_id: if p.capability_id.trim().is_empty() {
                    self.challenge.capability_id.clone()
                } else {
                    p.capability_id.clone()
                },
                extension_id: if p.extension_id.trim().is_empty() {
                    self.challenge.extension_id.clone()
                } else {
                    p.extension_id.clone()
                },
                payload_sha256: if p.payload_sha256.trim().is_empty() {
                    self.challenge.payload_sha256.clone()
                } else {
                    p.payload_sha256.clone()
                },
            };
            if preview.action_title.trim().is_empty() || preview.summary.trim().is_empty() {
                let fallback = client_core::build_fallback_confirmation_preview(
                    &self.challenge.capability_id,
                    &self.challenge.extension_id,
                    &self.original_payload,
                    &self.challenge.payload_sha256,
                );
                if preview.action_title.trim().is_empty() {
                    preview.action_title = fallback.action_title;
                }
                if preview.summary.trim().is_empty() {
                    preview.summary = fallback.summary;
                }
                if preview.side_effects.is_empty() {
                    preview.side_effects = fallback.side_effects;
                }
            }
            return preview;
        }
        client_core::build_fallback_confirmation_preview(
            &self.challenge.capability_id,
            &self.challenge.extension_id,
            &self.original_payload,
            &self.challenge.payload_sha256,
        )
    }

    /// Returns the stable logical operation ID (`Idempotency-Key`) for this capability operation (R12-03).
    #[must_use]
    pub fn stable_operation_id(&self) -> &str {
        if !self.operation_id.trim().is_empty() {
            &self.operation_id
        } else if let Some(op) = self
            .challenge
            .operation_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            op
        } else {
            &self.original_idempotency_key
        }
    }
}

#[derive(Debug, Clone)]
pub struct StudioV2CommandOutcome {
    pub operation: String,
    pub payload: serde_json::Value,
    pub confirmation_generation: Option<u64>,
    pub operation_id: Option<String>,
}

/// Executes a Platform 2.0 command on the background worker thread using `CustomizationV2HttpClient`.
pub fn execute_studio_v2_command(
    client: &client_transport::customization_v2::CustomizationV2HttpClient,
    cmd: &StudioV2Command,
) -> Result<StudioV2CommandOutcome, String> {
    use client_transport::customization_v2::{
        ActivateV2Request, CapabilityConfirmRequest, CapabilityExecuteOutcome,
        CapabilityExecuteV2Request, ComposeV2Request, DeviceSyncV2Request,
        ImportExtensionV2Request, PromoteLkgV2Request, ReleaseApproveV2Request,
        ReleaseReasonV2Request, RollbackV2Request, StudioV2GenerateRequest, StudioV2PatchRequest,
        UninstallExtensionV2Request,
    };

    match cmd {
        StudioV2Command::FetchState => client
            .get_state()
            .map(|payload| StudioV2CommandOutcome {
                operation: "state".to_string(),
                payload,
                confirmation_generation: None,
                operation_id: None,
            })
            .map_err(|e| e.to_string()),
        StudioV2Command::Generate {
            package_kind,
            prompt,
            target_slot,
            idempotency_key,
        } => {
            let req = StudioV2GenerateRequest {
                package_kind: package_kind.clone(),
                prompt: prompt.clone(),
                extension_id: None,
                version: None,
                title: None,
                target_slot: target_slot.clone(),
                requested_capabilities: None,
            };
            client
                .studio_generate(&req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "studio.generate".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::PatchCas {
            base_release_id,
            expected_base_artifact_sha256,
            prompt,
            idempotency_key,
        } => {
            let req = StudioV2PatchRequest {
                base_release_id: base_release_id.clone(),
                expected_base_artifact_sha256: expected_base_artifact_sha256.clone(),
                prompt: prompt.clone(),
                version: None,
                title: None,
                add_capabilities: None,
            };
            client
                .studio_patch(&req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "studio.patch".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::Approve {
            release_id,
            expected_artifact_sha256,
            approved_capabilities,
            idempotency_key,
        } => {
            let req = ReleaseApproveV2Request {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
                approved_capabilities: approved_capabilities.clone(),
            };
            client
                .approve_release(release_id, &req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "release.approve".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::Activate {
            release_id,
            expected_artifact_sha256,
            expected_config_revision,
            idempotency_key,
        } => {
            let req = ActivateV2Request {
                expected_artifact_sha256: expected_artifact_sha256.clone(),
                expected_config_revision: Some(*expected_config_revision),
                exclusive_owners: BTreeMap::new(),
                platform: Some("desktop_egui".to_string()),
            };
            client
                .activate_release(release_id, &req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "release.activate".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::DisableExtension {
            extension_id,
            expected_config_revision,
            idempotency_key,
        } => {
            let req = ReleaseReasonV2Request {
                expected_config_revision: Some(*expected_config_revision),
                reason: "disabled_by_desktop_user".to_string(),
            };
            client
                .disable_extension(extension_id, &req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "extension.disable".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::QuarantineExtension {
            extension_id,
            reason,
            expected_config_revision,
            idempotency_key,
        } => {
            let req = ReleaseReasonV2Request {
                expected_config_revision: Some(*expected_config_revision),
                reason: reason.clone(),
            };
            client
                .quarantine_extension(extension_id, &req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "extension.quarantine".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::RevokeRelease {
            release_id,
            reason,
            expected_config_revision,
            idempotency_key,
        } => {
            let req = ReleaseReasonV2Request {
                expected_config_revision: Some(*expected_config_revision),
                reason: reason.clone(),
            };
            client
                .revoke_release(release_id, &req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "release.revoke".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::PromoteLkg {
            expected_config_revision,
            idempotency_key,
        } => {
            let req = PromoteLkgV2Request {
                expected_config_revision: Some(*expected_config_revision),
            };
            client
                .promote_lkg(&req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "lkg.promote".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::Rollback {
            confirm_reauth,
            target_revision,
            expected_config_revision,
            idempotency_key,
        } => {
            let req = RollbackV2Request {
                confirm_reauth: *confirm_reauth,
                target_revision: *target_revision,
                expected_config_revision: Some(*expected_config_revision),
            };
            client
                .rollback(&req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "rollback".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::SyncDevice {
            device_id,
            applied_config_revision,
            applied_revocation_epoch,
            safe_mode_active,
        } => {
            let req = DeviceSyncV2Request {
                device_id: device_id.clone(),
                platform: DESKTOP_SYNC_OS_PLATFORM.to_string(),
                applied_config_revision: *applied_config_revision,
                applied_revocation_epoch: *applied_revocation_epoch,
                applied_snapshot_id: None,
                safe_mode_active: *safe_mode_active,
                device_overrides: BTreeMap::new(),
            };
            client
                .sync_device(&req)
                .map(|payload| StudioV2CommandOutcome {
                    operation: "devices.sync".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: None,
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::InstallMarketplace {
            package_id,
            idempotency_key,
        } => client
            .install_marketplace(package_id, Some(idempotency_key.as_str()))
            .map(|payload| StudioV2CommandOutcome {
                operation: "marketplace.install".to_string(),
                payload,
                confirmation_generation: None,
                operation_id: None,
            })
            .map_err(|e| e.to_string()),
        StudioV2Command::ExecuteCapability {
            extension_id,
            release_sha256,
            capability_id,
            config_revision,
            revocation_epoch,
            payload,
            confirmation_token,
            idempotency_key,
            message_scope_key,
        } => {
            let req = CapabilityExecuteV2Request {
                extension_id: extension_id.clone(),
                release_sha256: release_sha256.clone(),
                capability_id: capability_id.clone(),
                payload: payload.clone(),
                confirmation_token: confirmation_token.clone(),
                artifact_sha256: Some(release_sha256.clone()),
                config_revision: *config_revision,
                revocation_epoch: *revocation_epoch,
                idempotency_key: Some(idempotency_key.clone()),
                approval_binding_sha256: None,
            };
            match client
                .execute_capability_checked(&req, Some(idempotency_key.as_str()))
                .map_err(|e| e.to_string())?
            {
                CapabilityExecuteOutcome::Executed(resp) => Ok(StudioV2CommandOutcome {
                    operation: "capability.execute".to_string(),
                    payload: serde_json::json!({
                        "status": resp.status,
                        "extensionId": extension_id,
                        "capabilityId": capability_id,
                        "operationId": idempotency_key,
                        "output": resp.output,
                        "error": resp.error,
                        "retryAllowed": resp.retry_allowed,
                        "messageScopeKey": message_scope_key,
                    }),
                    confirmation_generation: None,
                    operation_id: Some(idempotency_key.clone()),
                }),
                CapabilityExecuteOutcome::ConfirmationRequired(challenge) => {
                    let op_id = challenge
                        .operation_id
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(idempotency_key.as_str())
                        .to_string();
                    Ok(StudioV2CommandOutcome {
                        operation: "capability.confirmation_required".to_string(),
                        payload: serde_json::json!({
                            "status": "confirmation_required",
                            "challenge": challenge,
                            "originalPayload": payload,
                            "originalIdempotencyKey": idempotency_key,
                            "messageScopeKey": message_scope_key,
                        }),
                        confirmation_generation: None,
                        operation_id: Some(op_id),
                    })
                }
            }
        }
        StudioV2Command::ConfirmCapability {
            challenge,
            original_payload,
            original_idempotency_key,
            confirm_idempotency_key,
            message_scope_key,
            confirmation_generation,
            operation_id,
        } => {
            let stable_op_id = operation_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    challenge
                        .operation_id
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or(original_idempotency_key.as_str())
                .to_string();
            let mut confirm_req = CapabilityConfirmRequest::from(challenge);
            if confirm_req.operation_id.is_none() && !stable_op_id.is_empty() {
                confirm_req.operation_id = Some(stable_op_id.clone());
            }
            let confirm_resp = match client
                .confirm_capability(&confirm_req, Some(confirm_idempotency_key.as_str()))
            {
                Ok(resp) => resp,
                Err(e) => {
                    return Ok(StudioV2CommandOutcome {
                        operation: "capability.confirm_error".to_string(),
                        payload: serde_json::json!({
                            "error": e.to_string(),
                            "operationId": stable_op_id,
                        }),
                        confirmation_generation: *confirmation_generation,
                        operation_id: Some(stable_op_id),
                    });
                }
            };
            let retry_op_id = confirm_resp
                .operation_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(stable_op_id.as_str())
                .to_string();
            let retry_req = CapabilityExecuteV2Request {
                extension_id: challenge.extension_id.clone(),
                release_sha256: challenge.artifact_sha256.clone(),
                capability_id: challenge.capability_id.clone(),
                payload: original_payload.clone(),
                confirmation_token: Some(confirm_resp.confirmation_token),
                artifact_sha256: Some(challenge.artifact_sha256.clone()),
                config_revision: challenge.config_revision,
                revocation_epoch: challenge.revocation_epoch,
                idempotency_key: Some(retry_op_id.clone()),
                approval_binding_sha256: None,
            };
            let exec_resp = match client.execute_capability(&retry_req, Some(retry_op_id.as_str()))
            {
                Ok(resp) => resp,
                Err(e) => {
                    return Ok(StudioV2CommandOutcome {
                        operation: "capability.confirm_error".to_string(),
                        payload: serde_json::json!({
                            "error": e.to_string(),
                            "operationId": retry_op_id,
                        }),
                        confirmation_generation: *confirmation_generation,
                        operation_id: Some(retry_op_id),
                    });
                }
            };
            Ok(StudioV2CommandOutcome {
                operation: "capability.execute".to_string(),
                payload: serde_json::json!({
                    "status": exec_resp.status,
                    "extensionId": challenge.extension_id,
                    "capabilityId": challenge.capability_id,
                    "operationId": retry_op_id,
                    "output": exec_resp.output,
                    "error": exec_resp.error,
                    "retryAllowed": exec_resp.retry_allowed,
                    "messageScopeKey": message_scope_key,
                }),
                confirmation_generation: *confirmation_generation,
                operation_id: Some(retry_op_id),
            })
        }
        StudioV2Command::FetchCapabilityReceipt {
            operation_key,
            extension_id,
        } => {
            let ext = extension_id.trim();
            if ext.is_empty() {
                return Err("extension_id is required for capability receipt lookup".to_string());
            }
            let payload = client
                .get_capability_receipt(operation_key, ext)
                .map_err(|e| e.to_string())?;
            let verified =
                client_transport::verify_capability_receipt_json(&payload, operation_key, ext)?;
            let outcome_json = serde_json::json!({
                "receipt": payload,
                "verifiedOutcome": verified,
                "expectedOperationKey": operation_key.trim(),
                "expectedExtensionId": ext,
            });
            Ok(StudioV2CommandOutcome {
                operation: "capability.receipt".to_string(),
                payload: outcome_json,
                confirmation_generation: None,
                operation_id: Some(operation_key.trim().to_string()),
            })
        }
        StudioV2Command::ListMarketplace {
            query: _,
            trust_tier,
        } => client
            .list_marketplace_filtered(trust_tier.as_deref())
            .map(|payload| StudioV2CommandOutcome {
                operation: "marketplace.list".to_string(),
                payload,
                confirmation_generation: None,
                operation_id: None,
            })
            .map_err(|e| e.to_string()),
        StudioV2Command::UninstallExtension {
            extension_id,
            purge_storage,
            force,
            expected_config_revision,
            idempotency_key,
        } => {
            let req = UninstallExtensionV2Request {
                expected_config_revision: Some(*expected_config_revision),
                purge_storage: *purge_storage,
                force: *force,
                reason: Some("Operator uninstall from Desktop Extension Manager".to_string()),
            };
            client
                .uninstall_extension(extension_id, &req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "extension.uninstall".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: Some(idempotency_key.clone()),
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::ExportRelease { release_id } => client
            .export_release(release_id)
            .map(|payload| StudioV2CommandOutcome {
                operation: "release.export".to_string(),
                payload,
                confirmation_generation: None,
                operation_id: None,
            })
            .map_err(|e| e.to_string()),
        StudioV2Command::ImportRelease {
            bundle_json,
            idempotency_key,
        } => {
            let req: ImportExtensionV2Request = serde_json::from_value(bundle_json.clone())
                .map_err(|e| format!("invalid signed import bundle payload: {e}"))?;
            client
                .import_release(&req, Some(idempotency_key.as_str()))
                .map(|payload| StudioV2CommandOutcome {
                    operation: "release.import".to_string(),
                    payload,
                    confirmation_generation: None,
                    operation_id: Some(idempotency_key.clone()),
                })
                .map_err(|e| e.to_string())
        }
        StudioV2Command::ComposePreview {
            release_id,
            platform,
        } => {
            let req = ComposeV2Request {
                platform: platform.clone(),
                viewport_width_px: Some(1280),
                release_ids: vec![release_id.clone()],
                exclusive_owners: BTreeMap::new(),
            };
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::ComposePreview(req);
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "compose.preview".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: None,
                    })
                }
                _ => Err("unexpected outcome for compose.preview".to_string()),
            }
        }
        StudioV2Command::ListReferenceExtensions => {
            let runtime_cmd =
                client_runtime::studio::StudioV2RuntimeCommand::ListReferenceExtensions;
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "reference.extensions".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: None,
                    })
                }
                _ => Err("unexpected outcome for reference.extensions".to_string()),
            }
        }
        StudioV2Command::ListReleases { extension_id } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::ListReleases {
                extension_id: extension_id.clone(),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "releases.list".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: None,
                    })
                }
                _ => Err("unexpected outcome for releases.list".to_string()),
            }
        }
        StudioV2Command::CreateRelease {
            payload,
            idempotency_key,
        } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::CreateRelease {
                payload: payload.clone(),
                idempotency_key: Some(idempotency_key.clone()),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(resp) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "releases.create".to_string(),
                        payload: resp,
                        confirmation_generation: None,
                        operation_id: Some(idempotency_key.clone()),
                    })
                }
                _ => Err("unexpected outcome for releases.create".to_string()),
            }
        }
        StudioV2Command::KvList { extension_id } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::KvList {
                extension_id: extension_id.clone(),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "kv.list".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: None,
                    })
                }
                _ => Err("unexpected outcome for kv.list".to_string()),
            }
        }
        StudioV2Command::KvGet { extension_id, key } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::KvGet {
                extension_id: extension_id.clone(),
                key: key.clone(),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "kv.get".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: None,
                    })
                }
                _ => Err("unexpected outcome for kv.get".to_string()),
            }
        }
        StudioV2Command::KvPut {
            extension_id,
            key,
            value,
            expected_revision,
            idempotency_key,
        } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::KvPut {
                extension_id: extension_id.clone(),
                key: key.clone(),
                req: client_transport::customization_v2::ExtensionStoragePutRequest {
                    value: value.clone(),
                    expected_revision: *expected_revision,
                },
                idempotency_key: Some(idempotency_key.clone()),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "kv.put".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: Some(idempotency_key.clone()),
                    })
                }
                _ => Err("unexpected outcome for kv.put".to_string()),
            }
        }
        StudioV2Command::KvDelete {
            extension_id,
            key,
            idempotency_key,
        } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::KvDelete {
                extension_id: extension_id.clone(),
                key: key.clone(),
                idempotency_key: Some(idempotency_key.clone()),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "kv.delete".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: Some(idempotency_key.clone()),
                    })
                }
                _ => Err("unexpected outcome for kv.delete".to_string()),
            }
        }
        StudioV2Command::PublishMarketplace {
            release_id,
            visibility,
            license,
            idempotency_key,
        } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::MarketplacePublish {
                req: client_transport::customization_v2::MarketplacePublishV2Request {
                    release_id: release_id.clone(),
                    visibility: visibility.clone(),
                    license: license.clone(),
                },
                idempotency_key: Some(idempotency_key.clone()),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "marketplace.publish".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: Some(idempotency_key.clone()),
                    })
                }
                _ => Err("unexpected outcome for marketplace.publish".to_string()),
            }
        }
        StudioV2Command::ReconcileCapabilities {
            extension_id,
            operation_id,
            idempotency_key,
            mark_not_executed_if_absent,
        } => {
            let runtime_cmd = client_runtime::studio::StudioV2RuntimeCommand::CapabilityReconcile {
                req: client_transport::customization_v2::CapabilityReconcileV2Request {
                    extension_id: extension_id.clone(),
                    operation_id: operation_id.clone(),
                    idempotency_key: Some(idempotency_key.clone()),
                    mark_not_executed_if_absent: *mark_not_executed_if_absent,
                },
                idempotency_key: Some(idempotency_key.clone()),
            };
            match client_runtime::studio::execute_studio_v2_runtime_command(client, &runtime_cmd)
                .map_err(|e| e.to_string())?
            {
                client_runtime::studio::StudioV2RuntimeOutcome::Json(payload) => {
                    Ok(StudioV2CommandOutcome {
                        operation: "capability.reconcile".to_string(),
                        payload,
                        confirmation_generation: None,
                        operation_id: Some(idempotency_key.clone()),
                    })
                }
                _ => Err("unexpected outcome for capability.reconcile".to_string()),
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StudioV2PanelTelemetry {
    pub active_extension_count: usize,
    pub diagnostics_count: usize,
    pub blocked_count: usize,
    pub preview_rendered_nodes: usize,
    pub safe_mode_active: bool,
    pub last_bisect_summary: Option<String>,
    pub rollback_performed: bool,
    pub dispatched_commands: Vec<StudioV2Command>,
}

/// Self-contained Platform 2.0 Desktop Studio + Extension Manager + Safe Mode / Bisect controller.
#[derive(Debug, Clone)]
pub struct DesktopStudioV2Controller {
    pub theme_v2: ResolvedThemeV2,
    pub candidates: Vec<ExtensionCandidate>,
    pub composition_plan: CompositionPlan,
    pub draft: Option<StudioV2Draft>,
    pub safe_start: WholeConfigSafeStart,
    pub tombstones: RevocationTombstoneStore,
    pub safe_mode_reason: Option<String>,
    pub last_bisect_outcome: Option<BisectOutcome>,
    pub surface_preview_state: SurfaceV2RenderState,
    pub status_message: Option<String>,
    pub config_revision: u64,
    pub prompt_input: String,
    pub expected_base_artifact_sha256: String,
    pub revocation_epoch: u64,
    pub pending_operation: Option<String>,
    pub active_draft_release_id: Option<String>,
    pub quarantined_extensions: std::collections::BTreeSet<String>,
    pub marketplace_package_id_input: String,
    pub marketplace_search_query: String,
    pub marketplace_packages: Vec<DesktopMarketplacePackageItem>,
    pub import_bundle_json_input: String,
    pub last_exported_bundle_json: Option<String>,
    pub last_preview_summary: Option<String>,
    pub next_cmd_seq: u64,
    pub interactive_bisect: Option<InteractiveBisectSession>,
    pub interactive_bisect_step: Option<BisectSessionStep>,
    pub last_ddmin_outcome: Option<DdminOutcome>,
    pub pending_capability_confirmation: Option<DesktopPendingCapabilityConfirmation>,
    pub confirmation_guard:
        client_core::PendingConfirmationState<DesktopPendingCapabilityConfirmation>,
    pub extension_data_models: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    pub message_scoped_bindings: BTreeMap<
        String,
        BTreeMap<client_ui_model::MessageExtensionScopeKey, BTreeMap<String, serde_json::Value>>,
    >,
    pub pending_force_uninstall: Option<PendingForceUninstall>,
    pub last_uninstall_extension_id: Option<String>,
    pub rollback_confirm_dialog_open: bool,
    pub rollback_confirm_reauth_checked: bool,
    pub kv_extension_id_input: String,
    pub kv_key_input: String,
    pub kv_value_input: String,
    pub last_kv_entries_json: Option<String>,
    pub publish_visibility_input: String,
    pub publish_license_input: String,
    pub receipt_operation_key_input: String,
    pub receipt_extension_id_input: String,
    pub create_release_json_input: String,
}

impl Default for DesktopStudioV2Controller {
    fn default() -> Self {
        Self::new_with_reference_extensions()
    }
}

impl DesktopStudioV2Controller {
    pub fn new_with_reference_extensions() -> Self {
        let (theme_v2, _) =
            resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
        let candidates = all_reference_extension_candidates();
        let mut ctrl = Self {
            theme_v2,
            candidates,
            composition_plan: CompositionPlan {
                config_revision: 1,
                revocation_epoch: 1,
                host_policy_version: "2.0".to_string(),
                active_extension_ids: Vec::new(),
                skipped_extension_ids: Vec::new(),
                slot_plans: Default::default(),
                diagnostics: Vec::new(),
                has_blocked: false,
                has_user_decision: false,
                can_auto_activate: true,
                total_expanded_nodes: 0,
                snapshot_sha256: String::new(),
            },
            draft: None,
            safe_start: WholeConfigSafeStart::default(),
            tombstones: RevocationTombstoneStore::new("https://localhost", "desktop-local"),
            safe_mode_reason: None,
            last_bisect_outcome: None,
            surface_preview_state: SurfaceV2RenderState::default(),
            status_message: None,
            config_revision: 1,
            prompt_input: String::new(),
            expected_base_artifact_sha256: String::new(),
            revocation_epoch: 1,
            pending_operation: None,
            active_draft_release_id: None,
            quarantined_extensions: std::collections::BTreeSet::new(),
            marketplace_package_id_input: String::new(),
            marketplace_search_query: String::new(),
            marketplace_packages: Vec::new(),
            import_bundle_json_input: String::new(),
            last_exported_bundle_json: None,
            last_preview_summary: None,
            next_cmd_seq: 1,
            interactive_bisect: None,
            interactive_bisect_step: None,
            last_ddmin_outcome: None,
            pending_capability_confirmation: None,
            confirmation_guard: client_core::PendingConfirmationState::default(),
            extension_data_models: BTreeMap::new(),
            message_scoped_bindings: BTreeMap::new(),
            pending_force_uninstall: None,
            last_uninstall_extension_id: None,
            rollback_confirm_dialog_open: false,
            rollback_confirm_reauth_checked: false,
            kv_extension_id_input: String::new(),
            kv_key_input: String::new(),
            kv_value_input: String::new(),
            last_kv_entries_json: None,
            publish_visibility_input: "workspace".to_string(),
            publish_license_input: "MIT".to_string(),
            receipt_operation_key_input: String::new(),
            receipt_extension_id_input: String::new(),
            create_release_json_input: String::new(),
        };
        ctrl.recompose();
        ctrl.record_healthy_lkg();
        ctrl
    }

    pub fn recompose(&mut self) {
        let ctx = CompositionContext {
            platform: "desktop".to_string(),
            viewport_width_px: 1280,
            theme_fg_hex: self.theme_v2.tokens.foreground.clone(),
            theme_bg_hex: self.theme_v2.tokens.background.clone(),
            config_revision: self.config_revision,
            ..CompositionContext::default()
        };
        self.composition_plan = CompatibilityEngine::compose(&self.candidates, &ctx);
    }

    /// Filters live Marketplace packages by `marketplace_search_query` (SPEC-GAP-0093).
    #[must_use]
    pub fn filtered_marketplace_packages(&self) -> Vec<&DesktopMarketplacePackageItem> {
        let q = self.marketplace_search_query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.marketplace_packages.iter().collect();
        }
        self.marketplace_packages
            .iter()
            .filter(|pkg| {
                pkg.package_id.to_ascii_lowercase().contains(&q)
                    || pkg.extension_id.to_ascii_lowercase().contains(&q)
                    || pkg.display_name.to_ascii_lowercase().contains(&q)
                    || pkg.summary.to_ascii_lowercase().contains(&q)
                    || pkg.publisher.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Parses live Marketplace packages from `/v1/ui/v2/marketplace/packages` JSON payload.
    pub fn apply_marketplace_packages_payload(&mut self, payload: &serde_json::Value) -> usize {
        let Some(items) = payload
            .get("packages")
            .or_else(|| payload.get("items"))
            .and_then(serde_json::Value::as_array)
        else {
            return 0;
        };
        let installed_ids: std::collections::BTreeSet<&str> = self
            .candidates
            .iter()
            .map(|c| c.manifest.extension_id.as_str())
            .collect();
        let mut parsed = Vec::with_capacity(items.len());
        for item in items {
            let package_id = item
                .get("packageId")
                .or_else(|| item.get("package_id"))
                .or_else(|| item.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            if package_id.is_empty() {
                continue;
            }
            let extension_id = item
                .get("extensionId")
                .or_else(|| item.get("extension_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&package_id)
                .to_string();
            let display_name = item
                .get("displayName")
                .or_else(|| item.get("title"))
                .or_else(|| item.get("name"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&extension_id)
                .to_string();
            let version = item
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("1.0.0")
                .to_string();
            let summary = item
                .get("summary")
                .or_else(|| item.get("description"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let tier = item
                .get("tier")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1) as u8;
            let publisher = item
                .get("publisher")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("community")
                .to_string();
            let signed = item
                .get("signed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or_else(|| {
                    item.get("signature")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                });
            let release_id = item
                .get("releaseId")
                .or_else(|| item.get("release_id"))
                .and_then(serde_json::Value::as_str)
                .map(String::from);
            let installed = installed_ids.contains(extension_id.as_str());
            parsed.push(DesktopMarketplacePackageItem {
                package_id,
                extension_id,
                display_name,
                version,
                summary,
                tier,
                publisher,
                signed,
                installed,
                release_id,
            });
        }
        let count = parsed.len();
        self.marketplace_packages = parsed;
        count
    }

    pub fn build_current_snapshot(&self) -> ConfigSnapshotLkg {
        let mut active_map = BTreeMap::new();
        for c in &self.candidates {
            if c.enabled {
                active_map.insert(c.manifest.extension_id.clone(), c.artifact_sha256.clone());
            }
        }
        let payload = serde_json::to_string(&active_map).unwrap_or_else(|_| "{}".to_string());
        ConfigSnapshotLkg::new(
            self.config_revision,
            self.tombstones.min_revocation_epoch,
            "theme-v2-desktop",
            sha256_hex(self.theme_v2.tokens.background.as_bytes()),
            active_map,
            payload,
        )
    }

    pub fn record_healthy_lkg(&mut self) {
        let snap = self.build_current_snapshot();
        let _ = self.safe_start.begin_boot(Some(&snap), &self.tombstones);
        let _ = self.safe_start.mark_healthy();
    }

    /// Studio 2.0 Step 1: Generate / load a candidate Manifest v2 draft from prompt + JSON.
    pub fn generate_draft(
        &mut self,
        prompt: impl Into<String>,
        raw_manifest_json: impl Into<String>,
    ) -> bool {
        let raw = raw_manifest_json.into();
        let digest = sha256_hex(raw.as_bytes());
        let res = validate_manifest_v2_str(&raw);
        if res.valid
            && let Some(manifest) = res.value
        {
            self.draft = Some(StudioV2Draft {
                prompt: prompt.into(),
                raw_manifest_json: raw,
                artifact_sha256: digest,
                validated_manifest: Some(manifest),
                validation_errors: Vec::new(),
                phase: StudioV2Phase::DraftGenerated,
                approved_digest: None,
            });
            self.status_message =
                Some("Studio 2.0 draft validated and ready for preview".to_string());
            true
        } else {
            let err_msgs: Vec<String> = vec![format!(
                "{:?}: {}",
                res.reject_code,
                res.message
                    .unwrap_or_else(|| "invalid manifest".to_string())
            )];
            self.draft = Some(StudioV2Draft {
                prompt: prompt.into(),
                raw_manifest_json: raw,
                artifact_sha256: digest,
                validated_manifest: None,
                validation_errors: err_msgs,
                phase: StudioV2Phase::ValidationFailed,
                approved_digest: None,
            });
            self.status_message = Some("Studio 2.0 draft failed validation".to_string());
            false
        }
    }

    /// Studio 2.0 Step 2: Patch the active draft with updated JSON and re-validate.
    pub fn patch_draft(&mut self, patched_manifest_json: impl Into<String>) -> bool {
        let Some(existing) = &self.draft else {
            return false;
        };
        let prompt = existing.prompt.clone();
        let ok = self.generate_draft(prompt, patched_manifest_json);
        if ok && let Some(d) = &mut self.draft {
            d.phase = StudioV2Phase::Patched;
            self.status_message = Some("Studio 2.0 draft patched and validated".to_string());
        }
        ok
    }

    /// Studio 2.0 CAS Patch: verifies `expected_base_artifact_sha256` matches the active draft
    /// before applying the patched manifest JSON (fail-closed on stale base digest).
    pub fn patch_draft_cas(
        &mut self,
        expected_base_artifact_sha256: &str,
        patched_manifest_json: impl Into<String>,
    ) -> Result<(), String> {
        let Some(existing) = &self.draft else {
            return Err("no active draft to patch".to_string());
        };
        if existing.artifact_sha256 != expected_base_artifact_sha256 {
            return Err(format!(
                "CAS base digest mismatch: expected {}, actual {}",
                expected_base_artifact_sha256, existing.artifact_sha256
            ));
        }
        if self.patch_draft(patched_manifest_json) {
            Ok(())
        } else {
            Err("patched manifest failed validation".to_string())
        }
    }

    /// Enters Safe Mode and resets `theme_v2` to built-in defaults.
    pub fn enter_safe_mode(&mut self, reason: impl Into<String>) {
        self.safe_start.in_safe_mode = true;
        self.safe_mode_reason = Some(reason.into());
        let (builtin, _) =
            resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
        self.theme_v2 = builtin;
    }

    /// Studio 2.0 Step 3: Enter read-only preview mode and run full-config compatibility diagnostics.
    pub fn preview_draft_diagnostics(&mut self) -> Vec<CompatibilityDiagnostic> {
        let Some(draft) = &mut self.draft else {
            return Vec::new();
        };
        let Some(manifest) = draft.validated_manifest.clone() else {
            return Vec::new();
        };
        draft.phase = StudioV2Phase::Previewing;

        let mut preview_candidates = self.candidates.clone();
        preview_candidates.retain(|c| c.manifest.extension_id != manifest.extension_id);
        preview_candidates.push(ExtensionCandidate::from_manifest(
            format!("preview-{}", manifest.extension_id),
            draft.artifact_sha256.clone(),
            manifest,
            true,
        ));
        let ctx = CompositionContext {
            platform: "desktop".to_string(),
            viewport_width_px: 1280,
            theme_fg_hex: self.theme_v2.tokens.foreground.clone(),
            theme_bg_hex: self.theme_v2.tokens.background.clone(),
            config_revision: self.config_revision + 1,
            ..CompositionContext::default()
        };
        CompatibilityEngine::compose(&preview_candidates, &ctx).diagnostics
    }

    /// Studio 2.0 Step 4: Approve the current draft (requires matching digest and zero BLOCKED diagnostics).
    pub fn approve_draft(&mut self, expected_digest: &str) -> Result<String, String> {
        let diags = self.preview_draft_diagnostics();
        if diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Blocked)
        {
            return Err("cannot approve draft with BLOCKED compatibility diagnostics".to_string());
        }
        let Some(draft) = &mut self.draft else {
            return Err("no active draft".to_string());
        };
        if draft.artifact_sha256 != expected_digest {
            return Err("artifact digest mismatch".to_string());
        }
        let Some(manifest) = draft.validated_manifest.clone() else {
            return Err("draft is not validated".to_string());
        };
        let ext_id = manifest.extension_id.clone();
        draft.approved_digest = Some(draft.artifact_sha256.clone());
        draft.phase = StudioV2Phase::Approved;

        self.candidates
            .retain(|c| c.manifest.extension_id != ext_id);
        self.candidates.push(ExtensionCandidate::from_manifest(
            format!("rel-{}", ext_id),
            draft.artifact_sha256.clone(),
            manifest,
            true,
        ));
        self.config_revision += 1;
        self.recompose();
        self.record_healthy_lkg();
        self.status_message = Some(format!("Approved & activated extension '{ext_id}'"));
        Ok(ext_id)
    }

    /// Extension Manager: Enable or disable an extension and recompose.
    pub fn set_extension_enabled(&mut self, extension_id: &str, enabled: bool) -> bool {
        let mut updated = false;
        for c in &mut self.candidates {
            if c.manifest.extension_id == extension_id {
                c.enabled = enabled;
                updated = true;
            }
        }
        if updated {
            self.config_revision += 1;
            self.recompose();
            self.status_message = Some(format!(
                "Extension '{}' {}",
                extension_id,
                if enabled { "enabled" } else { "disabled" }
            ));
        }
        updated
    }

    /// Extension Manager / Recovery: Roll back active extensions to the latest verified LKG snapshot.
    pub fn rollback_to_lkg(&mut self) -> bool {
        let Some(lkg) = self.safe_start.lkg_ring.first().cloned() else {
            return false;
        };
        if !lkg.verify_integrity() {
            return false;
        }
        if self.tombstones.is_snapshot_revoked(&lkg) {
            self.status_message =
                Some("Rollback blocked: LKG snapshot is revoked by tombstone ledger".to_string());
            return false;
        }
        if lkg
            .active_extensions
            .keys()
            .any(|ext_id| self.quarantined_extensions.contains(ext_id))
        {
            self.status_message =
                Some("Rollback blocked: LKG snapshot contains a quarantined extension".to_string());
            return false;
        }
        for c in &mut self.candidates {
            c.enabled = lkg.active_extensions.contains_key(&c.manifest.extension_id);
        }
        self.safe_start.in_safe_mode = false;
        self.safe_mode_reason = None;
        self.config_revision = lkg.config_revision;
        self.recompose();
        self.status_message = Some(format!(
            "Rolled back to LKG snapshot rev={}",
            lkg.config_revision
        ));
        true
    }

    pub fn apply_theme_override(
        &mut self,
        patch: &ThemeLayerPatchV2,
        system_scheme: EffectiveColorScheme,
    ) {
        let prefers_dark = system_scheme == EffectiveColorScheme::Dark;
        let (resolved, _) = resolve_theme_v2(
            &SemanticTokensV2::builtin_dark(),
            Some(patch),
            None,
            None,
            prefers_dark,
        );
        self.theme_v2 = resolved;
        self.recompose();
    }

    /// Runs automated binary-search bisect over currently enabled extensions using the supplied fault oracle.
    pub fn run_bisect<F>(&mut self, oracle: F) -> BisectOutcome
    where
        F: FnMut(&[String]) -> ProbeResult,
    {
        let enabled_candidates: Vec<&ExtensionCandidate> =
            self.candidates.iter().filter(|c| c.enabled).collect();
        let enabled_len = enabled_candidates.len();
        let bisect_candidates: Vec<RecoveryBisectCandidate> = enabled_candidates
            .into_iter()
            .enumerate()
            .map(|(idx, c)| RecoveryBisectCandidate {
                id: c.manifest.extension_id.clone(),
                recently_changed: idx == enabled_len.saturating_sub(1),
                changed_at_epoch: self.config_revision,
            })
            .collect();
        let outcome = ExtensionBisect::default().run(&bisect_candidates, oracle);
        self.last_bisect_outcome = Some(outcome.clone());
        outcome
    }

    /// Evaluates a candidate subset against the real composition & theme/quarantine diagnostic pipeline
    /// (zero side effects, zero fixed `ProbeResult::Pass`).
    #[must_use]
    pub fn evaluate_subset_probe(&self, subset_ids: &[String], include_theme: bool) -> ProbeResult {
        let subset_cands: Vec<ExtensionCandidate> = self
            .candidates
            .iter()
            .filter(|c| subset_ids.iter().any(|id| id == &c.manifest.extension_id))
            .cloned()
            .map(|mut c| {
                c.enabled = true;
                c
            })
            .collect();
        let (fg, bg) = if include_theme {
            (
                self.theme_v2.tokens.foreground.clone(),
                self.theme_v2.tokens.background.clone(),
            )
        } else {
            let builtin = SemanticTokensV2::builtin_dark();
            (builtin.foreground, builtin.background)
        };
        let ctx = CompositionContext {
            platform: "desktop".to_string(),
            viewport_width_px: 1280,
            theme_fg_hex: fg,
            theme_bg_hex: bg,
            config_revision: self.config_revision,
            ..CompositionContext::default()
        };
        let plan = CompatibilityEngine::compose(&subset_cands, &ctx);
        let wcag_failed = plan
            .diagnostics
            .iter()
            .any(|d| d.code.contains("CONTRAST") || d.code.contains("WCAG"));
        let watchdog_violated = subset_ids
            .iter()
            .any(|id| self.quarantined_extensions.contains(id));
        let signals = DiagnosticProbeSignals {
            composition_blocked: plan.has_blocked,
            wcag_contrast_failed: wcag_failed,
            render_error: false,
            watchdog_violated,
            probe_indeterminate: false,
        };
        evaluate_diagnostic_probe(&signals)
    }

    /// Runs automated diagnostic bisect using `evaluate_diagnostic_probe` (Reviewer C P1-1).
    pub fn run_diagnostic_bisect(&mut self) -> BisectOutcome {
        let snapshot_cands = self.candidates.clone();
        let snapshot_quarantined = self.quarantined_extensions.clone();
        let fg = self.theme_v2.tokens.foreground.clone();
        let bg = self.theme_v2.tokens.background.clone();
        let cfg_rev = self.config_revision;
        self.run_bisect(move |subset_ids| {
            let subset_cands: Vec<ExtensionCandidate> = snapshot_cands
                .iter()
                .filter(|c| subset_ids.iter().any(|id| id == &c.manifest.extension_id))
                .cloned()
                .map(|mut c| {
                    c.enabled = true;
                    c
                })
                .collect();
            let ctx = CompositionContext {
                platform: "desktop".to_string(),
                viewport_width_px: 1280,
                theme_fg_hex: fg.clone(),
                theme_bg_hex: bg.clone(),
                config_revision: cfg_rev,
                ..CompositionContext::default()
            };
            let plan = CompatibilityEngine::compose(&subset_cands, &ctx);
            let wcag_failed = plan
                .diagnostics
                .iter()
                .any(|d| d.code.contains("CONTRAST") || d.code.contains("WCAG"));
            let watchdog_violated = subset_ids
                .iter()
                .any(|id| snapshot_quarantined.contains(id));
            evaluate_diagnostic_probe(&DiagnosticProbeSignals {
                composition_blocked: plan.has_blocked,
                wcag_contrast_failed: wcag_failed,
                render_error: false,
                watchdog_violated,
                probe_indeterminate: false,
            })
        })
    }

    /// Runs Zeller's `ddmin` delta debugger over enabled extensions + active theme (side-effect-free).
    pub fn run_diagnostic_ddmin(&mut self) -> DdminOutcome {
        let mut elements: Vec<ConfigElement> = self
            .candidates
            .iter()
            .filter(|c| c.enabled)
            .map(|c| ConfigElement::Extension(c.manifest.extension_id.clone()))
            .collect();
        elements.push(ConfigElement::Theme("active-theme-v2".to_string()));
        let ddmin = DeltaDebugger::default();
        let outcome = ddmin.minimize(&elements, |subset| {
            let ext_ids: Vec<String> = subset
                .iter()
                .filter_map(|e| match e {
                    ConfigElement::Extension(id) => Some(id.clone()),
                    ConfigElement::Theme(_) => None,
                })
                .collect();
            let include_theme = subset.iter().any(|e| matches!(e, ConfigElement::Theme(_)));
            self.evaluate_subset_probe(&ext_ids, include_theme)
        });
        self.last_ddmin_outcome = Some(outcome.clone());
        outcome
    }

    /// Starts an interactive, side-effect-free `InteractiveBisectSession` over enabled extensions.
    pub fn start_interactive_bisect(&mut self) -> BisectSessionStep {
        let enabled_candidates: Vec<&ExtensionCandidate> =
            self.candidates.iter().filter(|c| c.enabled).collect();
        let enabled_len = enabled_candidates.len();
        let bisect_candidates: Vec<RecoveryBisectCandidate> = enabled_candidates
            .into_iter()
            .enumerate()
            .map(|(idx, c)| RecoveryBisectCandidate {
                id: c.manifest.extension_id.clone(),
                recently_changed: idx == enabled_len.saturating_sub(1),
                changed_at_epoch: self.config_revision,
            })
            .collect();
        let (session, step) = InteractiveBisectSession::start(&bisect_candidates, 16, true);
        if let BisectSessionStep::Finished { ref outcome } = step {
            self.last_bisect_outcome = Some(outcome.clone());
        }
        self.interactive_bisect = Some(session);
        self.interactive_bisect_step = Some(step.clone());
        step
    }

    /// Submits an explicit user `Good` / `Bad` / `Indeterminate` verdict to the active interactive bisect session.
    pub fn submit_interactive_bisect_verdict(
        &mut self,
        verdict: BisectUserVerdict,
    ) -> Option<BisectSessionStep> {
        let session = self.interactive_bisect.as_mut()?;
        let step = session.submit_verdict(verdict);
        if let BisectSessionStep::Finished { ref outcome } = step {
            self.last_bisect_outcome = Some(outcome.clone());
        }
        self.interactive_bisect_step = Some(step.clone());
        Some(step)
    }

    pub fn next_idempotency_key(&mut self, op: &str) -> String {
        let seq = self.next_cmd_seq;
        self.next_cmd_seq = self.next_cmd_seq.saturating_add(1);
        format!("desktop-v2-{op}-rev{}-{seq}", self.config_revision)
    }

    /// Reconciles an authoritative 2xx backend response into `DesktopStudioV2Controller`.
    /// Never marks success prior to receiving this server-confirmed payload.
    pub fn apply_server_outcome(&mut self, outcome: &StudioV2CommandOutcome) {
        self.pending_operation = None;
        let payload = &outcome.payload;
        if outcome.operation == "capability.confirmation_required" {
            if let Some(ch_val) = payload.get("challenge")
                && let Ok(challenge) = serde_json::from_value::<
                    client_transport::customization_v2::CapabilityConfirmChallenge,
                >(ch_val.clone())
            {
                let original_payload = payload
                    .get("originalPayload")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                let original_idempotency_key = payload
                    .get("originalIdempotencyKey")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let operation_id = challenge
                    .operation_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(original_idempotency_key.as_str())
                    .to_string();
                let message_scope_key = payload.get("messageScopeKey").and_then(|v| {
                    serde_json::from_value::<client_ui_model::MessageExtensionScopeKey>(v.clone())
                        .ok()
                });
                let pending = DesktopPendingCapabilityConfirmation {
                    challenge: challenge.clone(),
                    original_payload,
                    original_idempotency_key,
                    message_scope_key,
                    operation_id,
                    confirmation_generation: 0,
                    in_flight: false,
                };
                match self.open_pending_confirmation(pending) {
                    Ok(_) => {
                        self.status_message = Some(format!(
                            "Confirmation required for {} ({})",
                            challenge.capability_id, challenge.extension_id
                        ));
                    }
                    Err(err) => {
                        self.status_message = Some(format!(
                            "Ignored concurrent confirmation for {} ({}): {err}",
                            challenge.capability_id, challenge.extension_id
                        ));
                    }
                }
            }
            return;
        }
        if outcome.operation == "marketplace.list" {
            let count = self.apply_marketplace_packages_payload(payload);
            self.status_message = Some(format!(
                "Loaded {count} marketplace package(s) / マーケットプレイスから {count} 件取得しました"
            ));
            return;
        }
        if outcome.operation == "release.export" {
            let pretty =
                serde_json::to_string_pretty(payload).unwrap_or_else(|_| payload.to_string());
            self.last_exported_bundle_json = Some(pretty);
            self.status_message = Some(
                "Exported signed release bundle / 署名済みリリースバンドルをエクスポートしました"
                    .to_string(),
            );
            return;
        }
        if outcome.operation == "release.import" {
            let release_obj = payload.get("release").unwrap_or(payload);
            let rid = release_obj
                .get("releaseId")
                .or_else(|| release_obj.get("id"))
                .or_else(|| payload.get("releaseId"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("imported");
            if rid != "imported" && !rid.is_empty() {
                self.active_draft_release_id = Some(rid.to_string());
            }
            if let Some(sha) = release_obj
                .get("artifactSha256")
                .or_else(|| payload.get("artifactSha256"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                self.expected_base_artifact_sha256 = sha.to_string();
            }
            self.status_message = Some(format!(
                "Imported signed bundle ({rid}) / 署名済みバンドルをインポートしました"
            ));
            return;
        }
        if matches!(
            outcome.operation.as_str(),
            "kv.list" | "kv.get" | "kv.put" | "kv.delete"
        ) {
            self.last_kv_entries_json =
                Some(serde_json::to_string_pretty(payload).unwrap_or_else(|_| payload.to_string()));
            self.status_message = Some(format!("Completed {} / KV操作完了", outcome.operation));
            return;
        }
        if matches!(
            outcome.operation.as_str(),
            "reference.extensions"
                | "releases.list"
                | "releases.create"
                | "marketplace.publish"
                | "capability.reconcile"
        ) {
            if outcome.operation == "releases.create" {
                let rel = payload.get("release").unwrap_or(payload);
                if let Some(rid) = rel.get("releaseId").and_then(serde_json::Value::as_str) {
                    self.active_draft_release_id = Some(rid.to_string());
                }
                if let Some(sha) = rel
                    .get("artifactSha256")
                    .and_then(serde_json::Value::as_str)
                {
                    self.expected_base_artifact_sha256 = sha.to_string();
                }
            }
            self.status_message = Some(format!("Completed {}", outcome.operation));
            return;
        }
        if outcome.operation == "compose.preview" {
            let blocked = payload
                .get("hasBlocked")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let diag_count = payload
                .get("diagnostics")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            let summary = format!(
                "Preview composition: blocked={blocked}, diagnostics={diag_count} / プレビュー合成完了"
            );
            self.last_preview_summary = Some(summary.clone());
            self.status_message = Some(summary);
            return;
        }
        if outcome.operation == "extension.uninstall" {
            self.pending_force_uninstall = None;
            self.last_uninstall_extension_id = None;
            if let Some(rev) = payload
                .get("configRevision")
                .and_then(serde_json::Value::as_u64)
            {
                self.config_revision = rev;
            }
            if let Some(epoch) = payload
                .get("revocationEpoch")
                .and_then(serde_json::Value::as_u64)
            {
                self.revocation_epoch = epoch;
                self.tombstones.min_revocation_epoch =
                    self.tombstones.min_revocation_epoch.max(epoch);
            }
            if let Some(ext_id) = payload
                .get("uninstalled")
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    payload
                        .get("extensionId")
                        .and_then(serde_json::Value::as_str)
                })
            {
                self.candidates
                    .retain(|c| c.manifest.extension_id != ext_id);
                self.quarantined_extensions.remove(ext_id);
                self.extension_data_models.remove(ext_id);
                self.message_scoped_bindings.remove(ext_id);
                if let Some(cascaded) = payload
                    .get("cascadeDisabled")
                    .and_then(serde_json::Value::as_array)
                {
                    for dep in cascaded.iter().filter_map(serde_json::Value::as_str) {
                        for c in &mut self.candidates {
                            if c.manifest.extension_id == dep {
                                c.enabled = false;
                            }
                        }
                    }
                }
                for pkg in &mut self.marketplace_packages {
                    if pkg.extension_id == ext_id {
                        pkg.installed = false;
                    }
                }
                self.recompose();
                self.status_message = Some(format!(
                    "Uninstalled {ext_id} / {ext_id} をアンインストールしました"
                ));
            }
            return;
        }
        if outcome.operation == "capability.confirm_error" {
            let err_msg = payload
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("capability confirmation failed");
            let op_id = outcome.operation_id.as_deref().or_else(|| {
                payload
                    .get("operationId")
                    .and_then(serde_json::Value::as_str)
            });
            self.apply_server_error_with_context(err_msg, outcome.confirmation_generation, op_id);
            return;
        }
        if outcome.operation == "capability.receipt" {
            let receipt_val = payload.get("receipt").unwrap_or(payload);
            let exp_key = payload
                .get("expectedOperationKey")
                .and_then(serde_json::Value::as_str)
                .or(outcome.operation_id.as_deref())
                .unwrap_or_default();
            let exp_ext = payload
                .get("expectedExtensionId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            match client_transport::verify_capability_receipt_json(receipt_val, exp_key, exp_ext) {
                Ok(client_transport::VerifiedCapabilityReceiptOutcome::CommittedSuccess {
                    ..
                }) => {
                    self.status_message = Some(format!(
                        "Capability receipt confirmed committed ({exp_ext} / {exp_key})"
                    ));
                }
                Ok(client_transport::VerifiedCapabilityReceiptOutcome::CommittedFailure {
                    reason,
                    ..
                }) => {
                    self.status_message = Some(format!(
                        "Capability receipt confirmed failure (locked): {reason}"
                    ));
                }
                Ok(client_transport::VerifiedCapabilityReceiptOutcome::ReconciledNotExecuted {
                    reason,
                }) => {
                    self.status_message = Some(format!(
                        "Capability receipt confirmed not executed: {reason}"
                    ));
                }
                Ok(client_transport::VerifiedCapabilityReceiptOutcome::InProgress) => {
                    self.status_message = Some(format!(
                        "Capability receipt still in progress (locked): {exp_key}"
                    ));
                }
                Ok(client_transport::VerifiedCapabilityReceiptOutcome::OutcomeUnknown {
                    reason,
                }) => {
                    self.status_message = Some(format!(
                        "Capability receipt outcome unknown (locked): {reason}"
                    ));
                }
                Ok(client_transport::VerifiedCapabilityReceiptOutcome::NotFoundOrExpired {
                    status,
                }) => {
                    self.status_message = Some(format!(
                        "Capability receipt {status} (locked, absence does not prove not executed)"
                    ));
                }
                Err(err) => {
                    self.status_message = Some(format!(
                        "Capability receipt verification rejected (fail-closed): {err}"
                    ));
                }
            }
            return;
        }
        if outcome.operation == "capability.execute" {
            if let Some(outcome_gen) = outcome.confirmation_generation {
                let outcome_op_id = outcome
                    .operation_id
                    .as_deref()
                    .or_else(|| {
                        payload
                            .get("operationId")
                            .and_then(serde_json::Value::as_str)
                    })
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let matches_active =
                    self.pending_capability_confirmation
                        .as_ref()
                        .is_some_and(|active| {
                            active.confirmation_generation == outcome_gen
                                && self.confirmation_guard.generation() == outcome_gen
                                && outcome_op_id
                                    .is_some_and(|oid| oid == active.stable_operation_id())
                        });
                if !matches_active {
                    return;
                }
                let _ = self.confirmation_guard.complete(outcome_gen);
                self.pending_capability_confirmation = None;
            }
            let ext_id = payload
                .get("extensionId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let cap_id = payload
                .get("capabilityId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let scope_key = payload.get("messageScopeKey").and_then(|v| {
                serde_json::from_value::<client_ui_model::MessageExtensionScopeKey>(v.clone()).ok()
            });
            if !ext_id.is_empty()
                && !cap_id.is_empty()
                && let Some(output) = payload.get("output")
                && output.is_object()
            {
                let ext_model = self
                    .extension_data_models
                    .entry(ext_id.to_string())
                    .or_default();
                let msg_map = self
                    .message_scoped_bindings
                    .entry(ext_id.to_string())
                    .or_default();
                let _ = client_core::apply_capability_result_to_bindings(
                    ext_id,
                    cap_id,
                    output,
                    ext_model,
                    msg_map,
                    scope_key.as_ref(),
                );
            }
            self.status_message = Some(format!("Capability '{cap_id}' completed for '{ext_id}'."));
            return;
        }
        if let Some(head) = payload.get("head") {
            if let Some(rev) = head
                .get("configRevision")
                .and_then(serde_json::Value::as_u64)
            {
                self.config_revision = rev;
            }
            if let Some(epoch) = head
                .get("revocationEpoch")
                .and_then(serde_json::Value::as_u64)
            {
                self.revocation_epoch = epoch;
                self.tombstones.min_revocation_epoch =
                    self.tombstones.min_revocation_epoch.max(epoch);
            }
        }
        if let Some(rev) = payload
            .get("configRevision")
            .and_then(serde_json::Value::as_u64)
        {
            self.config_revision = rev;
        }
        if let Some(epoch) = payload
            .get("revocationEpoch")
            .and_then(serde_json::Value::as_u64)
        {
            self.revocation_epoch = epoch;
            self.tombstones.min_revocation_epoch = self.tombstones.min_revocation_epoch.max(epoch);
        }

        let mut inst_meta: BTreeMap<String, (bool, bool, Option<String>, Option<String>)> =
            BTreeMap::new();
        if let Some(installations) = payload
            .get("installations")
            .and_then(serde_json::Value::as_array)
        {
            for inst in installations {
                let Some(ext_id) = inst.get("extensionId").and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let enabled = inst
                    .get("enabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let quarantined = inst
                    .get("quarantined")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let active_rel_id = inst
                    .get("activeReleaseId")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string);
                let art_sha = inst
                    .get("artifactSha256")
                    .or_else(|| inst.get("activeArtifactSha256"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string);
                if quarantined {
                    self.quarantined_extensions.insert(ext_id.to_string());
                } else {
                    self.quarantined_extensions.remove(ext_id);
                }
                inst_meta.insert(
                    ext_id.to_string(),
                    (enabled, quarantined, active_rel_id, art_sha),
                );
            }
        }

        // Hydrate candidates from authoritative `activeSnapshot.manifests` (Reviewer B P2-2)
        let mut release_sha_by_ext: BTreeMap<String, (String, String)> = BTreeMap::new();
        if let Some(active_rels) = payload
            .get("activeSnapshot")
            .and_then(|s| s.get("activeReleases").or_else(|| s.get("active_releases")))
            .and_then(serde_json::Value::as_array)
        {
            for rel_v in active_rels {
                if let Some(eid) = rel_v.get("extensionId").and_then(serde_json::Value::as_str) {
                    let rid = rel_v
                        .get("releaseId")
                        .or_else(|| rel_v.get("id"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let sha = rel_v
                        .get("artifactSha256")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    release_sha_by_ext.insert(eid.to_string(), (rid, sha));
                }
            }
        }
        if let Some(manifests) = payload
            .get("activeSnapshot")
            .and_then(|s| s.get("manifests"))
            .and_then(serde_json::Value::as_array)
        {
            let mut hydrated: Vec<ExtensionCandidate> = Vec::new();
            for m_val in manifests {
                if let Ok(manifest) = serde_json::from_value::<ManifestV2>(m_val.clone()) {
                    let ext_id = manifest.extension_id.clone();
                    let meta = inst_meta.get(&ext_id);
                    let enabled = meta.is_none_or(|(en, q, _, _)| *en && !*q);
                    let rel_id = meta
                        .and_then(|(_, _, rid, _)| rid.clone())
                        .or_else(|| {
                            release_sha_by_ext
                                .get(&ext_id)
                                .map(|(rid, _)| rid.clone())
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or_else(|| format!("rel-{ext_id}"));
                    let sha = meta
                        .and_then(|(_, _, _, sha)| sha.clone())
                        .or_else(|| {
                            release_sha_by_ext
                                .get(&ext_id)
                                .map(|(_, sha)| sha.clone())
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or_else(|| {
                            client_transport::sha256_hex(m_val.to_string().as_bytes())
                        });
                    hydrated.push(ExtensionCandidate::from_manifest(
                        rel_id, sha, manifest, enabled,
                    ));
                }
            }
            if !hydrated.is_empty() {
                self.candidates = hydrated;
            }
        } else {
            for c in &mut self.candidates {
                if let Some((enabled, quarantined, active_rel_id, art_sha)) =
                    inst_meta.get(&c.manifest.extension_id)
                {
                    c.enabled = *enabled && !*quarantined;
                    if let Some(rid) = active_rel_id {
                        c.release_id = rid.clone();
                    }
                    if let Some(sha) = art_sha {
                        c.artifact_sha256 = sha.clone();
                    }
                }
            }
        }

        let release_obj = payload.get("release").unwrap_or(payload);
        if (outcome.operation == "studio.generate" || outcome.operation == "studio.patch")
            && let Some(manifest_val) = release_obj
                .get("manifest")
                .or_else(|| payload.get("manifest"))
        {
            let raw_json = manifest_val.to_string();
            let prompt = self.prompt_input.clone();
            let _ = self.generate_draft(prompt, raw_json);
            if let Some(rid) = release_obj
                .get("id")
                .or_else(|| release_obj.get("releaseId"))
                .and_then(serde_json::Value::as_str)
            {
                self.active_draft_release_id = Some(rid.to_string());
            }
            if let Some(sha) = release_obj
                .get("artifactSha256")
                .and_then(serde_json::Value::as_str)
            {
                if let Some(d) = &mut self.draft {
                    d.artifact_sha256 = sha.to_string();
                }
                self.expected_base_artifact_sha256 = sha.to_string();
            }
        } else if outcome.operation == "release.approve" {
            if let Some(d) = &mut self.draft {
                d.approved_digest = Some(d.artifact_sha256.clone());
                d.phase = StudioV2Phase::Approved;
            }
        } else if outcome.operation == "release.activate" {
            if let Some(d) = &self.draft
                && let Some(manifest) = d.validated_manifest.clone()
            {
                let ext_id = manifest.extension_id.clone();
                self.candidates
                    .retain(|c| c.manifest.extension_id != ext_id);
                self.candidates.push(ExtensionCandidate::from_manifest(
                    self.active_draft_release_id
                        .clone()
                        .unwrap_or_else(|| format!("rel-{ext_id}")),
                    d.artifact_sha256.clone(),
                    manifest,
                    true,
                ));
            }
            self.record_healthy_lkg();
        } else if outcome.operation == "lkg.promote" {
            self.record_healthy_lkg();
        } else if outcome.operation == "rollback" {
            self.safe_start.in_safe_mode = false;
            self.safe_mode_reason = None;
        }

        self.recompose();
        self.status_message = Some(format!(
            "Server confirmed {} (rev={}, epoch={})",
            outcome.operation, self.config_revision, self.revocation_epoch
        ));
    }

    /// Opens a new pending capability confirmation under the monotonic generation guard (R12-01).
    /// Rejects overwriting an already active confirmation dialog.
    pub fn open_pending_confirmation(
        &mut self,
        mut pending: DesktopPendingCapabilityConfirmation,
    ) -> Result<u64, client_core::ConfirmationGuardError> {
        let next_gen = self.confirmation_guard.generation().saturating_add(1);
        pending.confirmation_generation = next_gen;
        pending.in_flight = false;
        let generation = self.confirmation_guard.open(pending.clone())?;
        self.pending_capability_confirmation = Some(pending);
        Ok(generation)
    }

    /// Marks the active confirmation as in-flight, preventing double-confirm clicks (R12-01).
    pub fn begin_confirm_pending_capability(
        &mut self,
        expected_generation: u64,
    ) -> Result<DesktopPendingCapabilityConfirmation, client_core::ConfirmationGuardError> {
        let mut confirmed = self
            .confirmation_guard
            .begin_confirm(expected_generation)?
            .clone();
        confirmed.in_flight = true;
        if let Some(active) = self.pending_capability_confirmation.as_mut() {
            active.in_flight = true;
        }
        Ok(confirmed)
    }

    /// Cancels and clears the active confirmation dialog cleanly (R12-01).
    pub fn cancel_pending_confirmation(&mut self) -> Option<DesktopPendingCapabilityConfirmation> {
        self.pending_capability_confirmation = None;
        self.confirmation_guard.cancel()
    }

    /// Purges all session-scoped confirmation state and extension bindings on logout / session invalidation (R12-01).
    pub fn purge_on_logout(&mut self) {
        self.confirmation_guard.purge_on_logout();
        self.pending_capability_confirmation = None;
        self.pending_operation = None;
        self.extension_data_models.clear();
        self.message_scoped_bindings.clear();
    }

    pub fn apply_server_error(&mut self, error_message: &str) {
        self.apply_server_error_with_context(error_message, None, None);
    }

    /// Fails an in-flight confirmation only when BOTH `confirmation_generation` and `operation_id`
    /// match the currently active pending confirmation (R12-01).
    pub fn apply_server_error_with_context(
        &mut self,
        error_message: &str,
        confirmation_generation: Option<u64>,
        operation_id: Option<&str>,
    ) {
        self.pending_operation = None;
        if let (Some(expected_gen), Some(op_id)) = (
            confirmation_generation,
            operation_id.map(str::trim).filter(|s| !s.is_empty()),
        ) {
            let matches_active =
                self.pending_capability_confirmation
                    .as_ref()
                    .is_some_and(|active| {
                        active.confirmation_generation == expected_gen
                            && self.confirmation_guard.generation() == expected_gen
                            && active.stable_operation_id() == op_id
                    });
            if matches_active && self.confirmation_guard.is_in_flight() {
                let _ = self.confirmation_guard.fail_in_flight(expected_gen);
                if let Some(active) = self.pending_capability_confirmation.as_mut() {
                    active.in_flight = false;
                }
            }
        }
        if error_message.contains("EXTENSION_HAS_DEPENDENTS") {
            let mut ext_id = self.last_uninstall_extension_id.clone().unwrap_or_default();
            let mut dependents: Vec<String> = Vec::new();
            if let Some(start) = error_message.find('{')
                && let Ok(parsed) =
                    serde_json::from_str::<serde_json::Value>(&error_message[start..])
            {
                let detail = parsed.get("detail").unwrap_or(&parsed);
                if let Some(e) = detail
                    .get("extensionId")
                    .and_then(serde_json::Value::as_str)
                    && !e.is_empty()
                {
                    ext_id = e.to_string();
                }
                if let Some(arr) = detail
                    .get("dependents")
                    .and_then(serde_json::Value::as_array)
                {
                    dependents = arr
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string)
                        .collect();
                }
            }
            if !ext_id.is_empty() {
                self.pending_force_uninstall = Some(PendingForceUninstall {
                    extension_id: ext_id.clone(),
                    dependents: dependents.clone(),
                });
                self.status_message = Some(format!(
                    "Uninstall blocked for {ext_id}: dependent extensions [{}]. Confirm Force Uninstall to cascade-disable.",
                    dependents.join(", ")
                ));
                return;
            }
        }
        self.status_message = Some(format!("Platform 2.0 request failed: {error_message}"));
    }

    /// Renders Studio 2.0, Extension Manager, and Safe Mode / Bisect controls into an `egui::Ui`.
    pub fn render(&mut self, ui: &mut egui::Ui) -> StudioV2PanelTelemetry {
        let mut telemetry = StudioV2PanelTelemetry {
            active_extension_count: self.composition_plan.active_extension_ids.len(),
            diagnostics_count: self.composition_plan.diagnostics.len(),
            blocked_count: self
                .composition_plan
                .diagnostics
                .iter()
                .filter(|d| d.severity == DiagnosticSeverity::Blocked)
                .count(),
            safe_mode_active: self.safe_start.in_safe_mode,
            last_bisect_summary: self.last_bisect_outcome.as_ref().map(|o| format!("{o:?}")),
            ..Default::default()
        };

        let protected_events = render_protected_shell_v2_chrome(
            ui,
            &self.theme_v2.protected_shell,
            self.safe_start.in_safe_mode,
            self.safe_mode_reason.as_deref(),
        );
        let busy_mgr = self.pending_operation.is_some();
        if protected_events.rollback_lkg_clicked && !busy_mgr {
            self.rollback_confirm_dialog_open = true;
            self.rollback_confirm_reauth_checked = false;
        }
        if protected_events.exit_safe_mode_clicked {
            self.safe_start.in_safe_mode = false;
            self.safe_mode_reason = None;
            telemetry.safe_mode_active = false;
        }
        if protected_events.run_bisect_clicked {
            let outcome = self.run_diagnostic_bisect();
            telemetry.last_bisect_summary = Some(format!("{outcome:?}"));
        }

        ui.heading("Studio 2.0 & Extension Manager / スタジオ2.0 & 拡張機能マネージャー");
        if let Some(msg) = &self.status_message {
            ui.label(RichText::new(msg).strong());
        }

        // Extension Manager section (Reviewer B P1-4 + SPEC-GAP-0093: all mutations dispatch server StudioV2Command)
        ui.group(|ui| {
            ui.label(
                RichText::new("Extension Manager (Platform 2.0) / 拡張機能マネージャー").strong(),
            );
            let mut toggles: Vec<(String, String, String, bool)> = Vec::new();
            let mut quarantines: Vec<String> = Vec::new();
            let mut revokes: Vec<String> = Vec::new();
            let mut uninstalls: Vec<String> = Vec::new();
            let mut exports: Vec<String> = Vec::new();
            let mut previews: Vec<String> = Vec::new();
            for cand in &self.candidates {
                let mut enabled = cand.enabled;
                let label = format!(
                    "{} v{} (Tier {})",
                    cand.manifest.extension_id, cand.manifest.version, cand.manifest.tier
                );
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(!busy_mgr, egui::Checkbox::new(&mut enabled, label))
                        .changed()
                    {
                        toggles.push((
                            cand.manifest.extension_id.clone(),
                            cand.release_id.clone(),
                            cand.artifact_sha256.clone(),
                            enabled,
                        ));
                    }
                    if ui
                        .add_enabled(!busy_mgr, egui::Button::new("Preview / プレビュー"))
                        .clicked()
                    {
                        previews.push(cand.release_id.clone());
                    }
                    if ui
                        .add_enabled(!busy_mgr, egui::Button::new("Quarantine / 隔離"))
                        .clicked()
                    {
                        quarantines.push(cand.manifest.extension_id.clone());
                    }
                    if ui
                        .add_enabled(!busy_mgr, egui::Button::new("Revoke / 失効"))
                        .clicked()
                    {
                        revokes.push(cand.release_id.clone());
                    }
                    if ui
                        .add_enabled(!busy_mgr, egui::Button::new("Export / エクスポート"))
                        .clicked()
                    {
                        exports.push(cand.release_id.clone());
                    }
                    if ui
                        .add_enabled(!busy_mgr, egui::Button::new("Uninstall / アンインストール"))
                        .clicked()
                    {
                        uninstalls.push(cand.manifest.extension_id.clone());
                    }
                });
            }
            for (ext_id, release_id, artifact_sha256, enable) in toggles {
                if enable {
                    let idem = self.next_idempotency_key("activate");
                    self.pending_operation = Some("release.activate".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::Activate {
                            release_id,
                            expected_artifact_sha256: artifact_sha256,
                            expected_config_revision: self.config_revision,
                            idempotency_key: idem,
                        });
                } else {
                    let idem = self.next_idempotency_key("disable");
                    self.pending_operation = Some("extension.disable".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::DisableExtension {
                            extension_id: ext_id,
                            expected_config_revision: self.config_revision,
                            idempotency_key: idem,
                        });
                }
            }
            for ext_id in quarantines {
                let idem = self.next_idempotency_key("quarantine");
                self.pending_operation = Some("extension.quarantine".to_string());
                telemetry
                    .dispatched_commands
                    .push(StudioV2Command::QuarantineExtension {
                        extension_id: ext_id,
                        reason: "Operator quarantine from Desktop Extension Manager".to_string(),
                        expected_config_revision: self.config_revision,
                        idempotency_key: idem,
                    });
            }
            for release_id in revokes {
                let idem = self.next_idempotency_key("revoke");
                self.pending_operation = Some("release.revoke".to_string());
                telemetry
                    .dispatched_commands
                    .push(StudioV2Command::RevokeRelease {
                        release_id,
                        reason: "Operator revoke from Desktop Extension Manager".to_string(),
                        expected_config_revision: self.config_revision,
                        idempotency_key: idem,
                    });
            }
            for ext_id in uninstalls {
                let idem = self.next_idempotency_key("uninstall");
                self.pending_operation = Some("extension.uninstall".to_string());
                self.last_uninstall_extension_id = Some(ext_id.clone());
                telemetry
                    .dispatched_commands
                    .push(StudioV2Command::UninstallExtension {
                        extension_id: ext_id,
                        purge_storage: true,
                        force: false,
                        expected_config_revision: self.config_revision,
                        idempotency_key: idem,
                    });
            }
            for release_id in exports {
                self.pending_operation = Some("release.export".to_string());
                telemetry
                    .dispatched_commands
                    .push(StudioV2Command::ExportRelease { release_id });
            }
            for release_id in previews {
                self.pending_operation = Some("compose.preview".to_string());
                telemetry
                    .dispatched_commands
                    .push(StudioV2Command::ComposePreview {
                        release_id,
                        platform: DESKTOP_COMPOSE_RUNTIME_PLATFORM.to_string(),
                    });
            }
            if let Some(pending_force) = self.pending_force_uninstall.clone() {
                ui.group(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Uninstall blocked (409 EXTENSION_HAS_DEPENDENTS): {} is required by [{}]",
                            pending_force.extension_id,
                            pending_force.dependents.join(", ")
                        ))
                        .strong(),
                    );
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !busy_mgr,
                                egui::Button::new("Force Uninstall (Cascade Disable) / 強制アンインストール"),
                            )
                            .clicked()
                        {
                            let idem = self.next_idempotency_key("uninstall_force");
                            self.pending_operation = Some("extension.uninstall".to_string());
                            self.last_uninstall_extension_id =
                                Some(pending_force.extension_id.clone());
                            self.pending_force_uninstall = None;
                            telemetry.dispatched_commands.push(
                                StudioV2Command::UninstallExtension {
                                    extension_id: pending_force.extension_id.clone(),
                                    purge_storage: true,
                                    force: true,
                                    expected_config_revision: self.config_revision,
                                    idempotency_key: idem,
                                },
                            );
                        }
                        if ui.button("Cancel / キャンセル").clicked() {
                            self.pending_force_uninstall = None;
                        }
                    });
                });
            }
            if let Some(preview_summary) = &self.last_preview_summary {
                ui.label(RichText::new(preview_summary).small());
            }
            if let Some(exported) = self.last_exported_bundle_json.clone() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Exported bundle ({} bytes) / エクスポート済み",
                            exported.len()
                        ))
                        .small(),
                    );
                    if ui.button("Copy Export JSON / コピー").clicked() {
                        ui.ctx().copy_text(exported.clone());
                        self.status_message = Some(
                            "Copied exported bundle JSON to clipboard / エクスポートJSONをコピーしました"
                                .to_string(),
                        );
                    }
                });
                let mut ro_copy = exported;
                ui.add(
                    egui::TextEdit::multiline(&mut ro_copy)
                        .desired_rows(4)
                        .interactive(false),
                );
            }
        });

        // Live Marketplace Browser & Signed Bundle Import section (SPEC-GAP-0093)
        ui.group(|ui| {
            ui.label(RichText::new("Marketplace / マーケットプレイス").strong());
            ui.horizontal_wrapped(|ui| {
                ui.label("Search / 検索:");
                ui.text_edit_singleline(&mut self.marketplace_search_query);
                if ui
                    .add_enabled(!busy_mgr, egui::Button::new("Browse Marketplace / 一覧を更新"))
                    .clicked()
                {
                    let q = self.marketplace_search_query.trim().to_string();
                    self.pending_operation = Some("marketplace.list".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::ListMarketplace {
                            query: if q.is_empty() { None } else { Some(q) },
                            trust_tier: None,
                        });
                }
            });
            let filtered_pkgs: Vec<DesktopMarketplacePackageItem> = self
                .filtered_marketplace_packages()
                .into_iter()
                .cloned()
                .collect();
            if filtered_pkgs.is_empty() {
                ui.label("No marketplace packages loaded. Click 'Browse Marketplace' to fetch. / パッケージ未取得です。");
            } else {
                for pkg in filtered_pkgs {
                    ui.horizontal_wrapped(|ui| {
                        let signed_tag = if pkg.signed {
                            "[Signed / 署名済]"
                        } else {
                            "[Unsigned / 未署名]"
                        };
                        ui.label(format!(
                            "{} v{} (Tier {}) {} - {} | {}",
                            pkg.display_name,
                            pkg.version,
                            pkg.tier,
                            signed_tag,
                            pkg.publisher,
                            pkg.summary
                        ));
                        if pkg.installed {
                            if ui
                                .add_enabled(
                                    !busy_mgr,
                                    egui::Button::new("Uninstall / アンインストール"),
                                )
                                .clicked()
                            {
                                let idem = self.next_idempotency_key("uninstall");
                                self.pending_operation = Some("extension.uninstall".to_string());
                                self.last_uninstall_extension_id = Some(pkg.extension_id.clone());
                                telemetry
                                    .dispatched_commands
                                    .push(StudioV2Command::UninstallExtension {
                                        extension_id: pkg.extension_id.clone(),
                                        purge_storage: true,
                                        force: false,
                                        expected_config_revision: self.config_revision,
                                        idempotency_key: idem,
                                    });
                            }
                        } else if ui
                            .add_enabled(!busy_mgr, egui::Button::new("Install / インストール"))
                            .clicked()
                        {
                            let idem = self.next_idempotency_key("marketplace_install");
                            self.pending_operation = Some("marketplace.install".to_string());
                            telemetry
                                .dispatched_commands
                                .push(StudioV2Command::InstallMarketplace {
                                    package_id: pkg.package_id.clone(),
                                    idempotency_key: idem,
                                });
                        }
                        if let Some(rid) = &pkg.release_id
                            && ui
                                .add_enabled(!busy_mgr, egui::Button::new("Export / エクスポート"))
                                .clicked()
                        {
                            self.pending_operation = Some("release.export".to_string());
                            telemetry
                                .dispatched_commands
                                .push(StudioV2Command::ExportRelease {
                                    release_id: rid.clone(),
                                });
                        }
                    });
                }
            }
            ui.horizontal(|ui| {
                ui.label("Marketplace Package ID / パッケージID:");
                ui.text_edit_singleline(&mut self.marketplace_package_id_input);
                if ui
                    .add_enabled(
                        !busy_mgr && !self.marketplace_package_id_input.trim().is_empty(),
                        egui::Button::new("Install Package / インストール"),
                    )
                    .clicked()
                {
                    let idem = self.next_idempotency_key("marketplace_install");
                    self.pending_operation = Some("marketplace.install".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::InstallMarketplace {
                            package_id: self.marketplace_package_id_input.trim().to_string(),
                            idempotency_key: idem,
                        });
                }
            });
            ui.horizontal(|ui| {
                ui.label("Signed Bundle JSON / 署名済みインポート:");
                ui.text_edit_singleline(&mut self.import_bundle_json_input);
                if ui
                    .add_enabled(
                        !busy_mgr && !self.import_bundle_json_input.trim().is_empty(),
                        egui::Button::new("Import Signed Bundle / 署名済みインポート"),
                    )
                    .clicked()
                {
                    match serde_json::from_str::<serde_json::Value>(
                        self.import_bundle_json_input.trim(),
                    ) {
                        Ok(bundle_json) => {
                            let idem = self.next_idempotency_key("release_import");
                            self.pending_operation = Some("release.import".to_string());
                            telemetry
                                .dispatched_commands
                                .push(StudioV2Command::ImportRelease {
                                    bundle_json,
                                    idempotency_key: idem,
                                });
                        }
                        Err(err) => {
                            self.status_message = Some(format!(
                                "Invalid signed bundle JSON / JSON形式エラー: {err}"
                            ));
                        }
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!busy_mgr, egui::Button::new("Rollback to LKG"))
                    .clicked()
                {
                    self.rollback_confirm_dialog_open = true;
                    self.rollback_confirm_reauth_checked = false;
                }
                if ui.button("Run Diagnostic Bisect").clicked() {
                    let outcome = self.run_diagnostic_bisect();
                    telemetry.last_bisect_summary = Some(format!("{outcome:?}"));
                }
                if ui.button("Run ddmin Minimization").clicked() {
                    let ddmin_out = self.run_diagnostic_ddmin();
                    telemetry.last_bisect_summary = Some(format!("{ddmin_out:?}"));
                }
                if ui.button("Start Interactive Bisect").clicked() {
                    let step = self.start_interactive_bisect();
                    telemetry.last_bisect_summary = Some(format!("{step:?}"));
                }
            });
            if self.rollback_confirm_dialog_open {
                ui.group(|ui| {
                    ui.label(
                        RichText::new("Confirm Rollback to LKG (re-auth required) / LKGロールバック再認証確認")
                            .strong(),
                    );
                    ui.checkbox(
                        &mut self.rollback_confirm_reauth_checked,
                        "Confirm re-authentication (confirm_reauth = true)",
                    );
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !busy_mgr && self.rollback_confirm_reauth_checked,
                                egui::Button::new("Confirm Rollback to LKG"),
                            )
                            .clicked()
                        {
                            let idem = self.next_idempotency_key("rollback");
                            self.pending_operation = Some("rollback".to_string());
                            self.rollback_confirm_dialog_open = false;
                            self.rollback_confirm_reauth_checked = false;
                            telemetry
                                .dispatched_commands
                                .push(StudioV2Command::Rollback {
                                    confirm_reauth: true,
                                    target_revision: None,
                                    expected_config_revision: self.config_revision,
                                    idempotency_key: idem,
                                });
                            telemetry.rollback_performed = true;
                        }
                        if ui.button("Cancel Rollback / キャンセル").clicked() {
                            self.rollback_confirm_dialog_open = false;
                            self.rollback_confirm_reauth_checked = false;
                        }
                    });
                });
            }
            // Platform 2.0 Advanced Controls: KV Storage, Marketplace Publish, Releases, Capability Receipt & Reconcile (C-P0-02)
            ui.collapsing("Advanced Platform 2.0 Tools (KV / Publish / Releases / Receipts)", |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(!busy_mgr, egui::Button::new("List Reference Extensions"))
                        .clicked()
                    {
                        self.pending_operation = Some("reference.extensions".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::ListReferenceExtensions);
                    }
                    if ui
                        .add_enabled(!busy_mgr, egui::Button::new("List Releases"))
                        .clicked()
                    {
                        self.pending_operation = Some("releases.list".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::ListReleases { extension_id: None });
                    }
                    if let Some(active_rid) = self.active_draft_release_id.clone()
                        && ui
                            .add_enabled(!busy_mgr, egui::Button::new("Publish Draft to Marketplace"))
                            .clicked()
                    {
                        let idem = self.next_idempotency_key("marketplace_publish");
                        self.pending_operation = Some("marketplace.publish".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::PublishMarketplace {
                                release_id: active_rid,
                                visibility: self.publish_visibility_input.clone(),
                                license: self.publish_license_input.clone(),
                                idempotency_key: idem,
                            });
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Create Release JSON:");
                    ui.text_edit_singleline(&mut self.create_release_json_input);
                    if ui
                        .add_enabled(
                            !busy_mgr && !self.create_release_json_input.trim().is_empty(),
                            egui::Button::new("Create Release"),
                        )
                        .clicked()
                        && let Ok(payload) = serde_json::from_str::<serde_json::Value>(
                            self.create_release_json_input.trim(),
                        )
                    {
                        let idem = self.next_idempotency_key("releases_create");
                        self.pending_operation = Some("releases.create".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::CreateRelease {
                                payload,
                                idempotency_key: idem,
                            });
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("KV Ext:");
                    ui.text_edit_singleline(&mut self.kv_extension_id_input);
                    ui.label("Key:");
                    ui.text_edit_singleline(&mut self.kv_key_input);
                    ui.label("Value JSON:");
                    ui.text_edit_singleline(&mut self.kv_value_input);
                });
                ui.horizontal_wrapped(|ui| {
                    let ext_ok = !self.kv_extension_id_input.trim().is_empty();
                    let key_ok = ext_ok && !self.kv_key_input.trim().is_empty();
                    if ui
                        .add_enabled(!busy_mgr && ext_ok, egui::Button::new("KV List"))
                        .clicked()
                    {
                        self.pending_operation = Some("kv.list".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::KvList {
                                extension_id: self.kv_extension_id_input.trim().to_string(),
                            });
                    }
                    if ui
                        .add_enabled(!busy_mgr && key_ok, egui::Button::new("KV Get"))
                        .clicked()
                    {
                        self.pending_operation = Some("kv.get".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::KvGet {
                                extension_id: self.kv_extension_id_input.trim().to_string(),
                                key: self.kv_key_input.trim().to_string(),
                            });
                    }
                    if ui
                        .add_enabled(!busy_mgr && key_ok, egui::Button::new("KV Put"))
                        .clicked()
                    {
                        let val = serde_json::from_str::<serde_json::Value>(
                            self.kv_value_input.trim(),
                        )
                        .unwrap_or_else(|_| serde_json::Value::String(self.kv_value_input.clone()));
                        let idem = self.next_idempotency_key("kv_put");
                        self.pending_operation = Some("kv.put".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::KvPut {
                                extension_id: self.kv_extension_id_input.trim().to_string(),
                                key: self.kv_key_input.trim().to_string(),
                                value: val,
                                expected_revision: None,
                                idempotency_key: idem,
                            });
                    }
                    if ui
                        .add_enabled(!busy_mgr && key_ok, egui::Button::new("KV Delete"))
                        .clicked()
                    {
                        let idem = self.next_idempotency_key("kv_delete");
                        self.pending_operation = Some("kv.delete".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::KvDelete {
                                extension_id: self.kv_extension_id_input.trim().to_string(),
                                key: self.kv_key_input.trim().to_string(),
                                idempotency_key: idem,
                            });
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Receipt Op Key:");
                    ui.text_edit_singleline(&mut self.receipt_operation_key_input);
                    ui.label("Ext:");
                    ui.text_edit_singleline(&mut self.receipt_extension_id_input);
                    let rc_ok = !self.receipt_operation_key_input.trim().is_empty()
                        && !self.receipt_extension_id_input.trim().is_empty();
                    if ui
                        .add_enabled(!busy_mgr && rc_ok, egui::Button::new("Fetch Receipt"))
                        .clicked()
                    {
                        self.pending_operation = Some("capability.receipt".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::FetchCapabilityReceipt {
                                operation_key: self.receipt_operation_key_input.trim().to_string(),
                                extension_id: self.receipt_extension_id_input.trim().to_string(),
                            });
                    }
                    if ui
                        .add_enabled(!busy_mgr && rc_ok, egui::Button::new("Reconcile Capability"))
                        .clicked()
                    {
                        let idem = self.next_idempotency_key("capability_reconcile");
                        self.pending_operation = Some("capability.reconcile".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::ReconcileCapabilities {
                                extension_id: self.receipt_extension_id_input.trim().to_string(),
                                operation_id: Some(
                                    self.receipt_operation_key_input.trim().to_string(),
                                ),
                                idempotency_key: idem,
                                mark_not_executed_if_absent: true,
                            });
                    }
                });
            });
            if let Some(BisectSessionStep::PendingProbe {
                candidate_ids,
                step_number,
                ..
            }) = self.interactive_bisect_step.clone()
            {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "Interactive Bisect Step {step_number} (read-only): [{}]",
                        candidate_ids.join(", ")
                    ));
                    if ui.button("Mark Good").clicked()
                        && let Some(next_step) =
                            self.submit_interactive_bisect_verdict(BisectUserVerdict::Good)
                    {
                        telemetry.last_bisect_summary = Some(format!("{next_step:?}"));
                    }
                    if ui.button("Mark Bad").clicked()
                        && let Some(next_step) =
                            self.submit_interactive_bisect_verdict(BisectUserVerdict::Bad)
                    {
                        telemetry.last_bisect_summary = Some(format!("{next_step:?}"));
                    }
                    if ui.button("Mark Indeterminate").clicked()
                        && let Some(next_step) =
                            self.submit_interactive_bisect_verdict(BisectUserVerdict::Indeterminate)
                    {
                        telemetry.last_bisect_summary = Some(format!("{next_step:?}"));
                    }
                });
            }
        });

        if let Some(pending) = &self.pending_operation {
            ui.label(RichText::new(format!("Pending server operation: {pending}…")).italics());
        }

        // Studio 2.0 Authoring Controls (Async backend transport; zero hardcoded fallback payloads)
        ui.group(|ui| {
            ui.label(RichText::new("Studio 2.0 Authoring (Tier 0 / Tier 1 Declarative)").strong());
            ui.horizontal(|ui| {
                ui.label("Prompt:");
                ui.text_edit_singleline(&mut self.prompt_input);
            });
            ui.horizontal(|ui| {
                ui.label("Base SHA-256 (CAS):");
                ui.text_edit_singleline(&mut self.expected_base_artifact_sha256);
            });
            ui.horizontal_wrapped(|ui| {
                let busy = self.pending_operation.is_some();
                if ui
                    .add_enabled(
                        !busy && !self.prompt_input.trim().is_empty(),
                        egui::Button::new("Generate Draft"),
                    )
                    .clicked()
                {
                    let idem = self.next_idempotency_key("generate");
                    self.pending_operation = Some("studio.generate".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::Generate {
                            package_kind: "client-ui".to_string(),
                            prompt: self.prompt_input.trim().to_string(),
                            target_slot: Some("workspace.panels".to_string()),
                            idempotency_key: idem,
                        });
                }
                if ui
                    .add_enabled(
                        !busy
                            && self.active_draft_release_id.is_some()
                            && !self.expected_base_artifact_sha256.trim().is_empty()
                            && !self.prompt_input.trim().is_empty(),
                        egui::Button::new("CAS Patch Draft"),
                    )
                    .clicked()
                    && let Some(base_release_id) = self.active_draft_release_id.clone()
                {
                    let idem = self.next_idempotency_key("patch");
                    self.pending_operation = Some("studio.patch".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::PatchCas {
                            base_release_id,
                            expected_base_artifact_sha256: self
                                .expected_base_artifact_sha256
                                .trim()
                                .to_string(),
                            prompt: self.prompt_input.trim().to_string(),
                            idempotency_key: idem,
                        });
                }
                let approve_info = self
                    .draft
                    .as_ref()
                    .zip(self.active_draft_release_id.as_ref())
                    .map(|(d, rid)| {
                        let caps = d
                            .validated_manifest
                            .as_ref()
                            .map(|m| m.capabilities.clone())
                            .unwrap_or_default();
                        (rid.clone(), d.artifact_sha256.clone(), caps)
                    });
                if let Some((release_id, digest, caps)) = approve_info {
                    if ui
                        .add_enabled(!busy, egui::Button::new("Approve Draft"))
                        .clicked()
                    {
                        let idem = self.next_idempotency_key("approve");
                        self.pending_operation = Some("release.approve".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::Approve {
                                release_id: release_id.clone(),
                                expected_artifact_sha256: digest.clone(),
                                approved_capabilities: caps,
                                idempotency_key: idem,
                            });
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new("Activate Draft"))
                        .clicked()
                    {
                        let idem = self.next_idempotency_key("activate");
                        self.pending_operation = Some("release.activate".to_string());
                        telemetry
                            .dispatched_commands
                            .push(StudioV2Command::Activate {
                                release_id,
                                expected_artifact_sha256: digest,
                                expected_config_revision: self.config_revision,
                                idempotency_key: idem,
                            });
                    }
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Sync State"))
                    .clicked()
                {
                    self.pending_operation = Some("devices.sync".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::SyncDevice {
                            device_id: "desktop-egui".to_string(),
                            applied_config_revision: self.config_revision,
                            applied_revocation_epoch: self.revocation_epoch,
                            safe_mode_active: self.safe_start.in_safe_mode,
                        });
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Promote LKG"))
                    .clicked()
                {
                    let idem = self.next_idempotency_key("promote_lkg");
                    self.pending_operation = Some("lkg.promote".to_string());
                    telemetry
                        .dispatched_commands
                        .push(StudioV2Command::PromoteLkg {
                            expected_config_revision: self.config_revision,
                            idempotency_key: idem,
                        });
                }
            });
        });

        // Studio 2.0 Draft Preview section
        if let Some(draft) = &self.draft {
            ui.group(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Studio 2.0 Draft ({:?}) sha256={}",
                        draft.phase,
                        &draft.artifact_sha256[..draft.artifact_sha256.len().min(12)]
                    ))
                    .strong(),
                );
                if let Some(manifest) = &draft.validated_manifest {
                    for surf in &manifest.surfaces {
                        let out = render_surface_v2(
                            ui,
                            surf,
                            &self.theme_v2,
                            &mut self.surface_preview_state,
                        );
                        telemetry.preview_rendered_nodes += out.rendered_nodes;
                    }
                }
                for err in &draft.validation_errors {
                    ui.label(
                        RichText::new(format!("Validation error: {err}")).color(egui::Color32::RED),
                    );
                }
            });
        }

        telemetry
    }
}

#[cfg(test)]
mod r12_final_receipt_tests {
    use super::*;

    #[test]
    fn r12_final_desktop_capability_receipt_verification_and_fail_closed() {
        let mut ctrl = DesktopStudioV2Controller::default();

        // Valid COMMITTED_SUCCESS receipt
        let ok_outcome = StudioV2CommandOutcome {
            operation: "capability.receipt".to_string(),
            payload: serde_json::json!({
                "expectedOperationKey": "idem-v2c-desk-1",
                "expectedExtensionId": "ext.desk",
                "receipt": {
                    "status": "COMMITTED",
                    "outcomeClassification": "COMMITTED_SUCCESS",
                    "operationName": "ui.v2.capability",
                    "operationKey": "idem-v2c-desk-1",
                    "extensionId": "ext.desk",
                    "httpStatus": 200,
                    "authoritativeProof": true
                }
            }),
            confirmation_generation: None,
            operation_id: Some("idem-v2c-desk-1".to_string()),
        };
        ctrl.apply_server_outcome(&ok_outcome);
        assert!(
            ctrl.status_message
                .as_deref()
                .unwrap_or_default()
                .contains("confirmed committed")
        );

        // Mismatched extensionId MUST reject fail-closed
        let bad_ext_outcome = StudioV2CommandOutcome {
            operation: "capability.receipt".to_string(),
            payload: serde_json::json!({
                "expectedOperationKey": "idem-v2c-desk-1",
                "expectedExtensionId": "ext.desk",
                "receipt": {
                    "status": "COMMITTED",
                    "outcomeClassification": "COMMITTED_SUCCESS",
                    "operationName": "ui.v2.capability",
                    "operationKey": "idem-v2c-desk-1",
                    "extensionId": "ext.wrong",
                    "httpStatus": 200,
                    "authoritativeProof": true
                }
            }),
            confirmation_generation: None,
            operation_id: Some("idem-v2c-desk-1".to_string()),
        };
        ctrl.apply_server_outcome(&bad_ext_outcome);
        assert!(
            ctrl.status_message
                .as_deref()
                .unwrap_or_default()
                .contains("rejected (fail-closed)")
        );

        // COMMITTED_FAILURE must NEVER report committed success
        let fail_outcome = StudioV2CommandOutcome {
            operation: "capability.receipt".to_string(),
            payload: serde_json::json!({
                "expectedOperationKey": "idem-v2c-desk-1",
                "expectedExtensionId": "ext.desk",
                "receipt": {
                    "status": "COMMITTED",
                    "outcomeClassification": "COMMITTED_FAILURE",
                    "operationName": "ui.v2.capability",
                    "operationKey": "idem-v2c-desk-1",
                    "extensionId": "ext.desk",
                    "httpStatus": 422,
                    "authoritativeProof": true
                }
            }),
            confirmation_generation: None,
            operation_id: Some("idem-v2c-desk-1".to_string()),
        };
        ctrl.apply_server_outcome(&fail_outcome);
        assert!(
            ctrl.status_message
                .as_deref()
                .unwrap_or_default()
                .contains("confirmed failure")
        );
    }
}

#[cfg(test)]
mod spec_gap_0093_desktop_marketplace_tests {
    use super::*;

    #[test]
    fn desktop_marketplace_list_search_uninstall_export_and_preview_reconcile() {
        let mut ctrl = DesktopStudioV2Controller::default();

        // 1. Reconcile marketplace.list outcome
        let list_outcome = StudioV2CommandOutcome {
            operation: "marketplace.list".to_string(),
            payload: serde_json::json!({
                "packages": [
                    {
                        "packageId": "pkg.context-meter",
                        "extensionId": "ext.context-meter",
                        "displayName": "Context Meter",
                        "version": "2.1.0",
                        "summary": "Live token meter",
                        "tier": 1,
                        "publisher": "aiagent-official",
                        "signed": true,
                        "releaseId": "rel-cm-1"
                    },
                    {
                        "packageId": "pkg.budget-alert",
                        "extensionId": "ext.budget-alert",
                        "displayName": "Budget Alert",
                        "version": "1.0.0",
                        "summary": "Spend threshold notifier",
                        "tier": 1,
                        "publisher": "community",
                        "signed": false,
                        "releaseId": "rel-ba-1"
                    }
                ]
            }),
            confirmation_generation: None,
            operation_id: None,
        };
        ctrl.apply_server_outcome(&list_outcome);
        assert_eq!(ctrl.marketplace_packages.len(), 2);
        assert!(ctrl.marketplace_packages[0].installed);
        assert!(!ctrl.marketplace_packages[1].installed);

        // 2. Filter marketplace search
        ctrl.marketplace_search_query = "budget".to_string();
        let filtered = ctrl.filtered_marketplace_packages();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].package_id, "pkg.budget-alert");

        // 3. Reconcile release.export
        let export_outcome = StudioV2CommandOutcome {
            operation: "release.export".to_string(),
            payload: serde_json::json!({
                "bundleVersion": 2,
                "releaseId": "rel-cm-1",
                "signature": "sig-abc"
            }),
            confirmation_generation: None,
            operation_id: None,
        };
        ctrl.apply_server_outcome(&export_outcome);
        assert!(
            ctrl.last_exported_bundle_json
                .as_deref()
                .unwrap_or("")
                .contains("sig-abc")
        );

        // 4. Reconcile compose.preview
        let preview_outcome = StudioV2CommandOutcome {
            operation: "compose.preview".to_string(),
            payload: serde_json::json!({
                "hasBlocked": false,
                "diagnostics": []
            }),
            confirmation_generation: None,
            operation_id: None,
        };
        ctrl.apply_server_outcome(&preview_outcome);
        assert!(
            ctrl.last_preview_summary
                .as_deref()
                .unwrap_or("")
                .contains("blocked=false")
        );

        // 5. Reconcile extension.uninstall
        let uninstall_outcome = StudioV2CommandOutcome {
            operation: "extension.uninstall".to_string(),
            payload: serde_json::json!({
                "extensionId": "ext.context-meter",
                "configRevision": 9,
                "revocationEpoch": 4,
                "storagePurged": true
            }),
            confirmation_generation: None,
            operation_id: Some("idem-uninst-1".to_string()),
        };
        ctrl.apply_server_outcome(&uninstall_outcome);
        assert_eq!(ctrl.config_revision, 9);
        assert_eq!(ctrl.revocation_epoch, 4);
        assert!(
            !ctrl
                .candidates
                .iter()
                .any(|c| c.manifest.extension_id == "ext.context-meter")
        );
        assert!(!ctrl.marketplace_packages[0].installed);
    }

    #[test]
    fn desktop_render_renders_marketplace_and_lifecycle_without_panic() {
        let mut ctrl = DesktopStudioV2Controller::default();
        ctrl.marketplace_packages
            .push(DesktopMarketplacePackageItem {
                package_id: "pkg.sample".to_string(),
                extension_id: "ext.sample".to_string(),
                display_name: "Sample Extension".to_string(),
                version: "1.0.0".to_string(),
                summary: "Sample summary".to_string(),
                tier: 1,
                publisher: "official".to_string(),
                signed: true,
                installed: false,
                release_id: Some("rel-sample".to_string()),
            });
        let ctx = egui::Context::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let telemetry = ctrl.render(ui);
            assert!(telemetry.active_extension_count > 0);
        });
        out.textures_delta.clear();
    }
}
