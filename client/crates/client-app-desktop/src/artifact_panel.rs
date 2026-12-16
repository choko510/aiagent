use client_core::product_workspace::{
    ArtifactComparisonSnapshot, ArtifactErrorDetail, ArtifactJobProgress,
    ArtifactRepairStateSnapshot, ArtifactVersionItem,
};
use client_render_egui::{ArtifactImageCache, to_color32};
use client_runtime::artifact::{
    ArtifactRevisionDraft, ArtifactRevisionScope, build_revision_request_json,
    parse_artifact_compare_response, parse_artifact_detail_response, parse_artifact_error_detail,
};
use client_theme::ProtectedShellInvariants;
use client_view_model::{WorkspaceHubAction, WorkspaceHubViewModel};
use egui::{CornerRadius, Frame, Margin, RichText, Stroke};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::fmt;
use std::path::PathBuf;

pub const DEFAULT_MAX_ARTIFACT_PREVIEW_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB
pub const DEFAULT_MAX_ARTIFACT_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
pub const MAX_SAFE_TEXT_PREVIEW_CHARS: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactProjection {
    PlainText {
        text: String,
        truncated: bool,
    },
    Code {
        language: String,
        source: String,
        truncated: bool,
    },
    Markdown {
        heading_count: usize,
        line_count: usize,
        preview_text: String,
        truncated: bool,
    },
    ImageMetadata {
        mime_type: String,
        byte_length: u64,
        width: Option<u32>,
        height: Option<u32>,
        sha256: Option<String>,
    },
    IsolatedHtmlNotice {
        mime_type: String,
        byte_length: u64,
        safe_text_excerpt: String,
        notice: String,
    },
    TooLarge {
        byte_length: u64,
        max_bytes: u64,
    },
    UnsupportedBinary {
        mime_type: String,
        byte_length: u64,
    },
}

impl ArtifactProjection {
    #[must_use]
    pub const fn executes_raw_html_or_js(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPanelItem {
    pub artifact_id: String,
    pub file_name: String,
    pub mime_type: String,
    pub byte_length: u64,
    pub sha256: Option<String>,
    pub projection: Option<ArtifactProjection>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDownloadPolicy {
    pub max_download_bytes: u64,
    pub authorized: bool,
    pub auth_denial_reason: Option<String>,
}

impl Default for ArtifactDownloadPolicy {
    fn default() -> Self {
        Self {
            max_download_bytes: DEFAULT_MAX_ARTIFACT_DOWNLOAD_BYTES,
            authorized: false,
            auth_denial_reason: Some("authentication required".to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDownloadIntent {
    pub artifact_id: String,
    pub file_name: String,
    pub mime_type: String,
    pub byte_length: u64,
    pub requires_user_save_dialog: bool,
    pub confirmed_destination: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactDownloadError {
    Unauthorized(String),
    ExceedsMaxSize { byte_length: u64, max_bytes: u64 },
    DestinationConfirmationRequired,
}

impl fmt::Display for ArtifactDownloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(reason) => write!(f, "download unauthorized: {reason}"),
            Self::ExceedsMaxSize {
                byte_length,
                max_bytes,
            } => write!(
                f,
                "artifact size {byte_length} bytes exceeds download limit {max_bytes} bytes"
            ),
            Self::DestinationConfirmationRequired => {
                write!(f, "user must select and confirm a destination path")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactPanelAction {
    SelectArtifact {
        artifact_id: String,
    },
    RequestPreview {
        artifact_id: String,
    },
    RequestDownloadSaveDialog {
        artifact_id: String,
        file_name: String,
        byte_length: u64,
    },
    ConfirmedDownload(ArtifactDownloadIntent),
    OpenIsolatedViewer {
        artifact_id: String,
    },
    FetchArtifactDetail {
        artifact_id: String,
    },
    SubmitRevision {
        artifact_id: String,
        request_json: serde_json::Value,
    },
    CompareVersions {
        base_artifact_id: String,
        other_artifact_id: String,
    },
    RollbackVersion {
        artifact_id: String,
        target_artifact_id: String,
    },
    CancelActiveJob {
        job_id: Option<String>,
    },
    ClearErrorDetail,
}

#[derive(Debug, Clone)]
pub struct ArtifactPanelState {
    pub artifacts: Vec<ArtifactPanelItem>,
    pub selected_artifact_id: Option<String>,
    pub max_preview_bytes: u64,
    pub download_policy: ArtifactDownloadPolicy,
    pub pending_save_destination: Option<PathBuf>,
    pub last_download_error: Option<String>,
    pub image_cache: RefCell<ArtifactImageCache>,
    pub locale_ja: bool,
}

impl Default for ArtifactPanelState {
    fn default() -> Self {
        Self {
            artifacts: Vec::new(),
            selected_artifact_id: None,
            max_preview_bytes: DEFAULT_MAX_ARTIFACT_PREVIEW_BYTES,
            download_policy: ArtifactDownloadPolicy::default(),
            pending_save_destination: None,
            last_download_error: None,
            image_cache: RefCell::new(ArtifactImageCache::new()),
            locale_ja: false,
        }
    }
}

impl ArtifactPanelState {
    /// Registers encoded image bytes (PNG/BMP/Netpbm) for real `egui::TextureHandle` preview.
    pub fn register_image_bytes(&self, artifact_id: impl Into<String>, bytes: Vec<u8>) {
        self.image_cache
            .borrow_mut()
            .register_bytes(artifact_id, bytes);
    }
}

#[derive(Debug, Clone, Default)]
pub struct ArtifactPanelTelemetry {
    pub actions: Vec<ArtifactPanelAction>,
    pub rendered_artifact_count: usize,
    pub isolated_html_notice_shown: bool,
    pub too_large_notice_shown: bool,
    pub download_button_enabled: bool,
    pub revision_composer_shown: bool,
    pub version_history_count: usize,
    pub comparison_shown: bool,
    pub repair_state_shown: bool,
    pub job_progress_shown: bool,
    pub error_detail_shown: bool,
    pub rendered_image_texture_count: usize,
    pub image_error_count: usize,
}

#[must_use]
pub fn is_active_html_or_script(file_name: &str, mime_type: &str) -> bool {
    let mime = mime_type.trim().to_ascii_lowercase();
    let name = file_name.trim().to_ascii_lowercase();
    matches!(
        mime.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "text/javascript"
            | "application/javascript"
            | "image/svg+xml"
    ) || name.ends_with(".html")
        || name.ends_with(".htm")
        || name.ends_with(".xhtml")
        || name.ends_with(".js")
        || name.ends_with(".mjs")
        || name.ends_with(".svg")
}

#[must_use]
pub fn project_artifact_safely(
    file_name: &str,
    mime_type: &str,
    bytes: &[u8],
    total_byte_length: u64,
    max_preview_bytes: u64,
    sha256: Option<&str>,
) -> ArtifactProjection {
    let observed_len = total_byte_length.max(bytes.len() as u64);
    if observed_len > max_preview_bytes {
        return ArtifactProjection::TooLarge {
            byte_length: observed_len,
            max_bytes: max_preview_bytes,
        };
    }

    if is_active_html_or_script(file_name, mime_type) {
        let (excerpt, _) = bounded_utf8_preview(bytes, 4096);
        return ArtifactProjection::IsolatedHtmlNotice {
            mime_type: mime_type.to_string(),
            byte_length: observed_len,
            safe_text_excerpt: excerpt,
            notice: "Raw HTML/JS execution is strictly disabled in native UI. Safe plain-text excerpt shown; use an isolated sandbox viewer to inspect rendered output.".to_string(),
        };
    }

    let mime_lower = mime_type.trim().to_ascii_lowercase();
    let name_lower = file_name.trim().to_ascii_lowercase();

    if mime_lower.starts_with("image/") {
        let dims = parse_basic_image_dims(bytes);
        return ArtifactProjection::ImageMetadata {
            mime_type: mime_type.to_string(),
            byte_length: observed_len,
            width: dims.map(|d| d.0),
            height: dims.map(|d| d.1),
            sha256: sha256.map(str::to_string),
        };
    }

    if mime_lower == "text/markdown"
        || name_lower.ends_with(".md")
        || name_lower.ends_with(".markdown")
    {
        let (preview_text, truncated) = bounded_utf8_preview(bytes, MAX_SAFE_TEXT_PREVIEW_CHARS);
        let heading_count = preview_text
            .lines()
            .filter(|l| l.trim_start().starts_with('#'))
            .count();
        let line_count = preview_text.lines().count();
        return ArtifactProjection::Markdown {
            heading_count,
            line_count,
            preview_text,
            truncated,
        };
    }

    if let Some(lang) = detect_code_language(&name_lower, &mime_lower) {
        let (source, truncated) = bounded_utf8_preview(bytes, MAX_SAFE_TEXT_PREVIEW_CHARS);
        return ArtifactProjection::Code {
            language: lang.to_string(),
            source,
            truncated,
        };
    }

    if mime_lower.starts_with("text/")
        || name_lower.ends_with(".txt")
        || name_lower.ends_with(".log")
    {
        let (text, truncated) = bounded_utf8_preview(bytes, MAX_SAFE_TEXT_PREVIEW_CHARS);
        return ArtifactProjection::PlainText { text, truncated };
    }

    ArtifactProjection::UnsupportedBinary {
        mime_type: mime_type.to_string(),
        byte_length: observed_len,
    }
}

pub fn validate_download_intent(
    item: &ArtifactPanelItem,
    policy: &ArtifactDownloadPolicy,
    confirmed_destination: Option<PathBuf>,
) -> Result<ArtifactDownloadIntent, ArtifactDownloadError> {
    if !policy.authorized {
        return Err(ArtifactDownloadError::Unauthorized(
            policy
                .auth_denial_reason
                .clone()
                .unwrap_or_else(|| "session not authorized".to_string()),
        ));
    }
    if item.byte_length > policy.max_download_bytes {
        return Err(ArtifactDownloadError::ExceedsMaxSize {
            byte_length: item.byte_length,
            max_bytes: policy.max_download_bytes,
        });
    }
    let dest =
        confirmed_destination.ok_or(ArtifactDownloadError::DestinationConfirmationRequired)?;
    if dest.as_os_str().is_empty() {
        return Err(ArtifactDownloadError::DestinationConfirmationRequired);
    }
    Ok(ArtifactDownloadIntent {
        artifact_id: item.artifact_id.clone(),
        file_name: item.file_name.clone(),
        mime_type: item.mime_type.clone(),
        byte_length: item.byte_length,
        requires_user_save_dialog: true,
        confirmed_destination: Some(dest),
    })
}

fn bounded_utf8_preview(bytes: &[u8], max_chars: usize) -> (String, bool) {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            return (out, true);
        }
        out.push(ch);
    }
    (out, false)
}

fn detect_code_language<'a>(name_lower: &str, mime_lower: &str) -> Option<&'a str> {
    if name_lower.ends_with(".rs") {
        Some("rust")
    } else if name_lower.ends_with(".py") {
        Some("python")
    } else if name_lower.ends_with(".ts") || name_lower.ends_with(".tsx") {
        Some("typescript")
    } else if name_lower.ends_with(".json") || mime_lower == "application/json" {
        Some("json")
    } else if name_lower.ends_with(".toml") {
        Some("toml")
    } else if name_lower.ends_with(".yaml") || name_lower.ends_with(".yml") {
        Some("yaml")
    } else {
        None
    }
}

fn parse_basic_image_dims(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some((w, h));
    }
    None
}

pub fn render_artifact_panel(
    ui: &mut egui::Ui,
    state: &ArtifactPanelState,
    invariants: &ProtectedShellInvariants,
) -> ArtifactPanelTelemetry {
    let mut telemetry = ArtifactPanelTelemetry::default();
    let pal = invariants.palette;

    ui.heading("Artifacts (Typed Safe Preview & Download)");
    ui.label(format!("Preview cap: {} bytes", state.max_preview_bytes));
    if state.artifacts.is_empty() {
        ui.label("No artifacts available.");
        return telemetry;
    }

    ui.horizontal_wrapped(|ui| {
        for item in &state.artifacts {
            telemetry.rendered_artifact_count += 1;
            let selected = state.selected_artifact_id.as_deref() == Some(item.artifact_id.as_str());
            if ui
                .selectable_label(
                    selected,
                    format!("{} ({} B)", item.file_name, item.byte_length),
                )
                .clicked()
            {
                telemetry.actions.push(ArtifactPanelAction::SelectArtifact {
                    artifact_id: item.artifact_id.clone(),
                });
            }
        }
    });

    let selected = state
        .selected_artifact_id
        .as_deref()
        .and_then(|id| state.artifacts.iter().find(|a| a.artifact_id == id))
        .or_else(|| state.artifacts.first());

    if let Some(item) = selected {
        ui.add_space(6.0);
        ui.label(format!(
            "File: {} | MIME: {} | Size: {} bytes",
            item.file_name, item.mime_type, item.byte_length
        ));

        match &item.projection {
            None => {
                if ui.button("Load Safe Preview").clicked() {
                    telemetry.actions.push(ArtifactPanelAction::RequestPreview {
                        artifact_id: item.artifact_id.clone(),
                    });
                }
            }
            Some(ArtifactProjection::PlainText { text, truncated }) => {
                ui.monospace(text);
                if *truncated {
                    ui.label("(Preview truncated)");
                }
            }
            Some(ArtifactProjection::Code {
                language,
                source,
                truncated,
            }) => {
                ui.label(format!("Language: {language}"));
                ui.monospace(source);
                if *truncated {
                    ui.label("(Code preview truncated)");
                }
            }
            Some(ArtifactProjection::Markdown {
                heading_count,
                line_count,
                preview_text,
                truncated,
            }) => {
                ui.label(format!(
                    "Markdown ({heading_count} headings, {line_count} lines)"
                ));
                ui.monospace(preview_text);
                if *truncated {
                    ui.label("(Markdown preview truncated)");
                }
            }
            Some(ArtifactProjection::ImageMetadata {
                mime_type,
                byte_length,
                width,
                height,
                sha256,
            }) => {
                let mut cache = state.image_cache.borrow_mut();
                if cache.has_artifact(&item.artifact_id) {
                    match cache.get_or_load_texture(ui.ctx(), &item.artifact_id) {
                        Ok(tex) => {
                            let nat_w = (tex.size[0] as f32).max(1.0);
                            let nat_h = (tex.size[1] as f32).max(1.0);
                            let max_w = ui.available_width().clamp(64.0, 480.0);
                            let max_h = 360.0_f32;
                            let scale = (max_w / nat_w).min(max_h / nat_h).min(1.0);
                            let display_size =
                                egui::vec2((nat_w * scale).max(1.0), (nat_h * scale).max(1.0));
                            ui.add(
                                egui::Image::new((tex.handle.id(), display_size))
                                    .alt_text(&item.file_name),
                            );
                            telemetry.rendered_image_texture_count += 1;
                        }
                        Err(err) => {
                            telemetry.image_error_count += 1;
                            ui.label(
                                RichText::new(err.localized_message(state.locale_ja))
                                    .strong()
                                    .color(to_color32(pal.stop_fg)),
                            );
                        }
                    }
                }
                ui.label(if state.locale_ja {
                    format!(
                        "画像メタデータ: {mime_type}, {byte_length} バイト, 解像度={:?}x{:?}, sha256={}",
                        width,
                        height,
                        sha256.as_deref().unwrap_or("n/a")
                    )
                } else {
                    format!(
                        "Image Metadata: {mime_type}, {byte_length} bytes, dims={:?}x{:?}, sha256={}",
                        width,
                        height,
                        sha256.as_deref().unwrap_or("n/a")
                    )
                });
            }
            Some(ArtifactProjection::IsolatedHtmlNotice {
                mime_type,
                byte_length,
                safe_text_excerpt,
                notice,
            }) => {
                telemetry.isolated_html_notice_shown = true;
                Frame::new()
                    .fill(to_color32(pal.shell_bg))
                    .stroke(Stroke::new(1.5, to_color32(pal.focus_ring)))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(notice)
                                .strong()
                                .color(to_color32(pal.shell_text)),
                        );
                        ui.label(format!("MIME: {mime_type} ({byte_length} bytes)"));
                        ui.monospace(safe_text_excerpt);
                        if ui
                            .button(if state.locale_ja {
                                "隔離ビューアーで開く"
                            } else {
                                "Open in Isolated Viewer"
                            })
                            .clicked()
                        {
                            telemetry
                                .actions
                                .push(ArtifactPanelAction::OpenIsolatedViewer {
                                    artifact_id: item.artifact_id.clone(),
                                });
                        }
                    });
            }
            Some(ArtifactProjection::TooLarge {
                byte_length,
                max_bytes,
            }) => {
                telemetry.too_large_notice_shown = true;
                ui.label(format!(
                    "Preview disabled: {byte_length} bytes exceeds preview limit ({max_bytes} bytes)."
                ));
            }
            Some(ArtifactProjection::UnsupportedBinary {
                mime_type,
                byte_length,
            }) => {
                ui.label(format!(
                    "Binary artifact ({mime_type}, {byte_length} bytes) — preview not available."
                ));
            }
        }

        ui.add_space(6.0);
        let size_ok = item.byte_length <= state.download_policy.max_download_bytes;
        let can_request_download = state.download_policy.authorized && size_ok;
        telemetry.download_button_enabled = can_request_download;

        if !state.download_policy.authorized {
            ui.label(format!(
                "Download locked: {}",
                state
                    .download_policy
                    .auth_denial_reason
                    .as_deref()
                    .unwrap_or("unauthorized")
            ));
        } else if !size_ok {
            ui.label(format!(
                "Download blocked: {} bytes exceeds max download limit ({} bytes).",
                item.byte_length, state.download_policy.max_download_bytes
            ));
        } else {
            ui.horizontal(|ui| {
                if ui.button("Choose Save Location & Download...").clicked() {
                    telemetry
                        .actions
                        .push(ArtifactPanelAction::RequestDownloadSaveDialog {
                            artifact_id: item.artifact_id.clone(),
                            file_name: item.file_name.clone(),
                            byte_length: item.byte_length,
                        });
                }
                if let Some(dest) = &state.pending_save_destination
                    && ui
                        .button(format!("Confirm Save to {}", dest.display()))
                        .clicked()
                    && let Ok(intent) =
                        validate_download_intent(item, &state.download_policy, Some(dest.clone()))
                {
                    telemetry
                        .actions
                        .push(ArtifactPanelAction::ConfirmedDownload(intent));
                }
            });
        }

        if let Some(err) = &state.last_download_error {
            ui.label(format!("Download error: {err}"));
        }
    }

    telemetry
}

/// Target scope selector for the desktop R12 revision composer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesktopRevisionScopeKind {
    #[default]
    Full,
    Slide,
    Page,
    Section,
    Sheet,
}

impl DesktopRevisionScopeKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Full => "Full Document",
            Self::Slide => "Slide (PPTX)",
            Self::Page => "Page (PDF/DOCX)",
            Self::Section => "Section (HTML/DOCX/PDF)",
            Self::Sheet => "Sheet / Cell (XLSX)",
        }
    }

    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Full,
            Self::Slide,
            Self::Page,
            Self::Section,
            Self::Sheet,
        ]
    }
}

/// Complete R12 desktop artifact workspace state combining safe preview/download
/// with targeted revision composer, version lineage, comparison diff, repair state,
/// active job progress/cancellation, and structured error details.
#[derive(Debug, Clone)]
pub struct ArtifactWorkspacePanelState {
    pub base: ArtifactPanelState,
    pub selected_format: String,
    pub versions: Vec<ArtifactVersionItem>,
    pub repair_state: Option<ArtifactRepairStateSnapshot>,
    pub comparison: Option<ArtifactComparisonSnapshot>,
    pub job_progress: Option<ArtifactJobProgress>,
    pub error_detail: Option<ArtifactErrorDetail>,
    pub last_revision_plan_summary: Option<String>,
    pub revision_instruction: String,
    pub revision_scope_kind: DesktopRevisionScopeKind,
    pub revision_target_index: u32,
    pub revision_sheet_name: String,
    pub revision_cell_ref: String,
    pub revision_target_title: String,
    pub revision_target_content: String,
}

impl Default for ArtifactWorkspacePanelState {
    fn default() -> Self {
        Self {
            base: ArtifactPanelState::default(),
            selected_format: String::new(),
            versions: Vec::new(),
            repair_state: None,
            comparison: None,
            job_progress: None,
            error_detail: None,
            last_revision_plan_summary: None,
            revision_instruction: String::new(),
            revision_scope_kind: DesktopRevisionScopeKind::Full,
            revision_target_index: 1,
            revision_sheet_name: String::new(),
            revision_cell_ref: String::new(),
            revision_target_title: String::new(),
            revision_target_content: String::new(),
        }
    }
}

impl ArtifactWorkspacePanelState {
    /// Applies a `GET /v1/artifacts/generated/{id}` response to populate version lineage
    /// and `repairState`.
    pub fn apply_detail_response(&mut self, raw_json: &str) -> Result<(), String> {
        let parsed = parse_artifact_detail_response(raw_json)?;
        self.base.selected_artifact_id = Some(parsed.artifact.id.clone());
        self.selected_format = parsed.artifact.kind.clone();
        self.versions = parsed.versions;
        self.repair_state = parsed.repair_state;
        self.error_detail = None;
        Ok(())
    }

    /// Applies a `GET /v1/artifacts/generated/{id}/compare?other_id=...` response.
    pub fn apply_compare_response(&mut self, raw_json: &str) -> Result<(), String> {
        let cmp = parse_artifact_compare_response(raw_json)?;
        self.comparison = Some(cmp);
        self.error_detail = None;
        Ok(())
    }

    /// Parses and surfaces a structured backend error response (e.g.
    /// `REVISION_NO_EFFECTIVE_CHANGE`, `UNSUPPORTED_REVISION_ELEMENT`).
    pub fn apply_error_response(&mut self, http_status: u16, raw_body: &str) {
        self.job_progress = None;
        self.error_detail = Some(parse_artifact_error_detail(http_status, raw_body));
    }

    /// Builds the `RevisionRequestV1` payload from the current composer fields.
    pub fn build_current_revision_request(&self) -> Result<serde_json::Value, String> {
        let scope = match self.revision_scope_kind {
            DesktopRevisionScopeKind::Full => ArtifactRevisionScope::Full,
            DesktopRevisionScopeKind::Slide => ArtifactRevisionScope::Slide {
                slide_number: self.revision_target_index,
            },
            DesktopRevisionScopeKind::Page => ArtifactRevisionScope::Page {
                page_index: self.revision_target_index,
            },
            DesktopRevisionScopeKind::Section => ArtifactRevisionScope::Section {
                section_index: self.revision_target_index,
            },
            DesktopRevisionScopeKind::Sheet => ArtifactRevisionScope::Sheet {
                sheet_name: self.revision_sheet_name.clone(),
                cell_ref: {
                    let c = self.revision_cell_ref.trim();
                    if c.is_empty() {
                        None
                    } else {
                        Some(c.to_owned())
                    }
                },
            },
        };
        let draft = ArtifactRevisionDraft {
            instruction: self.revision_instruction.clone(),
            scope,
            target_title: {
                let t = self.revision_target_title.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_owned())
                }
            },
            target_content: {
                let c = self.revision_target_content.trim();
                if c.is_empty() {
                    None
                } else {
                    Some(c.to_owned())
                }
            },
        };
        build_revision_request_json(&self.selected_format, &draft)
    }
}

/// Renders the full R12 desktop artifact workspace panel:
/// - Active job progress & cancel button
/// - Structured error detail banner
/// - Safe artifact preview & confirmed download controls
/// - Repair state & quality inspection summary
/// - Targeted revision composer (Full / Slide / Page / Section / Sheet+Cell)
/// - Version history list with active badge, Switch, Compare, and Rollback
/// - Structured version comparison diff summary
pub fn render_artifact_workspace_panel(
    ui: &mut egui::Ui,
    state: &mut ArtifactWorkspacePanelState,
    invariants: &ProtectedShellInvariants,
) -> ArtifactPanelTelemetry {
    let pal = invariants.palette;
    let mut telemetry = ArtifactPanelTelemetry::default();

    // 1. Active Job Progress & Cancellation
    if let Some(ref job) = state.job_progress {
        telemetry.job_progress_shown = true;
        Frame::new()
            .fill(to_color32(pal.shell_bg))
            .stroke(Stroke::new(1.0, to_color32(pal.focus_ring)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Processing ({}): {} [{}]",
                            job.operation, job.progress_label, job.status
                        ))
                        .strong()
                        .color(to_color32(pal.shell_text)),
                    );
                    if job.cancellable
                        && job.status == "running"
                        && ui.button("Cancel Job").clicked()
                    {
                        telemetry
                            .actions
                            .push(ArtifactPanelAction::CancelActiveJob {
                                job_id: job.job_id.clone(),
                            });
                    }
                });
            });
        ui.add_space(4.0);
    }

    // 2. Structured Error Detail Banner
    if let Some(ref err) = state.error_detail {
        telemetry.error_detail_shown = true;
        Frame::new()
            .fill(to_color32(pal.shell_bg))
            .stroke(Stroke::new(1.5, to_color32(pal.focus_ring)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("{}: {}", err.code, err.message))
                            .strong()
                            .color(to_color32(pal.shell_text)),
                    );
                    if err.retryable {
                        ui.label("[retryable]");
                    }
                    if !err.fields.is_empty() {
                        ui.label(format!("fields: {}", err.fields.join(", ")));
                    }
                    if ui.button("Dismiss").clicked() {
                        telemetry
                            .actions
                            .push(ArtifactPanelAction::ClearErrorDetail);
                    }
                });
            });
        ui.add_space(4.0);
    }

    // 3. Base Safe Preview & Download Panel
    let base_tel = render_artifact_panel(ui, &state.base, invariants);
    telemetry.rendered_artifact_count = base_tel.rendered_artifact_count;
    telemetry.isolated_html_notice_shown = base_tel.isolated_html_notice_shown;
    telemetry.too_large_notice_shown = base_tel.too_large_notice_shown;
    telemetry.download_button_enabled = base_tel.download_button_enabled;
    for act in base_tel.actions {
        if let ArtifactPanelAction::SelectArtifact { ref artifact_id } = act {
            telemetry
                .actions
                .push(ArtifactPanelAction::FetchArtifactDetail {
                    artifact_id: artifact_id.clone(),
                });
        }
        telemetry.actions.push(act);
    }

    let active_artifact_id = state
        .base
        .selected_artifact_id
        .clone()
        .or_else(|| state.base.artifacts.first().map(|a| a.artifact_id.clone()));

    // 4. Repair State & Quality Inspection
    if let Some(ref rs) = state.repair_state {
        telemetry.repair_state_shown = true;
        ui.add_space(6.0);
        ui.separator();
        ui.label(RichText::new("Repair & Quality Inspection").strong());
        ui.label(format!(
            "Status: {} | Inspection: {} | Rounds: {} | Defects Fixed: {} | Rejected: {}",
            rs.status,
            if rs.passed { "PASSED" } else { "FAILED" },
            rs.rounds_attempted,
            rs.defects_fixed,
            rs.rejected_count,
        ));
        for defect in &rs.defects {
            ui.monospace(format!("- {defect}"));
        }
    }

    // 5. Targeted Revision Composer (SPEC-GAP-0067)
    if let Some(ref aid) = active_artifact_id {
        telemetry.revision_composer_shown = true;
        ui.add_space(6.0);
        ui.separator();
        ui.label(RichText::new("Targeted Revision Composer").strong());
        if let Some(ref summary) = state.last_revision_plan_summary {
            ui.label(format!("Last applied revision: {summary}"));
        }

        ui.horizontal_wrapped(|ui| {
            ui.label("Target Scope:");
            for scope_opt in DesktopRevisionScopeKind::all() {
                if ui
                    .selectable_label(state.revision_scope_kind == *scope_opt, scope_opt.label())
                    .clicked()
                {
                    state.revision_scope_kind = *scope_opt;
                }
            }
        });

        match state.revision_scope_kind {
            DesktopRevisionScopeKind::Full => {}
            DesktopRevisionScopeKind::Slide
            | DesktopRevisionScopeKind::Page
            | DesktopRevisionScopeKind::Section => {
                ui.horizontal(|ui| {
                    ui.label("Target Index (1..100):");
                    ui.add(egui::DragValue::new(&mut state.revision_target_index).range(1..=100));
                });
            }
            DesktopRevisionScopeKind::Sheet => {
                ui.horizontal(|ui| {
                    ui.label("Sheet Name:");
                    ui.text_edit_singleline(&mut state.revision_sheet_name);
                    ui.label("Cell Ref (e.g. B2):");
                    ui.text_edit_singleline(&mut state.revision_cell_ref);
                });
            }
        }

        ui.horizontal(|ui| {
            ui.label("Instruction:");
            ui.text_edit_singleline(&mut state.revision_instruction);
        });
        ui.horizontal(|ui| {
            ui.label("Updated Title/Heading (optional):");
            ui.text_edit_singleline(&mut state.revision_target_title);
        });
        ui.label("Updated Content / Bullets / Cell Value (optional):");
        ui.text_edit_multiline(&mut state.revision_target_content);

        if ui.button("Apply Targeted Revision").clicked() {
            match state.build_current_revision_request() {
                Ok(req_json) => {
                    state.error_detail = None;
                    telemetry.actions.push(ArtifactPanelAction::SubmitRevision {
                        artifact_id: aid.clone(),
                        request_json: req_json,
                    });
                }
                Err(reason) => {
                    state.error_detail = Some(ArtifactErrorDetail {
                        code: "INVALID_REQUEST".to_owned(),
                        message: reason,
                        retryable: false,
                        fields: Vec::new(),
                    });
                }
            }
        }
    }

    // 6. Version History & Rollback
    if !state.versions.is_empty() {
        ui.add_space(6.0);
        ui.separator();
        ui.label(RichText::new(format!("Version History ({})", state.versions.len())).strong());
        let active_id_str = active_artifact_id.as_deref().unwrap_or("");
        for ver in &state.versions {
            telemetry.version_history_count += 1;
            let sha_prefix: String = ver.sha256.chars().take(12).collect();
            let active_label = if ver.is_active || ver.artifact_id == active_id_str {
                " [ACTIVE]"
            } else {
                ""
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "v{}{} | sha:{} | {} B | {}",
                    ver.version, active_label, sha_prefix, ver.byte_size, ver.created_at
                ));
                if !ver.is_active && !active_id_str.is_empty() && ver.artifact_id != active_id_str {
                    if ui.button(format!("Switch to v{}", ver.version)).clicked() {
                        telemetry.actions.push(ArtifactPanelAction::SelectArtifact {
                            artifact_id: ver.artifact_id.clone(),
                        });
                        telemetry
                            .actions
                            .push(ArtifactPanelAction::FetchArtifactDetail {
                                artifact_id: ver.artifact_id.clone(),
                            });
                    }
                    if ui.button(format!("Compare v{}", ver.version)).clicked() {
                        telemetry
                            .actions
                            .push(ArtifactPanelAction::CompareVersions {
                                base_artifact_id: active_id_str.to_owned(),
                                other_artifact_id: ver.artifact_id.clone(),
                            });
                    }
                    if ui.button(format!("Rollback to v{}", ver.version)).clicked() {
                        telemetry
                            .actions
                            .push(ArtifactPanelAction::RollbackVersion {
                                artifact_id: active_id_str.to_owned(),
                                target_artifact_id: ver.artifact_id.clone(),
                            });
                    }
                }
            });
        }
    }

    // 7. Version Comparison Diff Summary
    if let Some(ref cmp) = state.comparison {
        telemetry.comparison_shown = true;
        ui.add_space(6.0);
        ui.separator();
        ui.label(
            RichText::new(format!(
                "Version Comparison: v{} vs v{}",
                cmp.base_version, cmp.other_version
            ))
            .strong(),
        );
        ui.label(format!(
            "SHA-256 Changed: {} | Byte Delta: {:+} B | Title Changed: {} | Defect Delta: {:+}",
            cmp.sha256_changed, cmp.byte_size_delta, cmp.title_changed, cmp.defect_count_delta
        ));
        ui.label(format!(
            "Added: {}",
            if cmp.added_elements.is_empty() {
                "none".to_owned()
            } else {
                cmp.added_elements.join(", ")
            }
        ));
        ui.label(format!(
            "Modified: {}",
            if cmp.changed_elements.is_empty() {
                "none".to_owned()
            } else {
                cmp.changed_elements.join(", ")
            }
        ));
        ui.label(format!(
            "Removed: {}",
            if cmp.removed_elements.is_empty() {
                "none".to_owned()
            } else {
                cmp.removed_elements.join(", ")
            }
        ));
    }

    telemetry
}

/// Renders the shared Workspace Hub Artifact Handoff & Preview section on Desktop (`egui`)
/// directly from [`WorkspaceHubViewModel`] with full `ja`/`en` localization and zero fake success.
pub fn render_workspace_hub_handoff_section(
    ui: &mut egui::Ui,
    vm: &WorkspaceHubViewModel,
    invariants: &ProtectedShellInvariants,
) -> Vec<WorkspaceHubAction> {
    let mut actions = Vec::new();
    let ja = vm.locale.is_ja();
    let pal = invariants.palette;

    ui.heading(if ja {
        "ワークスペースハブ: ハンドオフ・アーティファクト"
    } else {
        "Workspace Hub: Handoff & Artifact Preview"
    });
    ui.label(&vm.platform_constraint_banner);

    if vm.development_execution.handoff_artifacts.is_empty() {
        ui.label(if ja {
            "ハンドオフ対象のアーティファクトはありません。"
        } else {
            "No handoff artifacts available."
        });
        return actions;
    }

    for art in &vm.development_execution.handoff_artifacts {
        Frame::new()
            .fill(to_color32(pal.shell_bg))
            .stroke(Stroke::new(1.0, to_color32(pal.shell_border)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} ({}, {} B) [{}]",
                            art.file_name, art.mime_type, art.byte_length, art.handoff_status
                        ))
                        .strong()
                        .color(to_color32(pal.shell_text)),
                    );
                    let target = art
                        .handoff_target
                        .clone()
                        .unwrap_or_else(|| "default".to_string());
                    let btn_label = if ja {
                        "承認してハンドオフ"
                    } else {
                        "Confirm Handoff"
                    };
                    if ui.button(btn_label).clicked() {
                        actions.push(WorkspaceHubAction::HandoffArtifact {
                            artifact_id: art.artifact_id.clone(),
                            target_channel: target,
                        });
                    }
                });
            });
    }
    actions
}

#[cfg(test)]
mod r12_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn desktop_r12_workspace_panel_renders_all_controls_and_builds_targeted_revisions() {
        let ctx = egui::Context::default();
        let invariants = ProtectedShellInvariants::builtin_default();
        let mut ws = ArtifactWorkspacePanelState::default();
        ws.base.artifacts.push(ArtifactPanelItem {
            artifact_id: "art-v2".into(),
            file_name: "deck.pptx".into(),
            mime_type: "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                .into(),
            byte_length: 4096,
            sha256: Some("abcdef1234567890".into()),
            projection: Some(ArtifactProjection::PlainText {
                text: "Slide 1: Overview".into(),
                truncated: false,
            }),
        });
        ws.base.download_policy = ArtifactDownloadPolicy {
            max_download_bytes: 1024 * 1024,
            authorized: true,
            auth_denial_reason: None,
        };
        ws.apply_detail_response(
            &json!({
                "artifact": {
                    "artifactId": "art-v2",
                    "version": 2,
                    "format": "pptx",
                    "fileName": "deck.pptx",
                    "mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    "byteSize": 4096,
                    "sha256": "abcdef1234567890",
                    "status": "ready",
                    "createdAt": "2026-12-12T01:00:00Z"
                },
                "manifest": {
                    "repairState": {
                        "originalArtifact": { "defectCount": 1, "passed": false },
                        "verifiedRevision": { "source": "repaired", "roundNumber": 1, "defectCount": 0, "passed": true },
                        "rejectedRevisions": [],
                        "roundsAttempted": 1,
                        "repaired": true,
                        "rolledBack": false
                    }
                },
                "inspection": { "passed": true, "defects": [] },
                "versions": [
                    { "artifactId": "art-v1", "version": 1, "fileName": "deck.pptx", "sha256": "111122223333", "byteSize": 3900, "status": "ready", "createdAt": "2026-12-12T00:00:00Z" },
                    { "artifactId": "art-v2", "version": 2, "fileName": "deck.pptx", "sha256": "abcdef123456", "byteSize": 4096, "status": "ready", "createdAt": "2026-12-12T01:00:00Z" }
                ]
            })
            .to_string(),
        )
        .expect("detail applied");

        ws.apply_compare_response(
            &json!({
                "baseArtifact": { "artifactId": "art-v2", "version": 2 },
                "otherArtifact": { "artifactId": "art-v1", "version": 1 },
                "sameVersionGroup": true,
                "sha256Changed": true,
                "byteSizeDelta": -196,
                "planDiff": {
                    "titleChanged": false,
                    "baseTitle": "Deck",
                    "otherTitle": "Deck",
                    "changedElements": ["slide:2"],
                    "addedElements": ["slide:3"],
                    "removedElements": []
                },
                "inspectionDiff": {
                    "basePassed": true,
                    "otherPassed": true,
                    "defectCountDelta": 0
                }
            })
            .to_string(),
        )
        .expect("compare applied");

        ws.job_progress = Some(ArtifactJobProgress {
            job_id: Some("job-7".into()),
            operation: "revise".into(),
            status: "running".into(),
            progress_label: "Updating slide 2".into(),
            cancellable: true,
        });
        ws.apply_error_response(
            422,
            r#"{"detail":{"error":"REVISION_NO_EFFECTIVE_CHANGE","message":"no change applied"}}"#,
        );
        // Restore running progress to verify both progress and error render cleanly
        ws.job_progress = Some(ArtifactJobProgress {
            job_id: Some("job-7".into()),
            operation: "revise".into(),
            status: "running".into(),
            progress_label: "Updating slide 2".into(),
            cancellable: true,
        });

        ws.revision_scope_kind = DesktopRevisionScopeKind::Slide;
        ws.revision_target_index = 2;
        ws.revision_instruction = "Update slide 2 revenue".into();
        ws.revision_target_title = "Q4 Revenue".into();
        ws.revision_target_content = "ARR +25%".into();
        let req = ws
            .build_current_revision_request()
            .expect("revision request built");
        assert_eq!(req["slideUpdates"][0]["slideNumber"], 2);
        assert_eq!(req["slideUpdates"][0]["slide"]["title"], "Q4 Revenue");

        let mut tel = ArtifactPanelTelemetry::default();
        let full = ctx.run_ui(egui::RawInput::default(), |ui| {
            tel = render_artifact_workspace_panel(ui, &mut ws, &invariants);
        });
        assert!(!full.shapes.is_empty());
        assert!(tel.revision_composer_shown);
        assert_eq!(tel.version_history_count, 2);
        assert!(tel.comparison_shown);
        assert!(tel.repair_state_shown);
        assert!(tel.job_progress_shown);
        assert!(tel.error_detail_shown);
        assert!(tel.download_button_enabled);
        full.drop_without_applying_deltas();
    }
}
