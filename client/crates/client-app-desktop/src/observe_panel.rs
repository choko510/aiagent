use crate::device_panel::UiLocale;
use client_render_egui::to_color32;
use client_theme::ProtectedShellInvariants;
use client_transport::observe_ws::ObserveTabInfoDto;
use client_transport::{
    DEFAULT_MAX_OBSERVE_FRAME_BYTES, ObserveClientCommand, ObserveFrameDecoder, ObserveFrameMeta,
    ObserveStatusMessage, TransportError,
};
use egui::{
    ColorImage, CornerRadius, Frame, Margin, RichText, Stroke, TextureHandle, TextureOptions,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};

pub const DEFAULT_MAX_OBSERVE_IMAGE_DIM: u32 = 4096;
pub const DEFAULT_MAX_OBSERVE_IMAGE_PIXELS: u64 = 4096 * 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObserveFreshness {
    Live,
    Stale,
    PrivacyBlocked,
    Revoked,
    Paused,
    #[default]
    Disconnected,
}

impl ObserveFreshness {
    #[must_use]
    pub const fn requires_immediate_wipe(self) -> bool {
        matches!(self, Self::Stale | Self::PrivacyBlocked | Self::Revoked)
    }

    #[must_use]
    pub fn from_status_str(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "LIVE" | "ACTIVE" | "STREAMING" => Self::Live,
            "STALE" => Self::Stale,
            "PRIVACY_BLOCKED" | "BLOCKED" => Self::PrivacyBlocked,
            "REVOKED" => Self::Revoked,
            "PAUSED" => Self::Paused,
            _ => Self::Disconnected,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Live => "LIVE",
            Self::Stale => "STALE",
            Self::PrivacyBlocked => "PRIVACY_BLOCKED",
            Self::Revoked => "REVOKED",
            Self::Paused => "PAUSED",
            Self::Disconnected => "DISCONNECTED",
        }
    }

    #[must_use]
    pub const fn localized_label(self, locale: UiLocale) -> &'static str {
        match (locale, self) {
            (UiLocale::Ja, Self::Live) => "ライブ配信中 (LIVE)",
            (UiLocale::Ja, Self::Stale) => "フレーム期限切れ (STALE)",
            (UiLocale::Ja, Self::PrivacyBlocked) => {
                "プライバシー保護により非表示 (PRIVACY_BLOCKED)"
            }
            (UiLocale::Ja, Self::Revoked) => "セッション失効 (REVOKED)",
            (UiLocale::Ja, Self::Paused) => "一時停止中 (PAUSED)",
            (UiLocale::Ja, Self::Disconnected) => "未接続 (DISCONNECTED)",
            (UiLocale::En, _) => self.label(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TakeoverTrustedUiState {
    #[default]
    Idle,
    AwaitingApproval {
        task_id: String,
        ticket_id: String,
        lease_id: String,
        approval_id: String,
    },
    Active {
        task_id: String,
        ticket_id: String,
        lease_id: String,
        approval_id: String,
        expires_at_ms: Option<u64>,
    },
    Aborted {
        reason: String,
    },
}

impl TakeoverTrustedUiState {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageDecodeLimits {
    pub max_encoded_bytes: usize,
    pub max_width: u32,
    pub max_height: u32,
    pub max_pixels: u64,
}

impl Default for ImageDecodeLimits {
    fn default() -> Self {
        Self {
            max_encoded_bytes: DEFAULT_MAX_OBSERVE_FRAME_BYTES,
            max_width: DEFAULT_MAX_OBSERVE_IMAGE_DIM,
            max_height: DEFAULT_MAX_OBSERVE_IMAGE_DIM,
            max_pixels: DEFAULT_MAX_OBSERVE_IMAGE_PIXELS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservePanelError {
    ProductionHardOff,
    SurfaceNotVisible,
    HumanTakeoverActive,
    TaskScopeMismatch,
    BlockedFreshness(ObserveFreshness),
    FrameTooLarge { len: usize, max: usize },
    InvalidImageDimensions { width: u32, height: u32 },
    UnsupportedOrCorruptImage(String),
    Transport(String),
}

impl fmt::Display for ObservePanelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProductionHardOff => write!(f, "observation disabled by production_hard_off"),
            Self::SurfaceNotVisible => {
                write!(
                    f,
                    "observation surface is hidden, minimized, or backgrounded"
                )
            }
            Self::HumanTakeoverActive => {
                write!(f, "observation blocked while human takeover is active")
            }
            Self::TaskScopeMismatch => write!(f, "frame task_id does not match scoped_task_id"),
            Self::BlockedFreshness(st) => {
                write!(f, "observation blocked in freshness state {}", st.label())
            }
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame size {len} exceeds limit {max}")
            }
            Self::InvalidImageDimensions { width, height } => {
                write!(f, "image dimensions {width}x{height} exceed safety bounds")
            }
            Self::UnsupportedOrCorruptImage(msg) => write!(f, "invalid image payload: {msg}"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

impl From<TransportError> for ObservePanelError {
    fn from(err: TransportError) -> Self {
        Self::Transport(err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservePanelAction {
    ClientCommand(ObserveClientCommand),
    RequestTakeover {
        task_id: String,
    },
    ConfirmTakeoverApproval {
        task_id: String,
        ticket_id: String,
        lease_id: String,
        approval_id: String,
    },
    ReleaseTakeover {
        task_id: String,
        lease_id: String,
    },
    AbortTakeover {
        task_id: String,
    },
    SwitchTab {
        session_id: String,
        subscription_id: String,
        tab_id: String,
    },
    Reconnect {
        session_id: String,
        task_id: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ObservePanelTelemetry {
    pub actions: Vec<ObservePanelAction>,
    pub wiped_on_render: bool,
    pub texture_present: bool,
    pub hard_off_banner_shown: bool,
    pub takeover_banner_shown: bool,
}

pub struct ObservePanelState {
    /// Fail-closed production hard-off flag (defaults to `true` = disabled).
    pub production_hard_off: bool,
    pub scoped_task_id: Option<String>,
    /// Strictly read-only observation channel (no input injection API).
    read_only: bool,
    pub freshness: ObserveFreshness,
    pub is_window_visible: bool,
    pub is_window_minimized: bool,
    pub is_backgrounded: bool,
    pub decoder: ObserveFrameDecoder,
    pub limits: ImageDecodeLimits,
    frame_bytes: Vec<u8>,
    latest_meta: Option<ObserveFrameMeta>,
    latest_color_image: Option<ColorImage>,
    texture: Option<TextureHandle>,
    pub takeover: TakeoverTrustedUiState,
    pub last_error: Option<String>,
    pub wipe_count: u64,
    pub locale: UiLocale,
    pub active_session_id: Option<String>,
    pub active_subscription_id: Option<String>,
    pub active_tab_id: Option<String>,
    pub available_tabs: Vec<ObserveTabInfoDto>,
    /// Explicit per-session user toggle so live observation never captures silently.
    pub explicit_user_toggle: bool,
}

impl Default for ObservePanelState {
    fn default() -> Self {
        Self {
            production_hard_off: !client_core::unlock_all_enabled(),
            scoped_task_id: None,
            read_only: true,
            freshness: ObserveFreshness::Disconnected,
            is_window_visible: true,
            is_window_minimized: false,
            is_backgrounded: false,
            decoder: ObserveFrameDecoder::default(),
            limits: ImageDecodeLimits::default(),
            frame_bytes: Vec::new(),
            latest_meta: None,
            latest_color_image: None,
            texture: None,
            takeover: TakeoverTrustedUiState::Idle,
            last_error: None,
            wipe_count: 0,
            locale: UiLocale::En,
            active_session_id: None,
            active_subscription_id: None,
            active_tab_id: None,
            available_tabs: Vec::new(),
            explicit_user_toggle: false,
        }
    }
}

impl Drop for ObservePanelState {
    fn drop(&mut self) {
        self.wipe_texture_and_bytes();
    }
}

impl ObservePanelState {
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[must_use]
    pub const fn is_surface_active(&self) -> bool {
        self.is_window_visible && !self.is_window_minimized && !self.is_backgrounded
    }

    #[must_use]
    pub fn requires_immediate_wipe(&self) -> bool {
        self.production_hard_off
            || !self.is_surface_active()
            || self.freshness.requires_immediate_wipe()
            || self.takeover.is_active()
    }

    #[must_use]
    pub fn frame_bytes_len(&self) -> usize {
        self.frame_bytes.len()
    }

    #[must_use]
    pub fn has_texture(&self) -> bool {
        self.texture.is_some()
    }

    #[must_use]
    pub fn has_color_image(&self) -> bool {
        self.latest_color_image.is_some()
    }

    #[must_use]
    pub fn latest_meta(&self) -> Option<&ObserveFrameMeta> {
        self.latest_meta.as_ref()
    }

    pub fn bind_task_scope(&mut self, task_id: impl Into<String>, initial_revocation_epoch: u64) {
        self.wipe_texture_and_bytes();
        self.scoped_task_id = Some(task_id.into());
        self.decoder =
            ObserveFrameDecoder::new(self.limits.max_encoded_bytes, initial_revocation_epoch);
        self.freshness = ObserveFreshness::Disconnected;
        self.last_error = None;
    }

    /// Immediately zeroizes raw frame bytes and drops `TextureHandle` and `ColorImage`.
    pub fn wipe_texture_and_bytes(&mut self) {
        let had_data = !self.frame_bytes.is_empty()
            || self.texture.is_some()
            || self.latest_color_image.is_some()
            || self.latest_meta.is_some();

        if !self.frame_bytes.is_empty() {
            for b in &mut self.frame_bytes {
                // SAFETY: `b` is a valid mutable reference to an initialized `u8` in `self.frame_bytes`.
                unsafe {
                    std::ptr::write_volatile(b, 0);
                }
            }
            compiler_fence(Ordering::SeqCst);
            self.frame_bytes.clear();
            self.frame_bytes.shrink_to_fit();
        }
        self.texture = None;
        self.latest_color_image = None;
        self.latest_meta = None;
        if had_data {
            self.wipe_count = self.wipe_count.saturating_add(1);
        }
    }

    pub fn set_freshness(&mut self, freshness: ObserveFreshness) {
        self.freshness = freshness;
        if freshness.requires_immediate_wipe() {
            self.wipe_texture_and_bytes();
        }
    }

    pub fn set_window_visibility(&mut self, visible: bool) {
        self.is_window_visible = visible;
        if !visible {
            self.wipe_texture_and_bytes();
        }
    }

    pub fn on_window_minimized(&mut self, minimized: bool) {
        self.is_window_minimized = minimized;
        if minimized {
            self.wipe_texture_and_bytes();
        }
    }

    pub fn on_app_backgrounded(&mut self, backgrounded: bool) {
        self.is_backgrounded = backgrounded;
        if backgrounded {
            self.wipe_texture_and_bytes();
        }
    }

    pub fn on_revocation_epoch(&mut self, new_epoch: u64) {
        if new_epoch > self.decoder.revocation_epoch() {
            self.decoder.mark_revoked(new_epoch);
            self.freshness = ObserveFreshness::Revoked;
            self.wipe_texture_and_bytes();
        }
    }

    pub fn on_status_message(&mut self, status: &ObserveStatusMessage) {
        let next = ObserveFreshness::from_status_str(&status.state);
        self.freshness = next;
        if status.wipe_frame || next.requires_immediate_wipe() {
            self.wipe_texture_and_bytes();
        }
        if let Some(reason) = &status.reason {
            self.last_error = Some(reason.clone());
        }
    }

    /// Decodes a `aiagent-observe-v1` binary WS frame via `ObserveFrameDecoder`,
    /// enforces size/dimension limits, and updates `ColorImage` + `TextureHandle`.
    pub fn ingest_ws_binary_frame(
        &mut self,
        ctx: &egui::Context,
        task_id: &str,
        payload: &[u8],
    ) -> Result<(), ObservePanelError> {
        if self.production_hard_off {
            self.wipe_texture_and_bytes();
            return Err(ObservePanelError::ProductionHardOff);
        }
        if !self.is_surface_active() {
            self.wipe_texture_and_bytes();
            return Err(ObservePanelError::SurfaceNotVisible);
        }
        if self.takeover.is_active() {
            self.wipe_texture_and_bytes();
            return Err(ObservePanelError::HumanTakeoverActive);
        }
        if self.scoped_task_id.as_deref() != Some(task_id) {
            return Err(ObservePanelError::TaskScopeMismatch);
        }
        if self.freshness.requires_immediate_wipe() {
            self.wipe_texture_and_bytes();
            return Err(ObservePanelError::BlockedFreshness(self.freshness));
        }
        if payload.len() > self.limits.max_encoded_bytes {
            return Err(ObservePanelError::FrameTooLarge {
                len: payload.len(),
                max: self.limits.max_encoded_bytes,
            });
        }

        let decoded = match self.decoder.decode_binary_frame(payload) {
            Ok(frame) => frame,
            Err(err) => {
                if self.decoder.is_revoked() {
                    self.freshness = ObserveFreshness::Revoked;
                    self.wipe_texture_and_bytes();
                } else if err.to_string().contains("privacy_blocked") {
                    self.freshness = ObserveFreshness::PrivacyBlocked;
                    self.wipe_texture_and_bytes();
                } else if err.to_string().contains("stale") {
                    self.freshness = ObserveFreshness::Stale;
                    self.wipe_texture_and_bytes();
                }
                let panel_err = ObservePanelError::from(err);
                self.last_error = Some(panel_err.to_string());
                return Err(panel_err);
            }
        };

        let color_image =
            decode_frame_to_color_image(&decoded.image_bytes, &decoded.meta, self.limits)?;
        let texture = ctx.load_texture(
            format!("observe-task-{task_id}"),
            color_image.clone(),
            TextureOptions::LINEAR,
        );

        self.wipe_texture_and_bytes();
        self.frame_bytes = decoded.image_bytes;
        self.latest_meta = Some(decoded.meta);
        self.latest_color_image = Some(color_image);
        self.texture = Some(texture);
        self.freshness = ObserveFreshness::Live;
        self.last_error = None;
        Ok(())
    }

    /// Applies server-authoritative `GET /v1/browser/sessions/{id}/live-observation` capability.
    /// `production_hard_off` is ONLY lifted when `status.observation_available` is true.
    pub fn apply_server_capability(
        &mut self,
        status: &client_transport::observe_ws::LiveObservationStatusDto,
    ) {
        self.active_session_id = Some(status.session_id.clone());
        if let Some(ref tid) = status.task_id {
            self.scoped_task_id = Some(tid.clone());
        }
        self.active_tab_id = status.active_tab_id.clone();
        self.available_tabs = status.tabs.clone();
        if status.observation_available {
            self.production_hard_off = false;
            self.last_error = None;
        } else {
            self.production_hard_off = true;
            self.wipe_texture_and_bytes();
            self.last_error = status
                .block_reason
                .clone()
                .or_else(|| Some("LIVE_OBSERVATION_UNAVAILABLE".to_string()));
        }
    }

    /// Re-engages fail-closed `production_hard_off` and wipes textures/state on logout or server switch.
    pub fn reset_fail_closed(&mut self) {
        self.production_hard_off = !client_core::unlock_all_enabled();
        self.wipe_texture_and_bytes();
        self.active_session_id = None;
        self.active_subscription_id = None;
        self.explicit_user_toggle = false;
        self.active_tab_id = None;
        self.available_tabs.clear();
        self.takeover = TakeoverTrustedUiState::Idle;
        self.freshness = ObserveFreshness::Disconnected;
    }

    /// Ingests a server status text frame from the observation WebSocket and wipes immediately
    /// on `wipeFrame`, `PRIVACY_BLOCKED`, `REVOKED`, or `STALE`.
    pub fn ingest_ws_status_text(&mut self, text: &str) {
        if let Ok(status) = self.decoder.decode_status_text(text) {
            self.on_status_message(&status);
        }
    }
}

/// Decodes real JPEG/PNG/BMP frame pixels using the shared verified `client-render-egui`
/// decoder (`image` crate) with strict size, dimension, pixel, and MIME bounds.
/// Never substitutes a solid-color placeholder for real image pixels.
pub fn decode_frame_to_color_image(
    image_bytes: &[u8],
    meta: &ObserveFrameMeta,
    limits: ImageDecodeLimits,
) -> Result<ColorImage, ObservePanelError> {
    let shared_limits = client_render_egui::ArtifactImageLimits {
        max_entries: 4,
        max_bytes: limits.max_encoded_bytes,
        max_dimension: limits.max_width.min(limits.max_height),
        max_pixels: usize::try_from(limits.max_pixels).unwrap_or(usize::MAX),
    };
    let declared_mime = if meta.mime_type.trim().is_empty() {
        None
    } else {
        Some(meta.mime_type.as_str())
    };
    client_render_egui::decode_browser_frame_bytes(image_bytes, declared_mime, shared_limits)
        .map_err(|err| match err {
            client_render_egui::ArtifactImageError::PayloadTooLarge {
                byte_len,
                max_bytes,
            } => ObservePanelError::FrameTooLarge {
                len: byte_len,
                max: max_bytes,
            },
            client_render_egui::ArtifactImageError::DimensionsOutOfBounds {
                width, height, ..
            } => ObservePanelError::InvalidImageDimensions { width, height },
            other => ObservePanelError::UnsupportedOrCorruptImage(other.to_string()),
        })
}

#[must_use]
pub fn parse_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    if &bytes[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    Some((w, h))
}

#[must_use]
pub fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || !bytes.starts_with(b"\xff\xd8\xff") {
        return None;
    }
    let mut i = 2usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        // Standalone markers (SOI, EOI, RSTn, TEM)
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD9).contains(&marker) {
            continue;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof && seg_len >= 7 {
            let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Some((w, h));
        }
        i += seg_len;
    }
    None
}

/// Renders the independent Browser Live Observation & Takeover panel.
/// Observation is strictly read-only and task-scoped; textures & raw bytes are
/// wiped immediately on `STALE` / `PRIVACY_BLOCKED` / `REVOKED` / hidden / minimized.
pub fn render_observe_panel(
    ui: &mut egui::Ui,
    state: &mut ObservePanelState,
    invariants: &ProtectedShellInvariants,
) -> ObservePanelTelemetry {
    let mut telemetry = ObservePanelTelemetry::default();
    let pal = invariants.palette;
    let focus_w = invariants.min_focus_outline_width_px.max(1.5);

    if state.requires_immediate_wipe() {
        let had_tex = state.has_texture() || state.frame_bytes_len() > 0;
        state.wipe_texture_and_bytes();
        telemetry.wiped_on_render = had_tex;
    }

    let loc = observe_panel_strings(state.locale);
    ui.heading(loc.heading);
    ui.horizontal_wrapped(|ui| {
        ui.label(format!(
            "{}: {} | {}: {} | {}: {}",
            loc.task_scope,
            state.scoped_task_id.as_deref().unwrap_or(loc.unbound),
            loc.freshness,
            state.freshness.localized_label(state.locale),
            loc.read_only,
            state.is_read_only()
        ));
    });

    if state.production_hard_off {
        telemetry.hard_off_banner_shown = true;
        Frame::new()
            .fill(to_color32(pal.stop_bg))
            .stroke(Stroke::new(focus_w, to_color32(pal.focus_ring)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(loc.hard_off_banner)
                        .strong()
                        .color(to_color32(pal.stop_fg)),
                );
            });
    } else {
        ui.horizontal_wrapped(|ui| {
            if ui.button(loc.btn_pause).clicked() {
                telemetry.actions.push(ObservePanelAction::ClientCommand(
                    ObserveClientCommand::Pause,
                ));
            }
            if ui.button(loc.btn_resume).clicked() {
                telemetry.actions.push(ObservePanelAction::ClientCommand(
                    ObserveClientCommand::Resume,
                ));
            }
            if ui.button(loc.btn_ping).clicked() {
                telemetry.actions.push(ObservePanelAction::ClientCommand(
                    ObserveClientCommand::Ping,
                ));
            }
            if ui.button(loc.btn_close).clicked() {
                telemetry.actions.push(ObservePanelAction::ClientCommand(
                    ObserveClientCommand::Close,
                ));
            }
            if let (Some(session_id), Some(task_id)) =
                (&state.active_session_id, &state.scoped_task_id)
                && ui.button(loc.btn_reconnect).clicked()
            {
                telemetry.actions.push(ObservePanelAction::Reconnect {
                    session_id: session_id.clone(),
                    task_id: task_id.clone(),
                });
            }
        });

        if !state.available_tabs.is_empty()
            && let (Some(session_id), Some(sub_id)) =
                (&state.active_session_id, &state.active_subscription_id)
        {
            ui.horizontal_wrapped(|ui| {
                ui.label(loc.tabs_label);
                for tab in &state.available_tabs {
                    let is_active =
                        state.active_tab_id.as_deref() == Some(tab.tab_id.as_str()) || tab.active;
                    let label = tab
                        .title
                        .as_deref()
                        .filter(|t| !t.trim().is_empty())
                        .unwrap_or(&tab.tab_id);
                    if ui.selectable_label(is_active, label).clicked() && !is_active {
                        telemetry.actions.push(ObservePanelAction::SwitchTab {
                            session_id: session_id.clone(),
                            subscription_id: sub_id.clone(),
                            tab_id: tab.tab_id.clone(),
                        });
                    }
                }
            });
        }

        if let Some(tex) = &state.texture {
            telemetry.texture_present = true;
            let size = tex.resolution_vec2();
            ui.image((tex.id(), size.min(egui::vec2(640.0, 360.0))));
            if let Some(meta) = &state.latest_meta {
                let unknown = if state.locale == UiLocale::Ja {
                    "不明"
                } else {
                    "unknown"
                };
                let label = if state.locale == UiLocale::Ja {
                    format!(
                        "フレーム #{} ({}x{}, オリジン={})",
                        meta.frame_seq,
                        meta.width,
                        meta.height,
                        meta.safe_origin.as_deref().unwrap_or(unknown)
                    )
                } else {
                    format!(
                        "Frame #{} ({}x{}, origin={})",
                        meta.frame_seq,
                        meta.width,
                        meta.height,
                        meta.safe_origin.as_deref().unwrap_or(unknown)
                    )
                };
                ui.label(label);
            }
        } else {
            let empty_msg = if state.locale == UiLocale::Ja {
                format!(
                    "アクティブな観察フレームがありません（状態: {}）。",
                    state.freshness.localized_label(state.locale)
                )
            } else {
                format!(
                    "No active observation frame (state: {}).",
                    state.freshness.localized_label(state.locale)
                )
            };
            ui.label(empty_msg);
        }
    }

    if let Some(err) = &state.last_error {
        let note_prefix = if state.locale == UiLocale::Ja {
            "ステータス通知"
        } else {
            "Status note"
        };
        ui.label(format!("{note_prefix}: {err}"));
    }

    ui.add_space(8.0);
    telemetry.takeover_banner_shown = true;
    Frame::new()
        .fill(to_color32(pal.shell_bg))
        .stroke(Stroke::new(focus_w, to_color32(pal.shell_border)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.label(
                RichText::new(loc.takeover_heading)
                    .strong()
                    .color(to_color32(pal.shell_text)),
            );
            match &state.takeover {
                TakeoverTrustedUiState::Idle => {
                    ui.label(loc.takeover_idle);
                    if !state.production_hard_off
                        && let Some(task_id) = &state.scoped_task_id
                        && ui.button(loc.btn_request_takeover).clicked()
                    {
                        telemetry.actions.push(ObservePanelAction::RequestTakeover {
                            task_id: task_id.clone(),
                        });
                    }
                }
                TakeoverTrustedUiState::AwaitingApproval {
                    task_id,
                    ticket_id,
                    lease_id,
                    approval_id,
                } => {
                    let awaiting_hdr = if state.locale == UiLocale::Ja {
                        "承認待機中"
                    } else {
                        "Awaiting Trusted Approval"
                    };
                    ui.label(format!(
                        "{awaiting_hdr} | task={task_id} ticket={ticket_id} lease={lease_id} approval={approval_id}"
                    ));
                    if !state.production_hard_off {
                        ui.horizontal(|ui| {
                            if ui.button(loc.btn_confirm_takeover).clicked() {
                                telemetry.actions.push(
                                    ObservePanelAction::ConfirmTakeoverApproval {
                                        task_id: task_id.clone(),
                                        ticket_id: ticket_id.clone(),
                                        lease_id: lease_id.clone(),
                                        approval_id: approval_id.clone(),
                                    },
                                );
                            }
                            if ui.button(loc.btn_abort_takeover).clicked() {
                                telemetry.actions.push(ObservePanelAction::AbortTakeover {
                                    task_id: task_id.clone(),
                                });
                            }
                        });
                    }
                }
                TakeoverTrustedUiState::Active {
                    task_id,
                    ticket_id,
                    lease_id,
                    approval_id,
                    expires_at_ms,
                } => {
                    let active_hdr = if state.locale == UiLocale::Ja {
                        "手動操作中（観察フレーム消去済み）"
                    } else {
                        "TAKEOVER ACTIVE (Observation Wiped)"
                    };
                    ui.label(format!(
                        "{active_hdr} | task={task_id} ticket={ticket_id} lease={lease_id} approval={approval_id} expires={:?}",
                        expires_at_ms
                    ));
                    if !state.production_hard_off && ui.button(loc.btn_release_takeover).clicked() {
                        telemetry.actions.push(ObservePanelAction::ReleaseTakeover {
                            task_id: task_id.clone(),
                            lease_id: lease_id.clone(),
                        });
                    }
                }
                TakeoverTrustedUiState::Aborted { reason } => {
                    let aborted_hdr = if state.locale == UiLocale::Ja {
                        "手動操作が中断されました"
                    } else {
                        "Takeover Aborted"
                    };
                    ui.label(format!("{aborted_hdr}: {reason}"));
                }
            }
        });

    telemetry
}

#[derive(Debug, Clone, Copy)]
pub struct ObservePanelStrings {
    pub heading: &'static str,
    pub task_scope: &'static str,
    pub unbound: &'static str,
    pub freshness: &'static str,
    pub read_only: &'static str,
    pub hard_off_banner: &'static str,
    pub btn_pause: &'static str,
    pub btn_resume: &'static str,
    pub btn_ping: &'static str,
    pub btn_close: &'static str,
    pub btn_reconnect: &'static str,
    pub tabs_label: &'static str,
    pub takeover_heading: &'static str,
    pub takeover_idle: &'static str,
    pub btn_request_takeover: &'static str,
    pub btn_confirm_takeover: &'static str,
    pub btn_abort_takeover: &'static str,
    pub btn_release_takeover: &'static str,
}

#[must_use]
pub const fn observe_panel_strings(locale: UiLocale) -> ObservePanelStrings {
    match locale {
        UiLocale::Ja => ObservePanelStrings {
            heading: "ブラウザライブ観察（読み取り専用）",
            task_scope: "タスク範囲",
            unbound: "<未割り当て>",
            freshness: "状態",
            read_only: "読み取り専用",
            hard_off_banner: "機能無効 (production_hard_off = true): ブラウザライブ観察および人間引き継ぎは安全のためロックされています。",
            btn_pause: "一時停止",
            btn_resume: "再開",
            btn_ping: "疎通確認",
            btn_close: "終了",
            btn_reconnect: "再接続",
            tabs_label: "タブ:",
            takeover_heading: "信頼済み引き継ぎ制御 (Takeover)",
            takeover_idle: "引き継ぎ状態: 待機中（排他チケット/リース無効）",
            btn_request_takeover: "排他引き継ぎを要求",
            btn_confirm_takeover: "引き継ぎ承認を確定",
            btn_abort_takeover: "中断",
            btn_release_takeover: "エージェントへ返却 (Handback)",
        },
        UiLocale::En => ObservePanelStrings {
            heading: "Browser Live Observation (Read-Only)",
            task_scope: "Task Scope",
            unbound: "<unbound>",
            freshness: "Freshness",
            read_only: "Read-Only",
            hard_off_banner: "FEATURE DISABLED (production_hard_off = true): Browser Live Observation and Takeover are locked off.",
            btn_pause: "Pause",
            btn_resume: "Resume",
            btn_ping: "Ping",
            btn_close: "Close",
            btn_reconnect: "Reconnect",
            tabs_label: "Tabs:",
            takeover_heading: "Independent Trusted Takeover Control",
            takeover_idle: "Takeover state: Idle (exclusive ticket/lease inactive).",
            btn_request_takeover: "Request Exclusive Takeover",
            btn_confirm_takeover: "Confirm Takeover Approval",
            btn_abort_takeover: "Abort",
            btn_release_takeover: "Release Takeover",
        },
    }
}

#[cfg(test)]
mod i18n_tests {
    use super::*;

    #[test]
    fn observe_panel_strings_support_japanese_and_english() {
        let ja = observe_panel_strings(UiLocale::Ja);
        let en = observe_panel_strings(UiLocale::En);
        assert!(ja.heading.contains("ブラウザライブ観察"));
        assert!(ja.btn_release_takeover.contains("返却"));
        assert_eq!(
            ObserveFreshness::PrivacyBlocked.localized_label(UiLocale::Ja),
            "プライバシー保護により非表示 (PRIVACY_BLOCKED)"
        );
        assert_eq!(en.heading, "Browser Live Observation (Read-Only)");
        assert_eq!(
            ObserveFreshness::PrivacyBlocked.localized_label(UiLocale::En),
            "PRIVACY_BLOCKED"
        );
    }
}
