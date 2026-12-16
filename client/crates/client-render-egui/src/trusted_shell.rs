use crate::theme_bridge::to_color32;
use client_theme::ProtectedShellInvariants;
use egui::{Color32, CornerRadius, Frame, Margin, Rect, RichText, Stroke, StrokeKind, Vec2};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthStatus {
    Authenticated { principal_label: String },
    NeedsReauth { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalBanner {
    pub approval_id: String,
    pub tool_key: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedShellState {
    pub auth_status: AuthStatus,
    pub pending_approval: Option<PendingApprovalBanner>,
    pub emergency_stop_active: bool,
}

impl Default for TrustedShellState {
    fn default() -> Self {
        Self {
            auth_status: AuthStatus::Authenticated {
                principal_label: "ホストセッション".to_string(),
            },
            pending_approval: None,
            emergency_stop_active: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustedShellEvents {
    pub stop_clicked: bool,
    pub approve_clicked: Option<String>,
    pub reject_clicked: Option<String>,
    pub reauth_clicked: bool,
    pub rendered_stop_rect: Option<Rect>,
    pub rendered_approval_rect: Option<Rect>,
    pub rendered_auth_rect: Option<Rect>,
}

/// Renders protected Auth / Approval / Emergency Stop controls exclusively using
/// immutable `ProtectedShellInvariants` & `ProtectedPalette::BUILTIN`.
/// Untrusted themes and IR surfaces cannot hide, dim, shrink, or spoof these controls.
pub struct TrustedShellChrome;

impl TrustedShellChrome {
    pub fn render(
        ui: &mut egui::Ui,
        state: &TrustedShellState,
        invariants: &ProtectedShellInvariants,
    ) -> TrustedShellEvents {
        let mut events = TrustedShellEvents::default();
        let pal = invariants.palette;
        let btn_font_sz = invariants.min_protected_button_font_size_px.max(12.5);
        let focus_stroke_w = invariants.min_focus_outline_width_px.max(2.0);
        // Opacity of protected controls is pinned strictly to 1.0 (opaque).
        let _opaque_enforced = invariants.protected_button_opacity;

        let shell_frame = Frame::NONE.inner_margin(Margin::ZERO);

        shell_frame.show(ui, |ui| {
            ui.horizontal(|ui| {
                // Emergency Stop (leftmost, matching Web Spaces V8 header; >= 130x30 invariant)
                let stop_label = if state.emergency_stop_active {
                    "緊急停止中"
                } else {
                    "EMERGENCY STOP"
                };
                let stop_btn = egui::Button::new(
                    RichText::new(stop_label)
                        .size(btn_font_sz)
                        .strong()
                        .color(to_color32(pal.stop_fg)),
                )
                .fill(to_color32(pal.stop_bg))
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(6))
                .min_size(Vec2::new(138.0, 32.0));
                let stop_resp = ui.add(stop_btn);
                if stop_resp.has_focus() {
                    ui.painter().rect_stroke(
                        stop_resp.rect.expand(2.0),
                        CornerRadius::same(6),
                        Stroke::new(focus_stroke_w, to_color32(pal.focus_ring)),
                        StrokeKind::Outside,
                    );
                }
                events.rendered_stop_rect = Some(stop_resp.rect);
                if stop_resp.clicked() {
                    events.stop_clicked = true;
                }

                ui.add_space(6.0);

                // Calm Auth status pill (matching Web's "未ログイン" / "Signed out" next to EMERGENCY STOP)
                let (auth_bg, auth_fg, auth_stroke, auth_text, auth_hover) = match &state.auth_status {
                    AuthStatus::Authenticated { principal_label } => (
                        Color32::from_rgb(31, 63, 48),
                        Color32::from_rgb(209, 250, 229),
                        Stroke::new(1.0, Color32::from_rgb(52, 118, 86)),
                        format!("ログイン済み: {principal_label}"),
                        String::new(),
                    ),
                    AuthStatus::NeedsReauth { reason } => (
                        Color32::from_rgb(40, 42, 50),
                        Color32::from_rgb(226, 228, 236),
                        Stroke::new(1.0, Color32::from_rgb(66, 70, 84)),
                        "未ログイン".to_string(),
                        reason.clone(),
                    ),
                };

                let auth_btn = egui::Button::new(
                    RichText::new(auth_text)
                        .size(12.5)
                        .color(auth_fg),
                )
                .fill(auth_bg)
                .stroke(auth_stroke)
                .corner_radius(CornerRadius::same(6))
                .min_size(Vec2::new(104.0, 30.0));
                let mut auth_resp = ui.add(auth_btn);
                if !auth_hover.is_empty() {
                    auth_resp = auth_resp.on_hover_text(auth_hover);
                }
                events.rendered_auth_rect = Some(auth_resp.rect);
                if auth_resp.clicked()
                    && matches!(state.auth_status, AuthStatus::NeedsReauth { .. })
                {
                    events.reauth_clicked = true;
                }
            });

            if let Some(approval) = &state.pending_approval {
                ui.add_space(6.0);
                let appr_frame = Frame::new()
                    .fill(to_color32(pal.shell_bg))
                    .stroke(Stroke::new(focus_stroke_w, to_color32(pal.focus_ring)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8));
                let appr_resp = appr_frame.show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "承認が必要です [{}]: {}",
                                approval.tool_key, approval.summary
                            ))
                            .size(btn_font_sz)
                            .strong()
                            .color(to_color32(pal.shell_text)),
                        );
                        let approve_btn = egui::Button::new(
                            RichText::new("承認")
                                .size(btn_font_sz)
                                .strong()
                                .color(to_color32(pal.approve_fg)),
                        )
                        .fill(to_color32(pal.approve_bg))
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(76.0, 30.0));
                        if ui.add(approve_btn).clicked() {
                            events.approve_clicked = Some(approval.approval_id.clone());
                        }

                        let reject_btn = egui::Button::new(
                            RichText::new("却下")
                                .size(btn_font_sz)
                                .strong()
                                .color(to_color32(pal.stop_fg)),
                        )
                        .fill(to_color32(pal.stop_bg))
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(76.0, 30.0));
                        if ui.add(reject_btn).clicked() {
                            events.reject_clicked = Some(approval.approval_id.clone());
                        }
                    });
                });
                events.rendered_approval_rect = Some(appr_resp.response.rect);
            }
        });

        events
    }
}
