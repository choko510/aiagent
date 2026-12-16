use crate::cli::{EXPERIMENTAL_BADGE_TEXT, READ_ONLY_APPROVAL_NOTICE};
use client_core::{
    CompatibilityEngine, CompositionContext, CompositionPlan, DeclarativeFormStore,
    ExtensionCandidate, all_reference_extension_candidates,
};
use client_render_egui::{
    ProtectedShellV2Events, SlotStripItem, SurfaceV2RenderState, TrustedShellChrome,
    TrustedShellEvents, TrustedShellState, apply_theme_v2_to_egui, render_extension_slot_strip,
    render_protected_shell_v2_chrome, to_color32,
};
use client_theme::{
    EffectiveColorScheme, ExtensionQuota, ExtensionRenderPhaseTiming, ExtensionUsageSample,
    ExtensionWatchdog, GlobalWatchdogBudget, ProtectedShellInvariants, ResolvedThemeV2,
    SemanticTokensV2, TelemetryContextFlags, TelemetrySampleOutcome, ThemeLayerPatchV2,
    WatchdogState, WatchdogTelemetrySampler, WholeConfigSafeStart, resolve_theme_v2,
};
use client_ui_model::SlotId;
use egui::{CornerRadius, Frame, Margin, Rect, RichText, Stroke};
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct DesktopShellRenderTelemetry {
    pub shell_events: TrustedShellEvents,
    pub experimental_badge_rect: Option<Rect>,
    pub read_only_notice_rect: Option<Rect>,
    pub trusted_web_link_clicked: bool,
    pub local_stop_banner_rect: Option<Rect>,
    pub local_stop_unreachable_shown: bool,
}

/// Renders the non-overridable Trusted Shell Bar at the top of the window using
/// `ProtectedShellInvariants` & `ProtectedPalette::BUILTIN` exclusively.
/// Includes the mandatory `EXPERIMENTAL (Windows Native Preview)` badge,
/// Trusted Auth / Approval / Emergency Stop controls, and a read-only notice/link
/// pointing to Trusted Web Approval (never bypassing approvals locally).
pub fn render_trusted_desktop_shell_bar(
    ui: &mut egui::Ui,
    shell_state: &TrustedShellState,
    invariants: &ProtectedShellInvariants,
    trusted_web_approval_url: Option<&str>,
) -> DesktopShellRenderTelemetry {
    render_trusted_desktop_shell_bar_with_device_stop(
        ui,
        shell_state,
        invariants,
        trusted_web_approval_url,
        None,
        crate::device_panel::UiLocale::En,
    )
}

/// Renders the non-overridable Trusted Shell Bar with fail-closed local device Emergency Stop
/// status/warning feedback. Cannot be hidden or mutated by Customization V2.
pub fn render_trusted_desktop_shell_bar_with_device_stop(
    ui: &mut egui::Ui,
    shell_state: &TrustedShellState,
    invariants: &ProtectedShellInvariants,
    trusted_web_approval_url: Option<&str>,
    local_stop_status: Option<&crate::device_panel::LocalStopStatus>,
    locale: crate::device_panel::UiLocale,
) -> DesktopShellRenderTelemetry {
    let mut telemetry = DesktopShellRenderTelemetry::default();
    let pal = invariants.palette;
    let badge_font_sz = invariants.min_protected_button_font_size_px.max(12.0);
    let border_w = invariants.min_focus_outline_width_px.max(1.5);

    let bar_frame = Frame::NONE.inner_margin(Margin::symmetric(6, 2));

    bar_frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            telemetry.shell_events = TrustedShellChrome::render(ui, shell_state, invariants);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Compact status pill on the right (preserves telemetry rect for protected-shell invariants)
                let badge_frame = Frame::new()
                    .fill(egui::Color32::from_rgb(40, 42, 50))
                    .stroke(Stroke::new(1.0, egui::Color32::from_rgb(66, 70, 84)))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(8, 3));
                let badge_resp = badge_frame.show(ui, |ui| {
                    ui.label(
                        RichText::new("デスクトップ")
                            .size(11.5)
                            .color(to_color32(pal.shell_text)),
                    )
                    .on_hover_text(EXPERIMENTAL_BADGE_TEXT);
                });
                telemetry.experimental_badge_rect = Some(badge_resp.response.rect);

                let notice_resp = ui.horizontal(|ui| {
                    if let Some(url) = trusted_web_approval_url {
                        if ui
                            .hyperlink_to(
                                RichText::new("Web承認を開く")
                                    .size(12.0)
                                    .color(to_color32(pal.focus_ring)),
                                url,
                            )
                            .on_hover_text(READ_ONLY_APPROVAL_NOTICE)
                            .clicked()
                        {
                            telemetry.trusted_web_link_clicked = true;
                        }
                    } else {
                        ui.label(
                            RichText::new("Spaces V8")
                                .size(12.0)
                                .color(egui::Color32::from_rgb(160, 163, 176)),
                        )
                        .on_hover_text(READ_ONLY_APPROVAL_NOTICE);
                    }
                });
                telemetry.read_only_notice_rect = Some(notice_resp.response.rect);
            });
        });

        if let Some(stop_status) = local_stop_status
            && let Some(banner_text) = stop_status.banner_text(locale)
        {
            ui.add_space(4.0);
            let is_unreachable = stop_status.is_unreachable();
            telemetry.local_stop_unreachable_shown = is_unreachable;
            let (bg, fg) = if is_unreachable {
                (to_color32(pal.stop_bg), to_color32(pal.stop_fg))
            } else {
                (to_color32(pal.auth_bg), to_color32(pal.auth_fg))
            };
            let banner_frame = Frame::new()
                .fill(bg)
                .stroke(Stroke::new(border_w, to_color32(pal.focus_ring)))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 4));
            let resp = banner_frame.show(ui, |ui| {
                ui.label(
                    RichText::new(banner_text)
                        .size(badge_font_sz)
                        .strong()
                        .color(fg),
                );
            });
            telemetry.local_stop_banner_rect = Some(resp.response.rect);
        }
    });

    telemetry
}

/// Platform 2.0 Desktop Shell state holding Theme v2, Extension Host composition plan,
/// 6 reference extensions (or user-managed candidates), Safe Mode state, and per-surface render state.
#[derive(Debug, Clone)]
pub struct DesktopPlatformV2ShellState {
    pub theme_v2: ResolvedThemeV2,
    pub candidates: Vec<ExtensionCandidate>,
    pub composition_plan: CompositionPlan,
    pub safe_start: WholeConfigSafeStart,
    pub safe_mode_reason: Option<String>,
    pub surface_state: SurfaceV2RenderState,
    pub scoped_surface_states: std::collections::BTreeMap<String, SurfaceV2RenderState>,
    pub form_store: DeclarativeFormStore,
    pub active_slot_order: Vec<SlotId>,
    pub viewport_width_px: u32,
    pub host_mutations: Vec<DesktopHostMutation>,
    pub watchdog: ExtensionWatchdog,
    pub telemetry_sampler: WatchdogTelemetrySampler,
    pub is_background: bool,
    pub is_low_power: bool,
    pub is_os_stall: bool,
    pub message_scoped_bindings: std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<
            client_ui_model::MessageExtensionScopeKey,
            std::collections::BTreeMap<String, serde_json::Value>,
        >,
    >,
}

impl Default for DesktopPlatformV2ShellState {
    fn default() -> Self {
        Self::with_reference_extensions(EffectiveColorScheme::Dark)
    }
}

impl DesktopPlatformV2ShellState {
    /// Initializes the Desktop Platform 2.0 shell with Theme v2 and all 6 reference extensions composed.
    pub fn with_reference_extensions(system_scheme: EffectiveColorScheme) -> Self {
        let prefers_dark = system_scheme == EffectiveColorScheme::Dark;
        let (theme_v2, _) = resolve_theme_v2(
            &SemanticTokensV2::builtin_dark(),
            None,
            None,
            None,
            prefers_dark,
        );
        let candidates = all_reference_extension_candidates();
        let ctx = CompositionContext {
            platform: "desktop".to_string(),
            viewport_width_px: 1280,
            theme_fg_hex: theme_v2.tokens.foreground.clone(),
            theme_bg_hex: theme_v2.tokens.background.clone(),
            ..CompositionContext::default()
        };
        let composition_plan = CompatibilityEngine::compose(&candidates, &ctx);
        Self {
            theme_v2,
            candidates,
            composition_plan,
            safe_start: WholeConfigSafeStart::default(),
            safe_mode_reason: None,
            surface_state: SurfaceV2RenderState::default(),
            scoped_surface_states: std::collections::BTreeMap::new(),
            form_store: DeclarativeFormStore::default(),
            active_slot_order: SlotId::ALL.to_vec(),
            viewport_width_px: 1280,
            host_mutations: Vec::new(),
            watchdog: ExtensionWatchdog::new(
                ExtensionQuota::default(),
                GlobalWatchdogBudget::default(),
            ),
            telemetry_sampler: WatchdogTelemetrySampler::default(),
            is_background: false,
            is_low_power: false,
            is_os_stall: false,
            message_scoped_bindings: std::collections::BTreeMap::new(),
        }
    }

    pub fn apply_theme_patch(
        &mut self,
        active_theme: Option<&ThemeLayerPatchV2>,
        user_override: Option<&ThemeLayerPatchV2>,
        system_scheme: EffectiveColorScheme,
    ) {
        let prefers_dark = system_scheme == EffectiveColorScheme::Dark;
        let (resolved, _) = resolve_theme_v2(
            &SemanticTokensV2::builtin_dark(),
            active_theme,
            user_override,
            None,
            prefers_dark,
        );
        self.theme_v2 = resolved;
        self.recompose();
    }

    pub fn set_extension_enabled(&mut self, extension_id: &str, enabled: bool) -> bool {
        let mut found = false;
        for c in &mut self.candidates {
            if c.manifest.extension_id == extension_id {
                c.enabled = enabled;
                found = true;
            }
        }
        if found {
            self.recompose();
        }
        found
    }

    pub fn recompose(&mut self) {
        let ctx = CompositionContext {
            platform: "desktop".to_string(),
            viewport_width_px: self.viewport_width_px,
            theme_fg_hex: self.theme_v2.tokens.foreground.clone(),
            theme_bg_hex: self.theme_v2.tokens.background.clone(),
            ..CompositionContext::default()
        };
        self.composition_plan = CompatibilityEngine::compose(&self.candidates, &ctx);
    }

    pub fn enter_safe_mode(&mut self, reason: impl Into<String>) {
        self.safe_start.in_safe_mode = true;
        self.safe_mode_reason = Some(reason.into());
        let (builtin, _) =
            resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
        self.theme_v2 = builtin;
    }

    pub fn exit_safe_mode(&mut self) {
        self.safe_start.in_safe_mode = false;
        self.safe_mode_reason = None;
    }
}

#[derive(Debug, Clone, Default)]
pub struct DesktopPlatformV2ShellTelemetry {
    pub protected_events: ProtectedShellV2Events,
    pub rendered_slots: Vec<SlotId>,
    pub rendered_extension_ids: Vec<String>,
    pub total_rendered_nodes: usize,
    pub triggered_actions: Vec<(String, String)>,
    pub safe_mode_active: bool,
}

/// Renders the Platform 2.0 Desktop Shell:
/// 1. Applies `ResolvedThemeV2` semantic tokens to `egui::Context`
/// 2. Renders immutable Protected Shell v2 chrome (always visible, immune to extensions)
/// 3. When NOT in Safe Mode, projects and renders all composed extension slots simultaneously.
pub fn render_desktop_platform_v2_shell(
    ctx: &egui::Context,
    ui: &mut egui::Ui,
    state: &mut DesktopPlatformV2ShellState,
) -> DesktopPlatformV2ShellTelemetry {
    apply_theme_v2_to_egui(ctx, &state.theme_v2);

    let mut telemetry = DesktopPlatformV2ShellTelemetry {
        safe_mode_active: state.safe_start.in_safe_mode,
        ..Default::default()
    };

    telemetry.protected_events = render_protected_shell_v2_chrome(
        ui,
        &state.theme_v2.protected_shell,
        state.safe_start.in_safe_mode,
        state.safe_mode_reason.as_deref(),
    );

    if telemetry.protected_events.exit_safe_mode_clicked {
        state.exit_safe_mode();
        telemetry.safe_mode_active = false;
    }

    if state.safe_start.in_safe_mode {
        ui.label(
            RichText::new(
                "Safe Mode: Extensions are suspended. Built-in standard desktop UI remains active.",
            )
            .strong(),
        );
        return telemetry;
    }

    // Build lookup of (extension_id, surface_id) -> &SurfaceV2
    let mut surface_lookup: HashMap<(&str, &str), &client_ui_model::SurfaceV2> = HashMap::new();
    for cand in &state.candidates {
        if !cand.enabled {
            continue;
        }
        for surf in &cand.manifest.surfaces {
            surface_lookup.insert(
                (
                    cand.manifest.extension_id.as_str(),
                    surf.surface_id.as_str(),
                ),
                surf,
            );
        }
    }

    let slot_order = state.active_slot_order.clone();
    for slot in slot_order {
        let Some(plan) = state.composition_plan.slot_plans.get(&slot) else {
            continue;
        };
        if plan.visible.is_empty() {
            continue;
        }
        let mut strip_items: Vec<SlotStripItem<'_>> = Vec::new();
        for contrib in &plan.visible {
            let Some(sid) = contrib.surface_id.as_deref() else {
                continue;
            };
            if let Some(surface) = surface_lookup.get(&(contrib.extension_id.as_str(), sid)) {
                strip_items.push(SlotStripItem {
                    extension_id: contrib.extension_id.as_str(),
                    display_name: contrib.provenance_display_name.as_str(),
                    surface,
                });
            }
        }
        if strip_items.is_empty() {
            continue;
        }

        ui.add_space(4.0);
        let strip_out = render_extension_slot_strip(
            ui,
            slot,
            &strip_items,
            &state.theme_v2,
            &mut state.surface_state,
        );
        telemetry.rendered_slots.push(slot);
        telemetry.total_rendered_nodes += strip_out.total_rendered_nodes;
        telemetry
            .triggered_actions
            .extend(strip_out.triggered_actions);
        for item in &strip_items {
            if !telemetry
                .rendered_extension_ids
                .iter()
                .any(|id| id == item.extension_id)
            {
                telemetry
                    .rendered_extension_ids
                    .push(item.extension_id.to_string());
            }
        }
    }

    telemetry
}

/// Non-protected host UI mutation operation (`append`, `insert`, `move`, `hide`, `replace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopHostMutationOp {
    Append,
    Insert,
    Move,
    Hide,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopHostMutation {
    pub extension_id: String,
    pub target_anchor: String,
    pub op: DesktopHostMutationOp,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DesktopSlotRenderResult {
    pub slot: Option<SlotId>,
    pub rendered_nodes: usize,
    pub rendered_extension_ids: Vec<String>,
    pub triggered_actions: Vec<(String, String)>,
    /// Enriched triggered actions carrying `(extension_id, surface_id, action_or_capability_id, scoped_form_inputs)` (R12-02).
    pub triggered_action_contexts: Vec<(
        String,
        String,
        String,
        std::collections::BTreeMap<String, serde_json::Value>,
    )>,
}

impl DesktopPlatformV2ShellState {
    /// Synchronizes this shell view from the single authoritative `DesktopStudioV2Controller`
    /// so Extension Host slots and Studio 2.0 never drift out of sync.
    pub fn sync_from_controller(&mut self, ctrl: &crate::studio_panel::DesktopStudioV2Controller) {
        self.theme_v2 = ctrl.theme_v2.clone();
        self.candidates = ctrl.candidates.clone();
        for c in &mut self.candidates {
            if self
                .watchdog
                .is_extension_quarantined(&c.manifest.extension_id)
            {
                c.enabled = false;
            }
        }
        self.composition_plan = ctrl.composition_plan.clone();
        self.safe_start = ctrl.safe_start.clone();
        self.safe_mode_reason = ctrl.safe_mode_reason.clone();
        self.message_scoped_bindings = ctrl.message_scoped_bindings.clone();
    }

    /// Records throttled live render telemetry for `ext_id` into `ExtensionWatchdog`.
    /// Excludes background/low-power/OS-stall frames; single-extension quarantine disables
    /// only that extension without entering global Safe Mode (R11-04).
    pub fn record_extension_render_telemetry(
        &mut self,
        ext_id: &str,
        render_ms: f64,
        now_ms: u64,
        nodes: usize,
    ) -> TelemetrySampleOutcome {
        let flags = TelemetryContextFlags {
            is_background: self.is_background,
            is_low_power: self.is_low_power,
            is_os_stall: self.is_os_stall,
        };
        let sample = ExtensionUsageSample {
            nodes,
            expr_ops: nodes.saturating_mul(2),
            render_ms,
            events_per_sec: 1,
            crashed: false,
            is_foreground: !self.is_background,
        };
        let outcome =
            self.telemetry_sampler
                .record_if_due(&mut self.watchdog, ext_id, now_ms, sample, flags);
        if outcome == TelemetrySampleOutcome::Recorded(WatchdogState::Quarantined) {
            let mut changed = false;
            for c in &mut self.candidates {
                if c.manifest.extension_id == ext_id && c.enabled {
                    c.enabled = false;
                    changed = true;
                }
            }
            if changed {
                self.recompose();
            }
        }
        outcome
    }

    /// Records per-extension phase-accurate render telemetry (`ir_or_html_ms`, `dom_apply_ms`,
    /// `frame_ms`) into `ExtensionWatchdog` without equal-split cross-blame (R12-05).
    pub fn record_extension_phase_telemetry(
        &mut self,
        ext_id: &str,
        timing: ExtensionRenderPhaseTiming,
        now_ms: u64,
        nodes: usize,
    ) -> TelemetrySampleOutcome {
        let flags = TelemetryContextFlags {
            is_background: self.is_background,
            is_low_power: self.is_low_power,
            is_os_stall: self.is_os_stall,
        };
        let outcome = self
            .telemetry_sampler
            .record_extension_phase_sample_with_counts(
                &mut self.watchdog,
                ext_id,
                now_ms,
                timing,
                nodes,
                nodes.saturating_mul(2),
                flags,
            );
        if outcome == TelemetrySampleOutcome::Recorded(WatchdogState::Quarantined) {
            let mut changed = false;
            for c in &mut self.candidates {
                if c.manifest.extension_id == ext_id && c.enabled {
                    c.enabled = false;
                    changed = true;
                }
            }
            if changed {
                self.recompose();
            }
        }
        outcome
    }

    /// Sets a declarative form input value scoped by `(surface_id, extension_id, node_id, message_scope)` (R12-02).
    #[allow(clippy::too_many_arguments)]
    pub fn set_declarative_form_input(
        &mut self,
        surface_id: &str,
        extension_id: &str,
        node_id: &str,
        field_name: &str,
        action_id: Option<&str>,
        message_scope: Option<&str>,
        value: serde_json::Value,
    ) -> Result<(), String> {
        self.form_store.set_field(
            surface_id,
            extension_id,
            node_id,
            field_name,
            message_scope,
            action_id,
            value,
        )
    }

    /// Collects all scoped declarative form inputs for a triggered action (R12-02).
    #[must_use]
    pub fn collect_scoped_form_inputs(
        &self,
        surface_id: &str,
        extension_id: &str,
        action_id: Option<&str>,
        message_scope: Option<&str>,
    ) -> std::collections::BTreeMap<String, serde_json::Value> {
        self.form_store
            .collect_form_inputs(surface_id, extension_id, action_id, message_scope)
    }

    /// Recovers and re-enables a single quarantined extension cleanly.
    pub fn recover_quarantined_extension(&mut self, ext_id: &str) -> bool {
        let recovered = self.watchdog.recover_extension(ext_id);
        let mut changed = false;
        for c in &mut self.candidates {
            if c.manifest.extension_id == ext_id && !c.enabled {
                c.enabled = true;
                changed = true;
            }
        }
        if changed {
            self.recompose();
        }
        recovered
    }

    /// Purges per-message extension bindings that do not belong to `active_session_epoch`.
    pub fn retain_message_bindings_for_epoch(&mut self, active_session_epoch: u64) {
        for ext_map in self.message_scoped_bindings.values_mut() {
            ext_map.retain(|k, _| k.session_epoch == active_session_epoch);
        }
    }

    /// Updates viewport width for responsive narrow/wide adaptation (`< 768px` enables narrow mode).
    pub fn set_viewport_width_px(&mut self, width_px: u32) {
        if self.viewport_width_px != width_px {
            self.viewport_width_px = width_px;
            self.recompose();
        }
    }

    #[must_use]
    pub const fn is_narrow_viewport(&self) -> bool {
        self.viewport_width_px < 768
    }

    /// Applies a non-protected host UI mutation (`append`, `insert`, `move`, `hide`, `replace`).
    /// Strictly rejects any mutation targeting `protected.*` or `trusted_shell.*`.
    pub fn apply_host_mutation(&mut self, mutation: DesktopHostMutation) -> Result<(), String> {
        let lower = mutation.target_anchor.to_ascii_lowercase();
        if lower.starts_with("protected.")
            || lower.starts_with("trusted_shell.")
            || lower.contains("approval")
            || lower.contains("emergency")
            || lower.contains("local_stop")
            || lower.contains("device_stop")
        {
            return Err(format!(
                "protected_host_mutation_rejected: target '{}' is immutable",
                mutation.target_anchor
            ));
        }
        self.host_mutations.push(mutation);
        Ok(())
    }

    /// Restores all non-protected host mutations back to standard desktop UI.
    pub fn restore_standard_host_mutations(&mut self) {
        self.host_mutations.clear();
    }

    #[must_use]
    pub fn is_anchor_hidden(&self, anchor: &str) -> bool {
        self.host_mutations
            .iter()
            .rev()
            .find(|m| m.target_anchor == anchor)
            .is_some_and(|m| m.op == DesktopHostMutationOp::Hide)
    }
}

fn is_protected_desktop_anchor(anchor: &str) -> bool {
    let lower = anchor.to_ascii_lowercase();
    lower.starts_with("protected.")
        || lower.starts_with("trusted_shell.")
        || lower.contains("approval")
        || lower.contains("emergency")
        || lower.contains("local_stop")
        || lower.contains("device_stop")
}

/// Renders a single Platform 2.0 `SlotId` directly inside its real product UI anchor.
/// Applies non-protected `host_mutations` (`append`, `insert`, `move`, `hide`, `replace`)
/// while keeping protected chrome immutable. Returns empty telemetry when Safe Mode is active
/// or the anchor is hidden.
/// Synchronizes `SurfaceV2RenderState` widget values into `DeclarativeFormStore` using
/// `(surface_id, extension_id, node_id, message_scope)` scoping so two actions sharing the same
/// capability on the same surface never cross-talk (R12-02).
fn extract_node_action_id(node: &client_ui_model::UiNodeV2) -> Option<String> {
    node.props.as_ref().and_then(|p| {
        p.get("submitActionId")
            .or_else(|| p.get("actionId"))
            .or_else(|| p.get("action"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

fn propagate_action_id_recursive(
    node: &client_ui_model::UiNodeV2,
    node_map: &HashMap<&str, &client_ui_model::UiNodeV2>,
    inherited: Option<&str>,
    node_action_map: &mut HashMap<String, String>,
    depth: usize,
) {
    if depth > 64 {
        return;
    }
    let own = extract_node_action_id(node);
    let effective = own.as_deref().or(inherited);
    if let Some(act_id) = effective {
        node_action_map.insert(node.id.clone(), act_id.to_string());
    }
    if let Some(children) = &node.children {
        for child_id in children {
            if let Some(child) = node_map.get(child_id.as_str()) {
                propagate_action_id_recursive(
                    child,
                    node_map,
                    effective,
                    node_action_map,
                    depth + 1,
                );
            } else if let Some(act_id) = effective {
                node_action_map
                    .entry(child_id.clone())
                    .or_insert_with(|| act_id.to_string());
            }
        }
    }
}

/// Resolves the canonical declarative field name for a Desktop input node, matching Web (R12-02).
fn declarative_field_name(node: &client_ui_model::UiNodeV2) -> String {
    if let Some(props) = node.props.as_ref() {
        for key in ["name", "fieldName", "field"] {
            if let Some(s) = props.get(key).and_then(serde_json::Value::as_str) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
        for key in ["bind", "binding"] {
            if let Some(binding) = props.get(key).and_then(serde_json::Value::as_str) {
                let mut trimmed = binding.trim();
                for prefix in ["$.", "form.", "/local/", "/settings/", "/form/", "/"] {
                    if let Some(rest) = trimmed.strip_prefix(prefix) {
                        trimmed = rest;
                    }
                }
                if let Some((_, last)) = trimmed.rsplit_once('/')
                    && !last.is_empty()
                {
                    trimmed = last;
                }
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    node.id.clone()
}

fn sync_surface_state_to_form_store(
    surface: &client_ui_model::SurfaceV2,
    extension_id: &str,
    message_scope: Option<&str>,
    render_state: &SurfaceV2RenderState,
    form_store: &mut DeclarativeFormStore,
) {
    let node_map: HashMap<&str, &client_ui_model::UiNodeV2> =
        surface.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut node_action_map: HashMap<String, String> = HashMap::new();
    if let Some(root) = node_map.get(surface.root.as_str()) {
        propagate_action_id_recursive(root, &node_map, None, &mut node_action_map, 0);
    }
    for node in &surface.nodes {
        if !node_action_map.contains_key(&node.id)
            && let Some(own_action) = extract_node_action_id(node)
        {
            propagate_action_id_recursive(
                node,
                &node_map,
                Some(own_action.as_str()),
                &mut node_action_map,
                0,
            );
        }
    }

    let mut node_field_name: HashMap<&str, String> = HashMap::new();
    for node in &surface.nodes {
        node_field_name.insert(node.id.as_str(), declarative_field_name(node));
    }

    for (node_id, val) in &render_state.text_values {
        let fname = node_field_name
            .get(node_id.as_str())
            .map(String::as_str)
            .unwrap_or(node_id.as_str());
        let bound = node_action_map.get(node_id).map(String::as_str);
        let _ = form_store.set_field(
            &surface.surface_id,
            extension_id,
            node_id,
            fname,
            message_scope,
            bound,
            serde_json::Value::String(val.clone()),
        );
    }
    for (node_id, val) in &render_state.bool_values {
        let fname = node_field_name
            .get(node_id.as_str())
            .map(String::as_str)
            .unwrap_or(node_id.as_str());
        let bound = node_action_map.get(node_id).map(String::as_str);
        let _ = form_store.set_field(
            &surface.surface_id,
            extension_id,
            node_id,
            fname,
            message_scope,
            bound,
            serde_json::Value::Bool(*val),
        );
    }
    for (node_id, val) in &render_state.number_values {
        if let Some(num) = serde_json::Number::from_f64(*val) {
            let fname = node_field_name
                .get(node_id.as_str())
                .map(String::as_str)
                .unwrap_or(node_id.as_str());
            let bound = node_action_map.get(node_id).map(String::as_str);
            let _ = form_store.set_field(
                &surface.surface_id,
                extension_id,
                node_id,
                fname,
                message_scope,
                bound,
                serde_json::Value::Number(num),
            );
        }
    }
    for (node_id, val) in &render_state.choice_values {
        let fname = node_field_name
            .get(node_id.as_str())
            .map(String::as_str)
            .unwrap_or(node_id.as_str());
        let bound = node_action_map.get(node_id).map(String::as_str);
        let _ = form_store.set_field(
            &surface.surface_id,
            extension_id,
            node_id,
            fname,
            message_scope,
            bound,
            serde_json::Value::String(val.clone()),
        );
    }
}

pub fn render_desktop_slot(
    ui: &mut egui::Ui,
    state: &mut DesktopPlatformV2ShellState,
    slot: SlotId,
) -> DesktopSlotRenderResult {
    render_desktop_slot_with_scope(ui, state, slot, None)
}

pub fn render_desktop_slot_with_scope(
    ui: &mut egui::Ui,
    state: &mut DesktopPlatformV2ShellState,
    slot: SlotId,
    message_scope: Option<&str>,
) -> DesktopSlotRenderResult {
    if state.safe_start.in_safe_mode {
        return DesktopSlotRenderResult::default();
    }
    let anchor = slot.as_str();
    if is_protected_desktop_anchor(anchor) || state.is_anchor_hidden(anchor) {
        return DesktopSlotRenderResult::default();
    }

    let slot_mutations: Vec<DesktopHostMutation> = state
        .host_mutations
        .iter()
        .filter(|m| {
            !is_protected_desktop_anchor(&m.target_anchor)
                && (m.target_anchor == anchor
                    || m.target_anchor
                        .strip_prefix(anchor)
                        .is_some_and(|rest| rest.starts_with('.')))
        })
        .cloned()
        .collect();

    if let Some(last_mut) = slot_mutations.last() {
        if last_mut.op == DesktopHostMutationOp::Hide {
            return DesktopSlotRenderResult::default();
        }
        if last_mut.op == DesktopHostMutationOp::Replace {
            let label = last_mut.label.as_deref().unwrap_or("Replaced slot content");
            ui.group(|ui| {
                ui.label(
                    RichText::new(format!("[Extension: {}] {label}", last_mut.extension_id))
                        .small(),
                );
            });
            return DesktopSlotRenderResult {
                slot: Some(slot),
                rendered_nodes: 1,
                rendered_extension_ids: vec![last_mut.extension_id.clone()],
                triggered_actions: Vec::new(),
                triggered_action_contexts: Vec::new(),
            };
        }
    }

    let mut result = DesktopSlotRenderResult {
        slot: Some(slot),
        ..Default::default()
    };

    // Apply `Insert` host mutations before composed slot items
    for m in &slot_mutations {
        if m.op == DesktopHostMutationOp::Insert {
            let label = m.label.as_deref().unwrap_or(&m.target_anchor);
            ui.label(RichText::new(format!("[Extension: {}] {label}", m.extension_id)).small());
            result.rendered_nodes += 1;
            if !result
                .rendered_extension_ids
                .iter()
                .any(|id| id == &m.extension_id)
            {
                result.rendered_extension_ids.push(m.extension_id.clone());
            }
        }
    }

    if let Some(plan) = state.composition_plan.slot_plans.get(&slot).cloned()
        && !plan.visible.is_empty()
    {
        let mut surface_lookup: HashMap<(&str, &str), &client_ui_model::SurfaceV2> = HashMap::new();
        for cand in &state.candidates {
            if !cand.enabled {
                continue;
            }
            for surf in &cand.manifest.surfaces {
                surface_lookup.insert(
                    (
                        cand.manifest.extension_id.as_str(),
                        surf.surface_id.as_str(),
                    ),
                    surf,
                );
            }
        }

        let mut strip_items: Vec<SlotStripItem<'_>> = Vec::new();
        for contrib in &plan.visible {
            let Some(sid) = contrib.surface_id.as_deref() else {
                continue;
            };
            if let Some(surface) = surface_lookup.get(&(contrib.extension_id.as_str(), sid)) {
                strip_items.push(SlotStripItem {
                    extension_id: contrib.extension_id.as_str(),
                    display_name: contrib.provenance_display_name.as_str(),
                    surface,
                });
            }
        }

        // Apply `Move` mutations by moving the target extension's contribution to the front
        for m in &slot_mutations {
            if m.op == DesktopHostMutationOp::Move
                && let Some(pos) = strip_items
                    .iter()
                    .position(|item| item.extension_id == m.extension_id)
            {
                let moved = strip_items.remove(pos);
                strip_items.insert(0, moved);
            }
        }

        strip_items.retain(|item| !state.watchdog.is_extension_quarantined(item.extension_id));
        if !strip_items.is_empty() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            // Clone owned metadata so we can mutably access `state` for per-extension timing
            // and `DeclarativeFormStore` synchronization without borrowing conflicts (R12-02 + R12-05).
            let owned_items: Vec<(String, String, client_ui_model::SurfaceV2)> = strip_items
                .into_iter()
                .map(|item| {
                    (
                        item.extension_id.to_string(),
                        item.display_name.to_string(),
                        item.surface.clone(),
                    )
                })
                .collect();

            for (ext_id, display_name, surface) in owned_items {
                let scope_key = format!(
                    "{}:{}:{}",
                    surface.surface_id,
                    ext_id,
                    message_scope.unwrap_or_default()
                );
                let mut scoped_state = state
                    .scoped_surface_states
                    .remove(&scope_key)
                    .unwrap_or_default();
                // Pre-populate scoped_state from DeclarativeFormStore if already set programmatically.
                let existing_inputs = state.collect_scoped_form_inputs(
                    &surface.surface_id,
                    &ext_id,
                    None,
                    message_scope,
                );
                for (node_id, val) in &existing_inputs {
                    match val {
                        serde_json::Value::String(s) => {
                            scoped_state
                                .text_values
                                .entry(node_id.clone())
                                .or_insert_with(|| s.clone());
                            scoped_state
                                .choice_values
                                .entry(node_id.clone())
                                .or_insert_with(|| s.clone());
                        }
                        serde_json::Value::Bool(b) => {
                            scoped_state
                                .bool_values
                                .entry(node_id.clone())
                                .or_insert(*b);
                        }
                        serde_json::Value::Number(n) => {
                            if let Some(f) = n.as_f64() {
                                scoped_state
                                    .number_values
                                    .entry(node_id.clone())
                                    .or_insert(f);
                            }
                        }
                        _ => {}
                    }
                }

                let single_item = SlotStripItem {
                    extension_id: ext_id.as_str(),
                    display_name: display_name.as_str(),
                    surface: &surface,
                };
                let started = std::time::Instant::now();
                let item_out = render_extension_slot_strip(
                    ui,
                    slot,
                    std::slice::from_ref(&single_item),
                    &state.theme_v2,
                    &mut scoped_state,
                );
                let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

                sync_surface_state_to_form_store(
                    &surface,
                    &ext_id,
                    message_scope,
                    &scoped_state,
                    &mut state.form_store,
                );
                // Mirror into legacy surface_state for backwards compatibility.
                for (k, v) in &scoped_state.text_values {
                    state.surface_state.text_values.insert(k.clone(), v.clone());
                }
                for (k, v) in &scoped_state.bool_values {
                    state.surface_state.bool_values.insert(k.clone(), *v);
                }
                for (k, v) in &scoped_state.number_values {
                    state.surface_state.number_values.insert(k.clone(), *v);
                }
                for (k, v) in &scoped_state.choice_values {
                    state
                        .surface_state
                        .choice_values
                        .insert(k.clone(), v.clone());
                }
                state.scoped_surface_states.insert(scope_key, scoped_state);

                let nodes_rendered = item_out.total_rendered_nodes.max(1);
                result.rendered_nodes += item_out.total_rendered_nodes;
                for (triggered_ext, action_or_cap) in item_out.triggered_actions {
                    let matched_action_id = surface
                        .actions
                        .iter()
                        .find(|a| {
                            a.id == action_or_cap
                                || a.capability.as_deref() == Some(action_or_cap.as_str())
                        })
                        .map(|a| a.id.as_str());
                    let form_inputs = state.collect_scoped_form_inputs(
                        &surface.surface_id,
                        &triggered_ext,
                        matched_action_id,
                        message_scope,
                    );
                    result.triggered_action_contexts.push((
                        triggered_ext.clone(),
                        surface.surface_id.clone(),
                        action_or_cap.clone(),
                        form_inputs,
                    ));
                    result
                        .triggered_actions
                        .push((triggered_ext, action_or_cap));
                }
                if !result.rendered_extension_ids.iter().any(|id| id == &ext_id) {
                    result.rendered_extension_ids.push(ext_id.clone());
                }
                // R12-05: real per-extension timing (zero equal-split across extensions)
                let _ = state.record_extension_phase_telemetry(
                    &ext_id,
                    ExtensionRenderPhaseTiming::new(elapsed_ms, 0.0, 0.0),
                    now_ms,
                    nodes_rendered,
                );
            }
        }
    }

    // Apply `Append` host mutations after composed slot items
    for m in &slot_mutations {
        if m.op == DesktopHostMutationOp::Append {
            let label = m.label.as_deref().unwrap_or(&m.target_anchor);
            ui.label(RichText::new(format!("[Extension: {}] {label}", m.extension_id)).small());
            result.rendered_nodes += 1;
            if !result
                .rendered_extension_ids
                .iter()
                .any(|id| id == &m.extension_id)
            {
                result.rendered_extension_ids.push(m.extension_id.clone());
            }
        }
    }

    if result.rendered_nodes == 0 && result.rendered_extension_ids.is_empty() {
        return DesktopSlotRenderResult::default();
    }
    result
}

/// Permitted read-only message context for per-message extension slots
/// (`chat.message.actions` and `chat.message.footer`) in Desktop (R11-03).
#[derive(Debug, Clone, Copy)]
pub struct DesktopMessageSlotContext<'a> {
    pub session_epoch: u64,
    pub chat_id: &'a str,
    pub channel_id: &'a str,
    pub message_id: &'a str,
    pub message_role: &'a str,
    pub message_text: &'a str,
}

/// Action triggered from a Desktop Platform 2.0 slot, optionally bound to a specific message.
#[derive(Debug, Clone, PartialEq)]
pub struct DesktopTriggeredSlotAction {
    pub extension_id: String,
    pub capability_id: String,
    pub message_context: Option<client_ui_model::ActionExecutionContext>,
    pub message_scope_key: Option<client_ui_model::MessageExtensionScopeKey>,
}

/// Renders `chat.message.actions` and `chat.message.footer` inline for a single message row
/// inside `chat_view.rs`, scoped strictly by `(session_epoch, chat_id, message_id)` so
/// virtualized rows never leak state across messages or session switches (R11-03).
pub fn render_desktop_message_slots(
    ui: &mut egui::Ui,
    state: &mut DesktopPlatformV2ShellState,
    msg: &DesktopMessageSlotContext<'_>,
    now_ms: u64,
) -> Vec<DesktopTriggeredSlotAction> {
    if state.safe_start.in_safe_mode {
        return Vec::new();
    }
    let scope_key = client_ui_model::MessageExtensionScopeKey::new(
        msg.session_epoch,
        msg.chat_id,
        msg.message_id,
    );
    let mut triggered = Vec::new();

    ui.push_id(scope_key.canonical_id(), |ui| {
        // 1. chat.message.actions
        let actions_res = render_desktop_slot_with_scope(
            ui,
            state,
            SlotId::ChatMessageActions,
            Some(msg.message_id),
        );
        for (ext_id, _surface_id, cap_id, form_inputs) in actions_res.triggered_action_contexts {
            let ctx = client_ui_model::ActionExecutionContext {
                chat_id: Some(msg.chat_id.to_string()),
                channel_id: Some(msg.channel_id.to_string()),
                message_id: Some(msg.message_id.to_string()),
                message_text: Some(msg.message_text.to_string()),
                message_role: Some(msg.message_role.to_string()),
                composer_text: None,
                form_inputs,
                extension_local_state: std::collections::BTreeMap::new(),
            };
            triggered.push(DesktopTriggeredSlotAction {
                extension_id: ext_id,
                capability_id: cap_id,
                message_context: Some(ctx),
                message_scope_key: Some(scope_key.clone()),
            });
        }

        // 2. chat.message.footer (renders per-message scoped results such as translations)
        let mut rendered_scoped_footer = false;
        let footer_plan = state
            .composition_plan
            .slot_plans
            .get(&SlotId::ChatMessageFooter)
            .cloned();
        if let Some(plan) = footer_plan {
            for contrib in &plan.visible {
                if state
                    .watchdog
                    .is_extension_quarantined(&contrib.extension_id)
                {
                    continue;
                }
                if let Some(bindings) = state
                    .message_scoped_bindings
                    .get(&contrib.extension_id)
                    .and_then(|m| m.get(&scope_key))
                    && let Some(translated) = bindings
                        .get("translatedText")
                        .and_then(serde_json::Value::as_str)
                {
                    let started = std::time::Instant::now();
                    ui.group(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "[Extension: {}] {translated}",
                                contrib.provenance_display_name
                            ))
                            .small(),
                        );
                    });
                    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                    let _ = state.record_extension_render_telemetry(
                        &contrib.extension_id,
                        elapsed_ms,
                        now_ms,
                        2,
                    );
                    rendered_scoped_footer = true;
                }
            }
        }
        if !rendered_scoped_footer {
            let footer_res = render_desktop_slot_with_scope(
                ui,
                state,
                SlotId::ChatMessageFooter,
                Some(msg.message_id),
            );
            for (ext_id, _surface_id, cap_id, form_inputs) in footer_res.triggered_action_contexts {
                let ctx = client_ui_model::ActionExecutionContext {
                    chat_id: Some(msg.chat_id.to_string()),
                    channel_id: Some(msg.channel_id.to_string()),
                    message_id: Some(msg.message_id.to_string()),
                    message_text: Some(msg.message_text.to_string()),
                    message_role: Some(msg.message_role.to_string()),
                    composer_text: None,
                    form_inputs,
                    extension_local_state: std::collections::BTreeMap::new(),
                };
                triggered.push(DesktopTriggeredSlotAction {
                    extension_id: ext_id,
                    capability_id: cap_id,
                    message_context: Some(ctx),
                    message_scope_key: Some(scope_key.clone()),
                });
            }
        }
    });

    triggered
}

/// User decision returned by the Desktop Trusted Shell capability confirmation modal (R11-01).
#[derive(Debug, Clone, PartialEq)]
pub enum DesktopConfirmModalDecision {
    None,
    Confirmed(Box<crate::studio_panel::DesktopPendingCapabilityConfirmation>),
    Cancelled,
}

/// Renders the immutable Trusted Shell capability confirmation modal when a capability execution
/// returns HTTP 409 `USER_CONFIRMATION_REQUIRED` with a `CapabilityConfirmChallenge`.
pub fn render_desktop_capability_confirm_modal(
    ctx: &egui::Context,
    pending: &Option<crate::studio_panel::DesktopPendingCapabilityConfirmation>,
) -> DesktopConfirmModalDecision {
    let Some(item) = pending.as_ref() else {
        return DesktopConfirmModalDecision::None;
    };
    let mut decision = DesktopConfirmModalDecision::None;
    let ch = &item.challenge;
    let preview = item.resolved_preview();
    egui::Window::new("拡張機能アクションの確認")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            ui.label(RichText::new(&preview.action_title).strong().size(15.0));
            ui.add_space(4.0);
            let summary_text = if !preview.summary.trim().is_empty() {
                preview.summary.as_str()
            } else {
                ch.summary.as_str()
            };
            ui.label(summary_text);
            ui.add_space(6.0);
            if !preview.target.trim().is_empty() {
                ui.label(format!("Target: {}", preview.target));
            }
            if !preview.destination.trim().is_empty() {
                ui.label(format!("Destination: {}", preview.destination));
            }
            if !preview.risk_level.trim().is_empty() {
                ui.label(format!("Risk Level: {}", preview.risk_level));
            }
            for field in &preview.structured_fields {
                ui.label(format!("{}: {}", field.label, field.value));
            }
            if !preview.side_effects.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new("Side Effects:").strong());
                for effect in &preview.side_effects {
                    ui.label(format!("• {effect}"));
                }
            }
            ui.add_space(6.0);
            ui.collapsing("Technical Verification", |ui| {
                ui.label(format!("Extension ID: {}", ch.extension_id));
                ui.label(format!("Capability ID: {}", ch.capability_id));
                ui.label(format!("Operation ID: {}", item.stable_operation_id()));
                ui.label(format!("Payload Digest (SHA-256): {}", ch.payload_sha256));
                ui.label(format!("Release Digest (SHA-256): {}", ch.artifact_sha256));
                ui.label(format!("Expires At: {}", ch.expires_at));
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let confirm_label = if item.in_flight {
                    "実行中..."
                } else {
                    "実行する"
                };
                if ui
                    .add_enabled(!item.in_flight, egui::Button::new(confirm_label))
                    .clicked()
                {
                    decision = DesktopConfirmModalDecision::Confirmed(Box::new(item.clone()));
                }
                if ui.button("キャンセル").clicked() {
                    decision = DesktopConfirmModalDecision::Cancelled;
                }
            });
        });
    decision
}
