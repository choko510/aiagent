use crate::ime_clipboard::{
    DesktopImeController, DroppedAttachmentInput, attach_accesskit_label, copy_to_clipboard,
    load_attachment_from_path,
};
use crate::virtualizer::MessageVirtualizer;
use client_core::{Action, AppState, ComposerPlacement, PrimarySection};
use client_render_egui::{RenderOutput, SurfaceRenderState, SurfaceRenderer, to_color32};
use client_theme::ThemeSnapshot;
use client_transport::MessageDto;
use client_ui_model::{
    ActionIntentV1, CanonicalUiSurfaceV1, ValidationResult, validate_surface_value,
};
use egui::{CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Vec2};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

const DEFAULT_MODELS: &[&str] = &["gpt-4o", "claude-3-5-sonnet", "gemini-2.5-pro"];
const MAX_SURFACE_VALIDATION_CACHE_ENTRIES: usize = 64;
const MAX_SURFACE_VALIDATION_CACHE_BYTES: usize = 512 * 1024;
const MAX_SURFACE_CACHE_ENTRY_BYTES: usize = 64 * 1024;
const MAX_SURFACE_JSON_DEPTH: usize = 32;
const MAX_SURFACE_JSON_NODES: usize = 2048;
const MAX_SCRATCH_SEARCH_RETAINED_CAP: usize = 4 * 1024;
const MAX_SCRATCH_DRAFT_RETAINED_CAP: usize = 32 * 1024;

#[derive(Clone)]
pub enum ChatUiIntent {
    CoreAction(Action),
    SubmitDraft,
    LoadOlderMessages,
    UploadDroppedFiles(Vec<DroppedAttachmentInput>),
    BranchThread {
        channel_id: String,
        root_message_id: String,
        title: String,
    },
    LoginWithServerAndToken {
        server_url: String,
        token: String,
    },
    SurfaceIntentsCaptured(Vec<ActionIntentV1>),
}

impl std::fmt::Debug for ChatUiIntent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoginWithServerAndToken { server_url, .. } => f
                .debug_struct("LoginWithServerAndToken")
                .field("server_url", server_url)
                .field("token", &"[REDACTED]")
                .finish(),
            Self::SubmitDraft => f.write_str("SubmitDraft"),
            Self::LoadOlderMessages => f.write_str("LoadOlderMessages"),
            Self::CoreAction(a) => f.debug_tuple("CoreAction").field(a).finish(),
            Self::UploadDroppedFiles(v) => {
                f.debug_tuple("UploadDroppedFiles").field(&v.len()).finish()
            }
            Self::BranchThread {
                channel_id,
                root_message_id,
                title,
            } => f
                .debug_struct("BranchThread")
                .field("channel_id", channel_id)
                .field("root_message_id", root_message_id)
                .field("title", title)
                .finish(),
            Self::SurfaceIntentsCaptured(v) => {
                f.debug_tuple("SurfaceIntentsCaptured").field(v).finish()
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SurfaceCacheScope {
    is_live_mode: bool,
    authenticated: bool,
    session_epoch: u64,
    revocation_epoch: u64,
    tenant_id: Option<String>,
    account_id: Option<String>,
    workspace_id: Option<String>,
    channel_id: Option<String>,
    thread_id: Option<String>,
    server_url: String,
}

impl SurfaceCacheScope {
    fn matches_state(&self, core: &AppState, is_live_mode: bool, server_url: &str) -> bool {
        self.is_live_mode == is_live_mode
            && self.authenticated == core.session.is_authenticated()
            && self.session_epoch == core.session.scope.session_epoch
            && self.revocation_epoch == core.session.scope.revocation_epoch
            && self.tenant_id.as_deref() == core.session.scope.tenant_id.as_deref()
            && self.account_id.as_deref() == core.session.scope.account_id.as_deref()
            && self.workspace_id.as_deref() == core.session.scope.workspace_id.as_deref()
            && self.channel_id.as_deref() == core.chat.channel_id.as_deref()
            && self.thread_id.as_deref() == core.chat.thread_id.as_deref()
            && self.server_url == server_url
    }

    fn from_state(core: &AppState, is_live_mode: bool, server_url: &str) -> Self {
        Self {
            is_live_mode,
            authenticated: core.session.is_authenticated(),
            session_epoch: core.session.scope.session_epoch,
            revocation_epoch: core.session.scope.revocation_epoch,
            tenant_id: core.session.scope.tenant_id.clone(),
            account_id: core.session.scope.account_id.clone(),
            workspace_id: core.session.scope.workspace_id.clone(),
            channel_id: core.chat.channel_id.clone(),
            thread_id: core.chat.thread_id.clone(),
            server_url: server_url.to_owned(),
        }
    }
}

#[derive(Clone)]
struct SurfaceCacheEntry {
    raw_value: Value,
    result: ValidationResult<CanonicalUiSurfaceV1>,
    /// Approximate memory budget weight (not exact allocator RSS; see MAX_SURFACE_VALIDATION_CACHE_BYTES).
    approx_bytes: usize,
    last_used_tick: u64,
    last_seen_index: usize,
}

enum SurfaceValidationRef<'a> {
    Cached(&'a ValidationResult<CanonicalUiSurfaceV1>),
    Uncached(Box<ValidationResult<CanonicalUiSurfaceV1>>),
}

impl SurfaceValidationRef<'_> {
    fn as_ref(&self) -> &ValidationResult<CanonicalUiSurfaceV1> {
        match self {
            Self::Cached(r) => r,
            Self::Uncached(r) => r,
        }
    }
}

/// Bounded LRU cache for UI Surface v1 validation results.
///
/// `MAX_SURFACE_VALIDATION_CACHE_BYTES` (512 KiB) is an approximate budget based on
/// `estimate_cache_entry_bytes`, not exact allocator RSS. Cached entries are verified
/// by exact bounded structural equality (`json_eq_bounded`) and pruned whenever a
/// message is deleted, replaced, or has its `ui_surface` cleared to `None`.
#[derive(Clone, Default)]
struct SurfaceValidationCache {
    scope: SurfaceCacheScope,
    entries: HashMap<String, SurfaceCacheEntry>,
    total_bytes: usize,
    tick: u64,
}

impl SurfaceValidationCache {
    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
        self.tick = 0;
    }

    fn remove(&mut self, message_id: &str) {
        if let Some(old) = self.entries.remove(message_id) {
            self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
        }
    }

    fn sync_scope_and_messages(
        &mut self,
        core: &AppState,
        is_live_mode: bool,
        server_url: &str,
        messages: &[MessageDto],
    ) -> bool {
        let unauthenticated_live = is_live_mode && !core.session.is_authenticated();
        let scope_changed =
            unauthenticated_live || !self.scope.matches_state(core, is_live_mode, server_url);
        if scope_changed {
            self.clear();
            self.scope = SurfaceCacheScope::from_state(core, is_live_mode, server_url);
        }
        if messages.is_empty() {
            self.clear();
        } else if !self.entries.is_empty() {
            // O(cache_len) fast check on unchanged frames via last_seen_index; falls back
            // to linear lookup only for entries whose index shifted, were deleted/replaced,
            // or whose ui_surface transitioned from Some -> None.
            let mut total = 0usize;
            self.entries.retain(|id, entry| {
                let keep = if messages
                    .get(entry.last_seen_index)
                    .is_some_and(|m| m.id == *id && m.ui_surface.is_some())
                {
                    true
                } else if let Some(new_idx) = messages
                    .iter()
                    .position(|m| m.id == *id && m.ui_surface.is_some())
                {
                    entry.last_seen_index = new_idx;
                    true
                } else {
                    false
                };
                if keep {
                    total = total.saturating_add(entry.approx_bytes);
                }
                keep
            });
            self.total_bytes = total;
        }
        scope_changed
    }

    fn evict_lru_until(&mut self, incoming_bytes: usize, max_entries_after_evict: usize) {
        while self.entries.len() > max_entries_after_evict
            || self.total_bytes.saturating_add(incoming_bytes) > MAX_SURFACE_VALIDATION_CACHE_BYTES
        {
            let Some(victim_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_tick)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.remove(&victim_key);
        }
    }

    fn get_or_validate<'a>(
        &'a mut self,
        message_id: &str,
        msg_index: usize,
        raw_surf: &Value,
    ) -> SurfaceValidationRef<'a> {
        // Fast hit path: verify exact bounded structural equality without re-estimating
        // JSON byte size on every hit.
        let is_exact_hit = self.entries.get(message_id).is_some_and(|entry| {
            let mut eq_budget = MAX_SURFACE_JSON_NODES;
            json_eq_bounded(&entry.raw_value, raw_surf, 0, &mut eq_budget) == Some(true)
        });

        if is_exact_hit {
            self.tick = self.tick.wrapping_add(1);
            if let Some(entry) = self.entries.get_mut(message_id) {
                entry.last_used_tick = self.tick;
                entry.last_seen_index = msg_index;
            }
            return SurfaceValidationRef::Cached(
                &self.entries.get(message_id).expect("checked hit").result,
            );
        }

        // Cache miss or changed surface payload for the same message ID.
        self.remove(message_id);

        let mut node_budget = MAX_SURFACE_JSON_NODES;
        let Some(raw_bytes) = estimate_json_bytes_bounded(
            raw_surf,
            0,
            &mut node_budget,
            MAX_SURFACE_CACHE_ENTRY_BYTES,
        ) else {
            // Exceeded depth, node, or byte budget: never cache.
            return SurfaceValidationRef::Uncached(Box::new(validate_surface_value(raw_surf)));
        };

        let validated = validate_surface_value(raw_surf);
        let approx_bytes = estimate_cache_entry_bytes(message_id, raw_bytes, &validated);
        if approx_bytes > MAX_SURFACE_CACHE_ENTRY_BYTES {
            return SurfaceValidationRef::Uncached(Box::new(validated));
        }

        self.evict_lru_until(
            approx_bytes,
            MAX_SURFACE_VALIDATION_CACHE_ENTRIES.saturating_sub(1),
        );
        if self.total_bytes.saturating_add(approx_bytes) > MAX_SURFACE_VALIDATION_CACHE_BYTES {
            return SurfaceValidationRef::Uncached(Box::new(validated));
        }

        self.tick = self.tick.wrapping_add(1);
        self.total_bytes = self.total_bytes.saturating_add(approx_bytes);
        self.entries.insert(
            message_id.to_owned(),
            SurfaceCacheEntry {
                raw_value: raw_surf.clone(),
                result: validated,
                approx_bytes,
                last_used_tick: self.tick,
                last_seen_index: msg_index,
            },
        );
        SurfaceValidationRef::Cached(&self.entries.get(message_id).expect("inserted above").result)
    }
}

/// Estimates the heap footprint of a `serde_json::Value` while enforcing strict depth,
/// node-count, and byte limits. Returns `None` if any budget is exceeded.
fn estimate_json_bytes_bounded(
    v: &Value,
    depth: usize,
    node_budget: &mut usize,
    max_bytes: usize,
) -> Option<usize> {
    if depth > MAX_SURFACE_JSON_DEPTH || *node_budget == 0 {
        return None;
    }
    *node_budget -= 1;
    let mut total = std::mem::size_of::<Value>();
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
        Value::String(s) => {
            total = total.checked_add(s.len())?;
        }
        Value::Array(arr) => {
            total = total.checked_add(arr.len().checked_mul(std::mem::size_of::<Value>())?)?;
            if total > max_bytes {
                return None;
            }
            for item in arr {
                let sub = estimate_json_bytes_bounded(
                    item,
                    depth + 1,
                    node_budget,
                    max_bytes.saturating_sub(total),
                )?;
                total = total.checked_add(sub)?;
                if total > max_bytes {
                    return None;
                }
            }
        }
        Value::Object(map) => {
            for (k, val) in map {
                total = total.checked_add(k.len().checked_add(std::mem::size_of::<String>())?)?;
                if total > max_bytes {
                    return None;
                }
                let sub = estimate_json_bytes_bounded(
                    val,
                    depth + 1,
                    node_budget,
                    max_bytes.saturating_sub(total),
                )?;
                total = total.checked_add(sub)?;
                if total > max_bytes {
                    return None;
                }
            }
        }
    }
    if total <= max_bytes {
        Some(total)
    } else {
        None
    }
}

/// Exact structural equality for `serde_json::Value` with strict depth and node-count bounds.
fn json_eq_bounded(a: &Value, b: &Value, depth: usize, node_budget: &mut usize) -> Option<bool> {
    if depth > MAX_SURFACE_JSON_DEPTH || *node_budget == 0 {
        return None;
    }
    *node_budget -= 1;
    match (a, b) {
        (Value::Null, Value::Null) => Some(true),
        (Value::Bool(x), Value::Bool(y)) => Some(x == y),
        (Value::Number(x), Value::Number(y)) => Some(x == y),
        (Value::String(x), Value::String(y)) => Some(x == y),
        (Value::Array(x), Value::Array(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            for (ix, iy) in x.iter().zip(y.iter()) {
                if !json_eq_bounded(ix, iy, depth + 1, node_budget)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        (Value::Object(x), Value::Object(y)) => {
            if x.len() != y.len() {
                return Some(false);
            }
            for (k, vx) in x {
                let Some(vy) = y.get(k) else {
                    return Some(false);
                };
                if !json_eq_bounded(vx, vy, depth + 1, node_budget)? {
                    return Some(false);
                }
            }
            Some(true)
        }
        _ => Some(false),
    }
}

fn estimate_cache_entry_bytes(
    message_id: &str,
    raw_bytes: usize,
    validated: &ValidationResult<CanonicalUiSurfaceV1>,
) -> usize {
    let meta_bytes = validated.message.as_ref().map_or(0, String::len);
    // Conservative estimate: stored key + raw JSON + parsed CanonicalUiSurfaceV1 (~raw_bytes) + metadata + map overhead.
    message_id
        .len()
        .saturating_add(raw_bytes.saturating_mul(2))
        .saturating_add(meta_bytes)
        .saturating_add(std::mem::size_of::<SurfaceCacheEntry>() + 64)
}

#[derive(Clone, Default)]
pub struct ChatViewUiState {
    pub attachment_path_input: String,
    pub login_server_url: String,
    pub login_token: String,
    pub composer_has_focus: bool,
    /// Reusable scratch buffer for the in-chat search input to avoid per-frame clones.
    scratch_search: String,
    /// Reusable scratch buffer for the multiline composer to avoid per-frame clones.
    scratch_draft: String,
    /// Bounded, scope-aware, exact-match LRU cache of validated UI surfaces.
    surface_cache: SurfaceValidationCache,
}

impl std::fmt::Debug for ChatViewUiState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatViewUiState")
            .field("attachment_path_input", &self.attachment_path_input)
            .field("login_server_url", &self.login_server_url)
            .field(
                "login_token",
                &if self.login_token.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("composer_has_focus", &self.composer_has_focus)
            .finish()
    }
}

/// Synchronizes a reusable scratch buffer with `source` while capping long-term retained
/// capacity after abnormally large transient inputs.
fn sync_scratch_buffer(buf: &mut String, source: &str, max_retained_cap: usize) {
    if buf.as_str() != source {
        buf.clear();
        if buf.capacity() > max_retained_cap && source.len() <= max_retained_cap {
            buf.shrink_to(max_retained_cap.max(source.len()));
        }
        buf.push_str(source);
    } else if buf.capacity() > max_retained_cap && buf.len() <= max_retained_cap / 2 {
        buf.shrink_to(max_retained_cap);
    }
}

/// Case-insensitive substring match that is behaviorally identical to
/// `haystack.to_lowercase().contains(needle_lower)` while avoiding heap allocation
/// on the common ASCII fast path.
#[inline]
fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if needle_lower
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        let nb = needle_lower.as_bytes();
        let hb = haystack.as_bytes();
        if nb.len() <= hb.len() && hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb)) {
            return true;
        }
        if haystack.is_ascii() {
            return false;
        }
        // Non-ASCII haystack may contain characters whose Unicode lowercase contains ASCII
        // bytes (e.g. Kelvin sign U+212A -> "k", Latin capital I with dot U+0130 -> "i\u{0307}").
    }
    haystack.to_lowercase().contains(needle_lower)
}

#[derive(Debug, Clone, Default)]
pub struct ChatRenderTelemetry {
    pub visible_message_count: usize,
    pub rendered_surface_outputs: Vec<RenderOutput>,
    pub scroll_viewport_h: f32,
    pub scroll_content_w: f32,
    pub triggered_v2_actions: Vec<crate::shell::DesktopTriggeredSlotAction>,
}

#[allow(clippy::too_many_arguments)]
pub fn render_chat_center_panel(
    ui: &mut egui::Ui,
    core: &mut AppState,
    messages: &[MessageDto],
    virtualizer: &mut MessageVirtualizer,
    surface_state: &mut SurfaceRenderState,
    theme: &ThemeSnapshot,
    ime: &DesktopImeController,
    ui_state: &mut ChatViewUiState,
    program_scroll_y: &mut Option<f32>,
    is_live_mode: bool,
    now_ms: u64,
    status_notice: &mut String,
    platform_v2_shell: &mut crate::shell::DesktopPlatformV2ShellState,
) -> (ChatRenderTelemetry, Vec<ChatUiIntent>) {
    let mut telemetry = ChatRenderTelemetry::default();
    let mut intents = Vec::new();
    let pal = &theme.palette;

    // Enforce cache lifetime/invalidation on logout, session/server/channel switch, and message deletion.
    if ui_state.surface_cache.sync_scope_and_messages(
        core,
        is_live_mode,
        &ui_state.login_server_url,
        messages,
    ) {
        ui_state.scratch_search.clear();
        ui_state.scratch_search.shrink_to(0);
        ui_state.scratch_draft.clear();
        ui_state.scratch_draft.shrink_to(0);
    }

    let is_centered_home = is_live_mode
        && core.navigation.section == PrimarySection::Home
        && core.navigation.composer_placement == ComposerPlacement::Centered;

    if is_centered_home {
        sync_scratch_buffer(
            &mut ui_state.scratch_search,
            &core.chat.management.search_query,
            MAX_SCRATCH_SEARCH_RETAINED_CAP,
        );
        // 1-topic-1-chat: Centered Home composer before first send
        let avail_h = ui.available_height();
        ui.add_space((avail_h * 0.22).max(24.0));
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("今日は何をお手伝いしましょうか？")
                    .size(24.0)
                    .strong()
                    .color(to_color32(pal.text)),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new("新しいチャットを始めるか、ファイルをドロップしてください")
                    .size(13.5)
                    .color(to_color32(pal.muted)),
            );
            ui.add_space(20.0);
            let max_w = ui.available_width().min(740.0);
            ui.allocate_ui(Vec2::new(max_w, 260.0), |ui| {
                render_composer_box(
                    ui,
                    core,
                    theme,
                    ime,
                    ui_state,
                    is_live_mode,
                    now_ms,
                    &mut intents,
                    status_notice,
                );
            });
        });
        return (telemetry, intents);
    }

    // In-chat search bar & channel header
    ui.horizontal(|ui| {
        sync_scratch_buffer(
            &mut ui_state.scratch_search,
            &core.chat.management.search_query,
            MAX_SCRATCH_SEARCH_RETAINED_CAP,
        );
        let search_resp = ui.add(
            egui::TextEdit::singleline(&mut ui_state.scratch_search)
                .hint_text("メッセージを検索...")
                .desired_width(200.0),
        );
        attach_accesskit_label(
            &search_resp,
            egui::Role::TextInput,
            true,
            "Search messages in channel",
        );
        if search_resp.changed() {
            intents.push(ChatUiIntent::CoreAction(Action::SetChatSearchQuery {
                query: ui_state.scratch_search.clone(),
            }));
        }
        if !core.chat.management.search_query.trim().is_empty() {
            ui.label(
                RichText::new(format!(
                    "{} 件一致",
                    core.chat.management.search_matches.len()
                ))
                .size(11.5)
                .color(to_color32(pal.info)),
            );
        }
        if let Some(tid) = &core.chat.thread_id {
            ui.label(
                RichText::new(format!("スレッド: {tid}"))
                    .size(11.5)
                    .strong()
                    .color(to_color32(pal.accent)),
            );
        }
    });
    ui.add_space(4.0);

    // Keyset "Load older messages" control when has_more_before is true
    if core.chat.cursor.has_more_before {
        ui.horizontal(|ui| {
            let load_btn = ui.add_enabled(
                !core.chat.cursor.loading_before,
                egui::Button::new("過去のメッセージを読み込む"),
            );
            if load_btn.clicked() {
                intents.push(ChatUiIntent::LoadOlderMessages);
            }
        });
        ui.add_space(4.0);
    }

    // Reserve height for bottom composer
    let composer_reserve = if is_live_mode { 132.0 } else { 48.0 };
    let content_w = ui.available_width().max(240.0);
    let viewport_h = (ui.available_height() - composer_reserve).max(160.0);
    telemetry.scroll_content_w = content_w;
    telemetry.scroll_viewport_h = viewport_h;

    virtualizer.sync_messages(messages, content_w);
    let total_h = virtualizer.total_height();

    let mut scroll = ScrollArea::vertical()
        .id_salt("desktop_msg_scroll")
        .max_height(viewport_h)
        .auto_shrink([false, false]);
    if let Some(y) = program_scroll_y.take() {
        scroll = scroll.vertical_scroll_offset(y);
    }

    let mut rendered_count = 0usize;
    let mut measured_updates: Vec<(usize, f32)> = Vec::new();
    let search_q_raw = core.chat.management.search_query.trim();
    let search_q_lower = if search_q_raw.is_empty() {
        String::new()
    } else {
        search_q_raw.to_lowercase()
    };

    let color_surface = to_color32(pal.surface);
    let color_accent = to_color32(pal.accent);
    let color_border = to_color32(pal.border);
    let color_text = to_color32(pal.text);
    let color_elevated = to_color32(pal.elevated);
    let card_radius = CornerRadius::same(theme.radii.card as u8);
    let base_font_size = theme.typography.base_font_size_px as f32;

    scroll.show_viewport(ui, |ui, viewport| {
        ui.set_min_width(content_w);
        ui.set_min_height(total_h.max(viewport.height()));

        let range = virtualizer.visible_range(viewport.min.y, viewport.height(), 3);
        rendered_count = range.len();
        measured_updates.reserve(rendered_count);

        if range.start < messages.len() {
            let top_pad = virtualizer.item_top(range.start);
            if top_pad > 0.0 {
                ui.add_space(top_pad);
            }

            for idx in range.clone() {
                let msg = &messages[idx];
                let is_pinned = core.chat.management.pinned_message_ids.contains(&msg.id);
                let is_match = !search_q_lower.is_empty()
                    && contains_case_insensitive(&msg.content, &search_q_lower);
                let border_color = if is_match { color_accent } else { color_border };

                let card_resp = Frame::new()
                    .fill(color_surface)
                    .stroke(Stroke::new(if is_match { 1.5 } else { 1.0 }, border_color))
                    .corner_radius(card_radius)
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        let mut deleted_this_frame = false;
                        ui.horizontal(|ui| {
                            let pin_badge = if is_pinned { "📌 " } else { "" };
                            ui.label(
                                RichText::new(format!("{pin_badge}{} ({})", msg.role, msg.id))
                                    .size(11.5)
                                    .strong()
                                    .color(color_accent),
                            );
                            if ui.button("コピー").clicked() {
                                copy_to_clipboard(ui.ctx(), &msg.content);
                                *status_notice = "メッセージをコピーしました".to_string();
                            }
                            if is_live_mode {
                                if ui
                                    .small_button(if is_pinned { "固定解除" } else { "固定" })
                                    .clicked()
                                {
                                    intents.push(ChatUiIntent::CoreAction(
                                        Action::TogglePinMessage {
                                            message_id: msg.id.clone(),
                                        },
                                    ));
                                }
                                if ui.button("スレッド").clicked() {
                                    intents.push(ChatUiIntent::BranchThread {
                                        channel_id: msg.channel_id.clone(),
                                        root_message_id: msg.id.clone(),
                                        title: msg.content.chars().take(32).collect(),
                                    });
                                }
                                if ui.button("削除").clicked() {
                                    deleted_this_frame = true;
                                    ui_state.surface_cache.remove(&msg.id);
                                    intents.push(ChatUiIntent::CoreAction(
                                        Action::DeleteMessage {
                                            message_id: msg.id.clone(),
                                        },
                                    ));
                                }
                            }
                        });

                        ui.add(
                            egui::Label::new(
                                RichText::new(&msg.content)
                                    .size(base_font_size)
                                    .color(color_text),
                            )
                            .selectable(true),
                        );

                        if !deleted_this_frame
                            && let Some(raw_surf) = &msg.ui_surface
                        {
                            ui.add_space(6.0);
                            let val = ui_state
                                .surface_cache
                                .get_or_validate(&msg.id, idx, raw_surf);
                            let out = SurfaceRenderer::render_or_fallback(
                                ui,
                                val.as_ref(),
                                Some("Surface fallback"),
                                theme,
                                surface_state,
                            );
                            if !out.emitted_intents.is_empty() {
                                intents.push(ChatUiIntent::SurfaceIntentsCaptured(
                                    out.emitted_intents.clone(),
                                ));
                                *status_notice =
                                    "Read-only preview: surface action intent captured locally (no server write)"
                                        .to_string();
                            }
                            telemetry.rendered_surface_outputs.push(out);
                        }

                        // R11-03: Per-message contextual slots (`chat.message.actions` & `chat.message.footer`)
                        let active_chat_id = core
                            .chat
                            .channel_id
                            .as_deref()
                            .unwrap_or(msg.channel_id.as_str());
                        let msg_ctx = crate::shell::DesktopMessageSlotContext {
                            session_epoch: core.session.scope.session_epoch,
                            chat_id: active_chat_id,
                            channel_id: msg.channel_id.as_str(),
                            message_id: msg.id.as_str(),
                            message_role: msg.role.as_str(),
                            message_text: msg.content.as_str(),
                        };
                        let msg_v2_actions = crate::shell::render_desktop_message_slots(
                            ui,
                            platform_v2_shell,
                            &msg_ctx,
                            now_ms,
                        );
                        telemetry.triggered_v2_actions.extend(msg_v2_actions);
                    });
                let h = card_resp.response.rect.height();
                measured_updates.push((idx, h));
                ui.add_space(virtualizer.item_spacing);
            }

            let last_bottom = if let Some(last_idx) = range.end.checked_sub(1) {
                virtualizer.item_top(last_idx)
                    + virtualizer.item_height(last_idx)
                    + virtualizer.item_spacing
            } else {
                0.0
            };
            let bottom_pad = (total_h - last_bottom).max(0.0);
            if bottom_pad > 0.0 {
                ui.add_space(bottom_pad);
            }
        }

        // Active streaming delta buffers
        for stream in core.chat.active_streams.values() {
            Frame::new()
                .fill(color_elevated)
                .stroke(Stroke::new(1.0, color_accent))
                .corner_radius(card_radius)
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("assistant [{}]", stream.state))
                            .size(11.5)
                            .strong()
                            .color(color_accent),
                    );
                    ui.label(
                        RichText::new(&stream.accumulated_text)
                            .size(base_font_size)
                            .color(color_text),
                    );
                });
            ui.add_space(6.0);
        }
    });

    for (idx, h) in measured_updates {
        virtualizer.record_measured_height(idx, h, content_w);
    }
    telemetry.visible_message_count = rendered_count;

    // Bottom composer
    ui.add_space(4.0);
    render_composer_box(
        ui,
        core,
        theme,
        ime,
        ui_state,
        is_live_mode,
        now_ms,
        &mut intents,
        status_notice,
    );

    (telemetry, intents)
}

#[allow(clippy::too_many_arguments)]
fn render_composer_box(
    ui: &mut egui::Ui,
    core: &mut AppState,
    theme: &ThemeSnapshot,
    ime: &DesktopImeController,
    ui_state: &mut ChatViewUiState,
    is_live_mode: bool,
    now_ms: u64,
    intents: &mut Vec<ChatUiIntent>,
    status_notice: &mut String,
) {
    let pal = &theme.palette;

    if !is_live_mode {
        Frame::new()
            .fill(to_color32(pal.elevated))
            .stroke(Stroke::new(1.0, to_color32(pal.border)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Read-Only Projection Mode — Message sending & tool approvals are handled in Trusted Web UI.")
                            .size(11.5)
                            .color(to_color32(pal.muted)),
                    );
                    if ui
                        .add_enabled(
                            false,
                            egui::Button::new(RichText::new("Send (Web Only)").size(11.5))
                                .min_size(Vec2::new(96.0, 24.0)),
                        )
                        .clicked()
                    {}
                });
            });
        return;
    }

    let subtle_border = match theme.base {
        client_theme::ThemeBase::Light => egui::Color32::from_rgba_unmultiplied(30, 32, 40, 36),
        client_theme::ThemeBase::HighContrast => to_color32(pal.border),
        _ => egui::Color32::from_rgba_unmultiplied(255, 255, 255, 26),
    };

    Frame::new()
        .fill(to_color32(pal.surface))
        .stroke(Stroke::new(1.0, subtle_border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            if !core.session.is_authenticated() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new("サーバー接続")
                            .strong()
                            .size(13.0)
                            .color(to_color32(pal.text)),
                    );
                    ui.add_sized(
                        [210.0, 34.0],
                        egui::TextEdit::singleline(&mut ui_state.login_server_url)
                            .hint_text("http://127.0.0.1:8080")
                            .margin(Margin::symmetric(10, 7)),
                    );
                    ui.add_sized(
                        [210.0, 34.0],
                        egui::TextEdit::singleline(&mut ui_state.login_token)
                            .password(true)
                            .hint_text("アクセストークンを入力")
                            .margin(Margin::symmetric(10, 7)),
                    );
                    let login_btn = egui::Button::new(
                        RichText::new("ログイン")
                            .size(13.0)
                            .strong()
                            .color(to_color32(pal.on_accent)),
                    )
                    .fill(to_color32(pal.accent_solid))
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(88.0, 34.0));
                    if ui.add(login_btn).clicked()
                        && !ui_state.login_server_url.trim().is_empty()
                        && !ui_state.login_token.trim().is_empty()
                    {
                        intents.push(ChatUiIntent::LoginWithServerAndToken {
                            server_url: ui_state.login_server_url.trim().to_string(),
                            token: ui_state.login_token.trim().to_string(),
                        });
                    }
                });
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(10.0);
            }

            // Attachment chips
            if !core.chat.attachments.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    let mut remove_id = None;
                    for att in &core.chat.attachments {
                        Frame::new()
                            .fill(to_color32(pal.elevated))
                            .stroke(Stroke::new(1.0, subtle_border))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("[添付] {} ({:?})", att.file_name, att.status))
                                            .size(12.0)
                                            .color(to_color32(pal.info)),
                                    );
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("×").size(12.0))
                                                .fill(egui::Color32::TRANSPARENT)
                                                .stroke(Stroke::NONE),
                                        )
                                        .clicked()
                                    {
                                        remove_id = Some(att.local_id.clone());
                                    }
                                });
                            });
                    }
                    if let Some(id) = remove_id {
                        intents.push(ChatUiIntent::CoreAction(Action::RemoveAttachmentDraft {
                            local_id: id,
                        }));
                    }
                });
                ui.add_space(6.0);
            }

            // Multiline IME-safe composer (full width above toolbar, matching modern Web chat)
            sync_scratch_buffer(
                &mut ui_state.scratch_draft,
                &core.chat.draft_text,
                MAX_SCRATCH_DRAFT_RETAINED_CAP,
            );
            let edit = egui::TextEdit::multiline(&mut ui_state.scratch_draft)
                .hint_text("メッセージを入力（Enterで送信、Shift+Enterで改行）")
                .desired_rows(3)
                .desired_width(ui.available_width())
                .margin(Margin::symmetric(12, 10));
            let edit_resp = ui.add(edit);
            ui_state.composer_has_focus = edit_resp.has_focus();
            attach_accesskit_label(&edit_resp, egui::Role::TextInput, true, "メッセージ入力欄");
            if edit_resp.changed() {
                intents.push(ChatUiIntent::CoreAction(Action::UpdateDraft {
                    text: ui_state.scratch_draft.clone(),
                }));
            }

            let enter_pressed =
                edit_resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let modifiers = ui.input(|i| i.modifiers);
            if ime.should_submit_on_enter(enter_pressed, &modifiers, now_ms)
                && core.chat.can_submit_draft(now_ms)
            {
                intents.push(ChatUiIntent::SubmitDraft);
            }

            ui.add_space(10.0);

            // Clean bottom toolbar: Model + Attach on left, Send button on right
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let selected_label = core
                    .chat
                    .selected_model
                    .as_deref()
                    .unwrap_or("デフォルトモデル");
                egui::ComboBox::from_id_salt("desktop_model_selector")
                    .selected_text(selected_label)
                    .height(220.0)
                    .show_ui(ui, |ui| {
                        if core.chat.available_models.is_empty() {
                            for &m in DEFAULT_MODELS {
                                let is_sel = core.chat.selected_model.as_deref() == Some(m);
                                if ui.selectable_label(is_sel, m).clicked() {
                                    intents.push(ChatUiIntent::CoreAction(Action::SelectModel {
                                        model: m.to_owned(),
                                    }));
                                }
                            }
                        } else {
                            for m in &core.chat.available_models {
                                let is_sel =
                                    core.chat.selected_model.as_deref() == Some(m.as_str());
                                if ui.selectable_label(is_sel, m).clicked() {
                                    intents.push(ChatUiIntent::CoreAction(Action::SelectModel {
                                        model: m.clone(),
                                    }));
                                }
                            }
                        }
                    });

                ui.add_sized(
                    [210.0, 34.0],
                    egui::TextEdit::singleline(&mut ui_state.attachment_path_input)
                        .hint_text("ファイルパスを入力（またはドロップ）")
                        .margin(Margin::symmetric(10, 7)),
                );
                let attach_btn = ui.add(
                    egui::Button::new(
                        RichText::new("添付")
                            .size(13.0)
                            .color(to_color32(pal.text)),
                    )
                    .fill(to_color32(pal.elevated))
                    .stroke(Stroke::new(1.0, subtle_border))
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(64.0, 34.0)),
                );
                attach_accesskit_label(&attach_btn, egui::Role::Button, true, "ファイルを添付");
                if attach_btn.clicked() && !ui_state.attachment_path_input.trim().is_empty() {
                    let path = PathBuf::from(ui_state.attachment_path_input.trim());
                    match load_attachment_from_path(&path) {
                        Ok(loaded) => {
                            intents.push(ChatUiIntent::UploadDroppedFiles(vec![loaded]));
                            ui_state.attachment_path_input.clear();
                        }
                        Err(err) => {
                            *status_notice = err;
                        }
                    }
                }

                if !ime.active_preedit.is_empty() {
                    ui.label(
                        RichText::new(format!("変換中: {}", ime.active_preedit))
                            .size(11.5)
                            .color(to_color32(pal.warning)),
                    );
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let can_send = core.session.is_authenticated()
                        && (!core.chat.draft_text.trim().is_empty()
                            || !core.chat.attachments.is_empty());
                    let send_btn = ui.add_enabled(
                        can_send,
                        egui::Button::new(
                            RichText::new("送信")
                                .size(13.5)
                                .strong()
                                .color(to_color32(pal.on_accent)),
                        )
                        .fill(to_color32(pal.accent_solid))
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(84.0, 34.0)),
                    );
                    attach_accesskit_label(&send_btn, egui::Role::Button, can_send, "メッセージを送信");
                    if send_btn.clicked() {
                        intents.push(ChatUiIntent::SubmitDraft);
                    }
                });
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use client_core::AuthStatus;

    fn valid_surface_v1(text: &str) -> Value {
        serde_json::json!({
            "schemaVersion": 1,
            "catalog": "aiagent.basic.v1",
            "surfaceId": "surf-1",
            "revision": 1,
            "root": "n1",
            "fallbackText": "fallback",
            "actions": [],
            "nodes": [
                {
                    "id": "n1",
                    "kind": "Text",
                    "props": { "text": text }
                }
            ]
        })
    }

    fn mk_msg(id: &str) -> MessageDto {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "spaceId": "sp-1",
            "channelId": "ch-1",
            "role": "assistant",
            "content": "hello",
            "createdAt": "2026-12-12T00:00:00Z"
        }))
        .expect("valid MessageDto")
    }

    #[test]
    fn case_insensitive_match_differential_unicode_and_ascii() {
        let cases: &[(&str, &str)] = &[
            ("Hello World", "world"),
            ("Rust/WASM Client", "wasm"),
            ("short", "longer_needle"),
            ("anything", ""),
            ("", ""),
            ("", "a"),
            // Kelvin sign U+212A lowercases to ASCII 'k'
            ("Temperature 300\u{212A}", "k"),
            ("Temperature 300\u{212A}", "300k"),
            // Latin capital I with dot above U+0130 lowercases to "i\u{0307}"
            ("\u{0130}stanbul", "i"),
            ("\u{0130}stanbul", "i\u{0307}stanbul"),
            ("\u{0130}stanbul", "istanbul"),
            // Mixed Unicode + Japanese + ASCII
            ("日本語テスト ABC \u{212A} \u{0130}", "テスト abc"),
            ("日本語テスト ABC \u{212A} \u{0130}", "k"),
            ("日本語テスト ABC \u{212A} \u{0130}", "i"),
            ("日本語テスト", "日本語"),
            ("日本語テスト", "英語"),
            // Uppercase needle edge case (caller contract)
            ("abc", "A"),
        ];

        for &(haystack, needle) in cases {
            let expected = haystack.to_lowercase().contains(needle);
            let actual = contains_case_insensitive(haystack, needle);
            assert_eq!(
                actual, expected,
                "mismatch for haystack={haystack:?}, needle={needle:?}"
            );
        }
    }

    #[test]
    fn surface_validation_cache_handles_valid_invalid_transitions_and_exact_equality() {
        let mut cache = SurfaceValidationCache::default();
        let valid_a = valid_surface_v1("Alpha");
        let valid_b = valid_surface_v1("Beta");
        let invalid = serde_json::json!({"invalid": 1});

        // valid -> cache hit
        assert!(cache.get_or_validate("msg-1", 0, &valid_a).as_ref().valid);
        assert_eq!(cache.entries.len(), 1);
        assert!(cache.get_or_validate("msg-1", 0, &valid_a).as_ref().valid);

        // valid -> invalid transition on same message_id
        assert!(!cache.get_or_validate("msg-1", 0, &invalid).as_ref().valid);
        assert_eq!(cache.entries.len(), 1);

        // invalid -> valid transition on same message_id
        let r = cache.get_or_validate("msg-1", 0, &valid_b);
        assert!(r.as_ref().valid);
        assert_eq!(cache.entries["msg-1"].raw_value, valid_b);
    }

    #[test]
    fn surface_validation_cache_lru_eviction_and_budgets() {
        let mut cache = SurfaceValidationCache::default();
        for i in 0..MAX_SURFACE_VALIDATION_CACHE_ENTRIES {
            let s = valid_surface_v1(&format!("item-{i}"));
            let _ = cache.get_or_validate(&format!("m-{i}"), i, &s);
        }
        assert_eq!(cache.entries.len(), MAX_SURFACE_VALIDATION_CACHE_ENTRIES);

        // Touch m-0 so m-1 becomes the least recently used entry.
        let s0 = valid_surface_v1("item-0");
        let _ = cache.get_or_validate("m-0", 0, &s0);

        // Inserting one more must evict ONLY m-1 (no full-cache wipe).
        let s_new = valid_surface_v1("item-new");
        let _ = cache.get_or_validate("m-new", 99, &s_new);
        assert_eq!(cache.entries.len(), MAX_SURFACE_VALIDATION_CACHE_ENTRIES);
        assert!(cache.entries.contains_key("m-0"));
        assert!(cache.entries.contains_key("m-new"));
        assert!(!cache.entries.contains_key("m-1"));
        assert!(cache.total_bytes <= MAX_SURFACE_VALIDATION_CACHE_BYTES);

        // Deeply nested JSON exceeds depth budget and bypasses cache safely.
        let mut deep = serde_json::json!("leaf");
        for _ in 0..(MAX_SURFACE_JSON_DEPTH + 5) {
            deep = serde_json::json!({ "nested": deep });
        }
        let res = cache.get_or_validate("m-deep", 100, &deep);
        assert!(!res.as_ref().valid);
        assert!(!cache.entries.contains_key("m-deep"));

        // Oversized payload exceeds single-entry byte budget and bypasses cache safely.
        let huge = valid_surface_v1(&"x".repeat(MAX_SURFACE_CACHE_ENTRY_BYTES + 1024));
        let expected_huge = validate_surface_value(&huge);
        let res_huge = cache.get_or_validate("m-huge", 101, &huge);
        assert_eq!(res_huge.as_ref().valid, expected_huge.valid);
        assert_eq!(res_huge.as_ref().reject_code, expected_huge.reject_code);
        assert!(!cache.entries.contains_key("m-huge"));
    }

    #[test]
    fn surface_validation_cache_invalidates_on_logout_server_channel_and_delete() {
        let mut cache = SurfaceValidationCache::default();
        let mut core = AppState::default();
        core.session.status = AuthStatus::Authenticated;
        core.session.scope.session_epoch = 1;
        core.chat.channel_id = Some("ch-1".to_string());
        let mut m1 = mk_msg("m1");
        m1.ui_surface = Some(valid_surface_v1("one"));
        let mut m2 = mk_msg("m2");
        m2.ui_surface = Some(valid_surface_v1("two"));
        let mut m3 = mk_msg("m3");
        m3.ui_surface = Some(valid_surface_v1("three"));
        let mut m4 = mk_msg("m4");
        m4.ui_surface = Some(valid_surface_v1("four"));
        let msgs = vec![m1.clone(), m2.clone(), m3.clone()];

        cache.sync_scope_and_messages(&core, true, "https://a.example", &msgs);
        let _ = cache.get_or_validate("m1", 0, m1.ui_surface.as_ref().unwrap());
        let _ = cache.get_or_validate("m2", 1, m2.ui_surface.as_ref().unwrap());
        let _ = cache.get_or_validate("m3", 2, m3.ui_surface.as_ref().unwrap());
        assert_eq!(cache.entries.len(), 3);

        // Middle deletion with concurrent appends (len INCREASES: 3 -> 4) still prunes m2
        let mut m5 = mk_msg("m5");
        m5.ui_surface = Some(valid_surface_v1("five"));
        let msgs_mid_del_grow = vec![m1.clone(), m3.clone(), m4.clone(), m5.clone()];
        cache.sync_scope_and_messages(&core, true, "https://a.example", &msgs_mid_del_grow);
        assert!(cache.entries.contains_key("m1"));
        assert!(!cache.entries.contains_key("m2"));
        assert!(cache.entries.contains_key("m3"));

        // Some -> None surface removal on existing message prunes its cache entry
        let mut m3_cleared = m3.clone();
        m3_cleared.ui_surface = None;
        let msgs_surface_cleared = vec![m1.clone(), m3_cleared, m4.clone(), m5.clone()];
        cache.sync_scope_and_messages(&core, true, "https://a.example", &msgs_surface_cleared);
        assert!(cache.entries.contains_key("m1"));
        assert!(!cache.entries.contains_key("m3"));

        let msgs_after_del = vec![m1.clone()];

        // Server switch purges cache
        cache.sync_scope_and_messages(&core, true, "https://b.example", &msgs_after_del);
        assert!(cache.entries.is_empty());

        // Repopulate then logout purges cache
        let _ = cache.get_or_validate("m1", 0, &valid_surface_v1("one"));
        assert_eq!(cache.entries.len(), 1);
        core.session.status = AuthStatus::Unauthenticated;
        cache.sync_scope_and_messages(&core, true, "https://b.example", &msgs_after_del);
        assert!(cache.entries.is_empty());

        // Channel switch purges cache
        core.session.status = AuthStatus::Authenticated;
        cache.sync_scope_and_messages(&core, true, "https://b.example", &msgs_after_del);
        let _ = cache.get_or_validate("m1", 0, &valid_surface_v1("one"));
        assert_eq!(cache.entries.len(), 1);
        core.chat.channel_id = Some("ch-2".to_string());
        cache.sync_scope_and_messages(&core, true, "https://b.example", &msgs_after_del);
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn scratch_buffer_reuses_normal_capacity_and_shrinks_after_huge_input() {
        let mut buf = String::new();
        sync_scratch_buffer(&mut buf, "hello world", MAX_SCRATCH_DRAFT_RETAINED_CAP);
        let cap_after_normal = buf.capacity();
        sync_scratch_buffer(&mut buf, "hello again", MAX_SCRATCH_DRAFT_RETAINED_CAP);
        assert_eq!(buf.capacity(), cap_after_normal);

        let huge = "a".repeat(256 * 1024);
        sync_scratch_buffer(&mut buf, &huge, MAX_SCRATCH_DRAFT_RETAINED_CAP);
        assert!(buf.capacity() >= 256 * 1024);

        sync_scratch_buffer(&mut buf, "", MAX_SCRATCH_DRAFT_RETAINED_CAP);
        assert!(buf.is_empty());
        assert!(
            buf.capacity() <= MAX_SCRATCH_DRAFT_RETAINED_CAP,
            "expected capacity <= {}, got {}",
            MAX_SCRATCH_DRAFT_RETAINED_CAP,
            buf.capacity()
        );
    }

    #[test]
    #[ignore = "Release micro-benchmark for SurfaceValidationCache breakdown (R2-02/R2-06); run with: cargo test -p client-app-desktop --release bench_surface_cache_breakdown -- --ignored --nocapture"]
    fn bench_surface_cache_breakdown() {
        use std::time::Instant;

        fn make_surface(n_nodes: usize) -> Value {
            let mut children = Vec::with_capacity(n_nodes);
            let mut nodes = Vec::with_capacity(n_nodes + 1);
            for i in 0..n_nodes {
                let id = format!("n{i}");
                children.push(id.clone());
                nodes.push(serde_json::json!({
                    "id": id,
                    "kind": "Text",
                    "props": { "text": format!("Row #{i}: realistic UI surface payload text") }
                }));
            }
            nodes.insert(
                0,
                serde_json::json!({
                    "id": "root",
                    "kind": "Column",
                    "children": children
                }),
            );
            serde_json::json!({
                "schemaVersion": 1,
                "catalog": "aiagent.basic.v1",
                "surfaceId": "surf-bench",
                "revision": 1,
                "root": "root",
                "fallbackText": "fallback",
                "actions": [],
                "nodes": nodes
            })
        }

        fn measure(label: &str, iters: usize, mut f: impl FnMut()) {
            for _ in 0..20 {
                f();
            }
            let mut samples = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t0 = Instant::now();
                f();
                samples.push(t0.elapsed().as_secs_f64() * 1e6);
            }
            samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let p50 = samples[samples.len() / 2];
            let p95 = samples[(samples.len() * 95) / 100];
            let p99 = samples[(samples.len() * 99) / 100];
            println!("{label}: iters={iters} p50={p50:.2}us p95={p95:.2}us p99={p99:.2}us");
        }

        for &n in &[1usize, 10, 30] {
            let surf = make_surface(n);
            let mut cache = SurfaceValidationCache::default();
            let _ = cache.get_or_validate("m0", 0, &surf);

            measure(&format!("uncached_validate_n{n}"), 500, || {
                std::hint::black_box(validate_surface_value(&surf));
            });
            measure(&format!("cache_hit_n{n}"), 500, || {
                let r = cache.get_or_validate("m0", 0, &surf);
                std::hint::black_box(r.as_ref().valid);
            });
            measure(&format!("json_eq_only_n{n}"), 500, || {
                let mut budget = MAX_SURFACE_JSON_NODES;
                std::hint::black_box(json_eq_bounded(&surf, &surf, 0, &mut budget));
            });
            measure(&format!("size_est_only_n{n}"), 500, || {
                let mut budget = MAX_SURFACE_JSON_NODES;
                std::hint::black_box(estimate_json_bytes_bounded(
                    &surf,
                    0,
                    &mut budget,
                    MAX_SURFACE_CACHE_ENTRY_BYTES,
                ));
            });
        }

        // Eviction pressure with 80 distinct 10-node surfaces
        let surfaces: Vec<Value> = (0..80)
            .map(|i| {
                let mut s = make_surface(10);
                s["surfaceId"] = serde_json::json!(format!("surf-{i}"));
                s
            })
            .collect();
        let mut evict_cache = SurfaceValidationCache::default();
        let mut idx = 0usize;
        measure("cache_miss_evict_80_n10", 200, || {
            let k = format!("m-{}", idx % 80);
            let r = evict_cache.get_or_validate(&k, idx % 80, &surfaces[idx % 80]);
            std::hint::black_box(r.as_ref().valid);
            idx += 1;
        });
        println!(
            "evict_cache_state: entries={} approx_total_bytes={}",
            evict_cache.entries.len(),
            evict_cache.total_bytes
        );
    }
}
