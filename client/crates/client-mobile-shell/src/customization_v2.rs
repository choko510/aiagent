//! Shared Mobile Adaptive Renderer for AI Customization Platform 2.0 (Android WebView & iOS WKWebView).
//!
//! Enforces all ADR-044 mobile security, accessibility, and adaptive layout invariants:
//! - CSP-safe CSSOM Theme v2 property emitter (`--aiagent-*` and immutable `--aiagent-protected-*`)
//!   with safe-area insets, dynamic font-scaling, and reduced-motion support (zero inline `style=`).
//! - Adaptive mobile layout rules across all 16 stable slots:
//!   - PC sidebar -> bottom sheet / fullscreen drawer (`bottom-sheet-drawer`)
//!   - PC toolbar -> overflow menu (`overflow-menu`)
//!   - Hover actions -> tap / long-press sheet (`tap-long-press`)
//!   - Multi-column dashboards -> single-column / tab switcher (`single-column-tabs`)
//!   - Keyboard shortcuts -> `>= 44px` touch button alternatives (`touch-shortcut-chip`)
//! - Global mobile simultaneous visible contribution cap (`12`), cleanly overflowing excess items.
//! - Mandatory `[Extension: <displayName>]` provenance chrome on every extension surface.
//! - IME/CJK-safe inputs (`data-ime-safe="true"`), ARIA roles, and `>= 44px` (`48dp` Android) touch targets.
//! - Strict CUI-T18 escaping via `client_view_model::escape_html` (zero `<script>`, zero `on*=`, zero `style=`).
//! - Always-reachable Safe Mode & Recovery bar independent of the Extension Host.

use crate::navigation::{
    MIN_ANDROID_TAP_TARGET_DP, MIN_IOS_TAP_TARGET_PT, MIN_MOBILE_WEB_TAP_TARGET_PX, MobilePlatform,
    SafeAreaInsets,
};
use client_core::{
    ConfirmationGuardError, ConfirmationPreview, DeclarativeFormStore, ExtensionHost,
    PendingConfirmationState, all_reference_extensions, build_fallback_confirmation_preview,
};
use client_theme::{
    ExtensionQuota, ExtensionRenderPhaseTiming, ExtensionUsageSample, ExtensionWatchdog,
    GlobalWatchdogBudget, ProtectedShellTokens, ResolvedThemeV2, SemanticTokensV2,
    TelemetryContextFlags, TelemetrySampleOutcome, ThemeLayerPatchV2, WatchdogState,
    WatchdogTelemetrySampler, resolve_theme_v2, to_cssom_properties,
};
use client_view_model::escape_html;
use client_view_model::html_surface::{
    HtmlRenderContext, render_surface_v2_html as render_shared_surface_v2_html,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Maximum simultaneous visible extension contributions on mobile viewports before overflow.
pub const MOBILE_MAX_VISIBLE_CONTRIBUTIONS: usize = 12;

/// Minimum touch target size in CSS logical pixels across mobile platforms.
pub const MOBILE_MIN_TOUCH_TARGET_PX: u32 = 44;

/// All 16 stable ADR-044 Extension Host slots in canonical order.
pub const ALL_16_STABLE_SLOTS: [&str; 16] = [
    "navigation.items",
    "mobile.bottom_navigation",
    "workspace.panels",
    "workspace.dashboard",
    "chat.header.widgets",
    "chat.header.actions",
    "chat.message.actions",
    "chat.message.footer",
    "composer.actions",
    "composer.shortcuts",
    "home.layout",
    "home.widgets",
    "settings.sections",
    "app.routes",
    "command.palette",
    "notifications.items",
];

/// Reserved / protected slot prefixes that extensions may NEVER target.
const PROTECTED_SLOT_PREFIXES: &[&str] = &[
    "protected.",
    "trusted_shell.",
    "builtin.",
    "core.",
    "host.",
    "system.",
    "aiagent.",
];

/// Adaptive presentation mode mapping desktop/PC slot semantics onto mobile WebView layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MobileAdaptiveMode {
    /// PC sidebar -> mobile bottom sheet / fullscreen drawer.
    BottomSheetDrawer,
    /// PC toolbar -> mobile overflow menu.
    OverflowMenu,
    /// Desktop hover affordances -> tap / long-press action sheet.
    TapLongPress,
    /// Multi-column layouts -> single-column / tab switcher.
    SingleColumnTabs,
    /// Keyboard shortcuts -> `>= 44px` touch button alternatives.
    TouchShortcutChip,
    /// Compact inline widget strip (header widgets, bottom nav, notifications).
    InlineWidgetStrip,
}

impl MobileAdaptiveMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BottomSheetDrawer => "bottom-sheet-drawer",
            Self::OverflowMenu => "overflow-menu",
            Self::TapLongPress => "tap-long-press",
            Self::SingleColumnTabs => "single-column-tabs",
            Self::TouchShortcutChip => "touch-shortcut-chip",
            Self::InlineWidgetStrip => "inline-widget-strip",
        }
    }

    #[must_use]
    pub const fn aria_role(self) -> &'static str {
        match self {
            Self::BottomSheetDrawer => "region",
            Self::OverflowMenu => "toolbar",
            Self::TapLongPress => "group",
            Self::SingleColumnTabs => "tabpanel",
            Self::TouchShortcutChip => "toolbar",
            Self::InlineWidgetStrip => "region",
        }
    }
}

/// Maps any of the 16 stable ADR-044 slot IDs to its mobile adaptive layout mode.
#[must_use]
pub fn adaptive_mode_for_slot(slot: &str) -> MobileAdaptiveMode {
    match slot {
        "navigation.items" | "workspace.panels" => MobileAdaptiveMode::BottomSheetDrawer,
        "chat.header.actions" | "composer.actions" => MobileAdaptiveMode::OverflowMenu,
        "chat.message.actions" | "chat.message.footer" => MobileAdaptiveMode::TapLongPress,
        "home.layout"
        | "home.widgets"
        | "workspace.dashboard"
        | "settings.sections"
        | "app.routes" => MobileAdaptiveMode::SingleColumnTabs,
        "composer.shortcuts" | "command.palette" => MobileAdaptiveMode::TouchShortcutChip,
        _ => MobileAdaptiveMode::InlineWidgetStrip,
    }
}

/// Returns the minimum touch target in CSS logical pixels for the given mobile platform.
#[must_use]
pub const fn min_touch_target_px_for(platform: MobilePlatform) -> u32 {
    match platform {
        MobilePlatform::Android => MIN_ANDROID_TAP_TARGET_DP as u32,
        MobilePlatform::Ios => MIN_IOS_TAP_TARGET_PT as u32,
        MobilePlatform::MobileWeb => MIN_MOBILE_WEB_TAP_TARGET_PX as u32,
    }
}

/// Returns `true` if `slot` targets a protected/reserved prefix.
#[must_use]
pub fn is_protected_slot_target(slot: &str) -> bool {
    let lower = slot.to_ascii_lowercase();
    PROTECTED_SLOT_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Mobile environment parameters combined with Theme v2 tokens when emitting CSSOM properties.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileThemeV2Env {
    pub platform: MobilePlatform,
    pub safe_area: SafeAreaInsets,
    pub font_scale: f32,
    pub reduced_motion: bool,
    pub system_prefers_dark: bool,
}

impl MobileThemeV2Env {
    #[must_use]
    pub fn default_for(platform: MobilePlatform) -> Self {
        let safe_area = match platform {
            MobilePlatform::Ios => SafeAreaInsets::new(47.0, 0.0, 34.0, 0.0),
            MobilePlatform::Android => SafeAreaInsets::new(24.0, 0.0, 16.0, 0.0),
            MobilePlatform::MobileWeb => SafeAreaInsets::default(),
        };
        Self {
            platform,
            safe_area,
            font_scale: 1.0,
            reduced_motion: false,
            system_prefers_dark: true,
        }
    }
}

/// A single validated Tier 1 extension contribution rendered in a mobile slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileExtensionContribution {
    pub extension_id: String,
    pub display_name: String,
    pub contribution_id: String,
    pub slot: String,
    pub title: String,
    pub summary: String,
    pub action_label: Option<String>,
    pub action_id: Option<String>,
    pub capability: Option<String>,
    pub shortcut: Option<String>,
    pub requires_confirmation: bool,
    pub priority: i32,
    pub enabled: bool,
}

/// Entry shown in the mobile Extension Manager sheet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileExtensionManagerEntry {
    pub extension_id: String,
    pub display_name: String,
    pub version: String,
    pub enabled: bool,
    pub quarantined: bool,
    pub slots: Vec<String>,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub active_release_id: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
}

/// Marketplace package listing entry shown in the mobile Marketplace browser (SPEC-GAP-0088).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileMarketplacePackageEntry {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_id: Option<String>,
}

/// Scoped KV storage entry shown in the mobile Extension KV inspector (SPEC-GAP-0088).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileKvEntry {
    pub extension_id: String,
    pub key: String,
    #[serde(default)]
    pub value_preview: String,
    #[serde(default)]
    pub byte_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Mobile Studio 2.0 bottom-sheet state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileStudioV2State {
    pub open: bool,
    pub prompt_draft: String,
    pub base_release_id: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
    pub status_message: String,
}

/// Independent Safe Mode & Recovery state (always reachable even when Extension Host fails).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileSafeModeState {
    pub active: bool,
    pub reason: Option<String>,
    pub crash_count: u32,
    pub lkg_revision: Option<u64>,
}

/// Pending server-issued capability confirmation challenge awaiting explicit user approval
/// in the Trusted Shell modal (R11-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobilePendingCapabilityConfirmation {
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
    #[serde(default)]
    pub original_payload_json: String,
    #[serde(default)]
    pub idempotency_key: String,
    #[serde(default)]
    pub session_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_preview: Option<ConfirmationPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_session_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub confirmation_generation: u64,
}

impl MobilePendingCapabilityConfirmation {
    /// Returns the server-supplied human-readable confirmation preview or synthesizes a
    /// pure-Rust fallback preview so Trusted Shell dialogs never show a bare SHA-256 hash alone.
    #[must_use]
    pub fn resolved_preview(&self) -> ConfirmationPreview {
        if let Some(preview) = &self.confirmation_preview
            && !preview.action_title.trim().is_empty()
        {
            return preview.clone();
        }
        let payload = serde_json::from_str::<serde_json::Value>(&self.original_payload_json)
            .unwrap_or_else(|_| serde_json::json!({}));
        build_fallback_confirmation_preview(
            &self.capability_id,
            &self.extension_id,
            &payload,
            &self.payload_sha256,
        )
    }

    /// Returns the stable logical `operation_id` (`Idempotency-Key`) for this confirmation flow.
    #[must_use]
    pub fn stable_operation_id(&self) -> &str {
        self.operation_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(self.idempotency_key.as_str())
    }
}

/// Permitted read-only message context passed when rendering per-message slots
/// (`chat.message.actions` and `chat.message.footer`) in Android/iOS timelines (R11-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MobileMessageSlotContext<'a> {
    pub session_epoch: u64,
    pub chat_id: &'a str,
    pub message_id: &'a str,
    pub message_role: &'a str,
    pub message_text: &'a str,
}

/// Complete mobile Customization Platform 2.0 state shared by Android and iOS shells.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileCustomizationV2State {
    pub theme: ResolvedThemeV2,
    pub env: MobileThemeV2Env,
    pub contributions: Vec<MobileExtensionContribution>,
    pub extensions: Vec<MobileExtensionManagerEntry>,
    pub studio: MobileStudioV2State,
    pub safe_mode: MobileSafeModeState,
    pub config_revision: u64,
    #[serde(default)]
    pub revocation_epoch: u64,
    pub snapshot_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_confirmation: Option<MobilePendingCapabilityConfirmation>,
    #[serde(default)]
    pub marketplace_packages: Vec<MobileMarketplacePackageEntry>,
    #[serde(default)]
    pub marketplace_query: String,
    #[serde(default)]
    pub extension_kv_entries: Vec<MobileKvEntry>,
    #[serde(skip)]
    pub rendered_surfaces: BTreeMap<String, String>,
    #[serde(skip)]
    pub extension_data_models: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    /// Scoped by `extension_id` -> `"{session_epoch}:{chat_id}:{message_id}"` -> key/value bindings.
    #[serde(skip)]
    pub message_scoped_bindings:
        BTreeMap<String, BTreeMap<String, BTreeMap<String, serde_json::Value>>>,
    #[serde(skip)]
    pub confirmation_guard: PendingConfirmationState<MobilePendingCapabilityConfirmation>,
    #[serde(skip)]
    pub form_store: DeclarativeFormStore,
    #[serde(skip)]
    pub watchdog: ExtensionWatchdog,
    #[serde(skip)]
    pub telemetry_sampler: WatchdogTelemetrySampler,
}

/// JSON payload accepted by Android bridge and iOS C-FFI to apply Customization v2 updates.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomizationV2ApplyPayload {
    #[serde(default)]
    pub theme_patch: Option<ThemeLayerPatchV2>,
    #[serde(default)]
    pub device_overrides: Option<ThemeLayerPatchV2>,
    #[serde(default)]
    pub system_prefers_dark: Option<bool>,
    #[serde(default)]
    pub font_scale: Option<f32>,
    #[serde(default)]
    pub reduced_motion: Option<bool>,
    #[serde(default)]
    pub safe_area: Option<SafeAreaInsets>,
    #[serde(default)]
    pub load_reference_extensions: Option<bool>,
    #[serde(default)]
    pub contributions: Option<Vec<MobileExtensionContribution>>,
    #[serde(default)]
    pub extensions: Option<Vec<MobileExtensionManagerEntry>>,
    #[serde(default)]
    pub studio_open: Option<bool>,
    #[serde(default)]
    pub studio_prompt: Option<String>,
    #[serde(default)]
    pub safe_mode: Option<bool>,
    #[serde(default)]
    pub safe_mode_reason: Option<String>,
    #[serde(default)]
    pub config_revision: Option<u64>,
    #[serde(default)]
    pub snapshot_sha256: Option<String>,
    #[serde(default)]
    pub marketplace_packages: Option<Vec<MobileMarketplacePackageEntry>>,
    #[serde(default)]
    pub marketplace_query: Option<String>,
    #[serde(default)]
    pub extension_kv_entries: Option<Vec<MobileKvEntry>>,
}

/// Summary returned after applying a Customization v2 JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileV2ApplySummary {
    pub ok: bool,
    pub config_revision: u64,
    pub theme_sha256: String,
    pub visible_contributions: usize,
    pub overflow_contributions: usize,
    pub total_extensions: usize,
    pub safe_mode_active: bool,
    pub fallback_diagnostic_count: usize,
}

impl MobileCustomizationV2State {
    /// Creates a clean default state with built-in Theme v2 dark defaults and no active extensions.
    #[must_use]
    pub fn default_for_platform(platform: MobilePlatform) -> Self {
        let env = MobileThemeV2Env::default_for(platform);
        let (theme, _) = resolve_theme_v2(
            &SemanticTokensV2::builtin_dark(),
            None,
            None,
            None,
            env.system_prefers_dark,
        );
        Self {
            theme,
            env,
            contributions: Vec::new(),
            extensions: Vec::new(),
            studio: MobileStudioV2State::default(),
            safe_mode: MobileSafeModeState::default(),
            config_revision: 1,
            revocation_epoch: 1,
            snapshot_sha256: String::new(),
            pending_confirmation: None,
            marketplace_packages: Vec::new(),
            marketplace_query: String::new(),
            extension_kv_entries: Vec::new(),
            rendered_surfaces: BTreeMap::new(),
            extension_data_models: BTreeMap::new(),
            message_scoped_bindings: BTreeMap::new(),
            confirmation_guard: PendingConfirmationState::new(),
            form_store: DeclarativeFormStore::new(),
            watchdog: ExtensionWatchdog::new(
                ExtensionQuota::default(),
                GlobalWatchdogBudget::default(),
            ),
            telemetry_sampler: WatchdogTelemetrySampler::default(),
        }
    }

    /// Creates a state pre-populated with all 6 validated Platform 2.0 reference extensions
    /// (`ext.context-meter`, `ext.cost-tracker`, `ext.message-translator`,
    /// `ext.quick-prompts`, `ext.agent-progress`, `ext.custom-home`).
    #[must_use]
    pub fn with_reference_extensions(platform: MobilePlatform) -> Self {
        let mut state = Self::default_for_platform(platform);
        state.load_all_reference_extensions();
        state
    }

    /// Loads all 6 validated reference extensions through `client_core::ExtensionHost`.
    pub fn load_all_reference_extensions(&mut self) {
        let manifests = all_reference_extensions();
        let mut host = ExtensionHost::new();
        let mut contributions = Vec::new();
        let mut extensions = Vec::new();
        let mut rendered_surfaces = BTreeMap::new();

        for manifest in &manifests {
            if host.register_manifest(manifest).is_err() {
                continue;
            }
            let display_name = manifest
                .provenance
                .as_ref()
                .and_then(|p| p.display_name.clone())
                .unwrap_or_else(|| manifest.extension_id.clone());

            let mut ext_slots = Vec::new();
            for contrib in &manifest.contributions {
                let slot_str = contrib.slot.as_str().to_string();
                if !ext_slots.contains(&slot_str) {
                    ext_slots.push(slot_str.clone());
                }
                let surface = contrib
                    .surface_id
                    .as_deref()
                    .and_then(|sid| manifest.surfaces.iter().find(|s| s.surface_id == sid));
                let title = surface
                    .and_then(|s| s.title.clone())
                    .unwrap_or_else(|| display_name.clone());
                let summary = surface
                    .map(|s| s.fallback_text.clone())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| format!("Extension surface for {display_name}"));
                let first_action = surface.and_then(|s| s.actions.first());
                if let Some(surf) = surface {
                    let render_ctx = HtmlRenderContext::new(
                        &manifest.extension_id,
                        &display_name,
                        Some(contrib.slot),
                    );
                    let key = format!("{}::{}", manifest.extension_id, contrib.id);
                    let raw_html = render_shared_surface_v2_html(surf, &render_ctx);
                    rendered_surfaces.insert(
                        key,
                        annotate_declarative_surface_html(
                            &raw_html,
                            &surf.surface_id,
                            &manifest.extension_id,
                            None,
                        ),
                    );
                }

                contributions.push(MobileExtensionContribution {
                    extension_id: manifest.extension_id.clone(),
                    display_name: display_name.clone(),
                    contribution_id: contrib.id.clone(),
                    slot: slot_str,
                    title,
                    summary,
                    action_label: first_action.and_then(|a| a.label.clone()),
                    action_id: first_action.map(|a| a.id.clone()),
                    capability: first_action.and_then(|a| a.capability.clone()),
                    shortcut: contrib.shortcut.clone(),
                    requires_confirmation: first_action
                        .and_then(|a| a.requires_confirmation)
                        .unwrap_or(false),
                    priority: contrib.priority.unwrap_or(0),
                    enabled: true,
                });
            }

            let release_slug = manifest.extension_id.replace('.', "-");
            let release_digest = {
                let raw = serde_json::to_string(manifest).unwrap_or_default();
                let mut hash: u64 = 0xcbf29ce484222325;
                for b in raw.as_bytes() {
                    hash ^= u64::from(*b);
                    hash = hash.wrapping_mul(0x100000001b3);
                }
                format!("{hash:016x}{hash:016x}{hash:016x}{hash:016x}")
            };
            extensions.push(MobileExtensionManagerEntry {
                extension_id: manifest.extension_id.clone(),
                display_name,
                version: manifest.version.clone(),
                enabled: true,
                quarantined: false,
                slots: ext_slots,
                capabilities: manifest.capabilities.clone(),
                active_release_id: Some(format!("rel-{release_slug}")),
                artifact_sha256: Some(release_digest),
            });
        }

        // Deterministic ordering: higher priority first, lexical tie-break on (extension_id, contribution_id).
        contributions.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.extension_id.cmp(&b.extension_id))
                .then_with(|| a.contribution_id.cmp(&b.contribution_id))
        });

        self.contributions = contributions;
        self.extensions = extensions;
        self.rendered_surfaces = rendered_surfaces;
    }

    /// Immediately enters Safe Mode (independent of Extension Host).
    pub fn enter_safe_mode(&mut self, reason: impl Into<String>) {
        self.safe_mode.active = true;
        let reason_str = reason.into();
        self.safe_mode.reason = if reason_str.trim().is_empty() {
            Some("User-requested Safe Mode recovery".to_string())
        } else {
            Some(reason_str)
        };
    }

    /// Exits Safe Mode and re-enables extension rendering.
    pub fn exit_safe_mode(&mut self) {
        self.safe_mode.active = false;
        self.safe_mode.reason = None;
    }

    /// Records throttled live render telemetry for `ext_id` into `ExtensionWatchdog`,
    /// excluding background, low-power, and OS-stall frames from blame (R11-04).
    /// Quarantining a single extension disables only that extension without entering global Safe Mode.
    pub fn record_render_telemetry(
        &mut self,
        ext_id: &str,
        render_ms: f64,
        now_ms: u64,
        is_background: bool,
        is_low_power: bool,
        is_os_stall: bool,
    ) -> TelemetrySampleOutcome {
        let flags = TelemetryContextFlags {
            is_background,
            is_low_power,
            is_os_stall,
        };
        let sample = ExtensionUsageSample {
            nodes: 16,
            expr_ops: 32,
            render_ms,
            events_per_sec: 1,
            crashed: false,
            is_foreground: !is_background,
        };
        let outcome =
            self.telemetry_sampler
                .record_if_due(&mut self.watchdog, ext_id, now_ms, sample, flags);
        if outcome == TelemetrySampleOutcome::Recorded(WatchdogState::Quarantined) {
            for ext in &mut self.extensions {
                if ext.extension_id == ext_id {
                    ext.quarantined = true;
                    ext.enabled = false;
                }
            }
            for contrib in &mut self.contributions {
                if contrib.extension_id == ext_id {
                    contrib.enabled = false;
                }
            }
        }
        outcome
    }

    /// Records per-extension real phase timing (`ir_or_html_ms`, `dom_apply_ms`, `frame_ms`)
    /// into `ExtensionWatchdog` without equal-split attribution across extensions (R12-05).
    pub fn record_render_phase_telemetry(
        &mut self,
        ext_id: &str,
        timing: ExtensionRenderPhaseTiming,
        now_ms: u64,
        is_background: bool,
        is_low_power: bool,
        is_os_stall: bool,
    ) -> TelemetrySampleOutcome {
        let flags = TelemetryContextFlags {
            is_background,
            is_low_power,
            is_os_stall,
        };
        let outcome = self.telemetry_sampler.record_extension_phase_sample(
            &mut self.watchdog,
            ext_id,
            now_ms,
            timing,
            flags,
        );
        if outcome == TelemetrySampleOutcome::Recorded(WatchdogState::Quarantined) {
            for ext in &mut self.extensions {
                if ext.extension_id == ext_id {
                    ext.quarantined = true;
                    ext.enabled = false;
                }
            }
            for contrib in &mut self.contributions {
                if contrib.extension_id == ext_id {
                    contrib.enabled = false;
                }
            }
        }
        outcome
    }

    /// Opens a pending capability confirmation guarded by monotonic generation + active-dialog lock (R12-01).
    pub fn open_pending_confirmation(
        &mut self,
        mut pending: MobilePendingCapabilityConfirmation,
    ) -> Result<u64, ConfirmationGuardError> {
        // Keep guard synchronized if legacy callers set `pending_confirmation` directly.
        if self.confirmation_guard.active().is_none()
            && let Some(existing) = self.pending_confirmation.clone()
        {
            let _ = self.confirmation_guard.open(existing);
        }
        let next_gen = self.confirmation_guard.generation().saturating_add(1);
        pending.confirmation_generation = next_gen;
        let generation = self.confirmation_guard.open(pending.clone())?;
        self.pending_confirmation = Some(pending);
        Ok(generation)
    }

    /// Marks the active pending confirmation as in-flight, rejecting double-confirm clicks and
    /// mismatched challenge IDs or stale generations (R12-01).
    pub fn begin_confirm_capability(
        &mut self,
        challenge_id: &str,
    ) -> Result<MobilePendingCapabilityConfirmation, String> {
        if self.confirmation_guard.active().is_none()
            && let Some(existing) = self.pending_confirmation.clone()
        {
            let _ = self.confirmation_guard.open(existing);
        }
        let expected_gen = self.confirmation_guard.generation();
        let active = self
            .confirmation_guard
            .active()
            .ok_or_else(|| "no_pending_capability_confirmation".to_string())?;
        if challenge_id.trim().is_empty() || active.challenge_id != challenge_id.trim() {
            return Err("capability_challenge_id_mismatch".to_string());
        }
        let confirmed = self
            .confirmation_guard
            .begin_confirm(expected_gen)
            .map_err(|e| match e {
                ConfirmationGuardError::ConfirmAlreadyInFlight { .. } => {
                    "capability_confirm_already_in_flight".to_string()
                }
                other => other.to_string(),
            })?
            .clone();
        self.pending_confirmation = Some(confirmed.clone());
        Ok(confirmed)
    }

    /// Completes the pending confirmation if `generation` matches the active dialog.
    pub fn complete_pending_confirmation(
        &mut self,
        generation: u64,
    ) -> Result<MobilePendingCapabilityConfirmation, ConfirmationGuardError> {
        let item = self.confirmation_guard.complete(generation)?;
        self.pending_confirmation = None;
        Ok(item)
    }

    /// Cancels the active confirmation and advances generation so stale async responses are rejected.
    pub fn cancel_pending_confirmation(&mut self) -> Option<MobilePendingCapabilityConfirmation> {
        let taken = self.confirmation_guard.cancel();
        let legacy = self.pending_confirmation.take();
        taken.or(legacy)
    }

    /// Writes a scoped declarative form input value into `self.form_store` (R12-02).
    #[allow(clippy::too_many_arguments)]
    pub fn set_declarative_form_input(
        &mut self,
        surface_id: &str,
        extension_id: &str,
        node_id: &str,
        field_name: &str,
        message_scope: Option<&str>,
        action_id: Option<&str>,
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

    /// Collects scoped declarative form inputs for `(surface_id, extension_id, action_id, message_scope)` (R12-02).
    #[must_use]
    pub fn collect_declarative_form_inputs(
        &self,
        surface_id: &str,
        extension_id: &str,
        action_id: Option<&str>,
        message_scope: Option<&str>,
    ) -> BTreeMap<String, serde_json::Value> {
        self.form_store
            .collect_form_inputs(surface_id, extension_id, action_id, message_scope)
    }

    /// Recovers and re-enables a single quarantined extension cleanly.
    pub fn recover_quarantined_extension(&mut self, ext_id: &str) -> bool {
        let recovered = self.watchdog.recover_extension(ext_id);
        for ext in &mut self.extensions {
            if ext.extension_id == ext_id {
                ext.quarantined = false;
                ext.enabled = true;
            }
        }
        for contrib in &mut self.contributions {
            if contrib.extension_id == ext_id {
                contrib.enabled = true;
            }
        }
        recovered
    }

    /// Purges any per-message extension bindings whose `session_epoch` does not match `active_epoch`.
    pub fn retain_message_bindings_for_epoch(&mut self, active_epoch: u64) {
        let prefix = format!("{active_epoch}:");
        for ext_map in self.message_scoped_bindings.values_mut() {
            ext_map.retain(|scope_key, _| scope_key.starts_with(&prefix));
        }
    }

    /// Sets a per-message scoped binding for `ext_id` at `(session_epoch, chat_id, message_id)`.
    pub fn set_message_scoped_binding(
        &mut self,
        ext_id: &str,
        session_epoch: u64,
        chat_id: &str,
        message_id: &str,
        key: impl Into<String>,
        value: serde_json::Value,
    ) {
        let scope_id = format!("{session_epoch}:{chat_id}:{message_id}");
        self.message_scoped_bindings
            .entry(ext_id.to_string())
            .or_default()
            .entry(scope_id)
            .or_default()
            .insert(key.into(), value);
    }

    /// Reads per-message scoped bindings for `ext_id` at `(session_epoch, chat_id, message_id)`.
    #[must_use]
    pub fn get_message_scoped_bindings(
        &self,
        ext_id: &str,
        session_epoch: u64,
        chat_id: &str,
        message_id: &str,
    ) -> Option<&BTreeMap<String, serde_json::Value>> {
        let scope_id = format!("{session_epoch}:{chat_id}:{message_id}");
        self.message_scoped_bindings
            .get(ext_id)
            .and_then(|m| m.get(&scope_id))
    }

    /// Applies a JSON Customization v2 payload, enforcing protected-slot rejection and WCAG AA theme resolution.
    pub fn apply_json_payload(&mut self, raw_json: &str) -> Result<MobileV2ApplySummary, String> {
        let payload: CustomizationV2ApplyPayload = serde_json::from_str(raw_json)
            .map_err(|e| format!("invalid_customization_v2_json: {e}"))?;

        if let Some(contribs) = &payload.contributions {
            for c in contribs {
                if is_protected_slot_target(&c.slot) {
                    return Err(format!(
                        "protected_slot_rejected: '{}' cannot target protected slot '{}'",
                        c.extension_id, c.slot
                    ));
                }
                if !ALL_16_STABLE_SLOTS.contains(&c.slot.as_str()) {
                    return Err(format!(
                        "unknown_slot_rejected: '{}' is not one of the 16 stable slots",
                        c.slot
                    ));
                }
            }
        }

        if let Some(prefers_dark) = payload.system_prefers_dark {
            self.env.system_prefers_dark = prefers_dark;
        }
        if let Some(scale) = payload.font_scale
            && scale.is_finite()
        {
            self.env.font_scale = scale.clamp(0.85, 2.0);
        }
        if let Some(reduced) = payload.reduced_motion {
            self.env.reduced_motion = reduced;
        }
        if let Some(safe_area) = payload.safe_area {
            self.env.safe_area = safe_area;
        }

        let mut diag_count = 0usize;
        if payload.theme_patch.is_some()
            || payload.device_overrides.is_some()
            || payload.system_prefers_dark.is_some()
        {
            let defaults = if self.env.system_prefers_dark {
                SemanticTokensV2::builtin_dark()
            } else {
                SemanticTokensV2::builtin_light()
            };
            let (resolved, diags) = resolve_theme_v2(
                &defaults,
                payload.theme_patch.as_ref(),
                payload.device_overrides.as_ref(),
                None,
                self.env.system_prefers_dark,
            );
            self.theme = resolved;
            diag_count = diags.len();
        }

        if payload.load_reference_extensions == Some(true) {
            self.load_all_reference_extensions();
        }

        if let Some(mut contribs) = payload.contributions {
            contribs.sort_by(|a, b| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| a.extension_id.cmp(&b.extension_id))
                    .then_with(|| a.contribution_id.cmp(&b.contribution_id))
            });
            self.contributions = contribs;
        }

        if let Some(exts) = payload.extensions {
            self.extensions = exts;
        }

        if let Some(open) = payload.studio_open {
            self.studio.open = open;
        }
        if let Some(prompt) = payload.studio_prompt {
            self.studio.prompt_draft = prompt;
        }

        if let Some(sm) = payload.safe_mode {
            if sm {
                self.enter_safe_mode(
                    payload
                        .safe_mode_reason
                        .unwrap_or_else(|| "Safe Mode enabled via configuration".to_string()),
                );
            } else {
                self.exit_safe_mode();
            }
        }

        if let Some(rev) = payload.config_revision {
            self.config_revision = rev;
        }
        if let Some(sha) = payload.snapshot_sha256 {
            self.snapshot_sha256 = sha;
        }
        if let Some(pkgs) = payload.marketplace_packages {
            self.marketplace_packages = pkgs;
        }
        if let Some(q) = payload.marketplace_query {
            self.marketplace_query = q;
        }
        if let Some(kvs) = payload.extension_kv_entries {
            self.extension_kv_entries = kvs;
        }

        let (visible, overflow) = self.visible_and_overflow_counts();
        Ok(MobileV2ApplySummary {
            ok: true,
            config_revision: self.config_revision,
            theme_sha256: self.theme.resolved_sha256.clone(),
            visible_contributions: visible,
            overflow_contributions: overflow,
            total_extensions: self.extensions.len(),
            safe_mode_active: self.safe_mode.active,
            fallback_diagnostic_count: diag_count,
        })
    }

    /// Returns `(visible_count, overflow_count)` respecting Safe Mode and the 12-item mobile cap.
    #[must_use]
    pub fn visible_and_overflow_counts(&self) -> (usize, usize) {
        if self.safe_mode.active {
            return (0, 0);
        }
        let enabled_total = self.contributions.iter().filter(|c| c.enabled).count();
        let visible = enabled_total.min(MOBILE_MAX_VISIBLE_CONTRIBUTIONS);
        let overflow = enabled_total.saturating_sub(MOBILE_MAX_VISIBLE_CONTRIBUTIONS);
        (visible, overflow)
    }

    /// Quarantines an installed extension locally, disabling its contributions and bumping epochs (SPEC-GAP-0088).
    pub fn quarantine_extension(&mut self, extension_id: &str, reason: impl Into<String>) -> bool {
        let Some(ext) = self
            .extensions
            .iter_mut()
            .find(|e| e.extension_id == extension_id)
        else {
            return false;
        };
        ext.quarantined = true;
        ext.enabled = false;
        for c in &mut self.contributions {
            if c.extension_id == extension_id {
                c.enabled = false;
            }
        }
        self.config_revision = self.config_revision.saturating_add(1);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        let reason_str = reason.into();
        if !reason_str.trim().is_empty() {
            self.studio.status_message = format!("Quarantined {extension_id}: {reason_str}");
        }
        true
    }

    /// Clears quarantine flag on an installed extension (operator recovery, SPEC-GAP-0088).
    pub fn recover_extension(&mut self, extension_id: &str) -> bool {
        let Some(ext) = self
            .extensions
            .iter_mut()
            .find(|e| e.extension_id == extension_id)
        else {
            return false;
        };
        ext.quarantined = false;
        self.config_revision = self.config_revision.saturating_add(1);
        true
    }

    /// Disables an installed extension without uninstalling it (SPEC-GAP-0088).
    pub fn disable_extension(&mut self, extension_id: &str) -> bool {
        let Some(ext) = self
            .extensions
            .iter_mut()
            .find(|e| e.extension_id == extension_id)
        else {
            return false;
        };
        ext.enabled = false;
        for c in &mut self.contributions {
            if c.extension_id == extension_id {
                c.enabled = false;
            }
        }
        self.config_revision = self.config_revision.saturating_add(1);
        true
    }

    /// Uninstalls an extension, removing contributions and optionally purging scoped KV storage (SPEC-GAP-0087/0088).
    pub fn uninstall_extension(&mut self, extension_id: &str, purge_storage: bool) -> bool {
        let before = self.extensions.len();
        self.extensions.retain(|e| e.extension_id != extension_id);
        if self.extensions.len() == before {
            return false;
        }
        self.contributions
            .retain(|c| c.extension_id != extension_id);
        self.extension_data_models.remove(extension_id);
        self.message_scoped_bindings.remove(extension_id);
        let prefix = format!("{extension_id}::");
        self.rendered_surfaces
            .retain(|k, _| !k.starts_with(&prefix));
        if purge_storage {
            self.extension_kv_entries
                .retain(|kv| kv.extension_id != extension_id);
        }
        for pkg in &mut self.marketplace_packages {
            if pkg.extension_id == extension_id {
                pkg.installed = false;
            }
        }
        self.config_revision = self.config_revision.saturating_add(1);
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        true
    }

    /// Promotes the current configuration revision to Last Known Good (LKG) (SPEC-GAP-0088).
    pub fn promote_lkg(&mut self) -> u64 {
        self.safe_mode.lkg_revision = Some(self.config_revision);
        self.config_revision
    }

    /// Rolls back to the recorded LKG revision if available and exits Safe Mode (SPEC-GAP-0088).
    pub fn rollback_to_lkg(&mut self) -> Option<u64> {
        let lkg = self.safe_mode.lkg_revision?;
        self.config_revision = lkg;
        self.exit_safe_mode();
        Some(lkg)
    }

    /// Replaces the mobile Marketplace package catalog list (SPEC-GAP-0088).
    pub fn set_marketplace_packages(&mut self, packages: Vec<MobileMarketplacePackageEntry>) {
        self.marketplace_packages = packages;
    }

    /// Filters mobile Marketplace packages by `marketplace_query` (case-insensitive substring match).
    #[must_use]
    pub fn filtered_marketplace_packages(&self) -> Vec<&MobileMarketplacePackageEntry> {
        let q = self.marketplace_query.trim().to_ascii_lowercase();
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

    /// Replaces the scoped KV inspector entries (SPEC-GAP-0088).
    pub fn set_extension_kv_entries(&mut self, entries: Vec<MobileKvEntry>) {
        self.extension_kv_entries = entries;
    }

    /// Purges all cached KV entries for `extension_id` and returns the number of entries removed.
    pub fn purge_extension_kv(&mut self, extension_id: &str) -> usize {
        let before = self.extension_kv_entries.len();
        self.extension_kv_entries
            .retain(|kv| kv.extension_id != extension_id);
        before.saturating_sub(self.extension_kv_entries.len())
    }
}

/// Emits CSP-safe CSSOM custom properties (`--aiagent-*` and immutable `--aiagent-protected-*`)
/// enriched with mobile safe-area insets, dynamic font scaling, touch target minimum, and reduced-motion.
#[must_use]
pub fn theme_v2_cssom_properties(
    resolved: &ResolvedThemeV2,
    env: &MobileThemeV2Env,
) -> BTreeMap<String, String> {
    let mut props = to_cssom_properties(resolved);

    // Mobile safe-area insets
    props.insert(
        "--aiagent-safe-top".to_string(),
        format!("{}px", env.safe_area.top),
    );
    props.insert(
        "--aiagent-safe-bottom".to_string(),
        format!("{}px", env.safe_area.bottom),
    );
    props.insert(
        "--aiagent-safe-left".to_string(),
        format!("{}px", env.safe_area.left),
    );
    props.insert(
        "--aiagent-safe-right".to_string(),
        format!("{}px", env.safe_area.right),
    );

    // Dynamic font scaling
    let clamped_scale = if env.font_scale.is_finite() {
        env.font_scale.clamp(0.85, 2.0)
    } else {
        1.0
    };
    let effective_font_px = (resolved.tokens.font_size_base_px * clamped_scale).clamp(12.0, 32.0);
    props.insert(
        "--aiagent-font-scale".to_string(),
        format!("{clamped_scale:.2}"),
    );
    props.insert(
        "--aiagent-effective-font-size".to_string(),
        format!("{effective_font_px:.1}px"),
    );

    // Platform minimum touch target
    let touch_px = min_touch_target_px_for(env.platform);
    props.insert(
        "--aiagent-min-touch-target".to_string(),
        format!("{touch_px}px"),
    );

    // OS / user reduced motion enforcement
    if env.reduced_motion {
        props.insert("--aiagent-motion".to_string(), "reduced".to_string());
        props.insert("--aiagent-motion-duration".to_string(), "0ms".to_string());
    }

    // Re-assert immutable Protected Shell tokens (cannot be overridden by any theme/extension)
    let protected = ProtectedShellTokens::immutable_default();
    props.insert("--aiagent-protected-bg".to_string(), protected.background);
    props.insert("--aiagent-protected-fg".to_string(), protected.foreground);
    props.insert("--aiagent-protected-border".to_string(), protected.border);
    props.insert(
        "--aiagent-protected-recovery-bg".to_string(),
        protected.recovery_banner_bg,
    );
    props.insert(
        "--aiagent-protected-recovery-fg".to_string(),
        protected.recovery_banner_fg,
    );

    props
}

/// Serializes Theme v2 CSSOM properties into a CSP-safe JSON envelope for WebView/WKWebView
/// `document.documentElement.style.setProperty(k, v)` application (zero `<style>` tag injection).
#[must_use]
pub fn theme_v2_cssom_json(resolved: &ResolvedThemeV2, env: &MobileThemeV2Env) -> String {
    let props = theme_v2_cssom_properties(resolved, env);
    serde_json::json!({
        "resolvedSha256": resolved.resolved_sha256,
        "effectiveColorScheme": resolved.effective_color_scheme.as_str(),
        "properties": props,
    })
    .to_string()
}

/// Formats Theme v2 CSSOM properties as a `:root { ... }` stylesheet block for initial static shell mount.
#[must_use]
pub fn theme_v2_root_css_vars(resolved: &ResolvedThemeV2, env: &MobileThemeV2Env) -> String {
    let props = theme_v2_cssom_properties(resolved, env);
    let mut css = String::from(":root {\n");
    for (k, v) in props {
        if k.starts_with("--aiagent-")
            && !v.contains('<')
            && !v.contains('>')
            && !v.contains(';')
            && !v.contains('{')
            && !v.contains('}')
        {
            let _ = writeln!(css, "  {k}: {v};");
        }
    }
    css.push_str("}\n");
    css
}

/// Renders the shared mobile Customization Platform 2.0 adaptive HTML fragment for Android WebView
/// and iOS WKWebView.
///
/// Guarantees:
/// - Strict CUI-T18 escaping via `client_view_model::escape_html` (zero `<script>`, zero `on*=`, zero `style=`).
/// - Always renders the Safe Mode & Recovery bar independent of the Extension Host.
/// - Renders all 16 stable slots with adaptive layout metadata (`data-adaptive-mode`) and ARIA roles.
/// - Enforces the mobile simultaneous visible cap (`12`), routing excess items into an overflow drawer.
/// - Renders `[Extension: <displayName>]` provenance chrome on every extension surface.
/// - Renders Studio 2.0 mobile sheet with IME/CJK-safe input and Extension Manager.
#[must_use]
pub fn render_mobile_customization_v2_html(state: &MobileCustomizationV2State) -> String {
    let platform_str = match state.env.platform {
        MobilePlatform::Android => "android",
        MobilePlatform::Ios => "ios",
        MobilePlatform::MobileWeb => "mobile-web",
    };
    let touch_px = min_touch_target_px_for(state.env.platform);
    let safe_mode_attr = if state.safe_mode.active {
        "true"
    } else {
        "false"
    };

    let mut html = String::with_capacity(4096);
    let _ = writeln!(
        html,
        "<div id=\"v8-customization-v2-root\" class=\"customization-v2-root\" data-platform=\"{platform_str}\" data-min-touch-px=\"{touch_px}\" data-config-revision=\"{}\" data-safe-mode=\"{safe_mode_attr}\" data-visible-cap=\"{MOBILE_MAX_VISIBLE_CONTRIBUTIONS}\">",
        state.config_revision
    );

    // 1. Always-reachable Protected Safe Mode & Recovery Bar (independent of Extension Host)
    render_safe_mode_bar(&mut html, &state.safe_mode);

    // 2. 16 Stable Slots (suppressed cleanly when Safe Mode is active)
    if state.safe_mode.active {
        let _ = writeln!(
            html,
            "  <section id=\"v8-slots-suppressed\" class=\"safe-mode-suppressed\" role=\"status\" aria-live=\"polite\">Extensions are paused in Safe Mode. Standard UI is active.</section>"
        );
    } else {
        render_16_mobile_slots(&mut html, &state.contributions, &state.rendered_surfaces);
    }

    // 3. Mobile Studio 2.0 Bottom Sheet (IME/CJK-safe)
    render_studio_v2_sheet(&mut html, &state.studio);

    // 4. Mobile Extension Manager (Quarantine, Disable, Uninstall, Export, KV inspect)
    render_extension_manager(&mut html, &state.extensions, state.safe_mode.active);

    // 5. Scoped KV Storage Inspector & Purge (SPEC-GAP-0088)
    render_scoped_kv_inspector(&mut html, &state.extension_kv_entries);

    // 6. Mobile Marketplace Browser / Search / Install / Export (SPEC-GAP-0088)
    render_mobile_marketplace_section(&mut html, state);

    // 7. Trusted Shell Capability Confirmation Modal (R11-01, immutable by extensions)
    let confirm_modal = render_mobile_capability_confirm_modal_html(state);
    if !confirm_modal.is_empty() {
        html.push_str(&confirm_modal);
    }

    html.push_str("</div>\n");
    html
}

fn render_safe_mode_bar(html: &mut String, safe_mode: &MobileSafeModeState) {
    let active_attr = if safe_mode.active { "true" } else { "false" };
    let lkg_suffix = safe_mode
        .lkg_revision
        .map(|rev| format!(" (LKG rev={rev})"))
        .unwrap_or_default();
    let status_text = if safe_mode.active {
        let reason = safe_mode
            .reason
            .as_deref()
            .unwrap_or("Extensions disabled for recovery");
        format!("Safe Mode Active / セーフモード有効: {reason}{lkg_suffix}")
    } else {
        format!("Recovery Ready / 復旧準備完了{lkg_suffix}")
    };

    let _ = writeln!(
        html,
        "  <section id=\"v8-safe-mode-bar\" class=\"protected-recovery-bar\" role=\"region\" aria-label=\"Safe Mode and Recovery / セーフモードと復旧\" data-protected-shell=\"true\" data-safe-mode-active=\"{active_attr}\">"
    );
    let _ = writeln!(
        html,
        "    <span class=\"protected-recovery-status\" role=\"status\" aria-live=\"polite\">{}</span>",
        escape_html(&status_text)
    );
    let _ = writeln!(html, "    <div class=\"protected-recovery-actions\">");
    if safe_mode.active {
        let _ = writeln!(
            html,
            "      <button type=\"button\" class=\"touch-target recovery-btn\" data-action=\"exit_safe_mode\" data-v2-action=\"exit_safe_mode_v2\" aria-label=\"Exit Safe Mode / セーフモード終了\">Exit Safe Mode / セーフモード終了</button>"
        );
    } else {
        let _ = writeln!(
            html,
            "      <button type=\"button\" class=\"touch-target recovery-btn\" data-action=\"enter_safe_mode\" data-v2-action=\"enter_safe_mode_v2\" aria-label=\"Enter Safe Mode / セーフモード\">Safe Mode / セーフモード</button>"
        );
    }
    let _ = writeln!(
        html,
        "      <button type=\"button\" class=\"touch-target recovery-btn\" data-action=\"restore_lkg_config\" data-v2-action=\"studio_v2_rollback\" aria-label=\"Restore Last Known Good Configuration / LKGへロールバック\">Restore LKG / LKG復元</button>"
    );
    let _ = writeln!(
        html,
        "      <button type=\"button\" class=\"touch-target recovery-btn\" data-v2-action=\"lkg_v2_promote\" aria-label=\"Promote Last Known Good Configuration / LKGへ昇格\">Promote LKG / LKG昇格</button>"
    );
    let _ = writeln!(
        html,
        "      <button type=\"button\" class=\"touch-target recovery-btn\" data-v2-action=\"sync_v2\" aria-label=\"Sync Customization / 設定を同期\">Sync / 同期</button>"
    );
    let _ = writeln!(html, "    </div>");
    let _ = writeln!(html, "  </section>");
}

fn render_16_mobile_slots(
    html: &mut String,
    contributions: &[MobileExtensionContribution],
    rendered_surfaces: &BTreeMap<String, String>,
) {
    let mut visible_used = 0usize;
    let mut overflow_items: Vec<&MobileExtensionContribution> = Vec::new();

    let _ = writeln!(
        html,
        "  <div id=\"v8-extension-slots\" class=\"mobile-extension-slots\" role=\"region\" aria-label=\"Extension Slots\">"
    );

    for slot in ALL_16_STABLE_SLOTS {
        let mode = adaptive_mode_for_slot(slot);
        let role = mode.aria_role();
        let slot_contribs: Vec<&MobileExtensionContribution> = contributions
            .iter()
            .filter(|c| c.enabled && c.slot == slot)
            .collect();

        let _ = writeln!(
            html,
            "    <section class=\"mobile-slot\" data-slot-id=\"{}\" data-adaptive-mode=\"{}\" role=\"{role}\" aria-label=\"Slot {}\">",
            escape_html(slot),
            mode.as_str(),
            escape_html(slot)
        );

        for contrib in slot_contribs {
            if visible_used < MOBILE_MAX_VISIBLE_CONTRIBUTIONS {
                visible_used += 1;
                render_extension_card(html, contrib, mode, false, rendered_surfaces);
            } else {
                overflow_items.push(contrib);
            }
        }

        let _ = writeln!(html, "    </section>");
    }

    if !overflow_items.is_empty() {
        let _ = writeln!(
            html,
            "    <details id=\"v8-mobile-overflow-drawer\" class=\"mobile-overflow-drawer\" data-overflow-count=\"{}\" aria-label=\"Overflow Extensions\">",
            overflow_items.len()
        );
        let _ = writeln!(
            html,
            "      <summary class=\"touch-target overflow-summary\">More Extensions ({})</summary>",
            overflow_items.len()
        );
        for contrib in overflow_items {
            let mode = adaptive_mode_for_slot(&contrib.slot);
            render_extension_card(html, contrib, mode, true, rendered_surfaces);
        }
        let _ = writeln!(html, "    </details>");
    }

    let _ = writeln!(html, "  </div>");
}

fn render_extension_card(
    html: &mut String,
    contrib: &MobileExtensionContribution,
    mode: MobileAdaptiveMode,
    in_overflow: bool,
    rendered_surfaces: &BTreeMap<String, String>,
) {
    let overflow_attr = if in_overflow { "true" } else { "false" };
    let _ = writeln!(
        html,
        "      <article class=\"ext-card\" data-extension-id=\"{}\" data-v2-extension-id=\"{}\" data-v2-surface-id=\"{}\" data-contribution-id=\"{}\" data-slot-id=\"{}\" data-adaptive-mode=\"{}\" data-overflow=\"{overflow_attr}\" role=\"article\" aria-label=\"{}\">",
        escape_html(&contrib.extension_id),
        escape_html(&contrib.extension_id),
        escape_html(&contrib.contribution_id),
        escape_html(&contrib.contribution_id),
        escape_html(&contrib.slot),
        mode.as_str(),
        escape_html(&contrib.title)
    );
    // Mandatory provenance chrome: `[Extension: <displayName>]`
    let _ = writeln!(
        html,
        "        <header class=\"ext-card-header\"><span class=\"ext-provenance-badge\" aria-label=\"Extension provenance\">[Extension: {}]</span><strong class=\"ext-card-title\">{}</strong></header>",
        escape_html(&contrib.display_name),
        escape_html(&contrib.title)
    );
    let surface_key = format!("{}::{}", contrib.extension_id, contrib.contribution_id);
    if let Some(surface_html) = rendered_surfaces.get(&surface_key) {
        let _ = writeln!(
            html,
            "        <div class=\"ext-card-surface\">{surface_html}</div>"
        );
    } else {
        let _ = writeln!(
            html,
            "        <p class=\"ext-card-summary\">{}</p>",
            escape_html(&contrib.summary)
        );
    }
    if let Some(action_label) = &contrib.action_label {
        let confirm_attr = if contrib.requires_confirmation {
            "true"
        } else {
            "false"
        };
        let cap_attr = contrib.capability.as_deref().unwrap_or("");
        let act_id = contrib.action_id.as_deref().unwrap_or("invoke");
        let _ = writeln!(
            html,
            "        <button type=\"button\" class=\"touch-target ext-action-btn\" data-action=\"invoke_extension_action\" data-v2-action=\"capability_v2_execute\" data-extension-id=\"{}\" data-v2-extension-id=\"{}\" data-v2-surface-id=\"{}\" data-action-id=\"{}\" data-v2-action-id=\"{}\" data-capability=\"{}\" data-v2-capability=\"{}\" data-requires-confirmation=\"{confirm_attr}\" aria-label=\"{}\">{}</button>",
            escape_html(&contrib.extension_id),
            escape_html(&contrib.extension_id),
            escape_html(&contrib.contribution_id),
            escape_html(act_id),
            escape_html(act_id),
            escape_html(cap_attr),
            escape_html(cap_attr),
            escape_html(action_label),
            escape_html(action_label)
        );
    }
    if let Some(shortcut) = &contrib.shortcut {
        let _ = writeln!(
            html,
            "        <button type=\"button\" class=\"touch-target ext-shortcut-touch-btn\" data-touch-alternative=\"true\" data-shortcut=\"{}\" data-extension-id=\"{}\" aria-label=\"Run shortcut {}\">Tap: {}</button>",
            escape_html(shortcut),
            escape_html(&contrib.extension_id),
            escape_html(shortcut),
            escape_html(shortcut)
        );
    }
    let _ = writeln!(html, "      </article>");
}

impl MobileCustomizationV2State {
    /// Parses `/v1/ui/v2/marketplace/packages` JSON payload into `self.marketplace_packages`.
    pub fn apply_marketplace_packages_json(&mut self, parsed: &serde_json::Value) -> usize {
        let Some(items) = parsed
            .get("packages")
            .or_else(|| parsed.get("items"))
            .and_then(serde_json::Value::as_array)
        else {
            return 0;
        };
        let installed_ids: std::collections::BTreeSet<&str> = self
            .extensions
            .iter()
            .map(|e| e.extension_id.as_str())
            .collect();
        let mut next = Vec::with_capacity(items.len());
        for item in items {
            let package_id = item
                .get("packageId")
                .or_else(|| item.get("package_id"))
                .or_else(|| item.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if package_id.is_empty() {
                continue;
            }
            let extension_id = item
                .get("extensionId")
                .or_else(|| item.get("extension_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&package_id)
                .to_owned();
            let display_name = item
                .get("displayName")
                .or_else(|| item.get("title"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&extension_id)
                .to_owned();
            let version = item
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("1.0.0")
                .to_owned();
            let summary = item
                .get("summary")
                .or_else(|| item.get("description"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let tier = item
                .get("tier")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1) as u8;
            let publisher = item
                .get("publisher")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("workspace")
                .to_owned();
            let signed = item
                .get("signed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let installed = item
                .get("installed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or_else(|| installed_ids.contains(extension_id.as_str()));
            let release_id = item
                .get("releaseId")
                .or_else(|| item.get("release_id"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            next.push(MobileMarketplacePackageEntry {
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
        let count = next.len();
        self.marketplace_packages = next;
        count
    }

    /// Parses `/v1/ui/v2/kv/{extension_id}` JSON payload into `self.extension_kv_entries`.
    pub fn apply_kv_entries_json(
        &mut self,
        extension_id: &str,
        parsed: &serde_json::Value,
    ) -> usize {
        self.extension_kv_entries
            .retain(|e| e.extension_id != extension_id);
        let Some(items) = parsed
            .get("entries")
            .or_else(|| parsed.get("items"))
            .and_then(serde_json::Value::as_array)
        else {
            return 0;
        };
        let mut count = 0usize;
        for item in items {
            let key = item
                .get("storageKey")
                .or_else(|| item.get("key"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if key.is_empty() {
                continue;
            }
            let val_preview = item.get("value").map(|v| v.to_string()).unwrap_or_default();
            let byte_size = val_preview.len();
            let updated_at = item
                .get("updatedAt")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            self.extension_kv_entries.push(MobileKvEntry {
                extension_id: extension_id.to_owned(),
                key,
                value_preview: val_preview,
                byte_size,
                updated_at,
            });
            count += 1;
        }
        count
    }

    /// Evicts an uninstalled/purged extension from local mobile caches, KV, and active lists.
    pub fn purge_extension_local_state(&mut self, extension_id: &str) {
        self.contributions
            .retain(|c| c.extension_id != extension_id);
        self.extensions.retain(|e| e.extension_id != extension_id);
        self.extension_kv_entries
            .retain(|kv| kv.extension_id != extension_id);
        self.extension_data_models.remove(extension_id);
        self.message_scoped_bindings.remove(extension_id);
        for pkg in &mut self.marketplace_packages {
            if pkg.extension_id == extension_id {
                pkg.installed = false;
            }
        }
    }
}

fn render_studio_v2_sheet(html: &mut String, studio: &MobileStudioV2State) {
    let open_attr = if studio.open { "true" } else { "false" };
    let _ = writeln!(
        html,
        "  <section id=\"v8-studio-v2-sheet\" class=\"mobile-bottom-sheet studio-v2-sheet\" role=\"dialog\" aria-label=\"Customization Studio 2.0\" data-open=\"{open_attr}\">"
    );
    let _ = writeln!(
        html,
        "    <header class=\"sheet-header\"><h2>Studio 2.0</h2><button type=\"button\" class=\"touch-target sheet-close-btn\" data-action=\"close_studio_v2\" aria-label=\"Close Studio 2.0\">&times;</button></header>"
    );
    let _ = writeln!(
        html,
        "    <textarea id=\"v8-studio-prompt\" class=\"studio-prompt-input\" rows=\"3\" lang=\"ja\" inputmode=\"text\" autocomplete=\"off\" autocorrect=\"off\" spellcheck=\"false\" data-ime-safe=\"true\" aria-label=\"Describe your customization\" placeholder=\"Describe a theme or extension...\">{}</textarea>",
        escape_html(&studio.prompt_draft)
    );
    if !studio.status_message.is_empty() {
        let _ = writeln!(
            html,
            "    <p class=\"studio-status\" role=\"status\" aria-live=\"polite\">{}</p>",
            escape_html(&studio.status_message)
        );
    }
    let base_rel_esc = escape_html(studio.base_release_id.as_deref().unwrap_or(""));
    let _ = writeln!(
        html,
        "    <form id=\"v8-studio-v2-form\" class=\"studio-actions\" data-v2-form=\"studio_v2_generate\" data-v2-release-id=\"{base_rel_esc}\"><button type=\"submit\" class=\"touch-target studio-generate-btn\" data-action=\"studio_v2_generate\" data-v2-action=\"studio_v2_generate\" aria-label=\"Generate customization\">Generate</button><button type=\"button\" class=\"touch-target studio-patch-btn\" data-v2-action=\"studio_v2_patch\" data-v2-release-id=\"{base_rel_esc}\" aria-label=\"Patch customization\">Patch</button><button type=\"button\" class=\"touch-target studio-preview-btn\" data-v2-action=\"compose_v2_preview\" data-v2-release-id=\"{base_rel_esc}\" aria-label=\"Preview composition\">Preview</button><button type=\"button\" class=\"touch-target studio-approve-btn\" data-v2-action=\"studio_v2_approve\" data-v2-release-id=\"{base_rel_esc}\" aria-label=\"Approve customization\">Approve</button><button type=\"button\" class=\"touch-target studio-activate-btn\" data-v2-action=\"studio_v2_activate\" data-v2-release-id=\"{base_rel_esc}\" aria-label=\"Activate customization\">Activate</button><button type=\"button\" class=\"touch-target studio-publish-btn\" data-v2-action=\"marketplace_v2_publish\" data-v2-release-id=\"{base_rel_esc}\" aria-label=\"Publish to marketplace\">Publish</button><button type=\"button\" class=\"touch-target studio-rollback-btn\" data-action=\"studio_v2_rollback\" data-v2-action=\"studio_v2_rollback\" aria-label=\"Rollback customization\">Rollback</button><button type=\"button\" class=\"touch-target studio-refs-btn\" data-v2-action=\"reference_v2_list\" aria-label=\"Reference extensions\">References</button><button type=\"button\" class=\"touch-target studio-releases-btn\" data-v2-action=\"release_v2_list\" aria-label=\"List releases\">Releases</button><button type=\"button\" class=\"touch-target studio-create-rel-btn\" data-v2-action=\"release_v2_create\" aria-label=\"Create release\">Create Release</button><button type=\"button\" class=\"touch-target studio-kv-put-btn\" data-v2-action=\"kv_v2_put\" aria-label=\"Save KV entry\">Save KV</button><button type=\"button\" class=\"touch-target studio-reconcile-btn\" data-v2-action=\"capability_v2_reconcile\" aria-label=\"Reconcile capabilities\">Reconcile</button></form>"
    );
    let _ = writeln!(html, "  </section>");
}

fn render_extension_manager(
    html: &mut String,
    extensions: &[MobileExtensionManagerEntry],
    safe_mode_active: bool,
) {
    let _ = writeln!(
        html,
        "  <section id=\"v8-extension-manager\" class=\"mobile-extension-manager\" role=\"region\" aria-label=\"Extension Manager / 拡張機能マネージャー\" data-extension-count=\"{}\">",
        extensions.len()
    );
    let _ = writeln!(
        html,
        "    <h2>Installed Extensions / インストール済み拡張機能</h2>"
    );
    if extensions.is_empty() {
        let _ = writeln!(
            html,
            "    <p class=\"ext-manager-empty\">No extensions installed. / 拡張機能は未インストールです。</p>"
        );
    } else {
        let _ = writeln!(html, "    <ul class=\"ext-manager-list\" role=\"list\">");
        for ext in extensions {
            let status_label = if ext.quarantined {
                "Quarantined / 隔離中"
            } else if safe_mode_active {
                "Paused (Safe Mode) / セーフモード停止中"
            } else if ext.enabled {
                "Enabled / 有効"
            } else {
                "Disabled / 無効"
            };
            let next_enabled = if ext.enabled { "false" } else { "true" };
            let ext_esc = escape_html(&ext.extension_id);
            let name_esc = escape_html(&ext.display_name);
            let ver_esc = escape_html(&ext.version);
            let rel_esc = escape_html(ext.active_release_id.as_deref().unwrap_or(""));
            let toggle_label = if ext.enabled {
                "Disable / 無効化"
            } else {
                "Enable / 有効化"
            };
            let quarantine_btn = if ext.quarantined {
                format!(
                    "<button type=\"button\" class=\"touch-target ext-recover-btn\" data-v2-action=\"extension_v2_recover\" data-v2-extension-id=\"{ext_esc}\" aria-label=\"Recover {name_esc} / 隔離解除\">Recover / 隔離解除</button>"
                )
            } else {
                format!(
                    "<button type=\"button\" class=\"touch-target ext-quarantine-btn\" data-v2-action=\"extension_v2_quarantine\" data-v2-extension-id=\"{ext_esc}\" aria-label=\"Quarantine {name_esc} / 隔離\">Quarantine / 隔離</button>"
                )
            };
            let export_btn = if rel_esc.is_empty() {
                String::new()
            } else {
                format!(
                    "<button type=\"button\" class=\"touch-target ext-export-btn\" data-v2-action=\"release_v2_export\" data-v2-release-id=\"{rel_esc}\" data-v2-extension-id=\"{ext_esc}\" aria-label=\"Export {name_esc} / エクスポート\">Export / エクスポート</button>"
                )
            };
            let _ = writeln!(
                html,
                "      <li class=\"ext-manager-item\" data-extension-id=\"{ext_esc}\" data-quarantined=\"{}\"><span class=\"ext-provenance-badge\">[Extension: {name_esc}]</span> <span class=\"ext-version\">v{ver_esc}</span> <span class=\"ext-status\">{status_label}</span><div class=\"ext-manager-actions\" role=\"group\" aria-label=\"Actions for {name_esc}\"><button type=\"button\" class=\"touch-target ext-toggle-btn\" data-action=\"toggle_extension\" data-v2-action=\"extension_v2_toggle\" data-extension-id=\"{ext_esc}\" data-v2-extension-id=\"{ext_esc}\" data-v2-enabled=\"{next_enabled}\" aria-label=\"Toggle {name_esc}\">{toggle_label}</button>{quarantine_btn}<button type=\"button\" class=\"touch-target ext-revoke-btn\" data-v2-action=\"extension_v2_revoke\" data-v2-extension-id=\"{ext_esc}\" aria-label=\"Revoke {name_esc} / 失効\">Revoke / 失効</button><button type=\"button\" class=\"touch-target ext-uninstall-btn\" data-v2-action=\"extension_v2_uninstall\" data-v2-extension-id=\"{ext_esc}\" data-v2-purge-storage=\"true\" aria-label=\"Uninstall {name_esc} / アンインストール\">Uninstall / アンインストール</button>{export_btn}<button type=\"button\" class=\"touch-target ext-kv-inspect-btn\" data-v2-action=\"kv_v2_list\" data-v2-extension-id=\"{ext_esc}\" aria-label=\"Inspect KV for {name_esc} / KV確認\">Inspect KV / KV確認</button></div></li>",
                if ext.quarantined { "true" } else { "false" },
            );
        }
        let _ = writeln!(html, "    </ul>");
    }
    let _ = writeln!(html, "  </section>");
}

fn render_scoped_kv_inspector(html: &mut String, entries: &[MobileKvEntry]) {
    let _ = writeln!(
        html,
        "  <section id=\"v8-scoped-kv-inspector\" class=\"mobile-kv-inspector\" role=\"region\" aria-label=\"Scoped KV Storage Inspector / 拡張KVストレージ\" data-kv-count=\"{}\">",
        entries.len()
    );
    let _ = writeln!(html, "    <h2>Scoped KV Storage / 拡張KVストレージ</h2>");
    if entries.is_empty() {
        let _ = writeln!(
            html,
            "    <p class=\"kv-inspector-empty\">No scoped KV entries loaded. / KVエントリはありません。</p>"
        );
    } else {
        let mut ext_ids: Vec<&str> = Vec::new();
        for kv in entries {
            if !ext_ids.contains(&kv.extension_id.as_str()) {
                ext_ids.push(kv.extension_id.as_str());
            }
        }
        let _ = writeln!(
            html,
            "    <div class=\"kv-purge-bar\" role=\"toolbar\" aria-label=\"Purge extension KV storage / KV一括消去\">"
        );
        for ext_id in ext_ids {
            let ext_esc = escape_html(ext_id);
            let _ = writeln!(
                html,
                "      <button type=\"button\" class=\"touch-target kv-purge-btn\" data-v2-action=\"kv_v2_purge\" data-v2-extension-id=\"{ext_esc}\" aria-label=\"Purge KV storage for {ext_esc} / ストレージ消去\">Purge {ext_esc} / ストレージ消去</button>"
            );
        }
        let _ = writeln!(html, "    </div>");
        let _ = writeln!(html, "    <ul class=\"kv-entry-list\" role=\"list\">");
        for kv in entries {
            let ext_esc = escape_html(&kv.extension_id);
            let key_esc = escape_html(&kv.key);
            let val_esc = escape_html(&kv.value_preview);
            let _ = writeln!(
                html,
                "      <li class=\"kv-entry-item\" data-v2-extension-id=\"{ext_esc}\" data-v2-kv-key=\"{key_esc}\"><span class=\"kv-ext\">{ext_esc}</span>:<span class=\"kv-key\">{key_esc}</span> <code class=\"kv-value\">{val_esc}</code> <span class=\"kv-bytes\">({} B)</span><button type=\"button\" class=\"touch-target kv-delete-btn\" data-v2-action=\"kv_v2_delete\" data-v2-extension-id=\"{ext_esc}\" data-v2-kv-key=\"{key_esc}\" aria-label=\"Delete KV key {key_esc} / 削除\">Delete / 削除</button></li>",
                kv.byte_size
            );
        }
        let _ = writeln!(html, "    </ul>");
    }
    let _ = writeln!(html, "  </section>");
}

fn render_mobile_marketplace_section(html: &mut String, state: &MobileCustomizationV2State) {
    let filtered = state.filtered_marketplace_packages();
    let query_esc = escape_html(&state.marketplace_query);
    let _ = writeln!(
        html,
        "  <section id=\"v8-marketplace-browser\" class=\"mobile-marketplace-browser\" role=\"region\" aria-label=\"Extension Marketplace / マーケットプレイス\" data-package-count=\"{}\">",
        filtered.len()
    );
    let _ = writeln!(html, "    <h2>Marketplace / マーケットプレイス</h2>");
    let _ = writeln!(
        html,
        "    <div class=\"marketplace-controls\" role=\"search\"><input id=\"v8-marketplace-search\" type=\"search\" class=\"marketplace-search-input\" lang=\"ja\" inputmode=\"search\" autocomplete=\"off\" autocorrect=\"off\" spellcheck=\"false\" data-ime-safe=\"true\" data-v2-action=\"marketplace_v2_search\" aria-label=\"Search marketplace packages / パッケージを検索\" placeholder=\"Search packages / パッケージ検索...\" value=\"{query_esc}\" /><button type=\"button\" class=\"touch-target marketplace-refresh-btn\" data-v2-action=\"marketplace_v2_list\" aria-label=\"Browse Marketplace / 一覧を更新\">Browse / 更新</button><button type=\"button\" class=\"touch-target marketplace-import-btn\" data-v2-action=\"release_v2_import\" aria-label=\"Import Signed Bundle / 署名済みインポート\">Import / インポート</button></div>"
    );
    if filtered.is_empty() {
        let _ = writeln!(
            html,
            "    <p class=\"marketplace-empty\">No marketplace packages found. / 該当するパッケージがありません。</p>"
        );
    } else {
        let _ = writeln!(html, "    <ul class=\"marketplace-list\" role=\"list\">");
        for pkg in filtered {
            let pkg_esc = escape_html(&pkg.package_id);
            let ext_esc = escape_html(&pkg.extension_id);
            let name_esc = escape_html(&pkg.display_name);
            let ver_esc = escape_html(&pkg.version);
            let summary_esc = escape_html(&pkg.summary);
            let pub_esc = escape_html(&pkg.publisher);
            let signed_badge = if pkg.signed {
                "<span class=\"pkg-signed-badge\">[Signed / 署名済]</span>"
            } else {
                "<span class=\"pkg-unsigned-badge\">[Unsigned / 未署名]</span>"
            };
            let install_btn = if pkg.installed {
                format!(
                    "<button type=\"button\" class=\"touch-target pkg-uninstall-btn\" data-v2-action=\"extension_v2_uninstall\" data-v2-extension-id=\"{ext_esc}\" data-v2-purge-storage=\"true\" aria-label=\"Uninstall {name_esc} / アンインストール\">Uninstall / アンインストール</button>"
                )
            } else {
                format!(
                    "<button type=\"button\" class=\"touch-target pkg-install-btn\" data-v2-action=\"marketplace_v2_install\" data-v2-package-id=\"{pkg_esc}\" data-v2-extension-id=\"{ext_esc}\" aria-label=\"Install {name_esc} / インストール\">Install / インストール</button>"
                )
            };
            let export_btn = pkg
                .release_id
                .as_deref()
                .filter(|r| !r.trim().is_empty())
                .map(|rid| {
                    let rid_esc = escape_html(rid);
                    format!(
                        "<button type=\"button\" class=\"touch-target pkg-export-btn\" data-v2-action=\"release_v2_export\" data-v2-release-id=\"{rid_esc}\" data-v2-package-id=\"{pkg_esc}\" aria-label=\"Export {name_esc} / エクスポート\">Export / エクスポート</button>"
                    )
                })
                .unwrap_or_default();
            let _ = writeln!(
                html,
                "      <li class=\"marketplace-item\" data-v2-package-id=\"{pkg_esc}\" data-v2-extension-id=\"{ext_esc}\" data-tier=\"{}\"><span class=\"pkg-title\">{name_esc}</span> <span class=\"pkg-version\">v{ver_esc}</span> {signed_badge} <span class=\"pkg-publisher\">{pub_esc}</span><p class=\"pkg-summary\">{summary_esc}</p><div class=\"pkg-actions\" role=\"group\" aria-label=\"Package actions for {name_esc}\">{install_btn}{export_btn}</div></li>",
                pkg.tier
            );
        }
        let _ = writeln!(html, "    </ul>");
    }
    let _ = writeln!(html, "  </section>");
}

/// Renders a single mobile slot anchor container for mounting directly inside a real mobile
/// product UI region (drawer, header, timeline, composer, bottom nav, workspace, settings).
/// Returns an empty anchor container when Safe Mode is active or no contributions target `slot`.
#[must_use]
pub fn render_mobile_slot_anchor_html(state: &MobileCustomizationV2State, slot: &str) -> String {
    let mode = adaptive_mode_for_slot(slot);
    let role = mode.aria_role();
    let slot_esc = escape_html(slot);
    let mut html = String::with_capacity(256);
    let _ = writeln!(
        html,
        "<div class=\"mobile-slot-anchor\" data-slot-anchor=\"{slot_esc}\" data-adaptive-mode=\"{}\" role=\"{role}\" aria-label=\"Anchor {slot_esc}\">",
        mode.as_str()
    );
    if !state.safe_mode.active {
        for contrib in state
            .contributions
            .iter()
            .filter(|c| c.enabled && c.slot == slot)
            .take(MOBILE_MAX_VISIBLE_CONTRIBUTIONS)
        {
            render_extension_card(&mut html, contrib, mode, false, &state.rendered_surfaces);
        }
    }
    html.push_str("</div>");
    html
}

/// Enriches rendered declarative UI IR surface HTML with `data-v2-surface-id`,
/// `data-v2-extension-id`, `data-v2-node-id`, `data-v2-action-id`, and optional
/// `data-v2-message-id` attributes so mobile WebView bridges bind all form inputs
/// cleanly without reference-extension hardcoding (R12-02).
#[must_use]
pub fn annotate_declarative_surface_html(
    surface_html: &str,
    surface_id: &str,
    extension_id: &str,
    message_id: Option<&str>,
) -> String {
    let surf_esc = escape_html(surface_id);
    let ext_esc = escape_html(extension_id);
    let msg_attr = message_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| format!(r#" data-v2-message-id="{}""#, escape_html(m)))
        .unwrap_or_default();
    let scope_attrs = format!(
        r#"data-v2-ext="{ext_esc}" data-v2-extension-id="{ext_esc}" data-v2-surface-id="{surf_esc}"{msg_attr}"#
    );
    surface_html
        .replace(&format!(r#"data-v2-ext="{ext_esc}""#), &scope_attrs)
        .replace(r#"data-node-id=""#, r#"data-v2-node-id=""#)
        .replace(r#"data-v2-ext-action=""#, r#"data-v2-action-id=""#)
}

/// Renders a single mobile slot anchor container while measuring real per-extension HTML render
/// time (`ir_or_html_ms`) individually — zero equal-split attribution (R12-05).
pub fn render_mobile_slot_anchor_html_timed(
    state: &mut MobileCustomizationV2State,
    slot: &str,
    now_ms: u64,
    flags: TelemetryContextFlags,
) -> String {
    let mode = adaptive_mode_for_slot(slot);
    let role = mode.aria_role();
    let slot_esc = escape_html(slot);
    let mut html = String::with_capacity(256);
    let _ = writeln!(
        html,
        r#"<div class="mobile-slot-anchor" data-slot-anchor="{slot_esc}" data-adaptive-mode="{}" role="{role}" aria-label="Anchor {slot_esc}">"#,
        mode.as_str()
    );
    if !state.safe_mode.active {
        let contribs: Vec<MobileExtensionContribution> = state
            .contributions
            .iter()
            .filter(|c| {
                c.enabled
                    && c.slot == slot
                    && !state.watchdog.is_extension_quarantined(&c.extension_id)
            })
            .take(MOBILE_MAX_VISIBLE_CONTRIBUTIONS)
            .cloned()
            .collect();
        let mut timings: Vec<(String, f64)> = Vec::with_capacity(contribs.len());
        for contrib in &contribs {
            #[cfg(not(target_arch = "wasm32"))]
            let started = std::time::Instant::now();
            render_extension_card(&mut html, contrib, mode, false, &state.rendered_surfaces);
            #[cfg(not(target_arch = "wasm32"))]
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            #[cfg(target_arch = "wasm32")]
            let elapsed_ms = 0.0;
            timings.push((contrib.extension_id.clone(), elapsed_ms));
        }
        for (ext_id, ir_or_html_ms) in timings {
            let _ = state.record_render_phase_telemetry(
                &ext_id,
                ExtensionRenderPhaseTiming::new(ir_or_html_ms, 0.0, 0.0),
                now_ms,
                flags.is_background,
                flags.is_low_power,
                flags.is_os_stall,
            );
        }
    }
    html.push_str("</div>");
    html
}

/// Renders the Trusted Shell capability confirmation dialog when `state.pending_confirmation`
/// is set (R11-01 + R12-01). Marked `data-protected-shell="true"` so extensions can never override it.
#[must_use]
pub fn render_mobile_capability_confirm_modal_html(state: &MobileCustomizationV2State) -> String {
    let Some(ch) = &state.pending_confirmation else {
        return String::new();
    };
    let preview = ch.resolved_preview();
    let in_flight = state.confirmation_guard.is_in_flight();
    let disabled_attr = if in_flight { " disabled" } else { "" };
    let confirm_btn_text = if in_flight {
        "Confirming..."
    } else {
        "Confirm"
    };
    let generation = ch
        .confirmation_generation
        .max(state.confirmation_guard.generation());

    let mut html = String::with_capacity(1024);
    let _ = writeln!(
        html,
        r#"  <section id="v8-capability-confirm-modal" class="protected-confirm-modal" role="alertdialog" aria-modal="true" aria-label="Confirm Extension Capability" data-protected-shell="true" data-capability-confirm-modal="true" data-challenge-id="{}" data-confirm-generation="{generation}" data-confirm-in-flight="{in_flight}" data-risk-level="{}">"#,
        escape_html(&ch.challenge_id),
        escape_html(&preview.risk_level),
    );
    let _ = writeln!(
        html,
        r#"    <h2 class="confirm-action-title">{}</h2>"#,
        escape_html(&preview.action_title)
    );
    let summary_text = if !preview.summary.trim().is_empty() {
        preview.summary.as_str()
    } else {
        ch.summary.as_str()
    };
    let _ = writeln!(
        html,
        r#"    <p class="confirm-summary">{}</p>"#,
        escape_html(summary_text)
    );
    let _ = writeln!(html, r#"    <dl class="confirm-preview-meta">"#);
    if !preview.target.trim().is_empty() {
        let _ = writeln!(
            html,
            r#"      <dt>Target</dt><dd data-confirm-target="true">{}</dd>"#,
            escape_html(&preview.target)
        );
    }
    if !preview.destination.trim().is_empty() {
        let _ = writeln!(
            html,
            r#"      <dt>Destination</dt><dd data-confirm-destination="true">{}</dd>"#,
            escape_html(&preview.destination)
        );
    }
    if !preview.risk_level.trim().is_empty() {
        let _ = writeln!(
            html,
            r#"      <dt>Risk Level</dt><dd data-confirm-risk-level="{}">{}</dd>"#,
            escape_html(&preview.risk_level),
            escape_html(&preview.risk_level)
        );
    }
    for field in &preview.structured_fields {
        let _ = writeln!(
            html,
            r#"      <dt>{}</dt><dd data-confirm-field="{}">{}</dd>"#,
            escape_html(&field.label),
            escape_html(&field.label),
            escape_html(&field.value)
        );
    }
    let _ = writeln!(html, "    </dl>");

    if !preview.side_effects.is_empty() {
        let _ = writeln!(
            html,
            r#"    <div class="confirm-side-effects"><strong>Side Effects</strong><ul role="list">"#
        );
        for effect in &preview.side_effects {
            let _ = writeln!(html, r#"      <li>{}</li>"#, escape_html(effect));
        }
        let _ = writeln!(html, "    </ul></div>");
    }

    let _ = writeln!(
        html,
        r#"    <details class="confirm-technical-ref"><summary>Technical Verification</summary><dl class="confirm-meta">"#
    );
    let _ = writeln!(
        html,
        r#"      <dt>Extension</dt><dd data-confirm-extension-id="{}">{}</dd>"#,
        escape_html(&ch.extension_id),
        escape_html(&ch.extension_id)
    );
    let _ = writeln!(
        html,
        r#"      <dt>Capability</dt><dd data-confirm-capability-id="{}">{}</dd>"#,
        escape_html(&ch.capability_id),
        escape_html(&ch.capability_id)
    );
    let _ = writeln!(
        html,
        r#"      <dt>Payload Digest</dt><dd data-confirm-payload-sha256="{}">{}</dd>"#,
        escape_html(&ch.payload_sha256),
        escape_html(&ch.payload_sha256)
    );
    let _ = writeln!(
        html,
        r#"      <dt>Release Digest</dt><dd data-confirm-artifact-sha256="{}">{}</dd>"#,
        escape_html(&ch.artifact_sha256),
        escape_html(&ch.artifact_sha256)
    );
    let _ = writeln!(html, "    </dl></details>");
    let _ = writeln!(
        html,
        r#"    <div class="confirm-actions"><button type="button" class="touch-target confirm-approve-btn" data-v2-action="confirm_capability_v2" data-challenge-id="{}" data-confirm-generation="{generation}" aria-label="Confirm capability"{disabled_attr}>{confirm_btn_text}</button><button type="button" class="touch-target confirm-cancel-btn" data-v2-action="cancel_capability_confirm_v2" data-challenge-id="{}" data-confirm-generation="{generation}" aria-label="Cancel capability">Cancel</button></div>"#,
        escape_html(&ch.challenge_id),
        escape_html(&ch.challenge_id)
    );
    let _ = writeln!(html, "  </section>");
    html
}

/// Renders `chat.message.actions` and `chat.message.footer` inline for a single chat message,
/// scoped strictly by `(session_epoch, chat_id, message_id)` so multiple messages never
/// cross-talk and recycled rows never show stale extension results (R11-03).
#[must_use]
pub fn render_mobile_message_slots_html(
    state: &MobileCustomizationV2State,
    msg: &MobileMessageSlotContext<'_>,
) -> String {
    if state.safe_mode.active {
        return String::new();
    }
    let scope_id = format!("{}:{}:{}", msg.session_epoch, msg.chat_id, msg.message_id);
    let scope_esc = escape_html(&scope_id);
    let chat_esc = escape_html(msg.chat_id);
    let msg_esc = escape_html(msg.message_id);
    let role_esc = escape_html(msg.message_role);

    let mut html = String::with_capacity(512);

    // 1. chat.message.actions (per-message contextual actions)
    let action_contribs: Vec<&MobileExtensionContribution> = state
        .contributions
        .iter()
        .filter(|c| {
            c.enabled
                && c.slot == "chat.message.actions"
                && !state.watchdog.is_extension_quarantined(&c.extension_id)
        })
        .take(3)
        .collect();
    if !action_contribs.is_empty() {
        let _ = writeln!(
            html,
            r#"<div class="msg-ext-actions" data-slot-anchor="chat.message.actions" data-message-scope="{scope_esc}" data-chat-id="{chat_esc}" data-message-id="{msg_esc}" data-message-role="{role_esc}" role="group" aria-label="Message extension actions">"#
        );
        for c in action_contribs {
            let label = c.action_label.as_deref().unwrap_or(c.title.as_str());
            let cap = c.capability.as_deref().unwrap_or("");
            let act_id = c.action_id.as_deref().unwrap_or("invoke");
            let _ = writeln!(
                html,
                r#"  <button type="button" class="touch-target msg-ext-action-btn" data-v2-action="capability_v2_execute" data-v2-extension-id="{}" data-v2-action-id="{}" data-v2-capability="{}" data-v2-chat-id="{chat_esc}" data-v2-message-id="{msg_esc}" data-v2-message-role="{role_esc}" aria-label="{}">[Extension: {}] {}</button>"#,
                escape_html(&c.extension_id),
                escape_html(act_id),
                escape_html(cap),
                escape_html(label),
                escape_html(&c.display_name),
                escape_html(label),
            );
        }
        html.push_str("</div>");
    }

    // 2. chat.message.footer (per-message contextual footer + message-scoped bindings)
    let footer_contribs: Vec<&MobileExtensionContribution> = state
        .contributions
        .iter()
        .filter(|c| {
            c.enabled
                && c.slot == "chat.message.footer"
                && !state.watchdog.is_extension_quarantined(&c.extension_id)
        })
        .take(2)
        .collect();
    if !footer_contribs.is_empty() {
        let _ = writeln!(
            html,
            r#"<div class="msg-ext-footer" data-slot-anchor="chat.message.footer" data-message-scope="{scope_esc}" data-chat-id="{chat_esc}" data-message-id="{msg_esc}" role="region" aria-label="Message extension footer">"#
        );
        for c in footer_contribs {
            let scoped_text = state
                .get_message_scoped_bindings(
                    &c.extension_id,
                    msg.session_epoch,
                    msg.chat_id,
                    msg.message_id,
                )
                .and_then(|m| {
                    m.get("translatedText")
                        .or_else(|| m.get("translation"))
                        .and_then(serde_json::Value::as_str)
                });
            let body_text = scoped_text.unwrap_or(c.summary.as_str());
            let _ = writeln!(
                html,
                r#"  <div class="msg-ext-footer-item" data-extension-id="{}" data-message-id="{msg_esc}"><span class="ext-provenance-badge">[Extension: {}]</span> <span class="msg-ext-footer-text">{}</span></div>"#,
                escape_html(&c.extension_id),
                escape_html(&c.display_name),
                escape_html(body_text),
            );
        }
        html.push_str("</div>");
    }

    html
}

#[cfg(test)]
mod spec_gap_0088_mobile_parity_tests {
    use super::*;

    #[test]
    fn mobile_renders_quarantine_uninstall_lkg_kv_and_marketplace_bilingual_controls() {
        let mut state = MobileCustomizationV2State::with_reference_extensions(MobilePlatform::Ios);
        if let Some(first) = state.extensions.first_mut() {
            first.active_release_id = Some("rel-ctx-1".to_string());
        }
        state.promote_lkg();
        state.set_extension_kv_entries(vec![MobileKvEntry {
            extension_id: "ext.context-meter".to_string(),
            key: "threshold".to_string(),
            value_preview: "85".to_string(),
            byte_size: 2,
            updated_at: Some("2026-12-15T00:00:00Z".to_string()),
        }]);
        state.set_marketplace_packages(vec![MobileMarketplacePackageEntry {
            package_id: "pkg.cost-tracker".to_string(),
            extension_id: "ext.cost-tracker".to_string(),
            display_name: "Cost Tracker".to_string(),
            version: "2.0.0".to_string(),
            summary: "Tracks live token spend".to_string(),
            tier: 1,
            publisher: "aiagent-official".to_string(),
            signed: true,
            installed: false,
            release_id: Some("rel-mkt-1".to_string()),
        }]);

        let html = render_mobile_customization_v2_html(&state);
        // Bilingual labels + controls
        assert!(html.contains("Restore LKG / LKG復元"));
        assert!(html.contains("Promote LKG / LKG昇格"));
        assert!(html.contains("data-v2-action=\"extension_v2_quarantine\""));
        assert!(html.contains("Quarantine / 隔離"));
        assert!(html.contains("data-v2-action=\"extension_v2_uninstall\""));
        assert!(html.contains("Uninstall / アンインストール"));
        assert!(html.contains("data-v2-action=\"release_v2_export\""));
        assert!(html.contains("Scoped KV Storage / 拡張KVストレージ"));
        assert!(html.contains("data-v2-action=\"kv_v2_delete\""));
        assert!(html.contains("data-v2-action=\"kv_v2_purge\""));
        assert!(html.contains("Marketplace / マーケットプレイス"));
        assert!(html.contains("data-v2-action=\"marketplace_v2_install\""));
        assert!(html.contains("data-v2-package-id=\"pkg.cost-tracker\""));
        assert!(html.contains("[Signed / 署名済]"));
        // CUI-T18 security invariants
        assert!(!html.contains("<script"));
        assert!(!html.contains("style=\""));
        assert!(!html.contains("onclick="));
    }

    #[test]
    fn mobile_quarantine_uninstall_lkg_and_kv_purge_state_transitions() {
        let mut state =
            MobileCustomizationV2State::with_reference_extensions(MobilePlatform::Android);
        let initial_rev = state.config_revision;
        assert_eq!(state.promote_lkg(), initial_rev);

        assert!(state.quarantine_extension("ext.context-meter", "watchdog budget exceeded"));
        assert!(
            state
                .extensions
                .iter()
                .any(|e| e.extension_id == "ext.context-meter" && e.quarantined && !e.enabled)
        );
        let html_q = render_mobile_customization_v2_html(&state);
        assert!(html_q.contains("data-v2-action=\"extension_v2_recover\""));
        assert!(html_q.contains("Recover / 隔離解除"));

        assert!(state.recover_extension("ext.context-meter"));
        assert!(
            state
                .extensions
                .iter()
                .any(|e| e.extension_id == "ext.context-meter" && !e.quarantined)
        );

        state.set_extension_kv_entries(vec![
            MobileKvEntry {
                extension_id: "ext.context-meter".to_string(),
                key: "k1".to_string(),
                value_preview: "v1".to_string(),
                byte_size: 2,
                updated_at: None,
            },
            MobileKvEntry {
                extension_id: "ext.cost-tracker".to_string(),
                key: "k2".to_string(),
                value_preview: "v2".to_string(),
                byte_size: 2,
                updated_at: None,
            },
        ]);
        assert!(state.uninstall_extension("ext.context-meter", true));
        assert!(
            !state
                .extensions
                .iter()
                .any(|e| e.extension_id == "ext.context-meter")
        );
        assert_eq!(state.extension_kv_entries.len(), 1);
        assert_eq!(
            state.extension_kv_entries[0].extension_id,
            "ext.cost-tracker"
        );
        assert_eq!(state.purge_extension_kv("ext.cost-tracker"), 1);
        assert!(state.extension_kv_entries.is_empty());

        assert_eq!(state.rollback_to_lkg(), Some(initial_rev));
        assert_eq!(state.config_revision, initial_rev);
    }

    #[test]
    fn mobile_marketplace_search_filters_and_escapes_xss() {
        let mut state = MobileCustomizationV2State::default_for_platform(MobilePlatform::Android);
        state.set_marketplace_packages(vec![
            MobileMarketplacePackageEntry {
                package_id: "pkg.alpha".to_string(),
                extension_id: "ext.alpha".to_string(),
                display_name: "<script>alert(1)</script>Alpha".to_string(),
                version: "1.0.0".to_string(),
                summary: "Alpha tool".to_string(),
                tier: 1,
                publisher: "pub".to_string(),
                signed: true,
                installed: false,
                release_id: None,
            },
            MobileMarketplacePackageEntry {
                package_id: "pkg.beta".to_string(),
                extension_id: "ext.beta".to_string(),
                display_name: "Beta".to_string(),
                version: "1.0.0".to_string(),
                summary: "Beta tool".to_string(),
                tier: 1,
                publisher: "pub".to_string(),
                signed: false,
                installed: false,
                release_id: None,
            },
        ]);
        state.marketplace_query = "alpha".to_string();
        assert_eq!(state.filtered_marketplace_packages().len(), 1);
        let html = render_mobile_customization_v2_html(&state);
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;Alpha"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("pkg.beta"));
    }
}
