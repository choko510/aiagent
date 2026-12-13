pub mod autonomy_panel;
pub mod binding;
pub mod catalog;
pub mod privacy_settings;
pub mod theme_bridge;
pub mod trusted_shell;
pub mod v2_renderer;

pub use autonomy_panel::{AutonomyPanel, AutonomyPanelDraft, AutonomyPanelEvents};
pub use binding::{resolve_binding, value_to_display_string};
pub use catalog::{RenderOutput, SurfaceRenderState, SurfaceRenderer};
pub use theme_bridge::{apply_theme_to_egui, to_color32};
pub use trusted_shell::{
    AuthStatus, PendingApprovalBanner, TrustedShellChrome, TrustedShellEvents, TrustedShellState,
};
pub use v2_renderer::{
    ProtectedShellV2Events, SlotStripItem, SlotStripRenderOutput, SurfaceV2RenderOutput,
    SurfaceV2RenderState, apply_theme_v2_to_egui, hex_to_color32, render_extension_slot_strip,
    render_protected_shell_v2_chrome, render_surface_v2,
};

pub use privacy_settings::{
    SettingsPrivacyDraft, SettingsPrivacyEvents, SettingsPrivacyPanel, render_settings_section_bar,
};
