pub mod artifact_image;
pub mod autonomy_panel;
pub mod binding;
pub mod catalog;
pub mod privacy_settings;
pub mod theme_bridge;
pub mod trusted_shell;
pub mod v2_renderer;

pub use artifact_image::{
    AllowedImageFormat, ArtifactImageCache, ArtifactImageError, ArtifactImageLimits,
    BoundedImageDecodeWorker, CachedImageTexture, DEFAULT_MAX_DECODE_QUEUE,
    DEFAULT_MAX_IMAGE_BYTES, DEFAULT_MAX_IMAGE_CACHE_ENTRIES, DEFAULT_MAX_IMAGE_CACHE_TOTAL_BYTES,
    DEFAULT_MAX_IMAGE_DIMENSION, DEFAULT_MAX_IMAGE_PIXELS, DecodedImageResult, ImageCacheBudget,
    ImageDecodeJob, ImageDecodeScopeFence, decode_browser_frame_bytes, decode_data_uri_with_limits,
    decode_image_bytes_with_limits, digest_key_for_bytes, encode_rgb_jpeg, encode_rgba_bmp,
    encode_rgba_png, normalize_cache_key,
};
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
