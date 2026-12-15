//! Discord-style Mobile navigation contract and layout invariant validator.
//!
//! Enforces:
//! - Left vertical Space rail (`width >= 64px`) + left slide-in/overlay channel drawer.
//! - Explicit rejection of top-horizontal server rails (`LayoutInvariantViolation::TopHorizontalServerRailForbidden`).
//! - Platform minimum tap target sizes (iOS `>= 44.0pt`, Android `>= 48.0dp`, fail-closed).
//! - Safe area insets and keyboard inset composer positioning.

use client_view_model::{
    ChannelDrawerEdge, MobileNavigationLayout, SpaceRailOrientation, WorkspaceHubSection,
    WorkspaceLocale, WorkspacePlatform,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Minimum allowed width in logical pixels for the Discord-style left vertical Space rail.
pub const MIN_SPACE_RAIL_WIDTH_PX: f32 = 64.0;

/// Default width in logical pixels for the left vertical Space rail.
pub const DEFAULT_SPACE_RAIL_WIDTH_PX: f32 = 68.0;

/// Default width in logical pixels for the slide-in channel list drawer.
pub const DEFAULT_CHANNEL_DRAWER_WIDTH_PX: f32 = 264.0;

/// Minimum interactive tap target dimension on iOS (Apple HIG: 44pt x 44pt).
pub const MIN_IOS_TAP_TARGET_PT: f32 = 44.0;

/// Minimum interactive tap target dimension on Android (Material: 48dp x 48dp).
pub const MIN_ANDROID_TAP_TARGET_DP: f32 = 48.0;

/// Minimum interactive tap target dimension on Mobile Web (WCAG / touch baseline: 44px x 44px).
pub const MIN_MOBILE_WEB_TAP_TARGET_PX: f32 = 44.0;

/// Target mobile platform for tap target and safe-area geometry enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobilePlatform {
    Ios,
    Android,
    MobileWeb,
}

impl MobilePlatform {
    /// Returns the minimum required tap target dimension (width & height) in platform logical units.
    #[must_use]
    pub const fn min_tap_target_size(self) -> f32 {
        match self {
            Self::Ios => MIN_IOS_TAP_TARGET_PT,
            Self::Android => MIN_ANDROID_TAP_TARGET_DP,
            Self::MobileWeb => MIN_MOBILE_WEB_TAP_TARGET_PX,
        }
    }

    /// Returns the unit label used in diagnostics (`pt`, `dp`, `px`).
    #[must_use]
    pub const fn unit_label(self) -> &'static str {
        match self {
            Self::Ios => "pt",
            Self::Android => "dp",
            Self::MobileWeb => "px",
        }
    }

    /// Returns the CSS/HTML `data-platform` attribute identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Android => "android",
            Self::MobileWeb => "mobile_web",
        }
    }
}

/// Candidate Space rail placement submitted for contract validation.
///
/// Only [`SpaceRailPlacement::LeftVertical`] is accepted. Any attempt to configure
/// [`SpaceRailPlacement::TopHorizontal`] is rejected with
/// [`LayoutInvariantViolation::TopHorizontalServerRailForbidden`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceRailPlacement {
    LeftVertical,
    TopHorizontal,
    BottomHorizontal,
    RightVertical,
}

/// Presentation mode of the mobile channel list drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelDrawerPresentation {
    #[default]
    SlideInOverlay,
}

/// Fail-closed layout invariant violation errors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum LayoutInvariantViolation {
    /// Top horizontal server rails are strictly forbidden across all mobile form factors.
    TopHorizontalServerRailForbidden,
    /// Only the Discord-style left vertical Space rail is permitted.
    UnsupportedSpaceRailPlacement { placement: SpaceRailPlacement },
    /// Left vertical Space rail is narrower than [`MIN_SPACE_RAIL_WIDTH_PX`].
    SpaceRailTooNarrow { width_px: f32, min_width_px: f32 },
    /// Channel list drawer width must be positive and finite.
    InvalidDrawerWidth { width_px: f32 },
    /// Interactive control fails platform minimum tap target dimensions (44pt iOS / 48dp Android).
    TapTargetTooSmall {
        control_id: String,
        platform: MobilePlatform,
        width: f32,
        height: f32,
        min_required: f32,
    },
    /// A layout metric was NaN or infinite.
    NonFiniteMetric { field: String, value: f32 },
    /// A safe-area or keyboard inset was negative.
    NegativeInset { edge: String, value: f32 },
    /// Viewport dimensions must be strictly positive and finite.
    InvalidViewport { width: f32, height: f32 },
}

impl fmt::Display for LayoutInvariantViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TopHorizontalServerRailForbidden => {
                write!(
                    f,
                    "top-horizontal server rail is forbidden; mobile shell requires a Discord-style left vertical Space rail"
                )
            }
            Self::UnsupportedSpaceRailPlacement { placement } => {
                write!(
                    f,
                    "unsupported space rail placement {placement:?}; only left_vertical is allowed"
                )
            }
            Self::SpaceRailTooNarrow {
                width_px,
                min_width_px,
            } => {
                write!(
                    f,
                    "space rail width {width_px}px is below minimum {min_width_px}px"
                )
            }
            Self::InvalidDrawerWidth { width_px } => {
                write!(
                    f,
                    "channel drawer width {width_px}px must be finite and > 0"
                )
            }
            Self::TapTargetTooSmall {
                control_id,
                platform,
                width,
                height,
                min_required,
            } => {
                let unit = platform.unit_label();
                write!(
                    f,
                    "tap target '{control_id}' ({width}{unit} x {height}{unit}) is smaller than {platform:?} minimum {min_required}{unit}"
                )
            }
            Self::NonFiniteMetric { field, value } => {
                write!(f, "non-finite layout metric '{field}': {value}")
            }
            Self::NegativeInset { edge, value } => {
                write!(f, "negative inset for '{edge}': {value}")
            }
            Self::InvalidViewport { width, height } => {
                write!(f, "invalid viewport dimensions: {width} x {height}")
            }
        }
    }
}

impl std::error::Error for LayoutInvariantViolation {}

/// Tap target geometry for an interactive mobile control.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TapTargetSpec {
    pub control_id: String,
    pub width: f32,
    pub height: f32,
}

impl TapTargetSpec {
    #[must_use]
    pub fn new(control_id: impl Into<String>, width: f32, height: f32) -> Self {
        Self {
            control_id: control_id.into(),
            width,
            height,
        }
    }
}

/// Validates that a tap target meets the platform minimum (iOS >= 44.0pt, Android >= 48.0dp).
///
/// Rejects non-finite values and dimensions strictly below the platform threshold (fail-closed).
pub fn validate_tap_target(
    platform: MobilePlatform,
    target: &TapTargetSpec,
) -> Result<(), LayoutInvariantViolation> {
    let min_required = platform.min_tap_target_size();
    if !target.width.is_finite()
        || !target.height.is_finite()
        || target.width < min_required
        || target.height < min_required
    {
        return Err(LayoutInvariantViolation::TapTargetTooSmall {
            control_id: target.control_id.clone(),
            platform,
            width: target.width,
            height: target.height,
            min_required,
        });
    }
    Ok(())
}

/// Validates a batch of interactive controls against the platform tap target floor.
pub fn validate_tap_targets(
    platform: MobilePlatform,
    targets: &[TapTargetSpec],
) -> Result<(), LayoutInvariantViolation> {
    for target in targets {
        validate_tap_target(platform, target)?;
    }
    Ok(())
}

/// Validates a candidate Space rail placement and width.
///
/// Explicitly rejects [`SpaceRailPlacement::TopHorizontal`] with
/// [`LayoutInvariantViolation::TopHorizontalServerRailForbidden`].
pub fn validate_space_rail(
    placement: SpaceRailPlacement,
    width_px: f32,
) -> Result<SpaceRailOrientation, LayoutInvariantViolation> {
    match placement {
        SpaceRailPlacement::TopHorizontal => {
            return Err(LayoutInvariantViolation::TopHorizontalServerRailForbidden);
        }
        SpaceRailPlacement::BottomHorizontal | SpaceRailPlacement::RightVertical => {
            return Err(LayoutInvariantViolation::UnsupportedSpaceRailPlacement { placement });
        }
        SpaceRailPlacement::LeftVertical => {}
    }

    if !width_px.is_finite() {
        return Err(LayoutInvariantViolation::NonFiniteMetric {
            field: "space_rail_width_px".to_owned(),
            value: width_px,
        });
    }
    if width_px < MIN_SPACE_RAIL_WIDTH_PX {
        return Err(LayoutInvariantViolation::SpaceRailTooNarrow {
            width_px,
            min_width_px: MIN_SPACE_RAIL_WIDTH_PX,
        });
    }

    Ok(SpaceRailOrientation::LeftVertical)
}

/// Device safe area insets (notch, status bar, rounded corners, home indicator).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct SafeAreaInsets {
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
    pub left: f32,
}

impl SafeAreaInsets {
    #[must_use]
    pub const fn new(top: f32, right: f32, bottom: f32, left: f32) -> Self {
        Self {
            top,
            right,
            bottom,
            left,
        }
    }

    /// Validates that all four safe area insets are finite and non-negative.
    pub fn validate(&self) -> Result<(), LayoutInvariantViolation> {
        for (edge, value) in [
            ("safe_area.top", self.top),
            ("safe_area.right", self.right),
            ("safe_area.bottom", self.bottom),
            ("safe_area.left", self.left),
        ] {
            if !value.is_finite() {
                return Err(LayoutInvariantViolation::NonFiniteMetric {
                    field: edge.to_owned(),
                    value,
                });
            }
            if value < 0.0 {
                return Err(LayoutInvariantViolation::NegativeInset {
                    edge: edge.to_owned(),
                    value,
                });
            }
        }
        Ok(())
    }
}

/// On-screen software keyboard inset reported by Android `WindowInsetsCompat.Type.ime()`
/// or iOS `UIKeyboardFrameEndUserInfoKey`.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct KeyboardInset {
    pub height: f32,
    pub visible: bool,
}

impl KeyboardInset {
    #[must_use]
    pub const fn hidden() -> Self {
        Self {
            height: 0.0,
            visible: false,
        }
    }

    #[must_use]
    pub const fn visible(height: f32) -> Self {
        Self {
            height,
            visible: true,
        }
    }

    /// Validates that keyboard height is finite and non-negative.
    pub fn validate(&self) -> Result<(), LayoutInvariantViolation> {
        if !self.height.is_finite() {
            return Err(LayoutInvariantViolation::NonFiniteMetric {
                field: "keyboard.height".to_owned(),
                value: self.height,
            });
        }
        if self.height < 0.0 {
            return Err(LayoutInvariantViolation::NegativeInset {
                edge: "keyboard.height".to_owned(),
                value: self.height,
            });
        }
        Ok(())
    }
}

/// Calculated composer placement adjusted for safe area and software keyboard insets.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ComposerGeometry {
    /// Distance in logical pixels from the physical bottom of the viewport to the composer bottom edge.
    pub bottom_offset: f32,
    /// Horizontal safe-area padding on the left edge (after Space rail if applicable).
    pub left_inset: f32,
    /// Horizontal safe-area padding on the right edge.
    pub right_inset: f32,
    /// Remaining vertical timeline height available above the composer and below the top bar.
    pub available_timeline_height: f32,
    /// Whether the software keyboard is currently lifting the composer above the bottom safe area.
    pub keyboard_active: bool,
}

/// Computes composer offset and remaining timeline height from viewport, safe area, and keyboard insets.
///
/// When the software keyboard is visible, it overlaps the bottom home-indicator safe area rather
/// than stacking on top of it, so `bottom_offset = keyboard.height.max(safe_area.bottom)`.
pub fn compute_composer_geometry(
    viewport_width: f32,
    viewport_height: f32,
    safe_area: SafeAreaInsets,
    keyboard: KeyboardInset,
    top_bar_height: f32,
    composer_height: f32,
) -> Result<ComposerGeometry, LayoutInvariantViolation> {
    if !viewport_width.is_finite()
        || !viewport_height.is_finite()
        || viewport_width <= 0.0
        || viewport_height <= 0.0
    {
        return Err(LayoutInvariantViolation::InvalidViewport {
            width: viewport_width,
            height: viewport_height,
        });
    }
    safe_area.validate()?;
    keyboard.validate()?;

    for (field, value) in [
        ("top_bar_height", top_bar_height),
        ("composer_height", composer_height),
    ] {
        if !value.is_finite() {
            return Err(LayoutInvariantViolation::NonFiniteMetric {
                field: field.to_owned(),
                value,
            });
        }
        if value < 0.0 {
            return Err(LayoutInvariantViolation::NegativeInset {
                edge: field.to_owned(),
                value,
            });
        }
    }

    let keyboard_active = keyboard.visible && keyboard.height > 0.0;
    let bottom_offset = if keyboard_active {
        keyboard.height.max(safe_area.bottom)
    } else {
        safe_area.bottom
    };

    let available_timeline_height =
        (viewport_height - safe_area.top - top_bar_height - bottom_offset - composer_height)
            .max(0.0);

    Ok(ComposerGeometry {
        bottom_offset,
        left_inset: safe_area.left,
        right_inset: safe_area.right,
        available_timeline_height,
        keyboard_active,
    })
}

/// Unvalidated navigation configuration submitted by a host platform or serialized layout config.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileNavConfig {
    pub platform: MobilePlatform,
    pub space_rail_placement: SpaceRailPlacement,
    pub space_rail_width_px: f32,
    pub channel_drawer_width_px: f32,
    pub channel_drawer_presentation: ChannelDrawerPresentation,
    pub safe_area: SafeAreaInsets,
    pub keyboard: KeyboardInset,
    pub tap_targets: Vec<TapTargetSpec>,
}

impl MobileNavConfig {
    /// Builds a compliant Discord-style mobile navigation configuration for `platform`.
    #[must_use]
    pub fn discord_default(platform: MobilePlatform) -> Self {
        let min_tap = platform.min_tap_target_size();
        Self {
            platform,
            space_rail_placement: SpaceRailPlacement::LeftVertical,
            space_rail_width_px: DEFAULT_SPACE_RAIL_WIDTH_PX,
            channel_drawer_width_px: DEFAULT_CHANNEL_DRAWER_WIDTH_PX,
            channel_drawer_presentation: ChannelDrawerPresentation::SlideInOverlay,
            safe_area: SafeAreaInsets::default(),
            keyboard: KeyboardInset::hidden(),
            tap_targets: vec![
                TapTargetSpec::new("space_rail_item", min_tap, min_tap),
                TapTargetSpec::new("drawer_toggle_button", min_tap, min_tap),
                TapTargetSpec::new("composer_send_button", min_tap, min_tap),
                TapTargetSpec::new("emergency_stop_button", min_tap, min_tap),
            ],
        }
    }
}

/// Validated Discord-style Mobile navigation state shared across Android, iOS, and Mobile Web.
///
/// Once constructed via [`MobileNavigationState::new_validated`], the Space rail is guaranteed
/// to be [`SpaceRailOrientation::LeftVertical`] with `width >= 64px` and all registered controls
/// satisfy platform tap-target floors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileNavigationState {
    pub platform: MobilePlatform,
    pub space_rail_orientation: SpaceRailOrientation,
    pub space_rail_width_px: f32,
    pub space_rail_visible: bool,
    pub channel_drawer_edge: ChannelDrawerEdge,
    pub channel_drawer_width_px: f32,
    pub channel_drawer_presentation: ChannelDrawerPresentation,
    pub channel_drawer_open: bool,
    pub right_panel_sheet_open: bool,
    pub active_space_id: Option<String>,
    pub active_channel_id: Option<String>,
    pub safe_area: SafeAreaInsets,
    pub keyboard: KeyboardInset,
}

impl MobileNavigationState {
    /// Validates `config` fail-closed and constructs a compliant [`MobileNavigationState`].
    pub fn new_validated(config: MobileNavConfig) -> Result<Self, LayoutInvariantViolation> {
        let orientation =
            validate_space_rail(config.space_rail_placement, config.space_rail_width_px)?;
        if !config.channel_drawer_width_px.is_finite() || config.channel_drawer_width_px <= 0.0 {
            return Err(LayoutInvariantViolation::InvalidDrawerWidth {
                width_px: config.channel_drawer_width_px,
            });
        }
        config.safe_area.validate()?;
        config.keyboard.validate()?;
        validate_tap_targets(config.platform, &config.tap_targets)?;

        Ok(Self {
            platform: config.platform,
            space_rail_orientation: orientation,
            space_rail_width_px: config.space_rail_width_px,
            space_rail_visible: true,
            channel_drawer_edge: ChannelDrawerEdge::Left,
            channel_drawer_width_px: config.channel_drawer_width_px,
            channel_drawer_presentation: config.channel_drawer_presentation,
            channel_drawer_open: false,
            right_panel_sheet_open: false,
            active_space_id: None,
            active_channel_id: None,
            safe_area: config.safe_area,
            keyboard: config.keyboard,
        })
    }

    /// Opens the left slide-in channel list drawer (and dismisses the right sheet if open).
    pub fn open_channel_drawer(&mut self) {
        self.channel_drawer_open = true;
        self.right_panel_sheet_open = false;
    }

    /// Closes the left slide-in channel list drawer.
    pub fn close_channel_drawer(&mut self) {
        self.channel_drawer_open = false;
    }

    /// Toggles the left slide-in channel list drawer.
    pub fn toggle_channel_drawer(&mut self) {
        if self.channel_drawer_open {
            self.close_channel_drawer();
        } else {
            self.open_channel_drawer();
        }
    }

    /// Opens the right-panel bottom/side sheet (and closes the channel drawer).
    pub fn open_right_panel_sheet(&mut self) {
        self.right_panel_sheet_open = true;
        self.channel_drawer_open = false;
    }

    /// Closes the right-panel sheet.
    pub fn close_right_panel_sheet(&mut self) {
        self.right_panel_sheet_open = false;
    }

    /// Selects a Space from the left vertical rail and opens the slide-in channel list drawer.
    pub fn select_space(&mut self, space_id: impl Into<String>) {
        self.active_space_id = Some(space_id.into());
        self.open_channel_drawer();
    }

    /// Selects a Channel inside a Space and dismisses the slide-in drawer to focus the timeline.
    pub fn select_channel(&mut self, space_id: impl Into<String>, channel_id: impl Into<String>) {
        self.active_space_id = Some(space_id.into());
        self.active_channel_id = Some(channel_id.into());
        self.close_channel_drawer();
    }

    /// Updates safe-area insets after validating them fail-closed.
    pub fn update_safe_area(
        &mut self,
        safe_area: SafeAreaInsets,
    ) -> Result<(), LayoutInvariantViolation> {
        safe_area.validate()?;
        self.safe_area = safe_area;
        Ok(())
    }

    /// Updates keyboard inset after validating it fail-closed.
    pub fn update_keyboard(
        &mut self,
        keyboard: KeyboardInset,
    ) -> Result<(), LayoutInvariantViolation> {
        keyboard.validate()?;
        self.keyboard = keyboard;
        Ok(())
    }

    /// Computes composer geometry for the current safe-area and keyboard state.
    pub fn composer_geometry(
        &self,
        viewport_width: f32,
        viewport_height: f32,
        top_bar_height: f32,
        composer_height: f32,
    ) -> Result<ComposerGeometry, LayoutInvariantViolation> {
        compute_composer_geometry(
            viewport_width,
            viewport_height,
            self.safe_area,
            self.keyboard,
            top_bar_height,
            composer_height,
        )
    }

    /// Projects this validated mobile navigation state into `client-view-model`'s [`MobileNavigationLayout`].
    #[must_use]
    pub fn to_view_model(&self) -> MobileNavigationLayout {
        MobileNavigationLayout {
            space_rail_orientation: self.space_rail_orientation,
            space_rail_visible: self.space_rail_visible,
            channel_drawer_open: self.channel_drawer_open,
            channel_drawer_edge: self.channel_drawer_edge,
            right_panel_sheet_open: self.right_panel_sheet_open,
        }
    }
}

impl MobilePlatform {
    /// Maps mobile shell platform to the shared [`WorkspacePlatform`].
    #[must_use]
    pub const fn to_workspace_platform(self) -> WorkspacePlatform {
        match self {
            Self::Ios => WorkspacePlatform::Ios,
            Self::Android => WorkspacePlatform::Android,
            Self::MobileWeb => WorkspacePlatform::Web,
        }
    }
}

/// Accessible navigation entry for a shared Workspace Hub section on Android / iOS / Mobile Web.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileWorkspaceHubNavEntry {
    pub section: WorkspaceHubSection,
    pub label: String,
    pub aria_label: String,
    pub tap_target: TapTargetSpec,
}

/// Builds and validates accessible Workspace Hub navigation targets enforcing platform
/// minimum tap target floors (iOS >= 44pt, Android >= 48dp, Mobile Web >= 44px).
pub fn workspace_hub_navigation_entries(
    platform: MobilePlatform,
    locale: WorkspaceLocale,
) -> Result<Vec<MobileWorkspaceHubNavEntry>, LayoutInvariantViolation> {
    let min_dim = platform.min_tap_target_size();
    let mut entries = Vec::with_capacity(4);
    for section in WorkspaceHubSection::all() {
        let tap_target = TapTargetSpec::new(
            format!("workspace_hub_tab_{}", section.as_str()),
            min_dim.max(88.0),
            min_dim,
        );
        validate_tap_target(platform, &tap_target)?;
        entries.push(MobileWorkspaceHubNavEntry {
            section,
            label: section.label(locale).to_string(),
            aria_label: section.aria_label(locale).to_string(),
            tap_target,
        });
    }
    Ok(entries)
}
