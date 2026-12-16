use client_theme::{RgbaColor, ThemeBase, ThemeSnapshot};
use egui::{Color32, CornerRadius, Stroke, Visuals};

pub fn to_color32(c: RgbaColor) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r, c.g, c.b, c.a)
}

pub fn apply_theme_to_egui(ctx: &egui::Context, theme: &ThemeSnapshot) {
    let p = &theme.palette;
    let mut visuals = match theme.base {
        ThemeBase::Light => Visuals::light(),
        ThemeBase::Dark | ThemeBase::Oled | ThemeBase::HighContrast => Visuals::dark(),
    };

    let subtle_border = match theme.base {
        ThemeBase::Light => Color32::from_rgba_unmultiplied(30, 32, 40, 36),
        ThemeBase::HighContrast => to_color32(p.border),
        ThemeBase::Dark | ThemeBase::Oled => Color32::from_rgba_unmultiplied(255, 255, 255, 26),
    };

    visuals.panel_fill = to_color32(p.background);
    visuals.window_fill = to_color32(p.surface);
    // Recessed input background matching Web Spaces V8 (#17181c in dark)
    visuals.extreme_bg_color = to_color32(p.rail);
    visuals.faint_bg_color = to_color32(p.surface);
    visuals.selection.bg_fill = to_color32(p.accent_solid);
    visuals.selection.stroke = Stroke::new(
        theme.protected_shell.min_focus_outline_width_px.max(1.0),
        to_color32(p.on_accent),
    );

    let ctrl_r = 8u8;
    let dlg_r = 12u8;

    visuals.widgets.noninteractive.bg_fill = to_color32(p.surface);
    visuals.widgets.noninteractive.weak_bg_fill = to_color32(p.surface);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, to_color32(p.text));
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, subtle_border);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(ctrl_r);

    visuals.widgets.inactive.bg_fill = to_color32(p.elevated);
    visuals.widgets.inactive.weak_bg_fill = to_color32(p.elevated);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, to_color32(p.text));
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, subtle_border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(ctrl_r);

    visuals.widgets.hovered.bg_fill = to_color32(p.selected);
    visuals.widgets.hovered.weak_bg_fill = to_color32(p.selected);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, to_color32(p.text));
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, to_color32(p.accent));
    visuals.widgets.hovered.corner_radius = CornerRadius::same(ctrl_r);

    visuals.widgets.active.bg_fill = to_color32(p.accent_solid);
    visuals.widgets.active.weak_bg_fill = to_color32(p.accent_solid);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, to_color32(p.on_accent));
    visuals.widgets.active.bg_stroke = Stroke::NONE;
    visuals.widgets.active.corner_radius = CornerRadius::same(ctrl_r);

    visuals.widgets.open.bg_fill = to_color32(p.selected);
    visuals.widgets.open.weak_bg_fill = to_color32(p.selected);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0, to_color32(p.text));
    visuals.widgets.open.bg_stroke = Stroke::new(1.0, to_color32(p.accent));
    visuals.widgets.open.corner_radius = CornerRadius::same(ctrl_r);

    visuals.window_corner_radius = CornerRadius::same(dlg_r);
    visuals.window_stroke = Stroke::new(1.0, subtle_border);

    let egui_theme = match theme.base {
        ThemeBase::Light => egui::Theme::Light,
        ThemeBase::Dark | ThemeBase::Oled | ThemeBase::HighContrast => egui::Theme::Dark,
    };
    ctx.set_theme(egui_theme);
    ctx.set_visuals_of(egui_theme, visuals);
    ctx.style_mut_of(egui_theme, |style| {
        style.spacing.item_spacing = egui::vec2(theme.spacing.sm.max(8.0), theme.spacing.sm.max(8.0));
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style.spacing.interact_size = egui::vec2(44.0, 34.0);
        style.spacing.window_margin = egui::Margin::same(16);
        style.spacing.combo_height = 240.0;
        style.text_styles.insert(
            egui::TextStyle::Body,
            egui::FontId::proportional(14.0),
        );
        style.text_styles.insert(
            egui::TextStyle::Button,
            egui::FontId::proportional(13.5),
        );
        style.text_styles.insert(
            egui::TextStyle::Heading,
            egui::FontId::proportional(20.0),
        );
        style.text_styles.insert(
            egui::TextStyle::Small,
            egui::FontId::proportional(11.5),
        );
    });
}
