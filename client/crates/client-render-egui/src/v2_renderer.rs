use crate::artifact_image::ArtifactImageCache;
use crate::binding::{resolve_binding, value_to_display_string};
use client_theme::{
    DensityV2, EffectiveColorScheme, ProtectedShellTokens, ResolvedThemeV2, parse_hex_rgb,
};
use client_ui_model::{
    ComponentKindV2, EvalBudget, MAX_COLLECTION_ITEMS, MAX_DEPTH, SlotId, SurfaceV2, UiNodeV2,
    eval_expr, parse_expr_value,
};
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Visuals};
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Maximum total expanded nodes rendered per surface (bounds nested `node.repeat` expansion).
pub const MAX_EXPANDED_NODES_PER_SURFACE: usize = 512;

pub fn hex_to_color32(hex: &str) -> Color32 {
    if let Some((r, g, b)) = parse_hex_rgb(hex) {
        let a = if hex.len() == 9 {
            u8::from_str_radix(&hex[7..9], 16).unwrap_or(255)
        } else {
            255
        };
        Color32::from_rgba_unmultiplied(r, g, b, a)
    } else {
        Color32::from_rgb(128, 128, 128)
    }
}

/// Applies a resolved Theme v2 (`ResolvedThemeV2`) to an `egui::Context` using semantic tokens.
pub fn apply_theme_v2_to_egui(ctx: &egui::Context, resolved: &ResolvedThemeV2) {
    let t = &resolved.tokens;
    let mut visuals = match resolved.effective_color_scheme {
        EffectiveColorScheme::Light => Visuals::light(),
        EffectiveColorScheme::Dark => Visuals::dark(),
    };

    let bg = hex_to_color32(&t.background);
    let fg = hex_to_color32(&t.foreground);
    let surf = hex_to_color32(&t.surface);
    let elev = hex_to_color32(&t.surface_elevated);
    let accent = hex_to_color32(&t.accent);
    let accent_fg = hex_to_color32(&t.accent_foreground);
    let border = hex_to_color32(&t.border);

    let r_sm = t.radius_sm_px.round().clamp(0.0, 255.0) as u8;
    let r_md = t.radius_md_px.round().clamp(0.0, 255.0) as u8;
    let r_lg = t.radius_lg_px.round().clamp(0.0, 255.0) as u8;

    visuals.panel_fill = bg;
    visuals.window_fill = surf;
    visuals.extreme_bg_color = elev;
    visuals.selection.bg_fill = accent;
    visuals.selection.stroke = Stroke::new(
        resolved.protected_shell.min_focus_outline_px.max(1.5),
        accent_fg,
    );

    visuals.widgets.noninteractive.bg_fill = surf;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, fg);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, border);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(r_sm);

    visuals.widgets.inactive.bg_fill = elev;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, fg);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(r_md);

    visuals.widgets.hovered.bg_fill = elev;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, fg);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5, accent);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(r_md);

    visuals.widgets.active.bg_fill = accent;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, accent_fg);
    visuals.widgets.active.corner_radius = CornerRadius::same(r_md);

    visuals.window_corner_radius = CornerRadius::same(r_lg);
    visuals.window_stroke = Stroke::new(1.0, border);

    let egui_theme = match resolved.effective_color_scheme {
        EffectiveColorScheme::Light => egui::Theme::Light,
        EffectiveColorScheme::Dark => egui::Theme::Dark,
    };
    let density_mult = match t.density {
        DensityV2::Compact => 0.75,
        DensityV2::Comfortable => 1.0,
        DensityV2::Spacious => 1.35,
    };
    let spacing = (t.spacing_unit_px * 2.0 * density_mult).clamp(4.0, 24.0);

    ctx.set_theme(egui_theme);
    ctx.set_visuals_of(egui_theme, visuals);
    ctx.style_mut_of(egui_theme, |style| {
        style.spacing.item_spacing = egui::vec2(spacing.max(8.0), spacing.max(8.0));
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.interact_size = egui::vec2(44.0, 30.0);
    });
}

#[derive(Debug, Clone, Default)]
pub struct SurfaceV2RenderState {
    pub text_values: HashMap<String, String>,
    pub bool_values: HashMap<String, bool>,
    pub number_values: HashMap<String, f64>,
    pub choice_values: HashMap<String, String>,
    pub active_tabs: HashMap<String, usize>,
    pub image_cache: ArtifactImageCache,
    pub locale_ja: bool,
}

impl SurfaceV2RenderState {
    /// Registers raw encoded image bytes (PNG/BMP/Netpbm) for a Generative UI `artifactRef`.
    pub fn register_image_artifact(&mut self, artifact_ref: impl Into<String>, bytes: Vec<u8>) {
        self.image_cache.register_bytes(artifact_ref, bytes);
    }

    /// Alias for [`Self::register_image_artifact`].
    pub fn register_bytes(&mut self, artifact_ref: impl Into<String>, bytes: Vec<u8>) {
        self.image_cache.register_bytes(artifact_ref, bytes);
    }
}

#[derive(Debug, Clone, Default)]
pub struct SurfaceV2RenderOutput {
    pub rendered_nodes: usize,
    pub rendered_kinds: Vec<ComponentKindV2>,
    pub triggered_actions: Vec<String>,
    pub rendered_image_textures: usize,
    pub image_errors: Vec<String>,
}

fn resolve_text_prop(
    props: Option<&Map<String, Value>>,
    key: &str,
    data_model: &Value,
    budget: &mut EvalBudget,
) -> String {
    let Some(p) = props else {
        return String::new();
    };
    if let Some(expr_val) = p.get("expr")
        && let Ok(ast) = parse_expr_value(expr_val)
        && let Ok(val) = eval_expr(&ast, data_model, budget)
    {
        return value_to_display_string(&val);
    }
    if let Some(binding) = p.get("binding").and_then(Value::as_str)
        && let Some(val) = resolve_binding(data_model.as_object(), binding)
    {
        return value_to_display_string(val);
    }
    p.get(key).map(value_to_display_string).unwrap_or_default()
}

fn prop_str<'a>(props: Option<&'a Map<String, Value>>, key: &str) -> &'a str {
    props
        .and_then(|p| p.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn prop_f64(props: Option<&Map<String, Value>>, key: &str, default: f64) -> f64 {
    props
        .and_then(|p| p.get(key))
        .and_then(Value::as_f64)
        .filter(|f| f.is_finite())
        .unwrap_or(default)
}

#[derive(Clone, Copy)]
struct ResolvedPaletteColors {
    fg: Color32,
    surf: Color32,
    elev: Color32,
    border: Color32,
    accent: Color32,
    danger: Color32,
    warning: Color32,
    success: Color32,
}

impl ResolvedPaletteColors {
    fn from_theme(theme: &ResolvedThemeV2) -> Self {
        let t = &theme.tokens;
        Self {
            fg: hex_to_color32(&t.foreground),
            surf: hex_to_color32(&t.surface),
            elev: hex_to_color32(&t.surface_elevated),
            border: hex_to_color32(&t.border),
            accent: hex_to_color32(&t.accent),
            danger: hex_to_color32(&t.danger),
            warning: hex_to_color32(&t.warning),
            success: hex_to_color32(&t.success),
        }
    }

    fn tone_color(&self, tone: &str) -> Color32 {
        match tone {
            "danger" => self.danger,
            "warning" => self.warning,
            "success" => self.success,
            "info" => self.accent,
            _ => self.fg,
        }
    }
}

/// Renders all 29 UI IR v2 components (`aiagent.rich.v2`) into an `egui::Ui`.
pub fn render_surface_v2(
    ui: &mut egui::Ui,
    surface: &SurfaceV2,
    theme: &ResolvedThemeV2,
    state: &mut SurfaceV2RenderState,
) -> SurfaceV2RenderOutput {
    let mut node_map: HashMap<&str, &UiNodeV2> = HashMap::with_capacity(surface.nodes.len());
    for n in &surface.nodes {
        node_map.insert(n.id.as_str(), n);
    }

    let data_model = surface
        .data_model
        .as_ref()
        .map(|m| Value::Object(m.clone()))
        .unwrap_or(Value::Null);
    let palette = ResolvedPaletteColors::from_theme(theme);
    let mut budget = EvalBudget::default();
    let mut out = SurfaceV2RenderOutput::default();

    if let Some(title) = &surface.title {
        ui.label(
            RichText::new(title)
                .strong()
                .size(theme.tokens.font_size_base_px + 1.0)
                .color(palette.fg),
        );
    }

    if let Some(root) = node_map.get(surface.root.as_str()) {
        render_node_v2(
            ui,
            root,
            &node_map,
            &data_model,
            theme,
            &palette,
            state,
            &mut budget,
            1,
            &mut out,
        );
    } else {
        ui.label(RichText::new(&surface.fallback_text).color(palette.warning));
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn render_children_v2(
    ui: &mut egui::Ui,
    node: &UiNodeV2,
    node_map: &HashMap<&str, &UiNodeV2>,
    data_model: &Value,
    theme: &ResolvedThemeV2,
    palette: &ResolvedPaletteColors,
    state: &mut SurfaceV2RenderState,
    budget: &mut EvalBudget,
    depth: usize,
    out: &mut SurfaceV2RenderOutput,
) {
    if let Some(children) = &node.children {
        for cid in children {
            if out.rendered_nodes >= MAX_EXPANDED_NODES_PER_SURFACE {
                break;
            }
            if let Some(child) = node_map.get(cid.as_str()) {
                render_node_v2(
                    ui,
                    child,
                    node_map,
                    data_model,
                    theme,
                    palette,
                    state,
                    budget,
                    depth + 1,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_node_v2(
    ui: &mut egui::Ui,
    node: &UiNodeV2,
    node_map: &HashMap<&str, &UiNodeV2>,
    data_model: &Value,
    theme: &ResolvedThemeV2,
    palette: &ResolvedPaletteColors,
    state: &mut SurfaceV2RenderState,
    budget: &mut EvalBudget,
    depth: usize,
    out: &mut SurfaceV2RenderOutput,
) {
    if depth > MAX_DEPTH || out.rendered_nodes >= MAX_EXPANDED_NODES_PER_SURFACE {
        return;
    }

    if let Some(repeat) = &node.repeat {
        let Some(items) =
            resolve_binding(data_model.as_object(), &repeat.binding).and_then(Value::as_array)
        else {
            return;
        };
        let cap = repeat
            .max_items
            .unwrap_or(MAX_COLLECTION_ITEMS)
            .min(MAX_COLLECTION_ITEMS);
        if items.is_empty() || cap == 0 {
            return;
        }
        let mut scoped_data = Value::Object(data_model.as_object().cloned().unwrap_or_default());
        if let Some(map) = scoped_data.as_object_mut() {
            map.insert(repeat.item_var.clone(), Value::Null);
            map.insert("$index".to_string(), Value::from(0u64));
        }
        for (idx, item) in items.iter().take(cap).enumerate() {
            if out.rendered_nodes >= MAX_EXPANDED_NODES_PER_SURFACE {
                break;
            }
            if let Some(map) = scoped_data.as_object_mut() {
                if let Some(slot) = map.get_mut(&repeat.item_var) {
                    *slot = item.clone();
                }
                if let Some(slot) = map.get_mut("$index") {
                    *slot = Value::from(idx as u64);
                }
            }
            ui.push_id((&node.id, idx), |ui| {
                render_node_single_v2(
                    ui,
                    node,
                    node_map,
                    &scoped_data,
                    theme,
                    palette,
                    state,
                    budget,
                    depth,
                    out,
                );
            });
        }
        return;
    }

    render_node_single_v2(
        ui, node, node_map, data_model, theme, palette, state, budget, depth, out,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_node_single_v2(
    ui: &mut egui::Ui,
    node: &UiNodeV2,
    node_map: &HashMap<&str, &UiNodeV2>,
    data_model: &Value,
    theme: &ResolvedThemeV2,
    palette: &ResolvedPaletteColors,
    state: &mut SurfaceV2RenderState,
    budget: &mut EvalBudget,
    depth: usize,
    out: &mut SurfaceV2RenderOutput,
) {
    if depth > MAX_DEPTH || out.rendered_nodes >= MAX_EXPANDED_NODES_PER_SURFACE {
        return;
    }

    if let Some(when_ast) = &node.when {
        let visible = match eval_expr(when_ast, data_model, budget) {
            Ok(Value::Bool(b)) => b,
            Ok(Value::Null) => false,
            Ok(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
            Ok(Value::String(s)) => !s.is_empty(),
            Ok(_) => true,
            Err(_) => false,
        };
        if !visible {
            return;
        }
    }

    out.rendered_nodes += 1;
    out.rendered_kinds.push(node.kind);

    let props = node.props.as_ref();
    let fg = palette.fg;
    let surf = palette.surf;
    let elev = palette.elev;
    let border = palette.border;
    let accent = palette.accent;

    match node.kind {
        ComponentKindV2::Text => {
            let text = resolve_text_prop(props, "text", data_model, budget);
            let mut rt = RichText::new(text).color(fg);
            match prop_str(props, "variant") {
                "heading" => rt = rt.strong().size(theme.tokens.font_size_base_px + 4.0),
                "subheading" => rt = rt.strong().size(theme.tokens.font_size_base_px + 2.0),
                "code" => rt = rt.monospace(),
                _ => {}
            }
            ui.label(rt);
        }
        ComponentKindV2::RichText => {
            let md = resolve_text_prop(props, "markdown", data_model, budget);
            ui.label(RichText::new(md).color(fg));
        }
        ComponentKindV2::Column => {
            ui.vertical(|ui| {
                render_children_v2(
                    ui, node, node_map, data_model, theme, palette, state, budget, depth, out,
                );
            });
        }
        ComponentKindV2::Row => {
            ui.horizontal_wrapped(|ui| {
                render_children_v2(
                    ui, node, node_map, data_model, theme, palette, state, budget, depth, out,
                );
            });
        }
        ComponentKindV2::Grid => {
            let cols = props
                .and_then(|p| p.get("columns"))
                .and_then(Value::as_u64)
                .unwrap_or(2)
                .clamp(1, 6) as usize;
            egui::Grid::new(&node.id).num_columns(cols).show(ui, |ui| {
                if let Some(children) = &node.children {
                    for (idx, cid) in children.iter().enumerate() {
                        if let Some(child) = node_map.get(cid.as_str()) {
                            render_node_v2(
                                ui,
                                child,
                                node_map,
                                data_model,
                                theme,
                                palette,
                                state,
                                budget,
                                depth + 1,
                                out,
                            );
                        }
                        if (idx + 1) % cols == 0 {
                            ui.end_row();
                        }
                    }
                }
            });
        }
        ComponentKindV2::Divider => {
            ui.separator();
        }
        ComponentKindV2::Card => {
            let r = theme.tokens.radius_md_px.round().clamp(0.0, 255.0) as u8;
            let muted_fg = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 175);
            Frame::new()
                .fill(surf)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(CornerRadius::same(r))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    let title = prop_str(props, "title");
                    if !title.is_empty() {
                        ui.label(RichText::new(title).strong().color(fg));
                    }
                    let subtitle = prop_str(props, "subtitle");
                    if !subtitle.is_empty() {
                        ui.label(RichText::new(subtitle).size(11.5).color(muted_fg));
                    }
                    render_children_v2(
                        ui, node, node_map, data_model, theme, palette, state, budget, depth, out,
                    );
                });
        }
        ComponentKindV2::Image => {
            let alt = prop_str(props, "alt");
            let raw_ref = {
                let r = prop_str(props, "artifactRef");
                if !r.is_empty() {
                    r.to_string()
                } else {
                    let s = prop_str(props, "src");
                    if !s.is_empty() {
                        s.to_string()
                    } else {
                        resolve_text_prop(props, "dataUri", data_model, budget)
                    }
                }
            };
            match state.image_cache.get_or_load_texture(ui.ctx(), &raw_ref) {
                Ok(tex) => {
                    let nat_w = (tex.size[0] as f32).max(1.0);
                    let nat_h = (tex.size[1] as f32).max(1.0);
                    let req_w = prop_f64(props, "width", 0.0) as f32;
                    let req_h = prop_f64(props, "height", 0.0) as f32;
                    let max_w = (prop_f64(props, "maxWidth", 480.0) as f32)
                        .min(ui.available_width().max(64.0));
                    let max_h = prop_f64(props, "maxHeight", 360.0) as f32;
                    let target_size = if req_w > 0.0 && req_h > 0.0 {
                        egui::vec2(req_w.min(max_w), req_h.min(max_h))
                    } else {
                        let scale = (max_w / nat_w).min(max_h / nat_h).min(1.0);
                        egui::vec2((nat_w * scale).max(1.0), (nat_h * scale).max(1.0))
                    };
                    let mut img = egui::Image::new((tex.handle.id(), target_size));
                    if !alt.is_empty() {
                        img = img.alt_text(alt);
                    }
                    let resp = ui.add(img);
                    if !alt.is_empty() {
                        resp.on_hover_text(alt);
                        ui.label(
                            RichText::new(format!("{alt} ({}x{})", tex.size[0], tex.size[1]))
                                .size(11.0)
                                .color(border),
                        );
                    }
                    out.rendered_image_textures += 1;
                }
                Err(err) => {
                    let msg = err.localized_message(state.locale_ja);
                    let header = if state.locale_ja {
                        "画像読み込みエラー"
                    } else {
                        "Image render error"
                    };
                    Frame::new()
                        .fill(elev)
                        .stroke(Stroke::new(1.0, palette.danger))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.label(RichText::new(header).strong().color(palette.danger));
                            if !alt.is_empty() {
                                ui.label(RichText::new(alt).size(11.5).color(fg));
                            }
                            ui.label(RichText::new(&msg).size(11.5).color(fg));
                        });
                    out.image_errors.push(msg);
                }
            }
        }
        ComponentKindV2::Badge => {
            let label = resolve_text_prop(props, "label", data_model, budget);
            let tone = palette.tone_color(prop_str(props, "tone"));
            Frame::new()
                .fill(elev)
                .stroke(Stroke::new(1.0, tone))
                .corner_radius(CornerRadius::same(4))
                .inner_margin(Margin::symmetric(6, 2))
                .show(ui, |ui| {
                    ui.label(RichText::new(label).size(11.5).strong().color(tone));
                });
        }
        ComponentKindV2::Progress => {
            let val = prop_f64(props, "value", 0.0);
            let max = prop_f64(props, "max", 100.0).max(1.0);
            let frac = (val / max).clamp(0.0, 1.0) as f32;
            ui.add(egui::ProgressBar::new(frac).text(prop_str(props, "label")));
        }
        ComponentKindV2::Table => {
            egui::Grid::new(format!("tbl_{}", node.id))
                .striped(true)
                .show(ui, |ui| {
                    if let Some(cols) = props
                        .and_then(|p| p.get("columns"))
                        .and_then(Value::as_array)
                    {
                        for col in cols {
                            let lbl = col
                                .get("label")
                                .and_then(Value::as_str)
                                .or_else(|| col.as_str())
                                .unwrap_or("");
                            ui.label(RichText::new(lbl).strong().color(fg));
                        }
                        ui.end_row();
                    }
                    if let Some(rows) = props.and_then(|p| p.get("rows")).and_then(Value::as_array)
                    {
                        for row in rows {
                            if let Some(arr) = row.as_array() {
                                for cell in arr {
                                    ui.label(value_to_display_string(cell));
                                }
                            } else if let Some(obj) = row.as_object() {
                                for v in obj.values() {
                                    ui.label(value_to_display_string(v));
                                }
                            }
                            ui.end_row();
                        }
                    }
                });
        }
        ComponentKindV2::Chart => {
            let title = prop_str(props, "title");
            let ctype = prop_str(props, "chartType");
            ui.label(RichText::new(format!("[Chart ({ctype}): {title}]")).color(accent));
        }
        ComponentKindV2::Button => {
            let label = prop_str(props, "label");
            let action = prop_str(props, "actionId");
            if ui.button(label).clicked() && !action.is_empty() {
                out.triggered_actions.push(action.to_string());
            }
        }
        ComponentKindV2::Toggle => {
            let label = prop_str(props, "label");
            let entry = state.bool_values.entry(node.id.clone()).or_insert_with(|| {
                props
                    .and_then(|p| p.get("checked"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            });
            if ui.checkbox(entry, label).changed() {
                let action = prop_str(props, "actionId");
                if !action.is_empty() {
                    out.triggered_actions.push(action.to_string());
                }
            }
        }
        ComponentKindV2::Select => {
            let label = prop_str(props, "label");
            let selected = state
                .choice_values
                .entry(node.id.clone())
                .or_insert_with(|| prop_str(props, "value").to_string());
            egui::ComboBox::from_label(label)
                .selected_text(selected.as_str())
                .show_ui(ui, |ui| {
                    if let Some(opts) = props
                        .and_then(|p| p.get("options"))
                        .and_then(Value::as_array)
                    {
                        for opt in opts {
                            let v = opt.get("value").and_then(Value::as_str).unwrap_or("");
                            let l = opt.get("label").and_then(Value::as_str).unwrap_or(v);
                            ui.selectable_value(selected, v.to_string(), l);
                        }
                    }
                });
        }
        ComponentKindV2::TextInput => {
            let label = prop_str(props, "label");
            let buf = state
                .text_values
                .entry(node.id.clone())
                .or_insert_with(|| resolve_text_prop(props, "value", data_model, budget));
            ui.horizontal(|ui| {
                ui.label(label);
                ui.text_edit_singleline(buf);
            });
        }
        ComponentKindV2::Form => {
            render_children_v2(
                ui, node, node_map, data_model, theme, palette, state, budget, depth, out,
            );
            let submit = prop_str(props, "submitLabel");
            let submit_text = if submit.is_empty() { "Submit" } else { submit };
            if ui.button(submit_text).clicked() {
                let action = prop_str(props, "actionId");
                if !action.is_empty() {
                    out.triggered_actions.push(action.to_string());
                }
            }
        }
        ComponentKindV2::Tabs => {
            let active_idx = state.active_tabs.entry(node.id.clone()).or_insert(0);
            ui.horizontal(|ui| {
                if let Some(tabs) = props.and_then(|p| p.get("tabs")).and_then(Value::as_array) {
                    for (i, t) in tabs.iter().enumerate() {
                        let lbl = t.get("label").and_then(Value::as_str).unwrap_or("Tab");
                        if ui.selectable_label(*active_idx == i, lbl).clicked() {
                            *active_idx = i;
                        }
                    }
                }
            });
            let idx = *active_idx;
            if let Some(children) = &node.children
                && let Some(cid) = children.get(idx)
                && let Some(child) = node_map.get(cid.as_str())
            {
                render_node_v2(
                    ui,
                    child,
                    node_map,
                    data_model,
                    theme,
                    palette,
                    state,
                    budget,
                    depth + 1,
                    out,
                );
            }
        }
        ComponentKindV2::Error => {
            let msg = prop_str(props, "message");
            ui.label(RichText::new(msg).strong().color(palette.danger));
        }
        // ---------- 10 new v2 components ----------
        ComponentKindV2::Metric => {
            let label = prop_str(props, "label");
            let val = resolve_text_prop(props, "value", data_model, budget);
            let unit = prop_str(props, "unit");
            let delta = prop_str(props, "delta");
            let muted_fg = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 175);
            let display_val = if unit.is_empty() || unit.starts_with('%') {
                format!("{val}{unit}")
            } else {
                format!("{val} {unit}")
            };
            Frame::new()
                .fill(elev)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.label(RichText::new(label).size(11.5).color(muted_fg));
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(display_val)
                                .strong()
                                .size(18.0)
                                .color(fg),
                        );
                        if !delta.is_empty() {
                            let c = palette.tone_color(prop_str(props, "deltaTone"));
                            ui.label(RichText::new(delta).size(12.0).color(c));
                        }
                    });
                });
        }
        ComponentKindV2::Callout => {
            let tone = palette.tone_color(prop_str(props, "tone"));
            let title = prop_str(props, "title");
            let msg = resolve_text_prop(props, "message", data_model, budget);
            Frame::new()
                .fill(elev)
                .stroke(Stroke::new(1.5, tone))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    if !title.is_empty() {
                        ui.label(RichText::new(title).strong().color(tone));
                    }
                    if !msg.is_empty() {
                        ui.label(RichText::new(msg).color(fg));
                    }
                    render_children_v2(
                        ui, node, node_map, data_model, theme, palette, state, budget, depth, out,
                    );
                });
        }
        ComponentKindV2::KeyValue => {
            egui::Grid::new(format!("kv_{}", node.id))
                .num_columns(2)
                .show(ui, |ui| {
                    if let Some(items) =
                        props.and_then(|p| p.get("items")).and_then(Value::as_array)
                    {
                        for item in items {
                            let k = item.get("key").and_then(Value::as_str).unwrap_or("");
                            let v = item
                                .get("value")
                                .map(value_to_display_string)
                                .unwrap_or_default();
                            ui.label(RichText::new(k).strong().color(border));
                            ui.label(RichText::new(v).color(fg));
                            ui.end_row();
                        }
                    }
                });
        }
        ComponentKindV2::Accordion => {
            if let Some(sections) = props
                .and_then(|p| p.get("sections"))
                .and_then(Value::as_array)
            {
                for sec in sections {
                    let title = sec
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("Section");
                    egui::CollapsingHeader::new(title).show(ui, |ui| {
                        render_children_v2(
                            ui, node, node_map, data_model, theme, palette, state, budget, depth,
                            out,
                        );
                    });
                }
            }
        }
        ComponentKindV2::List => {
            ui.vertical(|ui| {
                if let Some(items) = props.and_then(|p| p.get("items")).and_then(Value::as_array) {
                    for item in items {
                        ui.label(format!("• {}", value_to_display_string(item)));
                    }
                }
                render_children_v2(
                    ui, node, node_map, data_model, theme, palette, state, budget, depth, out,
                );
            });
        }
        ComponentKindV2::Slider => {
            let label = prop_str(props, "label");
            let min = prop_f64(props, "min", 0.0);
            let max = prop_f64(props, "max", 100.0);
            let val = state
                .number_values
                .entry(node.id.clone())
                .or_insert_with(|| prop_f64(props, "value", min));
            ui.add(egui::Slider::new(val, min..=max).text(label));
        }
        ComponentKindV2::NumberInput => {
            let label = prop_str(props, "label");
            let val = state
                .number_values
                .entry(node.id.clone())
                .or_insert_with(|| prop_f64(props, "value", 0.0));
            ui.horizontal(|ui| {
                ui.label(label);
                ui.add(egui::DragValue::new(val));
            });
        }
        ComponentKindV2::DateTimeInput => {
            let label = prop_str(props, "label");
            let buf = state
                .text_values
                .entry(node.id.clone())
                .or_insert_with(|| prop_str(props, "value").to_string());
            ui.horizontal(|ui| {
                ui.label(label);
                ui.text_edit_singleline(buf);
            });
        }
        ComponentKindV2::ChoiceGroup => {
            let label = prop_str(props, "label");
            let selected = state
                .choice_values
                .entry(node.id.clone())
                .or_insert_with(|| prop_str(props, "value").to_string());
            ui.label(RichText::new(label).strong().color(fg));
            ui.horizontal_wrapped(|ui| {
                if let Some(opts) = props
                    .and_then(|p| p.get("options"))
                    .and_then(Value::as_array)
                {
                    for opt in opts {
                        let v = opt.get("value").and_then(Value::as_str).unwrap_or("");
                        let l = opt.get("label").and_then(Value::as_str).unwrap_or(v);
                        ui.radio_value(selected, v.to_string(), l);
                    }
                }
            });
        }
        ComponentKindV2::CodeBlock => {
            let code = resolve_text_prop(props, "code", data_model, budget);
            let title = prop_str(props, "title");
            Frame::new()
                .fill(elev)
                .stroke(Stroke::new(1.0, border))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    if !title.is_empty() {
                        ui.label(RichText::new(title).size(11.0).color(border));
                    }
                    ui.label(RichText::new(code).monospace().color(fg));
                });
        }
    }
}

pub struct SlotStripItem<'a> {
    pub extension_id: &'a str,
    pub display_name: &'a str,
    pub surface: &'a SurfaceV2,
}

#[derive(Debug, Clone, Default)]
pub struct SlotStripRenderOutput {
    pub rendered_extensions: usize,
    pub total_rendered_nodes: usize,
    pub provenance_chrome_rendered: bool,
    pub triggered_actions: Vec<(String, String)>,
}

/// Renders an Extension Host slot strip / panel / home layout in `egui`.
pub fn render_extension_slot_strip(
    ui: &mut egui::Ui,
    slot: SlotId,
    items: &[SlotStripItem<'_>],
    theme: &ResolvedThemeV2,
    state: &mut SurfaceV2RenderState,
) -> SlotStripRenderOutput {
    let mut out = SlotStripRenderOutput::default();
    if items.is_empty() {
        return out;
    }

    let is_horizontal = matches!(
        slot,
        SlotId::ChatHeaderWidgets
            | SlotId::ChatHeaderActions
            | SlotId::ComposerActions
            | SlotId::ComposerShortcuts
    );

    let perm_badge_fg = hex_to_color32(&theme.protected_shell.permission_badge_fg);
    let mut render_one = |ui: &mut egui::Ui, item: &SlotStripItem<'_>| {
        if slot == SlotId::NotificationsItems {
            out.provenance_chrome_rendered = true;
            ui.label(
                RichText::new(format!("[Extension: {}]", item.display_name))
                    .size(11.0)
                    .strong()
                    .color(perm_badge_fg),
            );
        }
        let res = render_surface_v2(ui, item.surface, theme, state);
        out.rendered_extensions += 1;
        out.total_rendered_nodes += res.rendered_nodes;
        for act in res.triggered_actions {
            out.triggered_actions
                .push((item.extension_id.to_string(), act));
        }
    };

    if is_horizontal {
        ui.horizontal_wrapped(|ui| {
            for item in items {
                render_one(ui, item);
            }
        });
    } else {
        ui.vertical(|ui| {
            for item in items {
                render_one(ui, item);
            }
        });
    }

    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedShellV2Events {
    pub emergency_stop_clicked: bool,
    pub exit_safe_mode_clicked: bool,
    pub run_bisect_clicked: bool,
    pub rollback_lkg_clicked: bool,
}

/// Renders immutable Protected Shell v2 chrome using ONLY `ProtectedShellTokens`
/// (completely immune to active Theme v2 or Extension overrides).
pub fn render_protected_shell_v2_chrome(
    ui: &mut egui::Ui,
    protected: &ProtectedShellTokens,
    safe_mode: bool,
    safe_mode_reason: Option<&str>,
) -> ProtectedShellV2Events {
    let mut events = ProtectedShellV2Events::default();
    let bg = hex_to_color32(&protected.background);
    let border = hex_to_color32(&protected.border);
    let stop_bg = hex_to_color32(&protected.emergency_stop_bg);
    let stop_fg = hex_to_color32(&protected.emergency_stop_fg);
    let rec_bg = hex_to_color32(&protected.recovery_banner_bg);
    let rec_fg = hex_to_color32(&protected.recovery_banner_fg);

    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(protected.min_focus_outline_px.max(2.0), border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let stop_btn = egui::Button::new(
                    RichText::new("EMERGENCY STOP")
                        .strong()
                        .size(protected.min_button_font_size_px.max(14.0))
                        .color(stop_fg),
                )
                .fill(stop_bg);
                if ui.add(stop_btn).clicked() {
                    events.emergency_stop_clicked = true;
                }

                if safe_mode {
                    Frame::new()
                        .fill(rec_bg)
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            let label = match safe_mode_reason {
                                Some(r) => format!("SAFE MODE: {r}"),
                                None => "SAFE MODE ACTIVE".to_string(),
                            };
                            ui.label(RichText::new(label).strong().color(rec_fg));
                        });
                    let btn_font_sz = protected.min_button_font_size_px.max(13.0);
                    let btn_stroke = Stroke::new(protected.min_focus_outline_px.max(1.5), border);
                    let exit_btn = egui::Button::new(
                        RichText::new("Exit Safe Mode")
                            .strong()
                            .size(btn_font_sz)
                            .color(rec_fg),
                    )
                    .fill(rec_bg)
                    .stroke(btn_stroke);
                    if ui.add(exit_btn).clicked() {
                        events.exit_safe_mode_clicked = true;
                    }
                    let bisect_btn = egui::Button::new(
                        RichText::new("Run Bisect")
                            .strong()
                            .size(btn_font_sz)
                            .color(rec_fg),
                    )
                    .fill(rec_bg)
                    .stroke(btn_stroke);
                    if ui.add(bisect_btn).clicked() {
                        events.run_bisect_clicked = true;
                    }
                    let rollback_btn = egui::Button::new(
                        RichText::new("Rollback LKG")
                            .strong()
                            .size(btn_font_sz)
                            .color(stop_fg),
                    )
                    .fill(stop_bg)
                    .stroke(btn_stroke);
                    if ui.add(rollback_btn).clicked() {
                        events.rollback_lkg_clicked = true;
                    }
                }
            });
        });

    events
}

#[cfg(test)]
mod repeat_tests {
    use super::*;
    use client_theme::{SemanticTokensV2, resolve_theme_v2};
    use client_ui_model::{RepeatSpecV2, SCHEMA_VERSION_V2};
    use serde_json::json;

    #[test]
    fn egui_v2_renderer_expands_repeat_with_max_items_cap() {
        let mut item_props = Map::new();
        item_props.insert("binding".to_string(), json!("row.label"));

        let mut data = Map::new();
        data.insert(
            "rows".to_string(),
            json!([
                {"label": "One"},
                {"label": "Two"},
                {"label": "Three"},
                {"label": "Four"}
            ]),
        );

        let surface = SurfaceV2 {
            schema_version: SCHEMA_VERSION_V2,
            surface_id: "egui_repeat".to_string(),
            catalog: "standard-v2".to_string(),
            revision: 1,
            title: None,
            root: "root".to_string(),
            fallback_text: "fallback".to_string(),
            nodes: vec![
                UiNodeV2 {
                    id: "root".to_string(),
                    kind: ComponentKindV2::Column,
                    children: Some(vec!["item".to_string()]),
                    props: None,
                    when: None,
                    repeat: None,
                },
                UiNodeV2 {
                    id: "item".to_string(),
                    kind: ComponentKindV2::Text,
                    children: None,
                    props: Some(item_props),
                    when: None,
                    repeat: Some(RepeatSpecV2 {
                        binding: "rows".to_string(),
                        item_var: "row".to_string(),
                        max_items: Some(3),
                    }),
                },
            ],
            actions: Vec::new(),
            data_model: Some(data),
        };

        let (theme, _) =
            resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
        let ctx = egui::Context::default();
        let mut state = SurfaceV2RenderState::default();
        let mut output = SurfaceV2RenderOutput::default();
        let mut full_out = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                output = render_surface_v2(ui, &surface, &theme, &mut state);
            });
        });
        full_out.textures_delta.clear();
        // 1 root Column + 3 repeated Text nodes = 4
        assert_eq!(output.rendered_nodes, 4);
    }

    #[test]
    fn egui_v2_renderer_enforces_max_expanded_nodes_per_surface_cap() {
        let big: Vec<Value> = (0..100).map(|i| json!({"v": format!("n-{i}")})).collect();
        let mut data = Map::new();
        data.insert("outer".to_string(), Value::Array(big.clone()));
        data.insert("inner".to_string(), Value::Array(big));

        let mut item_props = Map::new();
        item_props.insert("binding".to_string(), json!("y.v"));

        let surface = SurfaceV2 {
            schema_version: SCHEMA_VERSION_V2,
            surface_id: "egui_repeat_cap".to_string(),
            catalog: "standard-v2".to_string(),
            revision: 1,
            title: None,
            root: "root".to_string(),
            fallback_text: "fallback".to_string(),
            nodes: vec![
                UiNodeV2 {
                    id: "root".to_string(),
                    kind: ComponentKindV2::Column,
                    children: Some(vec!["outer_col".to_string()]),
                    props: None,
                    when: None,
                    repeat: None,
                },
                UiNodeV2 {
                    id: "outer_col".to_string(),
                    kind: ComponentKindV2::Column,
                    children: Some(vec!["inner_txt".to_string()]),
                    props: None,
                    when: None,
                    repeat: Some(RepeatSpecV2 {
                        binding: "outer".to_string(),
                        item_var: "x".to_string(),
                        max_items: Some(100),
                    }),
                },
                UiNodeV2 {
                    id: "inner_txt".to_string(),
                    kind: ComponentKindV2::Text,
                    children: None,
                    props: Some(item_props),
                    when: None,
                    repeat: Some(RepeatSpecV2 {
                        binding: "inner".to_string(),
                        item_var: "y".to_string(),
                        max_items: Some(100),
                    }),
                },
            ],
            actions: Vec::new(),
            data_model: Some(data),
        };

        let (theme, _) =
            resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
        let ctx = egui::Context::default();
        let mut state = SurfaceV2RenderState::default();
        let mut output = SurfaceV2RenderOutput::default();
        let mut full_out = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                output = render_surface_v2(ui, &surface, &theme, &mut state);
            });
        });
        full_out.textures_delta.clear();
        assert_eq!(output.rendered_nodes, MAX_EXPANDED_NODES_PER_SURFACE);
    }

    #[test]
    fn egui_v2_renderer_repeat_handles_empty_array_and_shadowing() {
        let mut data_empty = Map::new();
        data_empty.insert("rows".to_string(), json!([]));
        let surface_empty = SurfaceV2 {
            schema_version: SCHEMA_VERSION_V2,
            surface_id: "egui_empty".to_string(),
            catalog: "standard-v2".to_string(),
            revision: 1,
            title: None,
            root: "root".to_string(),
            fallback_text: "fallback".to_string(),
            nodes: vec![
                UiNodeV2 {
                    id: "root".to_string(),
                    kind: ComponentKindV2::Column,
                    children: Some(vec!["item".to_string()]),
                    props: None,
                    when: None,
                    repeat: None,
                },
                UiNodeV2 {
                    id: "item".to_string(),
                    kind: ComponentKindV2::Text,
                    children: None,
                    props: Some(Map::from_iter([("binding".to_string(), json!("x.v"))])),
                    when: None,
                    repeat: Some(RepeatSpecV2 {
                        binding: "rows".to_string(),
                        item_var: "x".to_string(),
                        max_items: None,
                    }),
                },
            ],
            actions: Vec::new(),
            data_model: Some(data_empty),
        };
        let (theme, _) =
            resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
        let ctx = egui::Context::default();
        let mut state = SurfaceV2RenderState::default();
        let mut output = SurfaceV2RenderOutput::default();
        let mut full_out = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                output = render_surface_v2(ui, &surface_empty, &theme, &mut state);
            });
        });
        full_out.textures_delta.clear();
        assert_eq!(output.rendered_nodes, 1);

        let mut data = Map::new();
        data.insert("outer".to_string(), json!([{"v": "O0"}, {"v": "O1"}]));
        data.insert("inner".to_string(), json!([{"v": "I0"}, {"v": "I1"}]));
        let surface_nested = SurfaceV2 {
            schema_version: SCHEMA_VERSION_V2,
            surface_id: "egui_nested_shadow".to_string(),
            catalog: "standard-v2".to_string(),
            revision: 1,
            title: None,
            root: "root".to_string(),
            fallback_text: "fallback".to_string(),
            nodes: vec![
                UiNodeV2 {
                    id: "root".to_string(),
                    kind: ComponentKindV2::Column,
                    children: Some(vec!["outer_col".to_string()]),
                    props: None,
                    when: None,
                    repeat: None,
                },
                UiNodeV2 {
                    id: "outer_col".to_string(),
                    kind: ComponentKindV2::Column,
                    children: Some(vec!["inner_txt".to_string(), "outer_idx".to_string()]),
                    props: None,
                    when: None,
                    repeat: Some(RepeatSpecV2 {
                        binding: "outer".to_string(),
                        item_var: "x".to_string(),
                        max_items: None,
                    }),
                },
                UiNodeV2 {
                    id: "inner_txt".to_string(),
                    kind: ComponentKindV2::Text,
                    children: None,
                    props: Some(Map::from_iter([("binding".to_string(), json!("x.v"))])),
                    when: None,
                    repeat: Some(RepeatSpecV2 {
                        binding: "inner".to_string(),
                        item_var: "x".to_string(),
                        max_items: None,
                    }),
                },
                UiNodeV2 {
                    id: "outer_idx".to_string(),
                    kind: ComponentKindV2::Text,
                    children: None,
                    props: Some(Map::from_iter([("binding".to_string(), json!("$index"))])),
                    when: None,
                    repeat: None,
                },
            ],
            actions: Vec::new(),
            data_model: Some(data),
        };
        let mut full_out2 = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                output = render_surface_v2(ui, &surface_nested, &theme, &mut state);
            });
        });
        full_out2.textures_delta.clear();
        assert_eq!(output.rendered_nodes, 9);
    }
}
