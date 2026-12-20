//! Web Rust/WASM Platform 2.0 Renderer, CSP-safe CSSOM Theme v2 Applicator,
//! Studio 2.0 UI, Extension Manager / Marketplace / Sync / Rollback UI,
//! and Safe Mode + Extension Bisect UI.
//!
//! Security & CSP invariants (CUI-T18 / R09 P1-05 & P1-07):
//! - Zero inline `style=` attributes, zero `on*=` attributes, zero `<script>`/`<iframe>`.
//! - All user/extension text strictly escaped via `client_view_model::escape_html`.
//! - Theme v2 tokens applied strictly via CSSOM `document.documentElement.style.setProperty`.
//! - Interactive controls carry `v2-touch-44` (`>= 44px` touch target) and ARIA roles.
//! - Notifications & extension surfaces render mandatory `[Extension: <displayName>]` provenance chrome.

use crate::cui_t18_guard::{CuiT18Policy, CuiT18Violation};
use client_core::{
    CapabilityExecutionTarget, CapabilityOperationIdentity, CompatibilityDiagnostic,
    CompatibilityEngine, CompositionContext, CompositionPlan, ConfirmationGuardError,
    ConfirmationPreview, ConfirmationPreviewField, DeclarativeFormStore, DiagnosticSeverity,
    ExtensionCandidate, LocalUiActionEffect, PendingConfirmationState, SlotRenderPlan,
    all_reference_extension_candidates, apply_capability_result_to_bindings,
    build_fallback_confirmation_preview, resolve_capability_execution_target,
};
use client_theme::{
    DEFAULT_GLOBAL_CASCADE_QUARANTINE_THRESHOLD, ExtensionQuota, ExtensionRenderPhaseTiming,
    ExtensionWatchdog, GlobalWatchdogBudget, ResolvedThemeV2, SemanticTokensV2,
    TelemetryContextFlags, TelemetrySampleOutcome, ThemeLayerPatchV2, WatchdogTelemetrySampler,
    resolve_theme_v2, to_cssom_properties,
};
use client_transport::client_ui_model::{
    ActionExecutionContext as UiActionExecutionContext, ComponentKindV2, EvalBudget,
    MAX_COLLECTION_ITEMS, MAX_DEPTH, MessageExtensionScopeKey, SlotId, SurfaceV2, UiActionV2,
    UiNodeV2, eval_expr, parse_expr_value,
};
use client_transport::{
    CapabilityConfirmChallenge, ExtensionInstallationDto, MarketplacePackageV2Dto,
    WorkspaceConfigHeadDto, parse_confirmation_challenge_from_error,
};
use client_view_model::escape_html;
use client_view_model::html_surface::{
    HtmlRenderContext, render_surface_v2_html as render_shared_surface_v2_html,
};
use client_view_model::markdown::HtmlEscaped;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

// =============================================================================
// 1. CSP-Safe CSSOM Theme v2 Applicator
// =============================================================================

/// Pure-Rust diff of CSSOM custom properties (`--aiagent-*`) to apply via `setProperty` / `removeProperty`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CssomPropertyDiff {
    pub set_properties: BTreeMap<String, String>,
    pub removed_properties: Vec<String>,
}

/// Validates a single CSSOM property name/value pair before applying to `documentElement.style`.
#[must_use]
pub fn is_safe_cssom_property(name: &str, value: &str) -> bool {
    if !name.starts_with("--aiagent-") || name.len() > 96 {
        return false;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    !(value.is_empty()
        || value.len() > 256
        || lower.contains("javascript:")
        || lower.contains("url(")
        || lower.contains("@import")
        || lower.contains("<script")
        || lower.contains("expression(")
        || value.contains(';')
        || value.contains('{')
        || value.contains('}'))
}

/// Computes a deterministic, CSP-safe CSSOM property diff from `previous` to `resolved`.
#[must_use]
pub fn compute_cssom_diff(
    previous: &BTreeMap<String, String>,
    resolved: &ResolvedThemeV2,
) -> CssomPropertyDiff {
    let next = to_cssom_properties(resolved);
    let mut set_properties = BTreeMap::new();
    let mut removed_properties = Vec::new();

    for (k, v) in &next {
        if !is_safe_cssom_property(k, v) {
            continue;
        }
        if previous.get(k) != Some(v) {
            set_properties.insert(k.clone(), v.clone());
        }
    }

    for k in previous.keys() {
        if !next.contains_key(k) {
            removed_properties.push(k.clone());
        }
    }

    CssomPropertyDiff {
        set_properties,
        removed_properties,
    }
}

/// Applies validated Theme v2 CSSOM properties directly to `document.documentElement.style`
/// on `wasm32-unknown-unknown` using `setProperty` (zero inline `<style>` or `style=` relaxation).
#[cfg(target_arch = "wasm32")]
pub fn apply_theme_v2_cssom(
    document: &web_sys::Document,
    resolved: &ResolvedThemeV2,
) -> Result<usize, String> {
    use wasm_bindgen::{JsCast, JsValue};

    let root = document
        .document_element()
        .ok_or_else(|| "document.documentElement unavailable".to_string())?;
    let style = js_sys::Reflect::get(&root, &JsValue::from_str("style"))
        .map_err(|_| "failed to access documentElement.style".to_string())?;
    let set_prop = js_sys::Reflect::get(&style, &JsValue::from_str("setProperty"))
        .map_err(|_| "failed to access style.setProperty".to_string())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| "style.setProperty is not callable".to_string())?;

    let props = to_cssom_properties(resolved);
    let mut applied = 0usize;
    for (k, v) in &props {
        if !is_safe_cssom_property(k, v) {
            continue;
        }
        set_prop
            .call2(&style, &JsValue::from_str(k), &JsValue::from_str(v))
            .map_err(|_| format!("style.setProperty failed for {k}"))?;
        applied += 1;
    }
    Ok(applied)
}

/// Clears all `--aiagent-*` Theme v2 CSSOM properties from `document.documentElement.style`
/// so built-in presets and Safe-Start recovery take effect cleanly without stale overrides.
#[cfg(target_arch = "wasm32")]
pub fn clear_theme_v2_cssom(document: &web_sys::Document) -> Result<usize, String> {
    use wasm_bindgen::{JsCast, JsValue};

    let root = document
        .document_element()
        .ok_or_else(|| "document.documentElement unavailable".to_string())?;
    let style = js_sys::Reflect::get(&root, &JsValue::from_str("style"))
        .map_err(|_| "failed to access documentElement.style".to_string())?;
    let len = js_sys::Reflect::get(&style, &JsValue::from_str("length"))
        .ok()
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as u32;
    let item_fn = js_sys::Reflect::get(&style, &JsValue::from_str("item"))
        .map_err(|_| "failed to access style.item".to_string())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| "style.item is not callable".to_string())?;
    let remove_prop = js_sys::Reflect::get(&style, &JsValue::from_str("removeProperty"))
        .map_err(|_| "failed to access style.removeProperty".to_string())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| "style.removeProperty is not callable".to_string())?;

    let mut keys = Vec::new();
    for idx in 0..len {
        if let Ok(val) = item_fn.call1(&style, &JsValue::from_f64(f64::from(idx)))
            && let Some(name) = val.as_string()
            && name.starts_with("--aiagent-")
        {
            keys.push(name);
        }
    }
    let mut removed = 0usize;
    for k in &keys {
        let _ = remove_prop.call1(&style, &JsValue::from_str(k));
        removed += 1;
    }
    Ok(removed)
}

/// Native host-testable CSSOM Theme v2 applicator updating an in-memory property map.
#[cfg(not(target_arch = "wasm32"))]
pub fn apply_theme_v2_cssom(
    previous: &mut BTreeMap<String, String>,
    resolved: &ResolvedThemeV2,
) -> CssomPropertyDiff {
    let diff = compute_cssom_diff(previous, resolved);
    for k in &diff.removed_properties {
        previous.remove(k);
    }
    for (k, v) in &diff.set_properties {
        previous.insert(k.clone(), v.clone());
    }
    diff
}

/// Native host-testable helper clearing all `--aiagent-*` CSSOM properties.
#[cfg(not(target_arch = "wasm32"))]
pub fn clear_theme_v2_cssom(previous: &mut BTreeMap<String, String>) -> usize {
    let before = previous.len();
    previous.retain(|k, _| !k.starts_with("--aiagent-"));
    before.saturating_sub(previous.len())
}

// =============================================================================
// 2. Declarative CUI-T18-Safe Web DOM Renderer (Delegated to Shared `client_view_model::html_surface`)
// =============================================================================

/// Renders a validated `SurfaceV2` into CUI-T18-safe Web DOM HTML by delegating directly
/// to the shared `client_view_model::html_surface::render_surface_v2_html` renderer,
/// wrapped with `[Extension: <displayName>]` provenance chrome.
#[must_use]
pub fn render_surface_v2_html(
    surface: &SurfaceV2,
    extension_id: &str,
    provenance_display_name: &str,
) -> String {
    render_surface_v2_html_for_slot(surface, extension_id, provenance_display_name, None)
}

/// Resolves the canonical declarative field name for an input node (R12-02).
#[must_use]
fn declarative_field_name(node: &UiNodeV2) -> String {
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
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    node.id.clone()
}

fn surface_has_declarative_form_controls(surface: &SurfaceV2) -> bool {
    surface.nodes.iter().any(|n| {
        matches!(
            n.kind,
            ComponentKindV2::Form
                | ComponentKindV2::TextInput
                | ComponentKindV2::NumberInput
                | ComponentKindV2::DateTimeInput
                | ComponentKindV2::Select
                | ComponentKindV2::ChoiceGroup
                | ComponentKindV2::Toggle
                | ComponentKindV2::Slider
                | ComponentKindV2::Button
        )
    })
}

fn v2_prop_str<'a>(
    props: Option<&'a serde_json::Map<String, serde_json::Value>>,
    key: &str,
) -> &'a str {
    props
        .and_then(|p| p.get(key))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

fn v2_prop_bool(props: Option<&serde_json::Map<String, serde_json::Value>>, key: &str) -> bool {
    props
        .and_then(|p| p.get(key))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn v2_prop_f64(
    props: Option<&serde_json::Map<String, serde_json::Value>>,
    key: &str,
    default: f64,
) -> f64 {
    props
        .and_then(|p| p.get(key))
        .and_then(serde_json::Value::as_f64)
        .filter(|f| f.is_finite())
        .unwrap_or(default)
}

fn v2_sanitize_class(raw: &str, default: &str) -> String {
    if !raw.is_empty()
        && raw.len() <= 32
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        raw.to_ascii_lowercase()
    } else {
        default.to_string()
    }
}

fn v2_val_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn v2_resolve_text(
    props: Option<&serde_json::Map<String, serde_json::Value>>,
    primary_key: &str,
    data_model: &serde_json::Value,
    budget: &mut EvalBudget,
) -> String {
    let Some(p) = props else {
        return String::new();
    };
    if let Some(expr_val) = p.get("expr")
        && let Ok(ast) = parse_expr_value(expr_val)
        && let Ok(evaluated) = eval_expr(&ast, data_model, budget)
    {
        return v2_val_to_string(&evaluated);
    }
    if let Some(binding) = p.get("binding").and_then(serde_json::Value::as_str) {
        let key = binding.trim().trim_start_matches("$.");
        if let Some(val) = data_model.as_object().and_then(|m| m.get(key)) {
            return v2_val_to_string(val);
        }
    }
    p.get(primary_key).map(v2_val_to_string).unwrap_or_default()
}

struct WebDeclarativeRenderCtx<'a> {
    surface_id: &'a str,
    extension_id: &'a str,
    message_id: Option<&'a str>,
    message_scope: Option<&'a str>,
    form_store: Option<&'a DeclarativeFormStore>,
}

#[allow(clippy::too_many_arguments)]
fn render_web_declarative_children(
    node: &UiNodeV2,
    node_map: &HashMap<&str, &UiNodeV2>,
    data_model: &serde_json::Value,
    rctx: &WebDeclarativeRenderCtx<'_>,
    inherited_action_id: Option<&str>,
    budget: &mut EvalBudget,
    expanded: &mut usize,
    depth: usize,
    out: &mut String,
) {
    if let Some(children) = &node.children {
        for cid in children {
            if *expanded >= 512 {
                break;
            }
            if let Some(child) = node_map.get(cid.as_str()) {
                render_web_declarative_node(
                    child,
                    node_map,
                    data_model,
                    rctx,
                    inherited_action_id,
                    budget,
                    expanded,
                    depth + 1,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_web_declarative_node(
    node: &UiNodeV2,
    node_map: &HashMap<&str, &UiNodeV2>,
    data_model: &serde_json::Value,
    rctx: &WebDeclarativeRenderCtx<'_>,
    inherited_action_id: Option<&str>,
    budget: &mut EvalBudget,
    expanded: &mut usize,
    depth: usize,
    out: &mut String,
) {
    if depth > MAX_DEPTH || *expanded >= 512 {
        return;
    }
    if let Some(repeat) = &node.repeat {
        let key = repeat.binding.trim().trim_start_matches("$.");
        let Some(items) = data_model
            .as_object()
            .and_then(|m| m.get(key))
            .and_then(serde_json::Value::as_array)
        else {
            return;
        };
        let cap = repeat
            .max_items
            .unwrap_or(MAX_COLLECTION_ITEMS)
            .min(MAX_COLLECTION_ITEMS);
        for (idx, item) in items.iter().take(cap).enumerate() {
            if *expanded >= 512 {
                break;
            }
            let mut scoped = data_model.as_object().cloned().unwrap_or_default();
            scoped.insert(repeat.item_var.clone(), item.clone());
            scoped.insert("$index".to_string(), serde_json::Value::from(idx as u64));
            let scoped_val = serde_json::Value::Object(scoped);
            render_web_declarative_node_single(
                node,
                node_map,
                &scoped_val,
                rctx,
                inherited_action_id,
                budget,
                expanded,
                depth,
                out,
            );
        }
        return;
    }
    render_web_declarative_node_single(
        node,
        node_map,
        data_model,
        rctx,
        inherited_action_id,
        budget,
        expanded,
        depth,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_web_declarative_node_single(
    node: &UiNodeV2,
    node_map: &HashMap<&str, &UiNodeV2>,
    data_model: &serde_json::Value,
    rctx: &WebDeclarativeRenderCtx<'_>,
    inherited_action_id: Option<&str>,
    budget: &mut EvalBudget,
    expanded: &mut usize,
    depth: usize,
    out: &mut String,
) {
    if depth > MAX_DEPTH || *expanded >= 512 {
        return;
    }
    if let Some(when_ast) = &node.when {
        let visible = match eval_expr(when_ast, data_model, budget) {
            Ok(serde_json::Value::Bool(b)) => b,
            Ok(serde_json::Value::Null) => false,
            Ok(serde_json::Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
            Ok(serde_json::Value::String(s)) => !s.is_empty(),
            Ok(_) => true,
            Err(_) => false,
        };
        if !visible {
            return;
        }
    }

    *expanded += 1;
    let props = node.props.as_ref();
    let id_attr = escape_html(&node.id);
    let ext_attr = escape_html(rctx.extension_id);
    let surf_attr = escape_html(rctx.surface_id);
    let own_action = v2_prop_str(props, "actionId");
    let effective_action = if !own_action.is_empty() {
        Some(own_action)
    } else {
        inherited_action_id
    };
    let action_id_attr = effective_action
        .map(|a| {
            let esc = escape_html(a);
            format!(r#" data-action="{esc}" data-v2-ext-action="{esc}" data-v2-action-id="{esc}""#)
        })
        .unwrap_or_default();
    let msg_attr = rctx
        .message_id
        .map(|m| format!(r#" data-v2-message-id="{}""#, HtmlEscaped(m)))
        .unwrap_or_default();
    let scope_key_attr = rctx
        .message_scope
        .map(|s| format!(r#" data-v2-scope-key="{}""#, HtmlEscaped(s)))
        .unwrap_or_default();
    let field_name = declarative_field_name(node);
    let field_attr = escape_html(&field_name);
    let stored_val = rctx.form_store.and_then(|fs| {
        fs.get_field(
            rctx.surface_id,
            rctx.extension_id,
            &node.id,
            rctx.message_scope,
        )
    });
    let common_ctrl_attrs = format!(
        r#"data-v2-surface-id="{surf_attr}" data-v2-extension-id="{ext_attr}" data-v2-ext="{ext_attr}" data-ext-id="{ext_attr}" data-v2-node-id="{id_attr}" data-v2-field-name="{field_attr}"{action_id_attr}{msg_attr}{scope_key_attr}"#
    );

    match node.kind {
        ComponentKindV2::Text => {
            let text = v2_resolve_text(props, "text", data_model, budget);
            let variant = v2_sanitize_class(v2_prop_str(props, "variant"), "body");
            let _ = write!(
                out,
                r#"<p class="cui-text cui-text-{variant}" data-node-id="{id_attr}" data-v2-node-id="{id_attr}">{}</p>"#,
                HtmlEscaped(&text)
            );
        }
        ComponentKindV2::RichText => {
            let md = v2_resolve_text(props, "markdown", data_model, budget);
            let _ = write!(
                out,
                r#"<div class="cui-richtext" data-node-id="{id_attr}" data-v2-node-id="{id_attr}">{}</div>"#,
                HtmlEscaped(&md)
            );
        }
        ComponentKindV2::Column => {
            let gap = v2_sanitize_class(v2_prop_str(props, "gap"), "sm");
            let _ = write!(
                out,
                r#"<div class="cui-column cui-gap-{gap}" data-node-id="{id_attr}" data-v2-node-id="{id_attr}">"#
            );
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</div>");
        }
        ComponentKindV2::Row => {
            let gap = v2_sanitize_class(v2_prop_str(props, "gap"), "sm");
            let _ = write!(
                out,
                r#"<div class="cui-row cui-gap-{gap}" data-node-id="{id_attr}" data-v2-node-id="{id_attr}">"#
            );
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</div>");
        }
        ComponentKindV2::Grid => {
            let cols = props
                .and_then(|p| p.get("columns"))
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(2)
                .clamp(1, 6);
            let _ = write!(
                out,
                r#"<div class="cui-grid cui-grid-cols-{cols}" data-node-id="{id_attr}" data-v2-node-id="{id_attr}">"#
            );
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</div>");
        }
        ComponentKindV2::Divider => {
            let label = v2_prop_str(props, "label");
            if label.is_empty() {
                let _ = write!(
                    out,
                    r#"<hr class="cui-divider" role="separator" data-node-id="{id_attr}" />"#
                );
            } else {
                let _ = write!(
                    out,
                    r#"<div class="cui-divider-labeled" role="separator" data-node-id="{id_attr}">{}</div>"#,
                    HtmlEscaped(label)
                );
            }
        }
        ComponentKindV2::Card => {
            let variant = v2_sanitize_class(v2_prop_str(props, "variant"), "default");
            let _ = write!(
                out,
                r#"<article class="cui-card cui-card-{variant}" data-node-id="{id_attr}" data-v2-node-id="{id_attr}">"#
            );
            let title = v2_prop_str(props, "title");
            if !title.is_empty() {
                let _ = write!(
                    out,
                    r#"<h4 class="cui-card-title">{}</h4>"#,
                    HtmlEscaped(title)
                );
            }
            let subtitle = v2_prop_str(props, "subtitle");
            if !subtitle.is_empty() {
                let _ = write!(
                    out,
                    r#"<p class="cui-card-subtitle">{}</p>"#,
                    HtmlEscaped(subtitle)
                );
            }
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</article>");
        }
        ComponentKindV2::Image => {
            let alt = v2_prop_str(props, "alt");
            let artifact_ref = v2_prop_str(props, "artifactRef");
            let _ = write!(
                out,
                r#"<figure class="cui-image" data-node-id="{id_attr}" data-artifact-ref="{}"><span class="cui-image-alt" role="img" aria-label="{}">{}</span></figure>"#,
                HtmlEscaped(artifact_ref),
                HtmlEscaped(alt),
                HtmlEscaped(alt)
            );
        }
        ComponentKindV2::Badge => {
            let label = v2_resolve_text(props, "label", data_model, budget);
            let tone = v2_sanitize_class(v2_prop_str(props, "tone"), "neutral");
            let _ = write!(
                out,
                r#"<span class="cui-badge cui-badge-{tone}" role="status" data-node-id="{id_attr}">{}</span>"#,
                HtmlEscaped(&label)
            );
        }
        ComponentKindV2::Progress => {
            let val = v2_prop_f64(props, "value", 0.0);
            let max = v2_prop_f64(props, "max", 100.0).max(1.0);
            let label = v2_prop_str(props, "label");
            let _ = write!(
                out,
                r#"<div class="cui-progress" role="progressbar" aria-valuenow="{val:.0}" aria-valuemax="{max:.0}" aria-label="{}" data-node-id="{id_attr}"><progress value="{val}" max="{max}"></progress></div>"#,
                HtmlEscaped(label)
            );
        }
        ComponentKindV2::Table => {
            let _ = write!(out, r#"<table class="cui-table" data-node-id="{id_attr}">"#);
            if let Some(cols) = props
                .and_then(|p| p.get("columns"))
                .and_then(serde_json::Value::as_array)
            {
                out.push_str("<thead><tr>");
                for col in cols {
                    let lbl = col
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .or_else(|| col.as_str())
                        .unwrap_or("");
                    let _ = write!(out, r#"<th scope="col">{}</th>"#, HtmlEscaped(lbl));
                }
                out.push_str("</tr></thead>");
            }
            out.push_str("<tbody>");
            if let Some(rows) = props
                .and_then(|p| p.get("rows"))
                .and_then(serde_json::Value::as_array)
            {
                for row in rows {
                    out.push_str("<tr>");
                    if let Some(arr) = row.as_array() {
                        for cell in arr {
                            let _ =
                                write!(out, "<td>{}</td>", HtmlEscaped(&v2_val_to_string(cell)));
                        }
                    } else if let Some(obj) = row.as_object() {
                        for val in obj.values() {
                            let _ = write!(out, "<td>{}</td>", HtmlEscaped(&v2_val_to_string(val)));
                        }
                    }
                    out.push_str("</tr>");
                }
            }
            out.push_str("</tbody></table>");
        }
        ComponentKindV2::Chart => {
            let title = v2_prop_str(props, "title");
            let chart_type = v2_sanitize_class(v2_prop_str(props, "chartType"), "bar");
            let _ = write!(
                out,
                r#"<figure class="cui-chart cui-chart-{chart_type}" role="img" aria-label="{}" data-node-id="{id_attr}"><figcaption>{}</figcaption></figure>"#,
                HtmlEscaped(title),
                HtmlEscaped(title)
            );
        }
        ComponentKindV2::Button => {
            let label = v2_prop_str(props, "label");
            let variant = v2_sanitize_class(v2_prop_str(props, "variant"), "secondary");
            let disabled = if v2_prop_bool(props, "disabled") {
                " disabled"
            } else {
                ""
            };
            let btn_type = if v2_prop_str(props, "buttonType") == "submit" {
                "submit"
            } else {
                "button"
            };
            let _ = write!(
                out,
                r#"<button type="{btn_type}" class="cui-button cui-button-{variant} cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-surface-id="{surf_attr}" data-v2-extension-id="{ext_attr}" data-ext-id="{ext_attr}" data-v2-ext="{ext_attr}" data-v2-node-id="{id_attr}"{action_id_attr}{msg_attr}{scope_key_attr}{disabled}>{}</button>"#,
                HtmlEscaped(label)
            );
        }
        ComponentKindV2::Toggle => {
            let label = v2_prop_str(props, "label");
            let is_checked = stored_val
                .and_then(serde_json::Value::as_bool)
                .unwrap_or_else(|| v2_prop_bool(props, "checked"));
            let checked = if is_checked { " checked" } else { "" };
            let _ = write!(
                out,
                r#"<label class="cui-toggle cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><input type="checkbox" role="switch" name="{field_attr}" {common_ctrl_attrs}{checked} /><span>{}</span></label>"#,
                HtmlEscaped(label)
            );
        }
        ComponentKindV2::Select => {
            let label = v2_prop_str(props, "label");
            let selected_val = stored_val
                .map(v2_val_to_string)
                .unwrap_or_else(|| v2_resolve_text(props, "value", data_model, budget));
            let _ = write!(
                out,
                r#"<label class="cui-select cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><span>{}</span><select name="{field_attr}" {common_ctrl_attrs}>"#,
                HtmlEscaped(label)
            );
            if let Some(opts) = props
                .and_then(|p| p.get("options"))
                .and_then(serde_json::Value::as_array)
            {
                for opt in opts {
                    let v = opt
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .or_else(|| opt.as_str())
                        .unwrap_or("");
                    let l = opt
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(v);
                    let sel_attr = if !selected_val.is_empty() && selected_val == v {
                        " selected"
                    } else {
                        ""
                    };
                    let _ = write!(
                        out,
                        r#"<option value="{}"{sel_attr}>{}</option>"#,
                        HtmlEscaped(v),
                        HtmlEscaped(l)
                    );
                }
            }
            out.push_str("</select></label>");
        }
        ComponentKindV2::TextInput => {
            let label = v2_prop_str(props, "label");
            let placeholder = v2_prop_str(props, "placeholder");
            let val = stored_val
                .map(v2_val_to_string)
                .unwrap_or_else(|| v2_resolve_text(props, "value", data_model, budget));
            let is_textarea = v2_prop_bool(props, "multiline")
                || v2_prop_str(props, "inputType").eq_ignore_ascii_case("textarea")
                || props
                    .and_then(|p| p.get("rows"))
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|r| r > 1);
            if is_textarea {
                let rows = props
                    .and_then(|p| p.get("rows"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(3)
                    .clamp(2, 12);
                let _ = write!(
                    out,
                    r#"<label class="cui-text-input cui-textarea cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><span>{}</span><textarea name="{field_attr}" rows="{rows}" placeholder="{}" {common_ctrl_attrs}>{}</textarea></label>"#,
                    HtmlEscaped(label),
                    HtmlEscaped(placeholder),
                    HtmlEscaped(&val)
                );
            } else {
                let _ = write!(
                    out,
                    r#"<label class="cui-text-input cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><span>{}</span><input type="text" name="{field_attr}" value="{}" placeholder="{}" {common_ctrl_attrs} /></label>"#,
                    HtmlEscaped(label),
                    HtmlEscaped(&val),
                    HtmlEscaped(placeholder)
                );
            }
        }
        ComponentKindV2::Form => {
            let submit = v2_prop_str(props, "submitLabel");
            let submit_text = if submit.is_empty() { "Submit" } else { submit };
            let _ = write!(
                out,
                r#"<form class="cui-form" data-node-id="{id_attr}" data-v2-surface-id="{surf_attr}" data-v2-extension-id="{ext_attr}" data-ext-id="{ext_attr}" data-v2-ext="{ext_attr}" data-v2-node-id="{id_attr}"{action_id_attr}{msg_attr}{scope_key_attr}>"#
            );
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            let _ = write!(
                out,
                r#"<button type="submit" class="cui-button cui-button-primary cui-touch-target v2-touch-44" data-v2-surface-id="{surf_attr}" data-v2-extension-id="{ext_attr}" data-ext-id="{ext_attr}" data-v2-ext="{ext_attr}" data-v2-node-id="{id_attr}-submit"{action_id_attr}{msg_attr}{scope_key_attr}>{}</button></form>"#,
                HtmlEscaped(submit_text)
            );
        }
        ComponentKindV2::Tabs => {
            let _ = write!(
                out,
                r#"<div class="cui-tabs" data-node-id="{id_attr}"><div class="cui-tablist" role="tablist">"#
            );
            if let Some(tabs) = props
                .and_then(|p| p.get("tabs"))
                .and_then(serde_json::Value::as_array)
            {
                for tab in tabs {
                    let tid = tab
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let lbl = tab
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(tid);
                    let _ = write!(
                        out,
                        r#"<button type="button" role="tab" class="cui-tab cui-touch-target v2-touch-44" data-tab-id="{}" data-v2-surface-id="{surf_attr}" data-v2-extension-id="{ext_attr}" data-ext-id="{ext_attr}" data-v2-ext="{ext_attr}"{action_id_attr}{msg_attr}{scope_key_attr}>{}</button>"#,
                        HtmlEscaped(tid),
                        HtmlEscaped(lbl)
                    );
                }
            }
            out.push_str("</div>");
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</div>");
        }
        ComponentKindV2::Error => {
            let title = v2_prop_str(props, "title");
            let msg = v2_prop_str(props, "message");
            let _ = write!(
                out,
                r#"<div class="cui-error" role="alert" data-node-id="{id_attr}"><strong>{}</strong><span>{}</span></div>"#,
                HtmlEscaped(title),
                HtmlEscaped(msg)
            );
        }
        ComponentKindV2::Metric => {
            let label = v2_prop_str(props, "label");
            let value = v2_resolve_text(props, "value", data_model, budget);
            let unit = v2_prop_str(props, "unit");
            let delta = v2_prop_str(props, "delta");
            let _ = write!(
                out,
                r#"<div class="cui-metric" role="group" aria-label="{}" data-node-id="{id_attr}"><span class="cui-metric-label">{}</span><strong class="cui-metric-value">{}{}</strong>"#,
                HtmlEscaped(label),
                HtmlEscaped(label),
                HtmlEscaped(&value),
                HtmlEscaped(unit)
            );
            if !delta.is_empty() {
                let tone = v2_sanitize_class(v2_prop_str(props, "deltaTone"), "neutral");
                let _ = write!(
                    out,
                    r#"<span class="cui-metric-delta cui-tone-{tone}">{}</span>"#,
                    HtmlEscaped(delta)
                );
            }
            out.push_str("</div>");
        }
        ComponentKindV2::Callout => {
            let tone = v2_sanitize_class(v2_prop_str(props, "tone"), "info");
            let title = v2_prop_str(props, "title");
            let msg = v2_resolve_text(props, "message", data_model, budget);
            let _ = write!(
                out,
                r#"<aside class="cui-callout cui-tone-{tone}" role="note" data-node-id="{id_attr}">"#
            );
            if !title.is_empty() {
                let _ = write!(
                    out,
                    r#"<strong class="cui-callout-title">{}</strong>"#,
                    HtmlEscaped(title)
                );
            }
            if !msg.is_empty() {
                let _ = write!(
                    out,
                    r#"<p class="cui-callout-message">{}</p>"#,
                    HtmlEscaped(&msg)
                );
            }
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</aside>");
        }
        ComponentKindV2::KeyValue => {
            let layout = v2_sanitize_class(v2_prop_str(props, "layout"), "stacked");
            let _ = write!(
                out,
                r#"<dl class="cui-keyvalue cui-kv-{layout}" data-node-id="{id_attr}">"#
            );
            if let Some(items) = props
                .and_then(|p| p.get("items"))
                .and_then(serde_json::Value::as_array)
            {
                for item in items {
                    let k = item
                        .get("key")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let v = item.get("value").map(v2_val_to_string).unwrap_or_default();
                    let _ = write!(
                        out,
                        "<dt>{}</dt><dd>{}</dd>",
                        HtmlEscaped(k),
                        HtmlEscaped(&v)
                    );
                }
            }
            out.push_str("</dl>");
        }
        ComponentKindV2::Accordion => {
            let _ = write!(
                out,
                r#"<div class="cui-accordion" data-node-id="{id_attr}">"#
            );
            if let Some(sections) = props
                .and_then(|p| p.get("sections"))
                .and_then(serde_json::Value::as_array)
            {
                for sec in sections {
                    let title = sec
                        .get("title")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let _ = write!(
                        out,
                        r#"<details class="cui-accordion-section"><summary class="cui-touch-target v2-touch-44">{}</summary></details>"#,
                        HtmlEscaped(title)
                    );
                }
            }
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</div>");
        }
        ComponentKindV2::List => {
            let dense = if v2_prop_bool(props, "dense") {
                " cui-list-dense"
            } else {
                ""
            };
            let _ = write!(
                out,
                r#"<ul class="cui-list{dense}" role="list" data-node-id="{id_attr}">"#
            );
            if let Some(items) = props
                .and_then(|p| p.get("items"))
                .and_then(serde_json::Value::as_array)
            {
                for item in items {
                    let _ = write!(
                        out,
                        r#"<li role="listitem">{}</li>"#,
                        HtmlEscaped(&v2_val_to_string(item))
                    );
                }
            }
            render_web_declarative_children(
                node,
                node_map,
                data_model,
                rctx,
                effective_action,
                budget,
                expanded,
                depth,
                out,
            );
            out.push_str("</ul>");
        }
        ComponentKindV2::Slider => {
            let label = v2_prop_str(props, "label");
            let min = v2_prop_f64(props, "min", 0.0);
            let max = v2_prop_f64(props, "max", 100.0);
            let step = v2_prop_f64(props, "step", 1.0);
            let val = stored_val
                .and_then(serde_json::Value::as_f64)
                .unwrap_or_else(|| v2_prop_f64(props, "value", min));
            let _ = write!(
                out,
                r#"<label class="cui-slider cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><span>{}</span><input type="range" name="{field_attr}" min="{min}" max="{max}" step="{step}" value="{val}" {common_ctrl_attrs} /></label>"#,
                HtmlEscaped(label)
            );
        }
        ComponentKindV2::NumberInput => {
            let label = v2_prop_str(props, "label");
            let val = stored_val
                .and_then(serde_json::Value::as_f64)
                .unwrap_or_else(|| v2_prop_f64(props, "value", 0.0));
            let _ = write!(
                out,
                r#"<label class="cui-number-input cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><span>{}</span><input type="number" name="{field_attr}" value="{val}" {common_ctrl_attrs} /></label>"#,
                HtmlEscaped(label)
            );
        }
        ComponentKindV2::DateTimeInput => {
            let label = v2_prop_str(props, "label");
            let val = stored_val
                .map(v2_val_to_string)
                .unwrap_or_else(|| v2_resolve_text(props, "value", data_model, budget));
            let _ = write!(
                out,
                r#"<label class="cui-datetime-input cui-touch-target v2-touch-44" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><span>{}</span><input type="datetime-local" name="{field_attr}" value="{}" {common_ctrl_attrs} /></label>"#,
                HtmlEscaped(label),
                HtmlEscaped(&val)
            );
        }
        ComponentKindV2::ChoiceGroup => {
            let label = v2_prop_str(props, "label");
            let selected_val = stored_val
                .map(v2_val_to_string)
                .unwrap_or_else(|| v2_resolve_text(props, "value", data_model, budget));
            let _ = write!(
                out,
                r#"<fieldset class="cui-choice-group" data-node-id="{id_attr}" data-v2-node-id="{id_attr}"><legend>{}</legend>"#,
                HtmlEscaped(label)
            );
            if let Some(opts) = props
                .and_then(|p| p.get("options"))
                .and_then(serde_json::Value::as_array)
            {
                for opt in opts {
                    let v = opt
                        .get("value")
                        .and_then(serde_json::Value::as_str)
                        .or_else(|| opt.as_str())
                        .unwrap_or("");
                    let l = opt
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(v);
                    let checked = if !selected_val.is_empty() && selected_val == v {
                        " checked"
                    } else {
                        ""
                    };
                    let _ = write!(
                        out,
                        r#"<label class="cui-choice cui-touch-target v2-touch-44"><input type="radio" name="{field_attr}" value="{}" {common_ctrl_attrs}{checked} /><span>{}</span></label>"#,
                        HtmlEscaped(v),
                        HtmlEscaped(l)
                    );
                }
            }
            out.push_str("</fieldset>");
        }
        ComponentKindV2::CodeBlock => {
            let code = v2_resolve_text(props, "code", data_model, budget);
            let lang = v2_sanitize_class(v2_prop_str(props, "language"), "text");
            let _ = write!(
                out,
                r#"<pre class="cui-codeblock" data-node-id="{id_attr}" data-language="{lang}"><code>{}</code></pre>"#,
                HtmlEscaped(&code)
            );
        }
    }
}

/// Renders a validated `SurfaceV2` for a specific `SlotId`, emitting R12-02 scoped form attributes
/// (`data-v2-surface-id`, `data-v2-extension-id`, `data-v2-node-id`, `data-v2-action-id`,
/// `data-v2-field-name`, and `data-v2-message-id`) and reflecting live `DeclarativeFormStore` values.
#[must_use]
pub fn render_surface_v2_html_for_slot_scoped(
    surface: &SurfaceV2,
    extension_id: &str,
    provenance_display_name: &str,
    slot: Option<SlotId>,
    message_id: Option<&str>,
    message_scope: Option<&str>,
    form_store: Option<&DeclarativeFormStore>,
) -> String {
    let safe_ext = escape_html(extension_id);
    let safe_surf = escape_html(&surface.surface_id);
    let safe_prov = escape_html(provenance_display_name);
    let msg_attr = message_id
        .map(|m| format!(r#" data-v2-message-id="{}""#, HtmlEscaped(m)))
        .unwrap_or_default();

    let inner = if surface_has_declarative_form_controls(surface) {
        let mut node_map: HashMap<&str, &UiNodeV2> = HashMap::with_capacity(surface.nodes.len());
        for node in &surface.nodes {
            node_map.insert(node.id.as_str(), node);
        }
        let data_model = surface
            .data_model
            .as_ref()
            .map(|m| serde_json::Value::Object(m.clone()))
            .unwrap_or(serde_json::Value::Null);
        let mut budget = EvalBudget::default();
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            r#"<section class="cui-surface cui-v2" role="region" data-surface-id="{safe_surf}" data-v2-surface-id="{safe_surf}" data-ext-id="{safe_ext}" data-v2-ext="{safe_ext}" data-v2-extension-id="{safe_ext}"{msg_attr}>"#
        );
        if slot == Some(SlotId::NotificationsItems) {
            let _ = write!(
                out,
                r#"<div class="cui-provenance-chrome" role="note" data-ext-id="{safe_ext}" data-v2-ext="{safe_ext}">[Extension: {safe_prov}]</div>"#
            );
        }
        if let Some(title) = &surface.title {
            let _ = write!(
                out,
                r#"<h3 class="cui-surface-title">{}</h3>"#,
                HtmlEscaped(title)
            );
        }
        let rctx = WebDeclarativeRenderCtx {
            surface_id: &surface.surface_id,
            extension_id,
            message_id,
            message_scope,
            form_store,
        };
        let mut expanded = 0usize;
        if let Some(root) = node_map.get(surface.root.as_str()) {
            render_web_declarative_node(
                root,
                &node_map,
                &data_model,
                &rctx,
                None,
                &mut budget,
                &mut expanded,
                1,
                &mut out,
            );
        }
        out.push_str("</section>");
        out
    } else {
        let ctx = HtmlRenderContext::new(extension_id, provenance_display_name, slot);
        render_shared_surface_v2_html(surface, &ctx)
    };

    format!(
        r#"<div class="v2-surface" data-v2-ext="{safe_ext}" data-v2-extension-id="{safe_ext}" data-v2-surface="{safe_surf}" data-v2-surface-id="{safe_surf}"{msg_attr} role="region" aria-label="{safe_prov}"><span class="v2-provenance-badge">[Extension: {safe_prov}]</span>{inner}</div>"#
    )
}

/// Renders a validated `SurfaceV2` for a specific `SlotId` using the shared/declarative HTML renderer.
#[must_use]
pub fn render_surface_v2_html_for_slot(
    surface: &SurfaceV2,
    extension_id: &str,
    provenance_display_name: &str,
    slot: Option<SlotId>,
) -> String {
    render_surface_v2_html_for_slot_scoped(
        surface,
        extension_id,
        provenance_display_name,
        slot,
        None,
        None,
        None,
    )
}

/// Renders all 16 stable slots for a composed `CompositionPlan` and its active candidates.
#[must_use]
pub fn render_all_16_slots_html(
    plan: &CompositionPlan,
    candidates: &[ExtensionCandidate],
) -> String {
    let mut surfaces_by_key: HashMap<(&str, &str), &SurfaceV2> = HashMap::new();
    for cand in candidates {
        for surf in &cand.manifest.surfaces {
            surfaces_by_key.insert(
                (
                    cand.manifest.extension_id.as_str(),
                    surf.surface_id.as_str(),
                ),
                surf,
            );
        }
    }

    let mut out = String::from(r#"<div class="v2-slots-container" data-v2-slots="16">"#);
    for slot in SlotId::ALL {
        let Some(slot_plan) = plan.slot_plans.get(&slot) else {
            continue;
        };
        render_single_slot_html(slot_plan, &surfaces_by_key, candidates, &mut out);
    }
    out.push_str("</div>");
    out
}

/// Renders a single stable slot for placement at its real product UI anchor (R10-05).
#[must_use]
pub fn render_slot_html(
    slot: SlotId,
    plan: &CompositionPlan,
    candidates: &[ExtensionCandidate],
) -> String {
    let mut surfaces_by_key: HashMap<(&str, &str), &SurfaceV2> = HashMap::new();
    for cand in candidates {
        for surf in &cand.manifest.surfaces {
            surfaces_by_key.insert(
                (
                    cand.manifest.extension_id.as_str(),
                    surf.surface_id.as_str(),
                ),
                surf,
            );
        }
    }
    let mut out = String::new();
    if let Some(slot_plan) = plan.slot_plans.get(&slot) {
        render_single_slot_html(slot_plan, &surfaces_by_key, candidates, &mut out);
    } else {
        let slot_name = escape_html(slot.as_str());
        let _ = write!(
            out,
            r#"<section class="v2-slot" data-slot="{slot_name}" data-standard-ui="true" role="region" aria-label="Slot {slot_name}"></section>"#
        );
    }
    out
}

/// Supported non-protected host mutation operations for Web slots (R10-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebHostMutationOp {
    Append,
    Insert,
    Move,
    Hide,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebHostMutation {
    pub extension_id: String,
    pub target_id: String,
    pub op: WebHostMutationOp,
    pub payload_label: Option<String>,
}

/// Pending server-issued capability confirmation challenge awaiting explicit Trusted Shell approval (R11-01 / R12-01 / R12-03).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingCapabilityConfirmation {
    pub challenge: CapabilityConfirmChallenge,
    pub payload: serde_json::Value,
    pub session_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_scope: Option<MessageExtensionScopeKey>,
    pub operation_identity: CapabilityOperationIdentity,
    pub preview: ConfirmationPreview,
    #[serde(default)]
    pub in_flight: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Resolves a human-readable [`ConfirmationPreview`] from server `challenge.confirmation_preview`
/// with automatic pure-Rust fallback via [`build_fallback_confirmation_preview`] (R12-01).
#[must_use]
pub fn resolve_confirmation_preview(
    challenge: &CapabilityConfirmChallenge,
    payload: &serde_json::Value,
) -> ConfirmationPreview {
    let fallback = build_fallback_confirmation_preview(
        &challenge.capability_id,
        &challenge.extension_id,
        payload,
        &challenge.payload_sha256,
    );
    let Some(srv) = challenge.confirmation_preview.as_ref() else {
        return fallback;
    };
    ConfirmationPreview {
        action_title: if srv.action_title.trim().is_empty() {
            fallback.action_title
        } else {
            srv.action_title.clone()
        },
        summary: if srv.summary.trim().is_empty() {
            if !challenge.summary.trim().is_empty() {
                challenge.summary.clone()
            } else {
                fallback.summary
            }
        } else {
            srv.summary.clone()
        },
        target: if srv.target.trim().is_empty() {
            fallback.target
        } else {
            srv.target.clone()
        },
        destination: if srv.destination.trim().is_empty() {
            fallback.destination
        } else {
            srv.destination.clone()
        },
        side_effects: if srv.side_effects.is_empty() {
            fallback.side_effects
        } else {
            srv.side_effects.clone()
        },
        risk_level: if srv.risk_level.trim().is_empty() {
            fallback.risk_level
        } else {
            srv.risk_level.clone()
        },
        structured_fields: if srv.structured_fields.is_empty() {
            fallback.structured_fields
        } else {
            srv.structured_fields
                .iter()
                .map(|f| ConfirmationPreviewField {
                    label: f.label.clone(),
                    value: f.value.clone(),
                })
                .collect()
        },
        capability_id: if srv.capability_id.trim().is_empty() {
            fallback.capability_id
        } else {
            srv.capability_id.clone()
        },
        extension_id: if srv.extension_id.trim().is_empty() {
            fallback.extension_id
        } else {
            srv.extension_id.clone()
        },
        payload_sha256: if srv.payload_sha256.trim().is_empty() {
            fallback.payload_sha256
        } else {
            srv.payload_sha256.clone()
        },
    }
}

/// Parses an HTTP 409 `USER_CONFIRMATION_REQUIRED` or `CONFIRMATION_REQUIRED` challenge body,
/// supporting both the canonical `client_transport::parse_confirmation_challenge_from_error` shape
/// and FastAPI's `{"detail": {"error": ..., "confirmationChallenge": ...}}` shape.
#[must_use]
pub fn parse_confirmation_challenge(status: u16, body: &str) -> Option<CapabilityConfirmChallenge> {
    if let Some(ch) = parse_confirmation_challenge_from_error(status, body) {
        return Some(ch);
    }
    if status != 409 {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    let detail = parsed.get("detail").filter(|v| v.is_object())?;
    let err_code = detail
        .get("error")
        .or_else(|| detail.get("code"))
        .and_then(serde_json::Value::as_str)?;
    if err_code != "USER_CONFIRMATION_REQUIRED" && err_code != "CONFIRMATION_REQUIRED" {
        return None;
    }
    let ch_val = detail.get("confirmationChallenge")?;
    serde_json::from_value::<CapabilityConfirmChallenge>(ch_val.clone()).ok()
}

/// Renders the immutable Trusted Shell human-readable confirmation modal content (R12-01, strict CSP).
#[must_use]
pub fn render_trusted_confirm_modal_html(
    pending: Option<&PendingCapabilityConfirmation>,
) -> String {
    render_trusted_confirm_modal_html_with_guard(pending, 0, pending.is_some_and(|p| p.in_flight))
}

/// Renders the immutable Trusted Shell confirmation modal with monotonic `confirmation_generation`
/// and `in_flight` concurrency lock attributes (R12-01, strict CSP).
#[must_use]
pub fn render_trusted_confirm_modal_html_with_guard(
    pending: Option<&PendingCapabilityConfirmation>,
    generation: u64,
    in_flight: bool,
) -> String {
    let Some(p) = pending else {
        return String::new();
    };
    let ch = &p.challenge;
    let pv = &p.preview;
    let ext = escape_html(if pv.extension_id.is_empty() {
        &ch.extension_id
    } else {
        &pv.extension_id
    });
    let cap = escape_html(if pv.capability_id.is_empty() {
        &ch.capability_id
    } else {
        &pv.capability_id
    });
    let action_title = escape_html(if pv.action_title.is_empty() {
        "Confirm Extension Action"
    } else {
        &pv.action_title
    });
    let summary = escape_html(if !pv.summary.is_empty() {
        pv.summary.as_str()
    } else if !ch.summary.is_empty() {
        ch.summary.as_str()
    } else {
        "Confirm capability execution"
    });
    let target = escape_html(if pv.target.is_empty() {
        &ch.capability_id
    } else {
        &pv.target
    });
    let destination = escape_html(if pv.destination.is_empty() {
        "Active workspace"
    } else {
        &pv.destination
    });
    let risk_raw = if pv.risk_level.is_empty() {
        "medium"
    } else {
        pv.risk_level.as_str()
    };
    let risk_class = v2_sanitize_class(risk_raw, "medium");
    let risk_label = escape_html(risk_raw);
    let payload_sha = escape_html(if pv.payload_sha256.is_empty() {
        &ch.payload_sha256
    } else {
        &pv.payload_sha256
    });
    let artifact_sha = escape_html(&ch.artifact_sha256);
    let challenge_id = escape_html(&ch.challenge_id);
    let operation_id = escape_html(&p.operation_identity.operation_id);
    let expires_at = escape_html(&ch.expires_at);
    let effective_in_flight = in_flight || p.in_flight;
    let disabled_attr = if effective_in_flight { " disabled" } else { "" };

    let mut side_effects_html = String::new();
    if !pv.side_effects.is_empty() {
        side_effects_html.push_str(
            r#"<div class="v2-confirm-side-effects" data-confirm-field="sideEffects"><h5>Side Effects</h5><ul>"#,
        );
        for se in &pv.side_effects {
            let _ = write!(side_effects_html, "<li>{}</li>", HtmlEscaped(se));
        }
        side_effects_html.push_str("</ul></div>");
    }

    let mut structured_fields_html = String::new();
    if !pv.structured_fields.is_empty() {
        structured_fields_html.push_str(
            r#"<dl class="v2-confirm-structured-fields" data-confirm-field="structuredFields">"#,
        );
        for field in &pv.structured_fields {
            let _ = write!(
                structured_fields_html,
                r#"<dt>{}</dt><dd data-structured-label="{}">{}</dd>"#,
                HtmlEscaped(&field.label),
                HtmlEscaped(&field.label),
                HtmlEscaped(&field.value)
            );
        }
        structured_fields_html.push_str("</dl>");
    }

    let err_html = p.error.as_deref().map_or_else(String::new, |e| {
        format!(
            r#"<p class="v2-confirm-error" role="alert">{}</p>"#,
            HtmlEscaped(e)
        )
    });
    format!(
        r#"<div class="v2-confirm-dialog" role="dialog" aria-modal="true" aria-label="Trusted Capability Confirmation" data-protected-shell="true" data-challenge-id="{challenge_id}" data-confirmation-generation="{generation}" data-operation-id="{operation_id}" data-risk-level="{risk_class}" data-v2-ext="{ext}" data-v2-capability="{cap}">
  <div class="v2-confirm-header">
    <h4 class="v2-confirm-title" data-confirm-field="actionTitle">{action_title}</h4>
    <span class="v2-confirm-risk-badge v2-risk-{risk_class}" data-confirm-field="riskLevel" role="status">Risk: {risk_label}</span>
  </div>
  <p class="v2-confirm-summary" data-confirm-field="summary">{summary}</p>
  <dl class="v2-confirm-preview">
    <dt>Target</dt><dd data-confirm-field="target">{target}</dd>
    <dt>Destination</dt><dd data-confirm-field="destination">{destination}</dd>
    <dt>Extension</dt><dd data-confirm-field="extensionId">{ext}</dd>
    <dt>Capability</dt><dd data-confirm-field="capabilityId">{cap}</dd>
  </dl>
  {side_effects_html}
  {structured_fields_html}
  <details class="v2-confirm-reference-meta" data-confirm-reference="true">
    <summary>Technical Reference</summary>
    <dl class="v2-confirm-meta">
      <dt>Operation ID</dt><dd data-confirm-field="operationId"><code>{operation_id}</code></dd>
      <dt>Payload SHA-256</dt><dd data-confirm-field="payloadSha256"><code>{payload_sha}</code></dd>
      <dt>Artifact SHA-256</dt><dd data-confirm-field="artifactSha256"><code>{artifact_sha}</code></dd>
      <dt>Expires</dt><dd data-confirm-field="expiresAt">{expires_at}</dd>
    </dl>
  </details>
  {err_html}
  <div class="v2-confirm-actions">
    <button type="button" class="v2-btn v2-btn-primary v2-touch-44" data-v2-confirm-approve="true" data-challenge-id="{challenge_id}" data-confirmation-generation="{generation}"{disabled_attr}>Confirm &amp; Execute</button>
    <button type="button" class="v2-btn v2-touch-44" data-v2-confirm-cancel="true" data-challenge-id="{challenge_id}" data-confirmation-generation="{generation}">Cancel</button>
  </div>
</div>"#
    )
}

/// Renders a CUI-T18-safe Trusted Shell recovery banner for unresolved Customization V2
/// side-effect capability operations so the user can trigger read-only receipt reconciliation
/// (`GET /v1/idempotency/receipts/{key}?operationName=ui.v2.capability&extensionId={ext}`)
/// directly from the product UI (R12-Final).
#[must_use]
pub fn render_v2_unresolved_capability_recovery_html(
    unresolved_ops: &[client_core::UnresolvedOperationSnapshot],
) -> String {
    let v2_ops: Vec<&client_core::UnresolvedOperationSnapshot> = unresolved_ops
        .iter()
        .filter(|op| {
            op.kind == client_core::OperationKind::CustomizationV2Capability
                && op.outcome.is_unresolved()
                && op
                    .v2_capability_expectation
                    .as_ref()
                    .is_some_and(|e| !e.extension_id.trim().is_empty())
        })
        .collect();
    if v2_ops.is_empty() {
        return String::new();
    }
    let mut items_html = String::new();
    for op in &v2_ops {
        let Some(exp) = op.v2_capability_expectation.as_ref() else {
            continue;
        };
        let logical_id = escape_html(&op.logical_op_id);
        let op_key = escape_html(&op.idempotency_key);
        let ext_id = escape_html(&exp.extension_id);
        let cap_id = escape_html(&exp.capability_id);
        let _ = write!(
            items_html,
            r#"<li class="v2-recovery-item"><span>{ext_id} / {cap_id}</span> <button type="button" class="v2-btn v2-btn-primary v2-touch-44" data-v2-reconcile-capability-receipt="true" data-logical-op-id="{logical_id}" data-operation-key="{op_key}" data-extension-id="{ext_id}">Check Capability Receipt</button></li>"#
        );
    }
    format!(
        r#"<div class="v2-capability-recovery-banner" role="alert" data-protected-shell="true" data-v2-unresolved-count="{}"><p class="v2-recovery-title">Unresolved extension capability outcome — verify receipt before retrying:</p><ul class="v2-recovery-list">{items_html}</ul></div>"#,
        v2_ops.len()
    )
}

/// Returns monotonic timestamp in milliseconds (`performance.now()` on wasm32, `0.0` on native tests).
#[must_use]
pub fn monotonic_now_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.performance())
            .map(|p| p.now())
            .unwrap_or(0.0)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0.0
    }
}

/// Projects live per-extension and per-message capability bindings into a cloned `SurfaceV2`
/// so declarative reference surfaces render live PG15 data immediately without mutating
/// the manifest template or violating strict CSP.
#[must_use]
pub fn project_surface_with_bindings(
    surface: &SurfaceV2,
    ext_bindings: Option<&BTreeMap<String, serde_json::Value>>,
    msg_bindings: Option<&BTreeMap<String, serde_json::Value>>,
) -> SurfaceV2 {
    if ext_bindings.is_none() && msg_bindings.is_none() {
        return surface.clone();
    }
    let mut cloned = surface.clone();
    let dm = cloned.data_model.get_or_insert_with(serde_json::Map::new);
    if let Some(eb) = ext_bindings {
        for (k, v) in eb {
            dm.insert(k.clone(), v.clone());
        }
    }
    if let Some(mb) = msg_bindings {
        for (k, v) in mb {
            dm.insert(k.clone(), v.clone());
        }
    }

    let ctx_pct = dm.get("contextUsedPct").and_then(serde_json::Value::as_f64);
    let used_tokens = dm.get("usedTokens").and_then(serde_json::Value::as_u64);
    let max_tokens = dm.get("maxTokens").and_then(serde_json::Value::as_u64);
    let compacted = dm.get("compacted").and_then(serde_json::Value::as_bool);
    let compact_summary = dm
        .get("summary")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let session_cost = dm.get("sessionCostUsd").and_then(serde_json::Value::as_f64);
    let total_tokens = dm.get("totalTokens").and_then(serde_json::Value::as_u64);
    let currency = dm
        .get("currency")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("USD")
        .to_owned();
    let translated_text = dm
        .get("translatedText")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let target_lang = dm
        .get("targetLanguage")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let task_count = dm.get("taskCount").and_then(serde_json::Value::as_u64);
    let tasks_arr = dm
        .get("tasks")
        .and_then(serde_json::Value::as_array)
        .cloned();

    for node in &mut cloned.nodes {
        let props = node.props.get_or_insert_with(serde_json::Map::new);
        match node.id.as_str() {
            "usage_metric" => {
                if let Some(pct) = ctx_pct {
                    props.insert("value".to_string(), serde_json::json!(format!("{pct:.1}%")));
                }
                if let (Some(u), Some(m)) = (used_tokens, max_tokens) {
                    props.insert(
                        "unit".to_string(),
                        serde_json::json!(format!("{u}/{m} tokens")),
                    );
                }
                if compacted == Some(true) {
                    let cap = compact_summary
                        .clone()
                        .unwrap_or_else(|| "Compacted".to_string());
                    props.insert("caption".to_string(), serde_json::json!(cap));
                }
            }
            "usage_bar" => {
                if let Some(pct) = ctx_pct {
                    props.insert(
                        "value".to_string(),
                        serde_json::json!(pct.clamp(0.0, 100.0)),
                    );
                }
            }
            "cost_metric" => {
                if let Some(cost) = session_cost {
                    props.insert(
                        "value".to_string(),
                        serde_json::json!(format!("${cost:.4}")),
                    );
                }
                if let Some(tok) = total_tokens {
                    let summary = format!("{currency} ({tok} tokens)");
                    props.insert("caption".to_string(), serde_json::json!(summary.clone()));
                    props.insert("delta".to_string(), serde_json::json!(summary));
                }
            }
            "translated_callout" => {
                if let Some(ref txt) = translated_text {
                    props.insert("message".to_string(), serde_json::json!(txt));
                    if let Some(ref lang) = target_lang {
                        props.insert(
                            "title".to_string(),
                            serde_json::json!(format!("Translation ({lang})")),
                        );
                    }
                }
            }
            "task_kv" => {
                if let Some(count) = task_count {
                    let mut items = vec![serde_json::json!({
                        "key": "Tasks",
                        "value": count.to_string()
                    })];
                    if let Some(ref arr) = tasks_arr {
                        for t in arr.iter().take(3) {
                            let tid = t
                                .get("taskId")
                                .or_else(|| t.get("id"))
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("task");
                            let status = t
                                .get("status")
                                .or_else(|| t.get("statusCode"))
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("active");
                            items.push(serde_json::json!({
                                "key": tid,
                                "value": status
                            }));
                        }
                    }
                    props.insert("items".to_string(), serde_json::Value::Array(items));
                }
            }
            "task_bar" => {
                if let Some(count) = task_count {
                    let val = if count > 0 { 100 } else { 0 };
                    props.insert("value".to_string(), serde_json::json!(val));
                }
            }
            _ => {}
        }
    }
    cloned
}

/// Resolves the declarative `SurfaceV2` for a slot contribution (SPEC-GAP-0093):
/// 1. If `contrib.surface_id` is explicitly specified, resolves exact `(extension_id, surface_id)`.
/// 2. If `contrib.surface_id` is `None`, resolves by matching `contribution_id`, slot ID, or the
///    extension's single declared surface so valid surfaces render via the shared declarative
///    renderer instead of falling back to an unresolved placeholder.
fn resolve_surface_for_contribution<'a>(
    contrib: &client_core::RegisteredContribution,
    slot: SlotId,
    surfaces_by_key: &HashMap<(&'a str, &'a str), &'a SurfaceV2>,
    candidates: &'a [ExtensionCandidate],
) -> Option<&'a SurfaceV2> {
    let ext_id = contrib.extension_id.as_str();
    if let Some(surf_id) = contrib.surface_id.as_deref() {
        let trimmed = surf_id.trim();
        if !trimmed.is_empty() {
            return surfaces_by_key.get(&(ext_id, trimmed)).copied();
        }
    }
    if let Some(surf) = surfaces_by_key
        .get(&(ext_id, contrib.contribution_id.as_str()))
        .copied()
    {
        return Some(surf);
    }
    if let Some(surf) = surfaces_by_key.get(&(ext_id, slot.as_str())).copied() {
        return Some(surf);
    }
    let cand = candidates
        .iter()
        .find(|c| c.manifest.extension_id == ext_id)?;
    if cand.manifest.surfaces.len() == 1 {
        return cand.manifest.surfaces.first();
    }
    None
}

/// Renders a clear localized (`ja` + `en`) error banner when a surface is genuinely missing
/// with escaped diagnostic details (slot ID, release ID, reason) and CSP-compliant `data-v2-action`
/// recovery buttons (Disable / Quarantine / Safe Mode / Rollback) (SPEC-GAP-0093 / C-P2-01).
pub fn render_missing_surface_banner_html(
    extension_id: &str,
    provenance_display_name: &str,
    requested_surface_id: Option<&str>,
    slot_id: Option<&str>,
    release_id: Option<&str>,
    reason: Option<&str>,
) -> String {
    let safe_ext = escape_html(extension_id);
    let safe_prov = escape_html(provenance_display_name);
    let safe_sid = escape_html(
        requested_surface_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unspecified"),
    );
    let safe_slot = escape_html(
        slot_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown-slot"),
    );
    let safe_rel = escape_html(
        release_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown-release"),
    );
    let safe_reason = escape_html(
        reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Surface not registered in active release manifest"),
    );
    format!(
        r#"<div class="v2-surface-error-banner" data-v2-ext="{safe_ext}" data-v2-surface-id="{safe_sid}" data-v2-slot-id="{safe_slot}" data-v2-release-id="{safe_rel}" data-v2-surface-status="missing" role="alert" aria-live="polite"><div class="v2-surface-error-header"><span class="v2-provenance-badge">[Extension: {safe_prov}]</span> <span class="v2-surface-error-text">Surface unavailable / サーフェスが見つかりません ({safe_sid})</span></div><div class="v2-surface-error-diagnostics">slot={safe_slot} | release={safe_rel} | reason={safe_reason}</div><div class="v2-surface-recovery-actions"><button type="button" class="v2-recovery-btn" data-v2-action="disable" data-v2-mgr-action="disable" data-v2-ext="{safe_ext}" data-v2-release-id="{safe_rel}">Disable / 無効化</button><button type="button" class="v2-recovery-btn" data-v2-action="quarantine" data-v2-mgr-action="quarantine" data-v2-ext="{safe_ext}" data-v2-release-id="{safe_rel}">Quarantine / 隔離</button><button type="button" class="v2-recovery-btn" data-v2-action="safe-mode" data-v2-safe-action="enter-safe-mode" data-v2-ext="{safe_ext}">Safe Mode / セーフモード</button><button type="button" class="v2-recovery-btn" data-v2-action="rollback" data-v2-mgr-action="rollback" data-v2-ext="{safe_ext}" data-v2-release-id="{safe_rel}">Rollback / ロールバック</button></div></div>"#
    )
}

fn render_single_slot_html(
    slot_plan: &SlotRenderPlan,
    surfaces_by_key: &HashMap<(&str, &str), &SurfaceV2>,
    candidates: &[ExtensionCandidate],
    out: &mut String,
) {
    let slot_name = escape_html(slot_plan.slot.as_str());
    let std_flag = if slot_plan.using_standard_ui {
        "true"
    } else {
        "false"
    };
    let _ = write!(
        out,
        r#"<section class="v2-slot" data-slot="{slot_name}" data-standard-ui="{std_flag}" role="region" aria-label="Slot {slot_name}">"#
    );

    for contrib in &slot_plan.visible {
        if let Some(surf) =
            resolve_surface_for_contribution(contrib, slot_plan.slot, surfaces_by_key, candidates)
        {
            out.push_str(&render_surface_v2_html_for_slot(
                surf,
                &contrib.extension_id,
                &contrib.provenance_display_name,
                Some(slot_plan.slot),
            ));
        } else {
            let rel_id = candidates
                .iter()
                .find(|c| c.manifest.extension_id == contrib.extension_id)
                .map(|c| c.release_id.as_str());
            out.push_str(&render_missing_surface_banner_html(
                &contrib.extension_id,
                &contrib.provenance_display_name,
                contrib.surface_id.as_deref(),
                Some(slot_plan.slot.as_str()),
                rel_id,
                Some("Surface missing from active extension candidate"),
            ));
        }
    }

    if !slot_plan.overflow.is_empty() {
        let _ = write!(
            out,
            r#"<details class="v2-slot-overflow"><summary class="v2-touch-44">More ({})</summary><ul>"#,
            slot_plan.overflow.len()
        );
        for ov in &slot_plan.overflow {
            let ext = escape_html(&ov.extension_id);
            let prov = escape_html(&ov.provenance_display_name);
            let _ = write!(
                out,
                r#"<li class="v2-overflow-item v2-touch-44" data-v2-ext="{ext}">[Extension: {prov}]</li>"#
            );
        }
        out.push_str("</ul></details>");
    }

    out.push_str("</section>");
}

// =============================================================================
// 3. Studio 2.0, Extension Manager, Marketplace, Sync, Rollback & Safe Mode/Bisect UI
// =============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioV2WebState {
    pub prompt: String,
    pub base_release_id: Option<String>,
    pub expected_base_artifact_sha256: Option<String>,
    pub candidate_release_id: Option<String>,
    pub candidate_extension_id: Option<String>,
    pub candidate_artifact_sha256: Option<String>,
    #[serde(default)]
    pub candidate_requested_capabilities: Vec<String>,
    pub approved_release_id: Option<String>,
    pub pending_operation: Option<String>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub diff_lines: Vec<String>,
    pub diagnostics: Vec<CompatibilityDiagnostic>,
    pub preview_html: String,
}

#[must_use]
pub fn render_studio_v2_html(state: &StudioV2WebState) -> String {
    let prompt = escape_html(&state.prompt);
    let has_blocked = state
        .diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Blocked);
    let sha = escape_html(
        state
            .candidate_artifact_sha256
            .as_deref()
            .unwrap_or("unverified"),
    );
    let rel_id = escape_html(state.candidate_release_id.as_deref().unwrap_or(""));
    let pending_attr = if state.pending_operation.is_some() {
        "true"
    } else {
        "false"
    };
    let busy_disabled = if state.pending_operation.is_some() {
        " disabled"
    } else {
        ""
    };

    let mut html = format!(
        r#"<section class="v2-studio" role="region" aria-label="カスタマイズスタジオ 2.0" data-pending="{pending_attr}" data-candidate-release-id="{rel_id}" data-candidate-sha="{sha}"><div class="v2-card-head"><div><h3>カスタマイズスタジオ 2.0</h3><p class="v2-card-desc">プラットフォーム 2.0 準拠の UI 拡張機能・テーマをドラフト生成し、ダイジェスト検証後に有効化します。</p></div></div><div class="v2-studio-prompt" data-prompt="{prompt}"><input id="v2-studio-prompt-input" type="text" class="v2-studio-input" value="{prompt}" placeholder="作成したい UI 拡張機能やテーマの要望を入力..." aria-label="カスタマイズスタジオ 2.0 プロンプト" /><button type="button" class="v2-btn v2-btn-primary v2-touch-44" data-v2-studio-action="generate"{busy_disabled}>ドラフト生成</button>"#
    );
    if let Some(base_id) = &state.base_release_id {
        let safe_base = escape_html(base_id);
        let safe_base_sha =
            escape_html(state.expected_base_artifact_sha256.as_deref().unwrap_or(""));
        let _ = write!(
            html,
            r#"<button type="button" class="v2-btn v2-touch-44" data-v2-studio-action="patch" data-base-release="{safe_base}" data-base-sha="{safe_base_sha}"{busy_disabled}>差分パッチ適用 (CAS)</button>"#
        );
    }
    html.push_str("</div>");

    if let Some(pending) = &state.pending_operation {
        let _ = write!(
            html,
            r#"<div class="v2-studio-status v2-pending" data-v2-pending="true" role="status" aria-live="polite">処理中: {}...</div>"#,
            HtmlEscaped(pending)
        );
    } else if let Some(status) = &state.last_status {
        let _ = write!(
            html,
            r#"<div class="v2-studio-status" data-v2-pending="false" role="status" aria-live="polite">{}</div>"#,
            HtmlEscaped(status)
        );
    }
    if let Some(err) = &state.last_error {
        let _ = write!(
            html,
            r#"<div class="v2-studio-error" role="alert">{}</div>"#,
            HtmlEscaped(err)
        );
    }

    if !state.diff_lines.is_empty() {
        html.push_str(
            r#"<div class="v2-studio-diff" role="region" aria-label="Manifest Diff"><ul>"#,
        );
        for line in &state.diff_lines {
            let safe = escape_html(line);
            let _ = write!(html, r#"<li><code>{safe}</code></li>"#);
        }
        html.push_str("</ul></div>");
    }

    if !state.diagnostics.is_empty() {
        html.push_str(r#"<ul class="v2-studio-diagnostics" role="list">"#);
        for diag in &state.diagnostics {
            let sev = escape_html(&format!("{:?}", diag.severity));
            let code = escape_html(&diag.code);
            let msg = escape_html(&diag.message);
            let _ = write!(
                html,
                r#"<li class="v2-diag" data-severity="{sev}"><strong>{sev}</strong> [{code}] {msg}</li>"#
            );
        }
        html.push_str("</ul>");
    }

    if !state.preview_html.is_empty() {
        let policy = CuiT18Policy::default();
        match policy.audit_strict_csp_html(&state.preview_html) {
            Ok(()) => {
                html.push_str(r#"<div class="v2-studio-preview">"#);
                html.push_str(&state.preview_html);
                html.push_str("</div>");
            }
            Err(violation) => {
                let safe_reason = escape_html(&format!("{violation}"));
                let _ = write!(
                    html,
                    r#"<div class="v2-studio-preview v2-preview-blocked" role="alert">Preview blocked by CUI-T18 strict CSP policy: {safe_reason}</div>"#
                );
            }
        }
    }

    let disabled_attr = if has_blocked || state.pending_operation.is_some() {
        " disabled"
    } else {
        ""
    };
    let activate_disabled =
        if has_blocked || state.pending_operation.is_some() || state.candidate_release_id.is_none()
        {
            " disabled"
        } else {
            ""
        };
    if !state.candidate_requested_capabilities.is_empty() {
        let caps_joined = escape_html(&state.candidate_requested_capabilities.join(", "));
        let _ = write!(
            html,
            r#"<div class="v2-studio-caps" data-v2-requested-caps="{caps_joined}">要求された権限: <code>{caps_joined}</code></div>"#
        );
    }
    let _ = write!(
        html,
        r#"<div class="v2-studio-actions"><button type="button" class="v2-btn v2-touch-44" data-v2-studio-action="approve" data-release-id="{rel_id}" data-v2-approve-sha="{sha}"{disabled_attr}>ダイジェスト承認</button><button type="button" class="v2-btn v2-btn-primary v2-touch-44" data-v2-studio-action="activate" data-release-id="{rel_id}" data-v2-approve-sha="{sha}"{activate_disabled}>リリースを有効化</button></div></section>"#
    );
    html
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionManagerWebState {
    pub head: Option<WorkspaceConfigHeadDto>,
    pub installations: Vec<ExtensionInstallationDto>,
    pub marketplace_packages: Vec<MarketplacePackageV2Dto>,
    pub applied_snapshot_sha256: Option<String>,
    /// Authoritative artifact SHA-256 digests keyed by `extension_id` (P1-2 / P1-3).
    #[serde(default)]
    pub release_digests_by_extension: BTreeMap<String, String>,
    /// Authoritative artifact SHA-256 digests keyed by `release_id` (P1-2 / P1-3).
    #[serde(default)]
    pub release_digests_by_release_id: BTreeMap<String, String>,
}

#[must_use]
pub fn render_extension_manager_html(state: &ExtensionManagerWebState) -> String {
    let rev = state.head.as_ref().map_or(0, |h| h.config_revision);
    let epoch = state.head.as_ref().map_or(0, |h| h.revocation_epoch);
    let snap = escape_html(state.applied_snapshot_sha256.as_deref().unwrap_or("none"));

    let mut html = format!(
        r#"<section class="v2-ext-manager" role="region" aria-label="拡張機能マネージャー"><div class="v2-card-head"><div><h3>拡張機能マネージャー</h3><p class="v2-card-desc">インストール済みの UI 拡張機能の同期・有効化・隔離・ロールバックを管理します。</p></div><span class="v2-meta-pill">リビジョン {rev} · エポック {epoch}</span></div><div class="v2-sync-bar" data-config-revision="{rev}" data-revocation-epoch="{epoch}" data-snapshot-sha="{snap}"><button type="button" class="v2-btn v2-touch-44" data-v2-mgr-action="sync">今すぐ同期</button><button type="button" class="v2-btn v2-touch-44" data-v2-mgr-action="promote-lkg">安定版 (LKG) に昇格</button><button type="button" class="v2-btn v2-touch-44" data-v2-mgr-action="rollback">ロールバック</button></div>"#
    );

    if state.installations.is_empty() {
        html.push_str(r#"<div class="v2-empty-state">インストール済みの UI 拡張機能はまだありません。上のカスタマイズスタジオ 2.0 から生成するか、パッケージを導入してください。</div>"#);
    } else {
        html.push_str(r#"<ul class="v2-installed-list" role="list">"#);
        for inst in &state.installations {
            let ext = escape_html(&inst.extension_id);
            let kind = escape_html(&inst.package_kind);
            let (status, status_ja) = if inst.quarantined {
                ("quarantined", "隔離中")
            } else if inst.enabled {
                ("enabled", "有効")
            } else {
                ("disabled", "無効")
            };
            let rel_attr = escape_html(inst.active_release_id.as_deref().unwrap_or(""));
            let _ = write!(
                html,
                r#"<li class="v2-installed-item" data-v2-ext="{ext}" data-release-id="{rel_attr}" data-status="{status}"><div class="v2-installed-meta"><strong>{ext}</strong><span class="v2-meta-pill">{kind} · {status_ja}</span></div><div class="v2-installed-actions"><button type="button" class="v2-btn v2-touch-44" data-v2-mgr-action="toggle" data-v2-ext="{ext}" data-release-id="{rel_attr}">有効/無効</button><button type="button" class="v2-btn v2-touch-44" data-v2-mgr-action="quarantine" data-v2-ext="{ext}" data-release-id="{rel_attr}">隔離</button><button type="button" class="v2-btn v2-touch-44" data-v2-mgr-action="revoke" data-v2-ext="{ext}" data-release-id="{rel_attr}">失効</button></div></li>"#
            );
        }
        html.push_str("</ul>");
    }

    html.push_str(r#"<div class="v2-marketplace" role="region" aria-label="UI 拡張マーケットプレイス"><h4>UI 拡張パッケージ</h4>"#);
    if state.marketplace_packages.is_empty() {
        html.push_str(r#"<div class="v2-empty-state">利用可能な UI 拡張パッケージはまだありません。スキルや MCP プロバイダは上部の「マーケットプレイス」「MCP」タブから管理できます。</div>"#);
    } else {
        html.push_str(r#"<ul class="v2-marketplace-list" role="list">"#);
        for pkg in &state.marketplace_packages {
            let ext = escape_html(&pkg.extension_id);
            let ver = escape_html(&pkg.version);
            let vis = escape_html(&pkg.visibility);
            let pub_name = escape_html(&pkg.publisher);
            let _ = write!(
                html,
                r#"<li class="v2-marketplace-pkg" data-v2-ext="{ext}" data-visibility="{vis}"><span><strong>{ext}</strong> v{ver}（{pub_name}）</span><button type="button" class="v2-btn v2-btn-primary v2-touch-44" data-v2-mgr-action="install-pkg" data-pkg-id="{}">導入</button></li>"#,
                HtmlEscaped(&pkg.id)
            );
        }
        html.push_str("</ul>");
    }
    html.push_str("</div></section>");
    html
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeModeBisectWebState {
    pub safe_mode_active: bool,
    pub consecutive_failures: u32,
    pub reason: Option<String>,
    pub bisect_active: bool,
    pub bisect_testing_extensions: Vec<String>,
    pub bisect_culprit: Option<String>,
}

#[must_use]
pub fn render_safe_mode_bisect_html(state: &SafeModeBisectWebState) -> String {
    let reason =
        escape_html(state.reason.as_deref().unwrap_or(
            "標準 UI 保護リカバリが待機中です（問題発生時にいつでも安全に復旧できます）",
        ));
    let section_role =
        if state.safe_mode_active || state.bisect_active || state.bisect_culprit.is_some() {
            "alert"
        } else {
            "region"
        };
    let mut html = format!(
        r#"<section class="v2-safe-mode" data-protected-shell="true" role="{section_role}" aria-label="セーフモードと拡張機能バイセクト"><div class="v2-card-head"><div><h3>セーフモード・拡張機能バイセクト</h3><p class="v2-card-desc" data-failures="{}">{reason}</p></div></div><div class="v2-safe-actions"><button type="button" class="v2-btn v2-touch-44" data-v2-safe-action="restore-standard">標準 UI に戻す</button><button type="button" class="v2-btn v2-touch-44" data-v2-safe-action="rollback-lkg">安定版 (LKG) にロールバック</button></div>"#,
        state.consecutive_failures
    );

    if state.bisect_active {
        html.push_str(r#"<div class="v2-bisect-panel" role="region" aria-label="拡張機能バイセクト"><h4>原因切り分け（バイセクト）実行中</h4><ul role="list">"#);
        for ext in &state.bisect_testing_extensions {
            let _ = write!(html, r#"<li>{}</li>"#, HtmlEscaped(ext));
        }
        html.push_str(
            r#"</ul><div class="v2-bisect-controls"><button type="button" class="v2-btn v2-touch-44" data-v2-bisect-action="good">正常とマーク</button><button type="button" class="v2-btn v2-touch-44" data-v2-bisect-action="bad">異常とマーク</button><button type="button" class="v2-btn v2-touch-44" data-v2-bisect-action="abort">バイセクト中止</button></div></div>"#,
        );
    }

    if let Some(culprit) = &state.bisect_culprit {
        let safe = escape_html(culprit);
        let _ = write!(
            html,
            r#"<div class="v2-bisect-culprit" data-culprit="{safe}">原因の拡張機能を特定: <strong>{safe}</strong></div>"#
        );
    }

    html.push_str("</section>");
    html
}

// =============================================================================
// 4. Unified Web Platform 2.0 Runtime (Wired into WebAppController)
// =============================================================================

#[derive(Debug, Clone)]
pub struct WebCustomizationV2Runtime {
    pub candidates: Vec<ExtensionCandidate>,
    pub composition_plan: CompositionPlan,
    pub resolved_theme_v2: ResolvedThemeV2,
    pub applied_cssom: BTreeMap<String, String>,
    pub studio: StudioV2WebState,
    pub manager: ExtensionManagerWebState,
    pub safe_mode: SafeModeBisectWebState,
    pub host_mutations: Vec<WebHostMutation>,
    pub viewport_width_px: u32,
    pub device_id: String,
    /// Concurrency-protected Trusted Shell confirmation state (R12-01).
    pub pending_confirmation_state: PendingConfirmationState<PendingCapabilityConfirmation>,
    /// Scoped declarative form input store preventing cross-talk across surfaces/actions/messages (R12-02).
    pub form_store: DeclarativeFormStore,
    /// Last logical capability operation identity (`operation_id` separated from `confirmation_token`) (R12-03).
    pub last_operation_identity: Option<CapabilityOperationIdentity>,
    /// Last retrieved capability idempotency receipt payload (R12-03).
    pub last_capability_receipt: Option<serde_json::Value>,
    /// Isolated per-extension data bindings populated by server capability results (R11-02).
    pub extension_data_models: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    /// Isolated per-(extension_id, MessageExtensionScopeKey) bindings for message slots (R11-03).
    pub message_scoped_bindings:
        BTreeMap<(String, MessageExtensionScopeKey), BTreeMap<String, serde_json::Value>>,
    /// Live per-extension watchdog enforcing isolation vs global Safe Mode (R11-04 / R12-05).
    pub watchdog: ExtensionWatchdog,
    /// Throttled telemetry sampler gating live per-extension phase timing checks (R11-04 / R12-05).
    pub telemetry_sampler: WatchdogTelemetrySampler,
    /// Last executed local UI effect (e.g. composer insert / navigation) for verification (R11-02).
    pub last_local_ui_effect: Option<LocalUiActionEffect>,
}

impl Default for WebCustomizationV2Runtime {
    fn default() -> Self {
        Self::new_empty()
    }
}

impl WebCustomizationV2Runtime {
    /// Clean production startup with zero seed extensions (all 16 slots default to standard UI).
    #[must_use]
    pub fn new_empty() -> Self {
        let ctx = CompositionContext {
            platform: "web".to_string(),
            ..Default::default()
        };
        let plan = CompatibilityEngine::compose(&[], &ctx);
        let (resolved_theme_v2, _) =
            resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
        Self {
            candidates: Vec::new(),
            composition_plan: plan,
            resolved_theme_v2,
            applied_cssom: BTreeMap::new(),
            studio: StudioV2WebState::default(),
            manager: ExtensionManagerWebState::default(),
            safe_mode: SafeModeBisectWebState::default(),
            host_mutations: Vec::new(),
            viewport_width_px: 1280,
            device_id: "web-browser-default".to_string(),
            pending_confirmation_state: PendingConfirmationState::new(),
            form_store: DeclarativeFormStore::new(),
            last_operation_identity: None,
            last_capability_receipt: None,
            extension_data_models: BTreeMap::new(),
            message_scoped_bindings: BTreeMap::new(),
            watchdog: ExtensionWatchdog::new(
                ExtensionQuota::default(),
                GlobalWatchdogBudget::default(),
            ),
            telemetry_sampler: WatchdogTelemetrySampler::default(),
            last_local_ui_effect: None,
        }
    }

    /// Loads and composes all 6 reference extensions on the `web` platform (verified against CUI-T18).
    pub fn load_reference_extensions(
        &mut self,
        cui_t18: &CuiT18Policy,
    ) -> Result<&CompositionPlan, CuiT18Violation> {
        let cands = all_reference_extension_candidates();
        for cand in &cands {
            cui_t18.verify_declarative_manifest_v2(&cand.manifest)?;
        }
        let ctx = CompositionContext {
            platform: "web".to_string(),
            ..Default::default()
        };
        self.composition_plan = CompatibilityEngine::compose(&cands, &ctx);
        self.candidates = cands;
        Ok(&self.composition_plan)
    }

    /// Re-resolves Theme v2 with an optional active theme patch and device overrides.
    pub fn update_theme_v2(
        &mut self,
        active_theme: Option<&ThemeLayerPatchV2>,
        device_overrides: Option<&ThemeLayerPatchV2>,
        system_prefers_dark: bool,
    ) -> &ResolvedThemeV2 {
        let (resolved, _) = resolve_theme_v2(
            &SemanticTokensV2::builtin_dark(),
            active_theme,
            device_overrides,
            None,
            system_prefers_dark,
        );
        self.resolved_theme_v2 = resolved;
        &self.resolved_theme_v2
    }

    /// Renders all 16 Web DOM slots for the active Platform 2.0 composition.
    #[must_use]
    pub fn render_slots_html(&self) -> String {
        render_all_16_slots_html(&self.composition_plan, &self.candidates)
    }

    /// Checks whether a host mutation target is protected (always immutable).
    fn is_protected_host_target(target_id: &str) -> bool {
        let lower = target_id.to_ascii_lowercase();
        lower.starts_with("protected.")
            || lower.starts_with("trusted_shell.")
            || lower.contains("emergency_stop")
            || lower.contains("approval")
    }

    /// Resolves the installed artifact SHA-256 digest for a specific extension/release (P1-2 / P1-3).
    /// Never falls back to an unrelated Studio draft digest.
    #[must_use]
    pub fn resolve_extension_artifact_sha256(
        &self,
        extension_id: &str,
        release_id: Option<&str>,
    ) -> Option<String> {
        if let Some(rid) = release_id
            && !rid.is_empty()
            && let Some(sha) = self.manager.release_digests_by_release_id.get(rid)
            && !sha.is_empty()
        {
            return Some(sha.clone());
        }
        if let Some(inst) = self
            .manager
            .installations
            .iter()
            .find(|i| i.extension_id == extension_id)
            && let Some(active_rid) = inst.active_release_id.as_deref()
            && let Some(sha) = self.manager.release_digests_by_release_id.get(active_rid)
            && !sha.is_empty()
        {
            return Some(sha.clone());
        }
        if let Some(sha) = self.manager.release_digests_by_extension.get(extension_id)
            && !sha.is_empty()
        {
            return Some(sha.clone());
        }
        if let Some(cand) = self.candidates.iter().find(|c| {
            c.manifest.extension_id == extension_id
                || release_id.is_some_and(|rid| c.release_id == rid)
        }) && !cand.artifact_sha256.is_empty()
        {
            return Some(cand.artifact_sha256.clone());
        }
        None
    }

    /// Renders a single stable slot for placement at its real product UI anchor (R10-05 + Reviewer B P1-5).
    /// Applies non-protected `host_mutations` (`append`, `insert`, `move`, `hide`, `replace`) targeting this slot
    /// while skipping any protected target IDs.
    #[must_use]
    pub fn render_slot_for_anchor(&self, slot: SlotId) -> String {
        self.render_slot_for_anchor_timed(slot).0
    }

    fn render_slot_for_anchor_timed(
        &self,
        slot: SlotId,
    ) -> (String, Vec<(String, f64, usize, usize)>) {
        let slot_name = escape_html(slot.as_str());
        if self.safe_mode.safe_mode_active {
            return (
                format!(
                    r#"<section class="v2-slot" data-slot="{slot_name}" data-standard-ui="true" data-safe-mode="true" role="region" aria-label="Slot {slot_name}"></section>"#
                ),
                Vec::new(),
            );
        }

        let slot_mutations: Vec<&WebHostMutation> = self
            .host_mutations
            .iter()
            .filter(|m| {
                !Self::is_protected_host_target(&m.target_id)
                    && (m.target_id == slot.as_str()
                        || m.target_id.starts_with(&format!("{}.", slot.as_str())))
            })
            .collect();

        if let Some(last_mut) = slot_mutations.last() {
            if last_mut.op == WebHostMutationOp::Hide {
                return (
                    format!(
                        r#"<section class="v2-slot" data-slot="{slot_name}" data-host-mutated="hide" hidden role="region" aria-label="Slot {slot_name}"></section>"#
                    ),
                    Vec::new(),
                );
            }
            if last_mut.op == WebHostMutationOp::Replace {
                let ext_t0 = monotonic_now_ms();
                let ext = escape_html(&last_mut.extension_id);
                let label = escape_html(
                    last_mut
                        .payload_label
                        .as_deref()
                        .unwrap_or("Replaced slot content"),
                );
                let html = format!(
                    r#"<section class="v2-slot" data-slot="{slot_name}" data-standard-ui="false" data-host-mutated="replace" role="region" aria-label="Slot {slot_name}"><div class="v2-host-mutation" data-v2-ext="{ext}" data-host-op="replace"><span class="v2-provenance-badge">[Extension: {ext}]</span><span>{label}</span></div></section>"#
                );
                let ext_html_ms = (monotonic_now_ms() - ext_t0).max(0.0);
                return (
                    html,
                    vec![(last_mut.extension_id.clone(), ext_html_ms, 1, 0)],
                );
            }
        }

        let mut plan_owned = self.composition_plan.clone();
        // Apply `Move` mutations by prioritizing the moved extension's contribution first in the slot plan
        if let Some(slot_plan) = plan_owned.slot_plans.get_mut(&slot) {
            for m in &slot_mutations {
                if m.op == WebHostMutationOp::Move
                    && let Some(pos) = slot_plan
                        .visible
                        .iter()
                        .position(|c| c.extension_id == m.extension_id)
                {
                    let moved = slot_plan.visible.remove(pos);
                    slot_plan.visible.insert(0, moved);
                }
            }
        }

        let (base_html, mut per_ext_timings) =
            self.render_slot_with_bindings_and_watchdog_timed(slot, &plan_owned, None);
        if slot_mutations.is_empty() {
            return (base_html, per_ext_timings);
        }

        let mut inserts = String::new();
        let mut appends = String::new();
        let mut has_move = false;
        for m in &slot_mutations {
            let mut_t0 = monotonic_now_ms();
            let ext = escape_html(&m.extension_id);
            let label = escape_html(m.payload_label.as_deref().unwrap_or(&m.target_id));
            match m.op {
                WebHostMutationOp::Insert => {
                    let _ = write!(
                        inserts,
                        r#"<div class="v2-host-mutation" data-v2-ext="{ext}" data-host-op="insert"><span class="v2-provenance-badge">[Extension: {ext}]</span><span>{label}</span></div>"#
                    );
                    let mut_ms = (monotonic_now_ms() - mut_t0).max(0.0);
                    if let Some(existing) = per_ext_timings
                        .iter_mut()
                        .find(|(id, _, _, _)| id == &m.extension_id)
                    {
                        existing.1 += mut_ms;
                        existing.2 += 1;
                    } else {
                        per_ext_timings.push((m.extension_id.clone(), mut_ms, 1, 0));
                    }
                }
                WebHostMutationOp::Append => {
                    let _ = write!(
                        appends,
                        r#"<div class="v2-host-mutation" data-v2-ext="{ext}" data-host-op="append"><span class="v2-provenance-badge">[Extension: {ext}]</span><span>{label}</span></div>"#
                    );
                    let mut_ms = (monotonic_now_ms() - mut_t0).max(0.0);
                    if let Some(existing) = per_ext_timings
                        .iter_mut()
                        .find(|(id, _, _, _)| id == &m.extension_id)
                    {
                        existing.1 += mut_ms;
                        existing.2 += 1;
                    } else {
                        per_ext_timings.push((m.extension_id.clone(), mut_ms, 1, 0));
                    }
                }
                WebHostMutationOp::Move => {
                    has_move = true;
                }
                WebHostMutationOp::Hide | WebHostMutationOp::Replace => {}
            }
        }

        let mut out = base_html;
        if has_move {
            out = out.replacen(
                r#"class="v2-slot""#,
                r#"class="v2-slot" data-host-mutated="move""#,
                1,
            );
        }
        if !inserts.is_empty()
            && let Some(open_end) = out.find('>')
        {
            out.insert_str(open_end + 1, &inserts);
        }
        if !appends.is_empty()
            && let Some(close_pos) = out.rfind("</section>")
        {
            out.insert_str(close_pos, &appends);
        }
        (out, per_ext_timings)
    }

    pub fn set_viewport_width_px(&mut self, width_px: u32) {
        self.viewport_width_px = width_px.max(320);
    }

    #[must_use]
    pub fn is_narrow_viewport(&self) -> bool {
        self.viewport_width_px < 900
    }

    /// Applies a non-protected host mutation; strictly rejects `protected.*` and `trusted_shell.*`.
    pub fn apply_host_mutation(&mut self, mutation: WebHostMutation) -> Result<(), String> {
        if Self::is_protected_host_target(&mutation.target_id) {
            return Err(format!(
                "Protected host target '{}' cannot be mutated by extensions",
                mutation.target_id
            ));
        }
        self.host_mutations.push(mutation);
        Ok(())
    }

    /// Restores standard host UI by clearing all applied host mutations.
    pub fn restore_standard_host_mutations(&mut self) {
        self.host_mutations.clear();
    }

    /// Renders a single slot using live per-extension bindings (and optional message-scoped bindings)
    /// while measuring each extension's own HTML generation time individually (R12-05 — zero equal-split).
    fn render_slot_with_bindings_and_watchdog_timed(
        &self,
        slot: SlotId,
        plan: &CompositionPlan,
        msg_ctx: Option<(&MessageExtensionScopeKey, &str)>,
    ) -> (String, Vec<(String, f64, usize, usize)>) {
        let mut surfaces_by_key: HashMap<(&str, &str), &SurfaceV2> = HashMap::new();
        for cand in &self.candidates {
            for surf in &cand.manifest.surfaces {
                surfaces_by_key.insert(
                    (
                        cand.manifest.extension_id.as_str(),
                        surf.surface_id.as_str(),
                    ),
                    surf,
                );
            }
        }
        let Some(slot_plan) = plan.slot_plans.get(&slot) else {
            let slot_name = escape_html(slot.as_str());
            return (
                format!(
                    r#"<section class="v2-slot" data-slot="{slot_name}" data-standard-ui="true" role="region" aria-label="Slot {slot_name}"></section>"#
                ),
                Vec::new(),
            );
        };
        let slot_name = escape_html(slot_plan.slot.as_str());
        let std_flag = if slot_plan.using_standard_ui {
            "true"
        } else {
            "false"
        };
        let mut out = format!(
            r#"<section class="v2-slot" data-slot="{slot_name}" data-standard-ui="{std_flag}" role="region" aria-label="Slot {slot_name}">"#
        );
        let mut per_ext_timings: Vec<(String, f64, usize, usize)> = Vec::new();
        let msg_id_opt = msg_ctx.map(|(sk, _)| sk.message_id.as_str());
        let msg_scope_str = msg_ctx.map(|(sk, _)| sk.canonical_id());
        for contrib in &slot_plan.visible {
            let ext_id = contrib.extension_id.as_str();
            let safe_ext = escape_html(ext_id);
            let safe_prov = escape_html(&contrib.provenance_display_name);
            if self.watchdog.is_extension_quarantined(ext_id) {
                let _ = write!(
                    out,
                    r#"<div class="v2-quarantined-badge" data-v2-ext="{safe_ext}" data-watchdog-state="quarantined" role="alert" aria-live="polite"><span>[Quarantined / 隔離中: {safe_prov}]</span><button type="button" class="v2-btn v2-touch-44" data-v2-watchdog-recover="{safe_ext}" aria-label="Re-enable {safe_prov} / 再有効化">Re-enable / 再有効化</button></div>"#
                );
                continue;
            }
            if let Some(surf) = resolve_surface_for_contribution(
                contrib,
                slot_plan.slot,
                &surfaces_by_key,
                &self.candidates,
            ) {
                let ext_t0 = monotonic_now_ms();
                let ext_bindings = self.extension_data_models.get(ext_id);
                let msg_bindings = msg_ctx.and_then(|(scope_key, _)| {
                    self.message_scoped_bindings
                        .get(&(ext_id.to_string(), scope_key.clone()))
                });
                let projected = project_surface_with_bindings(surf, ext_bindings, msg_bindings);
                let rendered = render_surface_v2_html_for_slot_scoped(
                    &projected,
                    ext_id,
                    &contrib.provenance_display_name,
                    Some(slot_plan.slot),
                    msg_id_opt,
                    msg_scope_str.as_deref(),
                    Some(&self.form_store),
                );
                let ext_html_ms = (monotonic_now_ms() - ext_t0).max(0.0);
                let node_count = projected.nodes.len().max(1);
                let expr_ops = projected
                    .nodes
                    .iter()
                    .filter(|n| {
                        n.when.is_some() || n.props.as_ref().is_some_and(|p| p.contains_key("expr"))
                    })
                    .count();
                per_ext_timings.push((ext_id.to_string(), ext_html_ms, node_count, expr_ops));
                if let Some((scope_key, role)) = msg_ctx {
                    let safe_mid = escape_html(&scope_key.message_id);
                    let safe_role = escape_html(role);
                    let safe_scope = escape_html(&scope_key.canonical_id());
                    let _ = write!(
                        out,
                        r#"<div class="v2-msg-ext-item" data-v2-ext="{safe_ext}" data-v2-message-id="{safe_mid}" data-v2-message-role="{safe_role}" data-v2-scope-key="{safe_scope}">{rendered}</div>"#
                    );
                } else {
                    out.push_str(&rendered);
                }
            } else {
                let ext_t0 = monotonic_now_ms();
                let rel_id = self
                    .candidates
                    .iter()
                    .find(|c| c.manifest.extension_id == ext_id)
                    .map(|c| c.release_id.as_str());
                out.push_str(&render_missing_surface_banner_html(
                    ext_id,
                    &contrib.provenance_display_name,
                    contrib.surface_id.as_deref(),
                    Some(slot_plan.slot.as_str()),
                    rel_id,
                    Some("Surface missing from active extension candidate"),
                ));
                let ext_html_ms = (monotonic_now_ms() - ext_t0).max(0.0);
                per_ext_timings.push((ext_id.to_string(), ext_html_ms, 1, 0));
            }
        }
        if !slot_plan.overflow.is_empty() {
            let _ = write!(
                out,
                r#"<details class="v2-slot-overflow"><summary class="v2-touch-44">More ({})</summary><ul>"#,
                slot_plan.overflow.len()
            );
            for ov in &slot_plan.overflow {
                let ext = escape_html(&ov.extension_id);
                let prov = escape_html(&ov.provenance_display_name);
                let _ = write!(
                    out,
                    r#"<li class="v2-overflow-item v2-touch-44" data-v2-ext="{ext}">[Extension: {prov}]</li>"#
                );
            }
            out.push_str("</ul></details>");
        }
        out.push_str("</section>");
        (out, per_ext_timings)
    }

    fn render_slot_with_bindings_and_watchdog(
        &self,
        slot: SlotId,
        plan: &CompositionPlan,
        msg_ctx: Option<(&MessageExtensionScopeKey, &str)>,
    ) -> String {
        self.render_slot_with_bindings_and_watchdog_timed(slot, plan, msg_ctx)
            .0
    }

    /// Renders a per-message contextual extension slot (`chat.message.actions` or `chat.message.footer`)
    /// strictly scoped to `MessageExtensionScopeKey` so multiple messages never cross-talk (R11-03).
    #[must_use]
    pub fn render_message_slot_html(
        &self,
        slot: SlotId,
        session_epoch: u64,
        chat_id: &str,
        message_id: &str,
        message_role: &str,
    ) -> String {
        if self.safe_mode.safe_mode_active {
            return String::new();
        }
        let Some(slot_plan) = self.composition_plan.slot_plans.get(&slot) else {
            return String::new();
        };
        if slot_plan.visible.is_empty() {
            return String::new();
        }
        let scope_key = MessageExtensionScopeKey::new(session_epoch, chat_id, message_id);
        let safe_slot = escape_html(slot.as_str());
        let safe_mid = escape_html(message_id);
        let safe_role = escape_html(message_role);
        let safe_scope = escape_html(&scope_key.canonical_id());
        let inner = self.render_slot_with_bindings_and_watchdog(
            slot,
            &self.composition_plan,
            Some((&scope_key, message_role)),
        );
        format!(
            r#"<div class="v2-msg-slot" data-msg-slot="{safe_slot}" data-v2-message-id="{safe_mid}" data-v2-message-role="{safe_role}" data-v2-scope-key="{safe_scope}">{inner}</div>"#
        )
    }

    /// Renders a slot at its product anchor while recording each extension's own measured
    /// `ir_or_html_ms` separately from `frame_ms` (R12-05 — zero equal-split attribution).
    pub fn render_slot_for_anchor_instrumented(
        &mut self,
        slot: SlotId,
        now_ms: u64,
        flags: TelemetryContextFlags,
    ) -> String {
        if self.safe_mode.safe_mode_active {
            return self.render_slot_for_anchor(slot);
        }

        let frame_t0 = monotonic_now_ms();
        let (html, per_ext_timings) = self.render_slot_for_anchor_timed(slot);
        let frame_ms = (monotonic_now_ms() - frame_t0).max(0.0);

        for (ext_id, ir_or_html_ms, nodes, expr_ops) in per_ext_timings {
            let timing = ExtensionRenderPhaseTiming::new(ir_or_html_ms, 0.0, frame_ms);
            let _ =
                self.record_extension_phase_sample(&ext_id, now_ms, timing, nodes, expr_ops, flags);
        }
        html
    }

    /// Records a per-extension real phase timing sample (`ir_or_html_ms`, `dom_apply_ms`, `frame_ms`)
    /// into `WatchdogTelemetrySampler::record_extension_phase_sample_with_counts` (R12-05).
    pub fn record_extension_phase_sample(
        &mut self,
        ext_id: &str,
        now_ms: u64,
        timing: ExtensionRenderPhaseTiming,
        nodes: usize,
        expr_ops: usize,
        flags: TelemetryContextFlags,
    ) -> TelemetrySampleOutcome {
        let outcome = self
            .telemetry_sampler
            .record_extension_phase_sample_with_counts(
                &mut self.watchdog,
                ext_id,
                now_ms,
                timing,
                nodes,
                expr_ops,
                flags,
            );
        let _ = self.watchdog.evaluate_global_cascade(
            DEFAULT_GLOBAL_CASCADE_QUARANTINE_THRESHOLD,
            self.safe_mode.consecutive_failures,
        );
        if self.watchdog.is_global_safe_mode() {
            self.safe_mode.safe_mode_active = true;
            self.safe_mode.reason =
                Some("Global Safe Mode triggered by multi-extension watchdog cascade".to_string());
        }
        outcome
    }

    /// Records a live render telemetry sample for `ext_id`, respecting `TelemetryContextFlags`
    /// so background tabs, low-power mode, or OS stalls never falsely blame an extension (R11-04 / R12-05).
    pub fn record_extension_render_sample(
        &mut self,
        ext_id: &str,
        now_ms: u64,
        render_ms: f64,
        nodes: usize,
        expr_ops: usize,
        flags: TelemetryContextFlags,
    ) -> TelemetrySampleOutcome {
        self.record_extension_phase_sample(
            ext_id,
            now_ms,
            ExtensionRenderPhaseTiming::new(render_ms, 0.0, render_ms),
            nodes,
            expr_ops,
            flags,
        )
    }

    /// Explicitly recovers a single quarantined extension without touching other extensions (R11-04).
    pub fn recover_quarantined_extension(&mut self, ext_id: &str) -> bool {
        self.telemetry_sampler.reset_extension(ext_id);
        self.watchdog.recover_extension(ext_id)
    }

    /// Returns true if a Trusted Shell capability confirmation dialog is currently open.
    #[must_use]
    pub fn has_pending_confirmation(&self) -> bool {
        self.pending_confirmation_state.is_pending()
    }

    /// Returns the monotonic confirmation generation for concurrency protection (R12-01).
    #[must_use]
    pub const fn active_confirmation_generation(&self) -> u64 {
        self.pending_confirmation_state.generation()
    }

    /// Opens a concurrency-protected Trusted Shell confirmation modal (R12-01 / R12-03).
    /// Rejects silent overwrite with `Err(ConfirmationGuardError::AlreadyPending)` if one is already open.
    pub fn open_pending_confirmation(
        &mut self,
        challenge: CapabilityConfirmChallenge,
        payload: serde_json::Value,
        session_epoch: u64,
        message_scope: Option<MessageExtensionScopeKey>,
        operation_id: Option<String>,
    ) -> Result<u64, ConfirmationGuardError> {
        let resolved_op_id = operation_id
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                challenge
                    .operation_id
                    .clone()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| format!("v2-op-{}", challenge.challenge_id));
        let op_identity = CapabilityOperationIdentity::new(resolved_op_id).unwrap_or_else(|_| {
            CapabilityOperationIdentity {
                operation_id: format!("v2-op-{}", challenge.challenge_id),
                confirmation_token: None,
            }
        });
        let preview = resolve_confirmation_preview(&challenge, &payload);
        let pending = PendingCapabilityConfirmation {
            challenge,
            payload,
            session_epoch,
            message_scope,
            operation_identity: op_identity.clone(),
            preview,
            in_flight: false,
            error: None,
        };
        let generation = self.pending_confirmation_state.open(pending)?;
        self.studio.pending_operation = None;
        self.last_operation_identity = Some(op_identity);
        Ok(generation)
    }

    /// Stores a server-issued 409 confirmation challenge to open the Trusted Shell modal (R11-01 / R12-01).
    pub fn set_pending_confirmation(
        &mut self,
        challenge: CapabilityConfirmChallenge,
        payload: serde_json::Value,
        session_epoch: u64,
        message_scope: Option<MessageExtensionScopeKey>,
    ) {
        let _ =
            self.open_pending_confirmation(challenge, payload, session_epoch, message_scope, None);
    }

    /// Marks the active confirmation as in-flight after verifying generation and blocking double-confirm (R12-01).
    pub fn begin_confirm_pending(
        &mut self,
        expected_generation: u64,
    ) -> Result<PendingCapabilityConfirmation, ConfirmationGuardError> {
        let _ = self
            .pending_confirmation_state
            .begin_confirm(expected_generation)?;
        if let Some(active) = self.pending_confirmation_state.active.as_mut() {
            active.in_flight = true;
            active.error = None;
            Ok(active.clone())
        } else {
            Err(ConfirmationGuardError::NoPendingConfirmation)
        }
    }

    /// Completes and clears the active confirmation only if `generation` matches (R12-01).
    pub fn complete_pending_confirmation(
        &mut self,
        generation: u64,
    ) -> Result<PendingCapabilityConfirmation, ConfirmationGuardError> {
        self.pending_confirmation_state.complete(generation)
    }

    /// Releases the in-flight lock and records an error only if `generation` matches (drops stale responses) (R12-01).
    pub fn fail_pending_confirmation(
        &mut self,
        generation: u64,
        err: impl Into<String>,
    ) -> Result<(), ConfirmationGuardError> {
        self.pending_confirmation_state.fail_in_flight(generation)?;
        if let Some(active) = self.pending_confirmation_state.active.as_mut() {
            active.in_flight = false;
            active.error = Some(err.into());
        }
        Ok(())
    }

    /// Dismisses the Trusted Shell confirmation modal and advances monotonic generation (R11-01 / R12-01).
    pub fn cancel_pending_confirmation(&mut self) {
        let _ = self.pending_confirmation_state.cancel();
        self.studio.pending_operation = None;
    }

    /// Purges all pending confirmations, declarative form inputs, and session-scoped bindings on logout (R12-01 / R12-02).
    pub fn purge_on_logout(&mut self) {
        self.pending_confirmation_state.purge_on_logout();
        self.form_store.clear();
        self.extension_data_models.clear();
        self.message_scoped_bindings.clear();
        self.last_operation_identity = None;
        self.last_capability_receipt = None;
        self.studio.pending_operation = None;
    }

    /// Writes a scoped declarative form control value into `DeclarativeFormStore` (R12-02).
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

    /// Collects all scoped declarative form inputs for `(surface_id, extension_id, action_id, message_scope)` (R12-02).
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

    /// Resolves the `surface_id` owning `action_or_cap_id` for `extension_id` (R12-02).
    #[must_use]
    pub fn find_action_surface_id(
        &self,
        extension_id: &str,
        action_or_cap_id: &str,
    ) -> Option<String> {
        let cand = self
            .candidates
            .iter()
            .find(|c| c.manifest.extension_id == extension_id)?;
        for surf in &cand.manifest.surfaces {
            if surf.actions.iter().any(|a| {
                a.id == action_or_cap_id || a.capability.as_deref() == Some(action_or_cap_id)
            }) {
                return Some(surf.surface_id.clone());
            }
        }
        cand.manifest.surfaces.first().map(|s| s.surface_id.clone())
    }

    /// Renders the Trusted Shell confirmation modal HTML (empty when no challenge is pending).
    #[must_use]
    pub fn render_confirm_modal_html(&self) -> String {
        render_trusted_confirm_modal_html_with_guard(
            self.pending_confirmation_state.active(),
            self.pending_confirmation_state.generation(),
            self.pending_confirmation_state.is_in_flight(),
        )
    }

    /// Looks up a declarative `UiActionV2` by `action_id` or `capability` within `extension_id`.
    #[must_use]
    pub fn find_action_def(
        &self,
        extension_id: &str,
        action_or_cap_id: &str,
    ) -> Option<&UiActionV2> {
        let cand = self
            .candidates
            .iter()
            .find(|c| c.manifest.extension_id == extension_id)?;
        for surf in &cand.manifest.surfaces {
            if let Some(act) = surf.actions.iter().find(|a| {
                a.id == action_or_cap_id || a.capability.as_deref() == Some(action_or_cap_id)
            }) {
                return Some(act);
            }
        }
        None
    }

    /// Resolves a clicked declarative action or read-only capability into a typed local UI effect
    /// or typed server capability payload (never a blind `{}`) via `client_core::resolve_capability_execution_target` (R11-02).
    pub fn resolve_action_for_extension(
        &self,
        extension_id: &str,
        action_or_cap_id: &str,
        ctx: &UiActionExecutionContext,
    ) -> Result<CapabilityExecutionTarget, String> {
        let action_def = self.find_action_def(extension_id, action_or_cap_id);
        let capability_id = action_def
            .and_then(|a| a.capability.as_deref().or(a.target.as_deref()))
            .unwrap_or(action_or_cap_id);
        let mut norm_ctx = ctx.clone();
        // Backend validates `usage.summary.read` window against ("day", "week", "month").
        if capability_id == "usage.summary.read" {
            let valid = norm_ctx
                .form_inputs
                .get("window")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|w| matches!(w, "day" | "week" | "month"));
            if !valid {
                norm_ctx
                    .form_inputs
                    .insert("window".to_string(), serde_json::json!("day"));
            }
        }
        resolve_capability_execution_target(capability_id, action_def, &norm_ctx)
    }

    /// Reflects a 2xx server capability result into ONLY the invoking extension's permitted
    /// data bindings (or per-message `MessageExtensionScopeKey` bindings for `chat.message.translate`) (R11-02 / R11-03).
    pub fn apply_capability_result(
        &mut self,
        extension_id: &str,
        capability_id: &str,
        result_val: &serde_json::Value,
        scope_key: Option<&MessageExtensionScopeKey>,
    ) -> Result<Vec<String>, String> {
        let mut normalized = result_val.clone();
        if let Some(obj) = normalized.as_object_mut() {
            if !obj.contains_key("contextUsedPct")
                && let Some(v) = obj
                    .get("utilizationPct")
                    .or_else(|| obj.get("usagePercent"))
                    .cloned()
            {
                obj.insert("contextUsedPct".to_string(), v);
            }
            if !obj.contains_key("totalTokens")
                && let Some(v) = obj.get("runTokensUsed").cloned()
            {
                obj.insert("totalTokens".to_string(), v);
            }
        }

        let ext_model = self
            .extension_data_models
            .entry(extension_id.to_string())
            .or_default();
        let mut temp_msg_map: BTreeMap<
            MessageExtensionScopeKey,
            BTreeMap<String, serde_json::Value>,
        > = BTreeMap::new();
        if let Some(sk) = scope_key
            && let Some(existing) = self
                .message_scoped_bindings
                .get(&(extension_id.to_string(), sk.clone()))
        {
            temp_msg_map.insert(sk.clone(), existing.clone());
        }

        let updated = apply_capability_result_to_bindings(
            extension_id,
            capability_id,
            &normalized,
            ext_model,
            &mut temp_msg_map,
            scope_key,
        )?;

        for (sk, bindings) in temp_msg_map {
            self.message_scoped_bindings
                .insert((extension_id.to_string(), sk), bindings);
        }

        self.studio.pending_operation = None;
        self.studio.last_error = None;
        self.studio.last_status = Some(format!(
            "Capability {capability_id} updated {} ({} bindings)",
            extension_id,
            updated.len()
        ));
        Ok(updated)
    }

    /// Prunes stale per-message extension bindings when session epoch changes, chat switches,
    /// or messages are deleted (R11-03).
    pub fn prune_stale_message_bindings(
        &mut self,
        active_session_epoch: u64,
        active_chat_id: Option<&str>,
        valid_message_ids: &[&str],
    ) {
        self.message_scoped_bindings.retain(|(_, key), _| {
            if key.session_epoch != active_session_epoch {
                return false;
            }
            if let Some(cid) = active_chat_id
                && key.chat_id != cid
            {
                return false;
            }
            valid_message_ids.contains(&key.message_id.as_str())
        });
    }

    /// Marks an authoritative server request as in-flight (never claims success before 2xx).
    pub fn begin_pending(&mut self, op_label: &str) {
        self.studio.pending_operation = Some(op_label.to_string());
        self.studio.last_error = None;
    }

    /// Records a server failure and clears the pending flag without mutating authoritative state.
    pub fn fail_pending(&mut self, err: &str) {
        self.studio.pending_operation = None;
        self.studio.last_error = Some(err.to_string());
    }

    /// Reconciles `GET /v1/ui/v2/state` JSON payload into authoritative local state.
    pub fn reconcile_v2_state_json(&mut self, val: &serde_json::Value) -> Result<(), String> {
        self.studio.pending_operation = None;
        self.studio.last_error = None;
        if let Some(head_val) = val.get("head")
            && !head_val.is_null()
            && let Ok(head) = serde_json::from_value::<WorkspaceConfigHeadDto>(head_val.clone())
        {
            self.manager.head = Some(head);
        } else if val.get("configRevision").is_some()
            && let Ok(head) = serde_json::from_value::<WorkspaceConfigHeadDto>(val.clone())
        {
            self.manager.head = Some(head);
        }
        if let Some(inst_val) = val.get("installations")
            && let Ok(insts) =
                serde_json::from_value::<Vec<ExtensionInstallationDto>>(inst_val.clone())
        {
            self.manager.installations = insts;
        }
        if let Some(inst_arr) = val.get("installations").and_then(|v| v.as_array()) {
            for inst_v in inst_arr {
                let ext_id = inst_v
                    .get("extensionId")
                    .or_else(|| inst_v.get("extension_id"))
                    .and_then(|v| v.as_str());
                let rel_id = inst_v
                    .get("activeReleaseId")
                    .or_else(|| inst_v.get("active_release_id"))
                    .and_then(|v| v.as_str());
                let sha = inst_v
                    .get("artifactSha256")
                    .or_else(|| inst_v.get("activeArtifactSha256"))
                    .or_else(|| inst_v.get("artifact_sha256"))
                    .and_then(|v| v.as_str());
                if let Some(sha) = sha
                    && !sha.is_empty()
                {
                    if let Some(eid) = ext_id {
                        self.manager
                            .release_digests_by_extension
                            .insert(eid.to_string(), sha.to_string());
                    }
                    if let Some(rid) = rel_id {
                        self.manager
                            .release_digests_by_release_id
                            .insert(rid.to_string(), sha.to_string());
                    }
                }
            }
        }
        if let Some(snap_val) = val.get("activeSnapshot") {
            if let Some(sha) = snap_val
                .get("snapshotSha256")
                .or_else(|| snap_val.get("snapshot_sha256"))
                .and_then(|v| v.as_str())
            {
                self.manager.applied_snapshot_sha256 = Some(sha.to_string());
            }
            if let Some(active_rels) = snap_val
                .get("activeReleases")
                .or_else(|| snap_val.get("active_releases"))
                .and_then(|v| v.as_array())
            {
                for rel_v in active_rels {
                    let ext_id = rel_v
                        .get("extensionId")
                        .or_else(|| rel_v.get("extension_id"))
                        .and_then(|v| v.as_str());
                    let rel_id = rel_v
                        .get("releaseId")
                        .or_else(|| rel_v.get("id"))
                        .or_else(|| rel_v.get("release_id"))
                        .and_then(|v| v.as_str());
                    let sha = rel_v
                        .get("artifactSha256")
                        .or_else(|| rel_v.get("artifact_sha256"))
                        .and_then(|v| v.as_str());
                    if let Some(sha) = sha
                        && !sha.is_empty()
                    {
                        if let Some(eid) = ext_id {
                            self.manager
                                .release_digests_by_extension
                                .insert(eid.to_string(), sha.to_string());
                        }
                        if let Some(rid) = rel_id {
                            self.manager
                                .release_digests_by_release_id
                                .insert(rid.to_string(), sha.to_string());
                        }
                    }
                }
            }
        }
        if let Some(mp_val) = val.get("marketplacePackages")
            && let Ok(pkgs) = serde_json::from_value::<Vec<MarketplacePackageV2Dto>>(mp_val.clone())
        {
            self.manager.marketplace_packages = pkgs;
        }

        // Reconstruct active declarative candidates from activeManifests or activeSnapshot.manifests
        let mut next_candidates: Vec<ExtensionCandidate> = Vec::new();
        let manifest_slice = val
            .get("activeManifests")
            .and_then(|m| m.as_array())
            .or_else(|| {
                val.get("activeSnapshot")
                    .and_then(|s| s.get("manifests"))
                    .and_then(|m| m.as_array())
            });
        let ref_cands = all_reference_extension_candidates();
        if let Some(manifests) = manifest_slice {
            for m_val in manifests {
                if let Some(mut manifest) = parse_server_manifest_v2(m_val) {
                    let has_interactive_or_bound_surface = manifest.surfaces.iter().any(|s| {
                        !s.actions.is_empty()
                            || s.data_model.as_ref().is_some_and(|dm| !dm.is_empty())
                    });
                    if !has_interactive_or_bound_surface
                        && let Some(ref_cand) = ref_cands
                            .iter()
                            .find(|rc| rc.manifest.extension_id == manifest.extension_id)
                    {
                        manifest = ref_cand.manifest.clone();
                    }
                    let ext_id = manifest.extension_id.clone();
                    let inst_opt = self
                        .manager
                        .installations
                        .iter()
                        .find(|i| i.extension_id == ext_id);
                    let enabled = inst_opt.is_none_or(|i| i.enabled && !i.quarantined);
                    let rel_id = inst_opt
                        .and_then(|i| i.active_release_id.clone())
                        .unwrap_or_else(|| format!("rel-{ext_id}"));
                    let sha = self
                        .manager
                        .release_digests_by_release_id
                        .get(&rel_id)
                        .or_else(|| self.manager.release_digests_by_extension.get(&ext_id))
                        .cloned()
                        .unwrap_or_else(|| {
                            client_transport::sha256_hex(m_val.to_string().as_bytes())
                        });
                    self.manager
                        .release_digests_by_extension
                        .entry(ext_id.clone())
                        .or_insert_with(|| sha.clone());
                    self.manager
                        .release_digests_by_release_id
                        .entry(rel_id.clone())
                        .or_insert_with(|| sha.clone());
                    next_candidates.push(ExtensionCandidate::from_manifest(
                        rel_id, sha, manifest, enabled,
                    ));
                }
            }
        }
        // Hydrate any installed built-in reference extensions not already present in activeSnapshot.manifests
        for inst in &self.manager.installations {
            if next_candidates
                .iter()
                .any(|c| c.manifest.extension_id == inst.extension_id)
            {
                continue;
            }
            if let Some(ref_cand) = ref_cands
                .iter()
                .find(|rc| rc.manifest.extension_id == inst.extension_id)
            {
                let rel_id = inst
                    .active_release_id
                    .clone()
                    .unwrap_or_else(|| ref_cand.release_id.clone());
                let sha = self
                    .resolve_extension_artifact_sha256(&inst.extension_id, Some(&rel_id))
                    .unwrap_or_else(|| ref_cand.artifact_sha256.clone());
                next_candidates.push(ExtensionCandidate::from_manifest(
                    rel_id,
                    sha,
                    ref_cand.manifest.clone(),
                    inst.enabled && !inst.quarantined,
                ));
            }
        }

        if !next_candidates.is_empty() {
            self.candidates = next_candidates;
        } else {
            // Sync enabled/quarantined flags onto existing candidates
            for cand in &mut self.candidates {
                if let Some(inst) = self
                    .manager
                    .installations
                    .iter()
                    .find(|i| i.extension_id == cand.manifest.extension_id)
                {
                    cand.enabled = inst.enabled && !inst.quarantined;
                }
            }
        }
        let ctx = CompositionContext {
            platform: "web".to_string(),
            ..Default::default()
        };
        self.composition_plan = CompatibilityEngine::compose(&self.candidates, &ctx);
        let rev = self.manager.head.as_ref().map_or(0, |h| h.config_revision);
        let epoch = self.manager.head.as_ref().map_or(0, |h| h.revocation_epoch);
        self.studio.last_status = Some(format!(
            "サーバーと同期済み（リビジョン {rev}・エポック {epoch}・導入数 {}）",
            self.manager.installations.len()
        ));
        Ok(())
    }

    /// Reconciles `POST /v1/ui/v2/studio/generate` or `studio/patch` response into Studio state.
    pub fn reconcile_v2_generate_json(
        &mut self,
        val: &serde_json::Value,
        is_patch: bool,
    ) -> Result<String, String> {
        self.studio.pending_operation = None;
        self.studio.last_error = None;
        let rel = val.get("release").unwrap_or(val);
        let rel_id = rel
            .get("releaseId")
            .or_else(|| rel.get("id"))
            .or_else(|| rel.get("release_id"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| "server response missing releaseId".to_string())?
            .to_string();
        let sha = rel
            .get("artifactSha256")
            .or_else(|| rel.get("artifact_sha256"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let ext_id = rel
            .get("extensionId")
            .or_else(|| rel.get("extension_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        self.studio.candidate_release_id = Some(rel_id.clone());
        self.studio.base_release_id = Some(rel_id.clone());
        if !sha.is_empty() {
            self.studio.candidate_artifact_sha256 = Some(sha.clone());
            self.studio.expected_base_artifact_sha256 = Some(sha.clone());
            self.manager
                .release_digests_by_release_id
                .insert(rel_id.clone(), sha.clone());
            if let Some(eid) = &ext_id {
                self.manager
                    .release_digests_by_extension
                    .insert(eid.clone(), sha.clone());
            }
        }
        if ext_id.is_some() {
            self.studio.candidate_extension_id = ext_id;
        }
        self.studio.candidate_requested_capabilities = rel
            .get("permissions")
            .or_else(|| rel.get("requestedCapabilities"))
            .or_else(|| rel.get("manifest").and_then(|m| m.get("capabilities")))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        self.studio.approved_release_id = None;
        let verb = if is_patch { "Patched" } else { "Generated" };
        self.studio.diff_lines.push(format!(
            "{} release {rel_id} (sha256: {})",
            if is_patch { "~" } else { "+" },
            &sha[..sha.len().min(12)]
        ));
        self.studio.last_status = Some(format!("{verb} draft release {rel_id}"));
        Ok(rel_id)
    }

    /// Reconciles `POST /v1/ui/v2/releases/{id}/approve` response into Studio state.
    pub fn reconcile_v2_approve_json(&mut self, val: &serde_json::Value) -> Result<String, String> {
        self.studio.pending_operation = None;
        self.studio.last_error = None;
        let rel = val.get("release").unwrap_or(val);
        let rel_id = rel
            .get("releaseId")
            .or_else(|| rel.get("id"))
            .or_else(|| rel.get("release_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| self.studio.candidate_release_id.clone())
            .unwrap_or_default();
        self.studio.approved_release_id = Some(rel_id.clone());
        self.studio.last_status = Some(format!("Approved release {rel_id}"));
        Ok(rel_id)
    }

    /// Reconciles mutation responses (`activate`, `disable`, `quarantine`, `revoke`, `promote-lkg`, `rollback`, `sync`).
    pub fn reconcile_v2_mutation_json(
        &mut self,
        op: &str,
        val: &serde_json::Value,
    ) -> Result<String, String> {
        self.studio.pending_operation = None;
        self.studio.last_error = None;
        if let Some(head_val) = val.get("head")
            && let Ok(head) = serde_json::from_value::<WorkspaceConfigHeadDto>(head_val.clone())
        {
            self.manager.head = Some(head);
        } else if let Some(rev) = val
            .get("configRevision")
            .or_else(|| val.get("config_revision"))
            .and_then(|v| v.as_u64())
            && let Some(head) = self.manager.head.as_mut()
        {
            head.config_revision = rev;
        }
        if let Some(snap_sha) = val
            .get("snapshotSha256")
            .or_else(|| val.get("snapshot_sha256"))
            .and_then(|v| v.as_str())
        {
            self.manager.applied_snapshot_sha256 = Some(snap_sha.to_string());
        }
        self.studio.last_status = Some(format!("Completed {op}"));
        Ok(format!("{op}:ok"))
    }

    /// Renders the complete Platform 2.0 control panel (Studio 2.0, Extension Manager,
    /// and Safe Mode / Extension Bisect UI) under strict CSP.
    #[must_use]
    pub fn render_full_panel_html(&self) -> String {
        let recovery_open = if self.safe_mode.safe_mode_active
            || self.safe_mode.bisect_active
            || self.safe_mode.bisect_culprit.is_some()
        {
            " open"
        } else {
            ""
        };
        format!(
            r#"<div id="v8-customization-v2-panel" class="v2-control-panel">{}{}<details class="v2-recovery-details"{recovery_open}><summary class="v2-recovery-summary">高度な復旧・セーフモード</summary>{}</details></div>"#,
            render_studio_v2_html(&self.studio),
            render_extension_manager_html(&self.manager),
            render_safe_mode_bisect_html(&self.safe_mode),
        )
    }

    /// Dispatches `data-v2-studio-action` (`generate`, `patch`, `approve`).
    pub fn handle_studio_action(
        &mut self,
        action: &str,
        prompt: Option<&str>,
        approve_sha: Option<&str>,
    ) -> Result<String, String> {
        match action {
            "generate" => {
                if let Some(p) = prompt {
                    self.studio.prompt = p.to_string();
                }
                if self.studio.prompt.trim().is_empty() {
                    return Err("prompt is required for Studio 2.0 generate".to_string());
                }
                let sha = client_transport::sha256_hex(self.studio.prompt.as_bytes());
                self.studio.candidate_artifact_sha256 = Some(sha.clone());
                self.studio.diff_lines = vec![format!("+ prompt: {}", self.studio.prompt)];
                Ok(format!("generated:{sha}"))
            }
            "patch" => {
                let base_id = self
                    .studio
                    .base_release_id
                    .clone()
                    .ok_or_else(|| "baseReleaseId is required for CAS patch".to_string())?;
                let base_sha = self
                    .studio
                    .expected_base_artifact_sha256
                    .clone()
                    .ok_or_else(|| {
                        "expectedBaseArtifactSha256 is required for CAS patch".to_string()
                    })?;
                if let Some(p) = prompt {
                    self.studio.prompt = p.to_string();
                }
                let new_sha = client_transport::sha256_hex(
                    format!("{base_id}:{base_sha}:{}", self.studio.prompt).as_bytes(),
                );
                self.studio.candidate_artifact_sha256 = Some(new_sha.clone());
                self.studio
                    .diff_lines
                    .push(format!("~ patch({base_id}): {}", self.studio.prompt));
                Ok(format!("patched:{new_sha}"))
            }
            "approve" => {
                let has_blocked = self
                    .studio
                    .diagnostics
                    .iter()
                    .any(|d| d.severity == DiagnosticSeverity::Blocked);
                if has_blocked {
                    return Err(
                        "cannot approve draft with Blocked compatibility diagnostics".to_string(),
                    );
                }
                let expected = approve_sha
                    .map(str::to_string)
                    .or_else(|| self.studio.candidate_artifact_sha256.clone())
                    .ok_or_else(|| "candidate artifact digest missing".to_string())?;
                if self.studio.candidate_artifact_sha256.as_deref() != Some(expected.as_str()) {
                    return Err("artifact digest mismatch".to_string());
                }
                Ok(format!("approved:{expected}"))
            }
            "activate" => {
                let has_blocked = self
                    .studio
                    .diagnostics
                    .iter()
                    .any(|d| d.severity == DiagnosticSeverity::Blocked);
                if has_blocked {
                    return Err(
                        "cannot activate draft with Blocked compatibility diagnostics".to_string(),
                    );
                }
                let expected = approve_sha
                    .map(str::to_string)
                    .or_else(|| self.studio.candidate_artifact_sha256.clone())
                    .ok_or_else(|| "candidate artifact digest missing".to_string())?;
                Ok(format!("activated:{expected}"))
            }
            other => Err(format!("unsupported studio v2 action: {other}")),
        }
    }

    /// Dispatches `data-v2-mgr-action` (`enable`, `disable`, `toggle`, `revoke`, `promote-lkg`, `rollback`, `sync`, `install-pkg` / `install_marketplace`).
    pub fn handle_manager_action(
        &mut self,
        action: &str,
        ext_id: Option<&str>,
    ) -> Result<String, String> {
        match action {
            "enable" | "disable" | "toggle" | "quarantine" | "revoke" => {
                let id = ext_id.ok_or_else(|| "extension_id required".to_string())?;
                let mut found = false;
                let mut next_enabled = action == "enable";
                if action == "toggle" {
                    if let Some(c) = self
                        .candidates
                        .iter()
                        .find(|c| c.manifest.extension_id == id)
                    {
                        next_enabled = !c.enabled;
                        found = true;
                    } else if let Some(inst) = self
                        .manager
                        .installations
                        .iter()
                        .find(|i| i.extension_id == id)
                    {
                        next_enabled = !inst.enabled;
                        found = true;
                    }
                } else if action == "revoke" || action == "quarantine" {
                    next_enabled = false;
                }
                for c in &mut self.candidates {
                    if c.manifest.extension_id == id {
                        c.enabled = next_enabled;
                        found = true;
                    }
                }
                for inst in &mut self.manager.installations {
                    if inst.extension_id == id {
                        inst.enabled = next_enabled;
                        if action == "revoke" || action == "quarantine" {
                            inst.quarantined = true;
                        }
                        found = true;
                    }
                }
                if !found {
                    return Err(format!("extension not found: {id}"));
                }
                let ctx = CompositionContext {
                    platform: "web".to_string(),
                    ..Default::default()
                };
                self.composition_plan = CompatibilityEngine::compose(&self.candidates, &ctx);
                Ok(format!("{action}:{id}:enabled={next_enabled}"))
            }
            "promote-lkg" | "promote_lkg" => {
                let rev = self.manager.head.as_ref().map_or(0, |h| h.config_revision);
                Ok(format!("promoted_lkg:rev={rev}"))
            }
            "rollback" => {
                self.safe_mode.safe_mode_active = false;
                self.safe_mode.reason = None;
                Ok("rolled_back_to_lkg".to_string())
            }
            "sync" => Ok(format!(
                "synced:rev={}",
                self.manager.head.as_ref().map_or(0, |h| h.config_revision)
            )),
            "install_marketplace" | "install-pkg" => {
                let id = ext_id.ok_or_else(|| "extension_id required".to_string())?;
                Ok(format!("installed_marketplace:{id}"))
            }
            other => Err(format!("unsupported manager v2 action: {other}")),
        }
    }

    /// Dispatches `data-v2-safe-action` (`enter`, `exit`, `restore-standard`, `rollback-lkg` / `rollback_lkg`).
    pub fn handle_safe_mode_action(&mut self, action: &str) -> Result<String, String> {
        match action {
            "enter" => {
                self.safe_mode.safe_mode_active = true;
                self.safe_mode.reason = Some("Entered Safe Mode by operator".to_string());
                let (default_theme, _) =
                    resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
                self.resolved_theme_v2 = default_theme;
                Ok("safe_mode_entered".to_string())
            }
            "exit" => {
                self.safe_mode.safe_mode_active = false;
                self.safe_mode.reason = None;
                Ok("safe_mode_exited".to_string())
            }
            "restore-standard" | "restore_standard" => {
                self.safe_mode.safe_mode_active = false;
                self.safe_mode.reason = None;
                let (default_theme, _) =
                    resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
                self.resolved_theme_v2 = default_theme;
                for c in &mut self.candidates {
                    c.enabled = false;
                }
                for inst in &mut self.manager.installations {
                    inst.enabled = false;
                }
                let ctx = CompositionContext {
                    platform: "web".to_string(),
                    ..Default::default()
                };
                self.composition_plan = CompatibilityEngine::compose(&self.candidates, &ctx);
                Ok("restored_standard_ui".to_string())
            }
            "rollback_lkg" | "rollback-lkg" => {
                self.safe_mode.safe_mode_active = false;
                self.safe_mode.reason = None;
                Ok("safe_mode_rollback_lkg".to_string())
            }
            other => Err(format!("unsupported safe mode action: {other}")),
        }
    }

    /// Dispatches `data-v2-bisect-action` (`start`, `good`, `bad`, `abort`, `reset`).
    pub fn handle_bisect_action(&mut self, action: &str) -> Result<String, String> {
        match action {
            "start" => {
                self.safe_mode.bisect_active = true;
                self.safe_mode.bisect_testing_extensions = self
                    .candidates
                    .iter()
                    .filter(|c| c.enabled)
                    .map(|c| c.manifest.extension_id.clone())
                    .collect();
                self.safe_mode.bisect_culprit = None;
                Ok(format!(
                    "bisect_started:{}",
                    self.safe_mode.bisect_testing_extensions.len()
                ))
            }
            "good" | "bad" => {
                if !self.safe_mode.bisect_active {
                    return Err("bisect session is not active".to_string());
                }
                let mid = self.safe_mode.bisect_testing_extensions.len() / 2;
                if self.safe_mode.bisect_testing_extensions.len() > 1 {
                    if action == "bad" {
                        self.safe_mode
                            .bisect_testing_extensions
                            .truncate(mid.max(1));
                    } else {
                        self.safe_mode.bisect_testing_extensions = self
                            .safe_mode
                            .bisect_testing_extensions
                            .split_off(mid.max(1));
                    }
                }
                if self.safe_mode.bisect_testing_extensions.len() == 1 {
                    self.safe_mode.bisect_culprit =
                        self.safe_mode.bisect_testing_extensions.first().cloned();
                }
                Ok(format!(
                    "bisect_{action}:remaining={}",
                    self.safe_mode.bisect_testing_extensions.len()
                ))
            }
            "reset" | "abort" => {
                self.safe_mode.bisect_active = false;
                self.safe_mode.bisect_testing_extensions.clear();
                self.safe_mode.bisect_culprit = None;
                Ok(format!("bisect_{action}"))
            }
            other => Err(format!("unsupported bisect action: {other}")),
        }
    }
}

/// Parses either a direct Rust `ManifestV2` JSON object OR the backend unified
/// `contributes: { slots: [...] }` + `permissions: [...]` manifest shape (R12-02).
fn parse_server_manifest_v2(
    raw: &serde_json::Value,
) -> Option<client_transport::client_ui_model::ManifestV2> {
    if let Ok(m) =
        serde_json::from_value::<client_transport::client_ui_model::ManifestV2>(raw.clone())
    {
        return Some(m);
    }
    let obj = raw.as_object()?;
    let ext_id = obj.get("extensionId")?.as_str()?.to_string();
    let publisher = obj
        .get("publisher")
        .and_then(|v| v.as_str())
        .unwrap_or("ext")
        .to_string();
    let version = obj
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0.0")
        .to_string();
    let tier = obj.get("tier").and_then(|v| v.as_u64()).unwrap_or(1) as u8;
    let catalog_id = obj
        .get("catalogId")
        .and_then(|v| v.as_str())
        .unwrap_or("aiagent.rich.v2")
        .to_string();
    let platforms: Vec<String> = obj
        .get("platforms")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|p| match p {
                    "web_wasm_dom" | "web" => "web".to_string(),
                    "desktop_egui" | "desktop" => "desktop".to_string(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_else(|| vec!["web".to_string()]);
    let capabilities: Vec<String> = obj
        .get("capabilities")
        .or_else(|| obj.get("permissions"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut contributions = Vec::new();
    let mut surfaces = Vec::new();
    if let Some(slots) = obj
        .get("contributes")
        .and_then(|c| c.get("slots"))
        .and_then(|s| s.as_array())
    {
        for (idx, slot_val) in slots.iter().enumerate() {
            let Some(so) = slot_val.as_object() else {
                continue;
            };
            let slot_id_str = so
                .get("slotId")
                .or_else(|| so.get("slot"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some(slot_id) =
                client_transport::client_ui_model::SlotId::from_slot_str(slot_id_str)
            else {
                continue;
            };
            let contrib_id = so
                .get("contributionId")
                .or_else(|| so.get("id"))
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("contrib_{idx}"));
            let title = so
                .get("title")
                .or_else(|| obj.get("displayName"))
                .and_then(|v| v.as_str())
                .unwrap_or(&ext_id)
                .to_string();
            let mut surface_id_opt = so
                .get("surfaceId")
                .or_else(|| so.get("surfaceRef"))
                .and_then(|v| v.as_str())
                .map(String::from);
            if let Some(surf_val) = so.get("surface")
                && let Ok(surf) = serde_json::from_value::<
                    client_transport::client_ui_model::SurfaceV2,
                >(surf_val.clone())
            {
                surface_id_opt = Some(surf.surface_id.clone());
                if !surfaces
                    .iter()
                    .any(|s: &client_transport::client_ui_model::SurfaceV2| {
                        s.surface_id == surf.surface_id
                    })
                {
                    surfaces.push(surf);
                }
            }
            contributions.push(serde_json::json!({
                "id": contrib_id,
                "slot": slot_id.as_str(),
                "priority": so.get("priority").and_then(|v| v.as_i64()).unwrap_or(100),
                "surfaceId": surface_id_opt,
                "provenanceDisplayName": title,
            }));
        }
    }
    let normalized = serde_json::json!({
        "schemaVersion": 2,
        "extensionId": ext_id,
        "publisher": publisher,
        "version": version,
        "tier": tier,
        "catalogId": catalog_id,
        "platforms": platforms,
        "contributions": contributions,
        "surfaces": surfaces,
        "capabilities": capabilities,
    });
    serde_json::from_value::<client_transport::client_ui_model::ManifestV2>(normalized).ok()
}

#[cfg(test)]
mod spec_gap_0093_web_surface_resolution_tests {
    use super::*;

    fn runtime_with_refs() -> WebCustomizationV2Runtime {
        let mut rt = WebCustomizationV2Runtime::new_empty();
        rt.load_reference_extensions(&CuiT18Policy::default())
            .expect("load reference extensions");
        rt
    }

    fn recompose_web(rt: &mut WebCustomizationV2Runtime) {
        let ctx = CompositionContext {
            platform: "web".to_string(),
            ..Default::default()
        };
        rt.composition_plan = CompatibilityEngine::compose(&rt.candidates, &ctx);
    }

    #[test]
    fn resolved_surface_renders_declarative_components_without_placeholder() {
        let rt = runtime_with_refs();
        let html = rt.render_slot_for_anchor(SlotId::ChatHeaderWidgets);
        assert!(
            !html.contains("v2-contrib-placeholder"),
            "resolved surface must not emit unresolved placeholder"
        );
        assert!(
            !html.contains("v2-surface-error-banner"),
            "resolved surface must not emit missing surface banner"
        );
        assert!(
            html.contains(r#"data-v2-ext="ext.context-meter""#),
            "expected ext.context-meter declarative surface in output"
        );
    }

    #[test]
    fn implicit_single_surface_resolves_when_contribution_surface_id_is_none() {
        let mut rt = runtime_with_refs();
        if let Some(cand) = rt
            .candidates
            .iter_mut()
            .find(|c| c.manifest.extension_id == "ext.context-meter")
        {
            assert_eq!(cand.manifest.surfaces.len(), 1);
            for contrib in &mut cand.manifest.contributions {
                contrib.surface_id = None;
            }
        }
        recompose_web(&mut rt);
        let html = rt.render_slot_for_anchor(SlotId::ChatHeaderWidgets);
        assert!(!html.contains("v2-contrib-placeholder"));
        assert!(!html.contains("v2-surface-error-banner"));
        assert!(html.contains("data-v2-surface="));
    }

    #[test]
    fn genuinely_missing_surface_renders_localized_error_banner() {
        let mut rt = runtime_with_refs();
        if let Some(cand) = rt
            .candidates
            .iter_mut()
            .find(|c| c.manifest.extension_id == "ext.context-meter")
        {
            cand.manifest.surfaces.clear();
            for contrib in &mut cand.manifest.contributions {
                contrib.surface_id = Some("nonexistent.surface".to_string());
            }
        }
        recompose_web(&mut rt);
        let html = rt.render_slot_for_anchor(SlotId::ChatHeaderWidgets);
        assert!(!html.contains("v2-contrib-placeholder"));
        assert!(html.contains("v2-surface-error-banner"));
        assert!(html.contains(r#"data-v2-surface-status="missing""#));
        assert!(html.contains("サーフェスが見つかりません"));
        assert!(html.contains("nonexistent.surface"));
    }

    #[test]
    fn quarantined_extension_renders_localized_quarantine_banner() {
        let mut rt = runtime_with_refs();
        for _ in 0..10 {
            rt.watchdog.record_sample(
                "ext.context-meter",
                client_theme::ExtensionUsageSample {
                    nodes: 100,
                    render_ms: 500.0,
                    expr_ops: 10,
                    events_per_sec: 10,
                    crashed: true,
                    is_foreground: true,
                },
            );
        }
        assert!(rt.watchdog.is_extension_quarantined("ext.context-meter"));
        let html = rt.render_slot_for_anchor(SlotId::ChatHeaderWidgets);
        assert!(html.contains("v2-quarantined-badge"));
        assert!(html.contains("Quarantined / 隔離中"));
        assert!(html.contains("Re-enable / 再有効化"));
        assert!(html.contains(r#"data-v2-watchdog-recover="ext.context-meter""#));
    }
}
