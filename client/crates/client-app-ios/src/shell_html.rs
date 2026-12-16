//! Zero-React Rust-authored HTML/CSS/JS shell renderer for the iOS WKWebView (`aiagent-app://`).
//!
//! Shares `client-theme` and `client-view-model` tokens and enforces all mobile UX/security
//! invariants at render time:
//! - Discord-style left vertical Space rail + left slide-over channel drawer (no top server rail)
//! - Minimum touch target >= 44pt (`44px` CSS logical pixels) on every interactive element
//! - iOS safe-area insets (`env(safe-area-inset-*)` + dynamic bridge overrides)
//! - Japanese IME composition guard (`compositionstart`/`compositionend` + 50ms Safari guard)
//! - Incremental Mobile DOM Patch (`window.aiagentApplyDomPatch`) that NEVER touches `#v8-composer`
//!   or `#v8-input`, preserving composer focus, caret, selection, IME composition, and scroll state
//! - Trusted shell bar (`z-index >= TRUSTED_SHELL_Z_INDEX`, `min-height >= TRUSTED_SHELL_MIN_HEIGHT_PX`)
//! - Hardened strict CSP (`style-src aiagent-app:; script-src aiagent-app:;` — ZERO `'unsafe-inline'`,
//!   ZERO inline `<style>`/`<script>`, ZERO `on*=` attributes, ZERO external network loads)

use crate::dom_patch::{
    render_activity_panel_html, render_attachment_drafts_html, render_channel_list_html,
    render_message_list_html, render_space_list_html, render_status_bar_html,
    render_theme_tokens_css,
};
use crate::session::{IosSession, MIN_TOUCH_TARGET_PT};
use client_mobile_shell::MobilePlatform;
pub use client_mobile_shell::customization_v2::{
    ALL_16_STABLE_SLOTS, MobileCustomizationV2State, render_mobile_customization_v2_html,
    render_mobile_slot_anchor_html, render_mobile_slot_anchor_html_timed, theme_v2_cssom_json,
    theme_v2_cssom_properties, theme_v2_root_css_vars,
};
use client_view_model::{
    ChannelDrawerEdge, DEFAULT_SAFARI_IME_GUARD_MS, IME_PROCESS_KEY_CODE, SpaceRailOrientation,
    TRUSTED_SHELL_MIN_HEIGHT_PX, TRUSTED_SHELL_Z_INDEX, escape_html,
};

/// Renders the static local-scheme stylesheet served at `aiagent-app://shell/app.css`.
#[must_use]
pub fn render_ios_shell_css(session: &IosSession) -> String {
    let theme_tokens_css = render_theme_tokens_css(session);
    let touch_px = MIN_TOUCH_TARGET_PT;
    format!(
        r##"{theme_tokens_css}
* {{ box-sizing: border-box; }}
html, body {{
  margin: 0;
  padding: 0;
  height: 100%;
  background: var(--aiagent-color-background, #141416);
  color: var(--aiagent-color-text, #f5f5f7);
  font-family: -apple-system, BlinkMacSystemFont, 'Hiragino Sans', sans-serif;
  -webkit-text-size-adjust: 100%;
}}
.app-root {{
  display: flex;
  flex-direction: column;
  height: 100vh;
  padding-top: var(--ios-safe-top);
  padding-bottom: var(--ios-safe-bottom);
  padding-left: var(--ios-safe-left);
  padding-right: var(--ios-safe-right);
}}
.trusted-shell-header {{
  position: relative;
  z-index: {trusted_z};
  min-height: {trusted_min_h}px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 12px;
  background: var(--aiagent-protected-bg, #0B0F19);
  color: var(--aiagent-protected-fg, #FFFFFF);
  border-bottom: 1px solid var(--aiagent-protected-border, #94A3B8);
}}
.protected-recovery-bar {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 12px;
  background: var(--aiagent-protected-recovery-bg, #92400E);
  color: var(--aiagent-protected-recovery-fg, #FFFFFF);
  border-bottom: 1px solid var(--aiagent-protected-border, #94A3B8);
}}
.ext-card {{
  padding: 10px 12px;
  border-radius: var(--aiagent-radius-md, 8px);
  background: var(--aiagent-surface-elevated, #222834);
  border: 1px solid var(--aiagent-border, #6B7280);
  margin-bottom: 8px;
}}
.ext-provenance-badge {{
  display: inline-block;
  padding: 2px 6px;
  border-radius: var(--aiagent-radius-sm, 4px);
  background: var(--aiagent-protected-badge-bg, #1E293B);
  color: var(--aiagent-protected-badge-fg, #F8FAFC);
  font-size: 11px;
  font-weight: 600;
  margin-right: 6px;
}}
.studio-v2-sheet[data-open="false"] {{
  display: none;
}}
.shell-body {{
  flex: 1;
  display: flex;
  flex-direction: row;
  min-height: 0;
  position: relative;
}}
.space-rail {{
  width: 64px;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  padding: 8px 6px;
  background: var(--aiagent-color-rail, #101014);
  border-right: 1px solid var(--aiagent-color-border, #2e2e36);
  overflow-y: auto;
}}
.channel-drawer {{
  width: 240px;
  flex-shrink: 0;
  display: none;
  flex-direction: column;
  gap: 6px;
  padding: 10px 8px;
  background: var(--aiagent-color-surface, #18181c);
  border-right: 1px solid var(--aiagent-color-border, #2e2e36);
  overflow-y: auto;
}}
.channel-drawer[data-open="true"] {{
  display: flex;
}}
.activity-panel {{
  width: 240px;
  flex-shrink: 0;
  display: none;
  flex-direction: column;
  gap: 6px;
  padding: 10px 8px;
  background: var(--aiagent-color-surface, #18181c);
  border-left: 1px solid var(--aiagent-color-border, #2e2e36);
  overflow-y: auto;
}}
.activity-panel[data-open="true"] {{
  display: flex;
}}
.main-pane {{
  flex: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
}}
.timeline {{
  flex: 1;
  overflow-y: auto;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}}
.attachment-drafts {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 4px 12px;
}}
.attachment-chip {{
  font-size: 12px;
  padding: 4px 8px;
  border-radius: 6px;
  background: var(--aiagent-color-elevated, #24242b);
}}
.composer {{
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  border-top: 1px solid var(--aiagent-color-border, #2e2e36);
  background: var(--aiagent-color-surface, #18181c);
}}
.composer-input {{
  flex: 1;
  min-height: var(--min-touch-target);
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--aiagent-color-border, #3a3a44);
  background: var(--aiagent-color-elevated, #202026);
  color: inherit;
  font-size: 16px;
}}
.touch-btn, .touch-target, .space-item, .channel-item {{
  min-width: {touch_px}px;
  min-height: {touch_px}px;
  border-radius: 10px;
  border: 1px solid transparent;
  background: var(--aiagent-color-elevated, #222228);
  color: inherit;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 0 12px;
  font-size: 14px;
}}
.channel-item {{
  width: 100%;
  justify-content: flex-start;
}}
.space-item.active, .channel-item.active {{
  background: var(--aiagent-color-selected, #334155);
  border-color: var(--aiagent-color-accent, #60a5fa);
}}
.reauth-banner {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  background: #7c2d12;
  color: #ffffff;
}}
.observe-badge {{
  font-size: 12px;
  padding: 4px 8px;
  border-radius: 6px;
  background: var(--aiagent-color-surface, #24242b);
}}
.message-card {{
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--aiagent-color-surface, #1d1d22);
}}
.message-role {{
  font-size: 12px;
  opacity: 0.75;
  margin-bottom: 4px;
}}
.v8-workspace-hub-parity {{
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  margin-top: 12px;
  border-radius: 10px;
  background: var(--aiagent-color-surface, #1d1d22);
  border: 1px solid var(--aiagent-color-border, #334155);
  max-width: 100%;
  overflow-wrap: anywhere;
}}
.v8-hub-header, .v8-hub-locale-switch, .v8-hub-tablist, .v8-hub-form {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}}
.v8-hub-constraint-banner {{
  padding: 10px 12px;
  border-radius: 8px;
  background: rgba(217, 119, 6, 0.16);
  border: 1px solid #d97706;
  font-size: 13px;
  line-height: 1.45;
}}
.v8-hub-tablist [role="tab"], .v8-hub-btn {{
  min-width: {touch_px}px;
  min-height: {touch_px}px;
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid var(--aiagent-color-border, #334155);
  background: var(--aiagent-color-elevated, #24242b);
  color: inherit;
  font-size: 14px;
  cursor: pointer;
}}
.v8-hub-tablist [role="tab"][aria-selected="true"], .v8-hub-btn[aria-pressed="true"] {{
  background: var(--aiagent-color-accent, #2563eb);
  color: #ffffff;
  border-color: transparent;
}}
.v8-hub-tablist [role="tab"]:focus-visible, .v8-hub-btn:focus-visible, .v8-hub-form input:focus-visible {{
  outline: 2px solid var(--aiagent-color-accent, #60a5fa);
  outline-offset: 2px;
}}
.v8-hub-panel {{
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: 8px;
  background: var(--aiagent-color-background, #141418);
}}
.v8-hub-form input {{
  min-height: {touch_px}px;
  min-width: 0;
  flex: 1 1 140px;
  padding: 8px 10px;
  border-radius: 8px;
  border: 1px solid var(--aiagent-color-border, #334155);
  background: var(--aiagent-color-surface, #1d1d22);
  color: inherit;
}}
"##,
        theme_tokens_css = theme_tokens_css,
        touch_px = touch_px,
        trusted_z = TRUSTED_SHELL_Z_INDEX,
        trusted_min_h = TRUSTED_SHELL_MIN_HEIGHT_PX,
    )
}

/// Renders the static local-scheme script served at `aiagent-app://shell/app.js`.
#[must_use]
pub fn render_ios_shell_js() -> String {
    format!(
        r##"(function() {{
  let isComposing = false;
  let lastCompositionEndMs = 0;
  const SAFARI_IME_GUARD_MS = {ime_guard_ms};
  const IME_PROCESS_KEY = {ime_process_key};
  const FORBIDDEN_PATCH_IDS = Object.freeze({{ 'v8-composer': true, 'v8-input': true }});

  window.aiagentDispatch = function(payload) {{
    if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.aiagentBridge) {{
      window.webkit.messageHandlers.aiagentBridge.postMessage(JSON.stringify(payload));
    }}
  }};

  // CSP-safe CSSOM Theme v2 applicator: only allows --aiagent-* custom properties (never --aiagent-protected-* overrides).
  window.aiagentApplyThemeV2Cssom = function(payload) {{
    if (!payload || typeof payload !== 'object' || !payload.properties) return false;
    var rootStyle = document.documentElement && document.documentElement.style;
    if (!rootStyle) return false;
    var keys = Object.keys(payload.properties);
    for (var i = 0; i < keys.length; i++) {{
      var k = keys[i];
      if (k.indexOf('--aiagent-') === 0 && k.indexOf('--aiagent-protected-') !== 0) {{
        rootStyle.setProperty(k, String(payload.properties[k]));
      }}
    }}
    return true;
  }};

  function applyInitialThemeV2Cssom() {{
    var host = document.getElementById('v8-customization-v2-host');
    if (!host) return;
    var raw = host.getAttribute('data-theme-v2-cssom');
    if (!raw) return;
    try {{
      window.aiagentApplyThemeV2Cssom(JSON.parse(raw));
    }} catch (_e) {{}}
  }}
  applyInitialThemeV2Cssom();

  // Incremental DOM patch entrypoint: updates ONLY changed regions and shell attributes
  // without reloading the WebView or touching #v8-composer / #v8-input (preserving focus,
  // caret, text selection, Japanese IME composition, and timeline scroll position).
  window.aiagentApplyDomPatch = function(patch) {{
    if (!patch || typeof patch !== 'object') return false;
    var timeline = document.getElementById('v8-message-list');
    var wasNearBottom = true;
    var prevScrollTop = 0;
    if (timeline) {{
      prevScrollTop = timeline.scrollTop;
      wasNearBottom = (timeline.scrollHeight - timeline.scrollTop - timeline.clientHeight) <= 48;
    }}

    if (Array.isArray(patch.changedRegions)) {{
      for (var i = 0; i < patch.changedRegions.length; i++) {{
        var item = patch.changedRegions[i];
        if (!item || !item.elementId || FORBIDDEN_PATCH_IDS[item.elementId]) continue;
        var el = document.getElementById(item.elementId);
        if (!el) continue;
        if (item.isTextOnly) {{
          el.textContent = item.content || '';
        }} else {{
          el.innerHTML = item.content || '';
        }}
      }}
    }}

    if (patch.attrsChanged && patch.attrs) {{
      var drawer = document.getElementById('v8-channel-list');
      if (drawer) drawer.setAttribute('data-open', patch.attrs.drawerOpen ? 'true' : 'false');
      var panel = document.getElementById('v8-activity-panel');
      if (panel) panel.setAttribute('data-open', patch.attrs.rightPanelOpen ? 'true' : 'false');
      document.body.setAttribute('data-reauth-required', patch.attrs.requiresReauth ? 'true' : 'false');
      if (patch.attrs.themeId) document.body.setAttribute('data-theme', patch.attrs.themeId);
    }}

    if (timeline) {{
      if (wasNearBottom) {{
        timeline.scrollTop = timeline.scrollHeight;
      }} else {{
        timeline.scrollTop = prevScrollTop;
      }}
    }}
    applyInitialThemeV2Cssom();
    return true;
  }};

  window.aiagentSubmitComposer = function(e) {{
    if (e && e.preventDefault) e.preventDefault();
    const el = document.getElementById('v8-input');
    const text = el ? el.value : '';
    window.aiagentDispatch({{
      type: 'submit_draft',
      logical_op_id: 'ios-' + Date.now(),
      now_ms: Date.now(),
      text: text
    }});
    return false;
  }};

  const input = document.getElementById('v8-input');
  if (input) {{
    input.addEventListener('compositionstart', function() {{
      isComposing = true;
      window.aiagentDispatch({{ type: 'ime_composition_start' }});
    }});
    input.addEventListener('compositionend', function() {{
      isComposing = false;
      lastCompositionEndMs = Date.now();
      window.aiagentDispatch({{ type: 'ime_composition_end', now_ms: lastCompositionEndMs }});
    }});
    input.addEventListener('input', function(e) {{
      window.aiagentDispatch({{ type: 'update_draft', text: e.target.value }});
    }});
    input.addEventListener('keydown', function(e) {{
      if (e.key === 'Enter' && !e.shiftKey) {{
        const withinGuard = (Date.now() - lastCompositionEndMs) < SAFARI_IME_GUARD_MS;
        if (isComposing || e.isComposing || e.keyCode === IME_PROCESS_KEY || withinGuard) {{
          return;
        }}
        e.preventDefault();
        window.aiagentSubmitComposer(e);
      }}
    }});
  }}

  function handleDeclarativeInput(ev) {{
    var el = ev.target;
    if (!el || !el.closest) return;
    var scopeRoot = el.closest('[data-v2-surface-id]');
    if (!scopeRoot) return;
    var tag = (el.tagName || '').toLowerCase();
    if (tag !== 'input' && tag !== 'textarea' && tag !== 'select') return;
    var surfaceId = el.getAttribute('data-v2-surface-id') || scopeRoot.getAttribute('data-v2-surface-id') || '';
    var extId = el.getAttribute('data-v2-extension-id') || scopeRoot.getAttribute('data-v2-extension-id') || scopeRoot.getAttribute('data-v2-ext') || '';
    var nodeId = el.getAttribute('data-v2-node-id') || el.getAttribute('data-node-id') || el.name || el.id || '';
    if (!surfaceId || !extId || !nodeId) return;
    var formEl = el.closest('form');
    var actionId = el.getAttribute('data-v2-action-id') || (formEl && formEl.getAttribute('data-v2-action-id')) || undefined;
    var messageId = el.getAttribute('data-v2-message-id') || scopeRoot.getAttribute('data-v2-message-id') || undefined;
    var fieldName = el.getAttribute('name') || nodeId;
    var val = el.type === 'checkbox' ? !!el.checked : (el.type === 'range' || el.type === 'number' ? Number(el.value) : el.value);
    window.aiagentDispatch({{
      type: 'set_declarative_form_input_v2',
      surface_id: surfaceId,
      extension_id: extId,
      node_id: nodeId,
      field_name: fieldName,
      action_id: actionId,
      message_id: messageId,
      value_json: JSON.stringify(val)
    }});
  }}
  document.addEventListener('input', handleDeclarativeInput);
  document.addEventListener('change', handleDeclarativeInput);

  document.addEventListener('submit', function(ev) {{
    var form = ev.target;
    if (form && form.id === 'v8-composer') {{
      window.aiagentSubmitComposer(ev);
      return;
    }}
    if (form && form.hasAttribute && form.hasAttribute('data-v2-form')) {{
      ev.preventDefault();
      var v2FormAct = form.getAttribute('data-v2-form') || '';
      var promptEl = document.getElementById('v8-studio-prompt');
      var payload = {{ type: v2FormAct, prompt: promptEl ? promptEl.value : '' }};
      var baseRel = form.getAttribute('data-v2-release-id');
      if (baseRel) payload.base_release_id = baseRel;
      window.aiagentDispatch(payload);
      return;
    }}
    if (form && form.classList && form.classList.contains('cui-form')) {{
      ev.preventDefault();
      var scopeRoot = form.closest('[data-v2-surface-id]') || form;
      var extId = form.getAttribute('data-v2-extension-id') || scopeRoot.getAttribute('data-v2-extension-id') || scopeRoot.getAttribute('data-v2-ext') || '';
      var cap = form.getAttribute('data-v2-capability') || form.getAttribute('data-capability') || '';
      var surfaceId = form.getAttribute('data-v2-surface-id') || scopeRoot.getAttribute('data-v2-surface-id') || '';
      var actionId = form.getAttribute('data-v2-action-id') || '';
      var messageId = form.getAttribute('data-v2-message-id') || scopeRoot.getAttribute('data-v2-message-id') || undefined;
      if (extId && cap) {{
        var meta = {{}};
        if (surfaceId) meta.surfaceId = surfaceId;
        if (actionId) meta.actionId = actionId;
        window.aiagentDispatch({{
          type: 'capability_v2_execute',
          extension_id: extId,
          capability: cap,
          message_id: messageId,
          payload_json: JSON.stringify(meta)
        }});
      }}
    }}
  }});

  document.addEventListener('click', function(ev) {{
    var v2Btn = ev.target && ev.target.closest ? ev.target.closest('[data-v2-action]') : null;
    if (v2Btn) {{
      var v2Act = v2Btn.getAttribute('data-v2-action') || '';
      if (v2Act) {{
        var scopeRoot = v2Btn.closest('[data-v2-surface-id]');
        var promptEl = document.getElementById('v8-studio-prompt');
        var payload = {{ type: v2Act }};
        if (promptEl && promptEl.value) payload.prompt = promptEl.value;
        var relId = v2Btn.getAttribute('data-v2-release-id');
        if (relId) {{
          payload.release_id = relId;
          payload.base_release_id = relId;
        }}
        var draftId = v2Btn.getAttribute('data-v2-draft-id') || relId;
        if (draftId) payload.draft_id = draftId;
        var extId = v2Btn.getAttribute('data-v2-extension-id') || v2Btn.getAttribute('data-extension-id') || (scopeRoot && (scopeRoot.getAttribute('data-v2-extension-id') || scopeRoot.getAttribute('data-v2-ext')));
        if (extId) payload.extension_id = extId;
        var cap = v2Btn.getAttribute('data-v2-capability') || v2Btn.getAttribute('data-capability');
        if (cap) payload.capability = cap;
        var challengeId = v2Btn.getAttribute('data-challenge-id');
        if (challengeId) payload.challenge_id = challengeId;
        var msgId = v2Btn.getAttribute('data-v2-message-id') || (scopeRoot && scopeRoot.getAttribute('data-v2-message-id'));
        if (msgId) payload.message_id = msgId;
        var surfId = v2Btn.getAttribute('data-v2-surface-id') || (scopeRoot && scopeRoot.getAttribute('data-v2-surface-id'));
        var actId = v2Btn.getAttribute('data-v2-action-id');
        if (v2Act === 'capability_v2_execute' && (surfId || actId)) {{
          var pMeta = {{}};
          if (surfId) pMeta.surfaceId = surfId;
          if (actId) pMeta.actionId = actId;
          payload.payload_json = JSON.stringify(pMeta);
        }}
        if (v2Btn.hasAttribute('data-v2-enabled')) {{
          payload.enabled = v2Btn.getAttribute('data-v2-enabled') === 'true';
        }}
        window.aiagentDispatch(payload);
        return;
      }}
    }}
    var hubSec = ev.target && ev.target.closest ? ev.target.closest('[data-workspace-hub-section]') : null;
    if (hubSec) {{
      window.aiagentDispatch({{ type: 'workspace_hub_select_section', section: hubSec.getAttribute('data-workspace-hub-section') || 'autonomy' }});
      return;
    }}
    var hubLoc = ev.target && ev.target.closest ? ev.target.closest('[data-workspace-hub-locale]') : null;
    if (hubLoc) {{
      window.aiagentDispatch({{ type: 'workspace_hub_set_locale', locale: hubLoc.getAttribute('data-workspace-hub-locale') || 'ja' }});
      return;
    }}
    var hubAct = ev.target && ev.target.closest ? ev.target.closest('[data-workspace-hub-action]') : null;
    if (hubAct && hubAct.tagName && hubAct.tagName.toLowerCase() !== 'form') {{
      var rawPayload = hubAct.getAttribute('data-workspace-hub-payload');
      if (rawPayload) {{
        try {{
          window.aiagentDispatch({{ type: 'workspace_hub_dispatch', action: JSON.parse(rawPayload) }});
        }} catch (_e) {{}}
      }}
      return;
    }}
    var btn = ev.target && ev.target.closest ? ev.target.closest('[data-action]') : null;
    if (!btn) return;
    var act = btn.getAttribute('data-action');
    if (act === 'select_space') {{
      window.aiagentDispatch({{ type: 'select_space', space_id: btn.getAttribute('data-space-id') || '' }});
    }} else if (act === 'select_channel') {{
      window.aiagentDispatch({{ type: 'select_channel', space_id: btn.getAttribute('data-space-id') || '', channel_id: btn.getAttribute('data-channel-id') || '' }});
    }} else if (act === 'select_thread') {{
      window.aiagentDispatch({{ type: 'select_thread', thread_id: btn.getAttribute('data-thread-id') || '' }});
    }} else if (act === 'select_note') {{
      window.aiagentDispatch({{ type: 'select_note', note_id: btn.getAttribute('data-note-id') || '' }});
    }} else if (act === 'pause_watch' || act === 'resume_watch' || act === 'delete_watch') {{
      window.aiagentDispatch({{ type: act, watch_id: btn.getAttribute('data-watch-id') || '' }});
    }} else if (act) {{
      window.aiagentDispatch({{ type: act }});
    }}
  }});
  document.addEventListener('submit', function(ev) {{
    var form = ev.target && ev.target.closest ? ev.target.closest('form[data-workspace-hub-action]') : null;
    if (!form) return;
    ev.preventDefault();
    var kind = form.getAttribute('data-workspace-hub-action') || '';
    var inputs = form.querySelectorAll('input[name], select[name], textarea[name]');
    var fields = {{}};
    for (var i = 0; i < inputs.length; i++) {{
      fields[inputs[i].getAttribute('name')] = inputs[i].value || '';
    }}
    if (kind === 'submit_feedback_correction') {{
      window.aiagentDispatch({{ type: 'workspace_hub_dispatch', action: {{ action: 'submit_feedback_correction', targetRunId: fields.target_run_id || '', correctionSummary: fields.correction_summary || '' }} }});
    }} else if (kind === 'request_privacy_erasure') {{
      window.aiagentDispatch({{ type: 'workspace_hub_dispatch', action: {{ action: 'request_privacy_erasure', confirmationPhrase: fields.confirmation_phrase || '' }} }});
    }}
  }});
  document.addEventListener('keydown', function(ev) {{
    if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight' && ev.key !== 'Home' && ev.key !== 'End') return;
    var active = document.activeElement;
    if (!active || !active.getAttribute || !active.getAttribute('data-workspace-hub-section')) return;
    var tablist = active.closest('.v8-hub-tablist');
    if (!tablist) return;
    var tabs = tablist.querySelectorAll('[role="tab"][data-workspace-hub-section]');
    if (!tabs || tabs.length === 0) return;
    var idx = -1;
    for (var i = 0; i < tabs.length; i++) {{ if (tabs[i] === active) {{ idx = i; break; }} }}
    if (idx < 0) return;
    var next = ev.key === 'ArrowRight' ? (idx + 1) % tabs.length : ev.key === 'ArrowLeft' ? (idx + tabs.length - 1) % tabs.length : ev.key === 'Home' ? 0 : tabs.length - 1;
    ev.preventDefault();
    tabs[next].focus();
    window.aiagentDispatch({{ type: 'workspace_hub_select_section', section: tabs[next].getAttribute('data-workspace-hub-section') || 'autonomy' }});
  }});
}})();
"##,
        ime_guard_ms = DEFAULT_SAFARI_IME_GUARD_MS,
        ime_process_key = IME_PROCESS_KEY_CODE,
    )
}

/// Renders the complete hardened HTML5 document for `aiagent-app://shell/index.html`.
/// Enforces zero `'unsafe-inline'`, zero inline `<style>`/`<script>`, and zero `on*=` attributes.
#[must_use]
pub fn render_ios_shell_html(session: &IosSession) -> String {
    let layout = &session.mobile_layout;

    let rail_orientation = match layout.space_rail_orientation {
        SpaceRailOrientation::LeftVertical => "left-vertical",
    };
    let drawer_edge = match layout.channel_drawer_edge {
        ChannelDrawerEdge::Left => "left",
    };
    let drawer_open_attr = if layout.channel_drawer_open {
        "true"
    } else {
        "false"
    };
    let right_panel_open_attr = if layout.right_panel_sheet_open {
        "true"
    } else {
        "false"
    };
    let reauth_attr = if session.reauth_required {
        "true"
    } else {
        "false"
    };

    let space_list_html = render_space_list_html(session);
    let channel_list_html = render_channel_list_html(session);
    let message_list_html = render_message_list_html(session);
    let status_bar_html = render_status_bar_html(session);
    let activity_panel_html = render_activity_panel_html(session);
    let attachment_drafts_html = render_attachment_drafts_html(session);
    let theme_label_esc = escape_html(&session.app.active_theme.id);
    let draft_esc = escape_html(&session.app.chat.draft_text);
    let base_url_esc = escape_html(&session.base_url);
    let touch_px = MIN_TOUCH_TARGET_PT;

    format!(
        r##"<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src aiagent-app:; script-src aiagent-app:; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none';" />
<title>AiAgent Spaces (iOS Rust Core)</title>
<link rel="stylesheet" href="aiagent-app://shell/app.css" />
</head>
<body data-origin="{base_url_esc}" data-min-touch-target-pt="{touch_px}" data-theme="{theme_label_esc}" data-reauth-required="{reauth_attr}">
<div class="app-root" data-space-rail-orientation="{rail_orientation}" data-channel-drawer-edge="{drawer_edge}">
  <header class="trusted-shell-header" role="banner" aria-label="Trusted Shell Header">
    <button type="button" class="touch-btn" aria-label="Toggle channel drawer" data-action="toggle_channel_drawer">Channels</button>
    <div id="v8-status-bar">{status_bar_html}</div>
    <span id="v8-theme-label" hidden>{theme_label_esc}</span>
    <button type="button" class="touch-btn" aria-label="Attach file" data-action="open_document_picker">Attach</button>
  </header>
  <div class="shell-body">
    <nav id="v8-space-list" class="space-rail" data-space-rail-orientation="{rail_orientation}" aria-label="Spaces">
      {space_list_html}
    </nav>
    <aside id="v8-channel-list" class="channel-drawer" data-channel-drawer-edge="{drawer_edge}" data-open="{drawer_open_attr}" aria-label="Channel List">
      {channel_list_html}
    </aside>
    <main class="main-pane" role="main" aria-label="Conversation">
      <div id="v8-customization-v2-host" class="customization-v2-host" aria-label="Customization Platform 2.0"></div>
      <section id="v8-message-list" class="timeline" aria-label="Messages">
        {message_list_html}
      </section>
      <div id="v8-attachment-drafts" class="attachment-drafts" aria-label="Pending attachments">
        {attachment_drafts_html}
      </div>
      <form id="v8-composer" class="composer">
        <textarea id="v8-input" class="composer-input" rows="1" aria-label="Message input" placeholder="メッセージを入力…">{draft_esc}</textarea>
        <button type="submit" class="touch-btn" aria-label="Send message">Send</button>
      </form>
    </main>
    <aside id="v8-activity-panel" class="activity-panel" data-open="{right_panel_open_attr}" aria-label="Activity Panel">
      {activity_panel_html}
    </aside>
  </div>
</div>
<script src="aiagent-app://shell/app.js" defer></script>
</body>
</html>"##,
        touch_px = touch_px,
        base_url_esc = base_url_esc,
        theme_label_esc = theme_label_esc,
        reauth_attr = reauth_attr,
        rail_orientation = rail_orientation,
        drawer_edge = drawer_edge,
        status_bar_html = status_bar_html,
        space_list_html = space_list_html,
        drawer_open_attr = drawer_open_attr,
        channel_list_html = channel_list_html,
        message_list_html = message_list_html,
        attachment_drafts_html = attachment_drafts_html,
        draft_esc = draft_esc,
        right_panel_open_attr = right_panel_open_attr,
        activity_panel_html = activity_panel_html,
    )
}

/// Builds an iOS Platform 2.0 state pre-loaded with all 6 validated reference extensions.
#[must_use]
pub fn ios_reference_extensions_state() -> MobileCustomizationV2State {
    MobileCustomizationV2State::with_reference_extensions(MobilePlatform::Ios)
}

/// Emits CSP-safe Theme v2 CSSOM properties JSON for iOS WKWebView (`window.aiagentApplyThemeV2Cssom`).
#[must_use]
pub fn render_ios_theme_v2_cssom_json(v2_state: &MobileCustomizationV2State) -> String {
    theme_v2_cssom_json(&v2_state.theme, &v2_state.env)
}

/// Renders the iOS Customization Platform 2.0 adaptive HTML fragment (16 slots, 6 reference extensions,
/// Studio 2.0 mobile sheet, Extension Manager, and always-reachable Safe Mode / Recovery bar).
#[must_use]
pub fn render_ios_extensions_html(v2_state: &MobileCustomizationV2State) -> String {
    render_mobile_customization_v2_html(v2_state)
}

/// Renders the complete iOS WKWebView HTML5 document with Platform 2.0 Theme v2 CSSOM data,
/// all 16 stable mobile slot anchors mounted at their real iOS product UI anchors,
/// and active Tier 1 extensions, Studio 2.0, and Safe Mode bar inside `#v8-customization-v2-host`.
#[must_use]
pub fn render_ios_shell_html_with_customization_v2(
    session: &IosSession,
    v2_state: &MobileCustomizationV2State,
) -> String {
    let html = render_ios_shell_html(session);
    let cssom_json = render_ios_theme_v2_cssom_json(v2_state);
    let cssom_esc = escape_html(&cssom_json);
    let v2_html = render_ios_extensions_html(v2_state);

    let header_strip_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"chat-header\">{}{}{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "chat.header.widgets"),
        render_mobile_slot_anchor_html(v2_state, "chat.header.actions"),
        render_mobile_slot_anchor_html(v2_state, "notifications.items"),
        render_mobile_slot_anchor_html(v2_state, "command.palette"),
    );
    let drawer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"navigation-drawer\">{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "navigation.items"),
        render_mobile_slot_anchor_html(v2_state, "settings.sections"),
    );
    let workspace_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"workspace-main\">{}{}{}{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "workspace.panels"),
        render_mobile_slot_anchor_html(v2_state, "workspace.dashboard"),
        render_mobile_slot_anchor_html(v2_state, "home.layout"),
        render_mobile_slot_anchor_html(v2_state, "home.widgets"),
        render_mobile_slot_anchor_html(v2_state, "app.routes"),
    );
    let feed_slots = if session.app.chat.messages.is_empty() {
        format!(
            "<div class=\"v8-slot-anchor-group\" data-anchor=\"message-feed\">{}{}</div>",
            render_mobile_slot_anchor_html(v2_state, "chat.message.actions"),
            render_mobile_slot_anchor_html(v2_state, "chat.message.footer"),
        )
    } else {
        String::new()
    };
    let composer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"composer-bar\">{}{}</div>",
        render_mobile_slot_anchor_html(v2_state, "composer.actions"),
        render_mobile_slot_anchor_html(v2_state, "composer.shortcuts"),
    );
    let bottom_nav_slot = format!(
        "<nav class=\"v8-slot-anchor-group v8-mobile-bottom-nav\" data-anchor=\"bottom-navigation\" aria-label=\"Mobile Bottom Navigation\">{}</nav>",
        render_mobile_slot_anchor_html(v2_state, "mobile.bottom_navigation"),
    );

    html.replace(
        "  </header>\n",
        &format!("  </header>\n  {header_strip_slots}\n"),
    )
    .replace(
        "    </aside>\n    <main class=\"main-pane\"",
        &format!("      {drawer_slots}\n    </aside>\n    <main class=\"main-pane\""),
    )
    .replace(
        "<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\"></div>",
        &format!(
            "{workspace_slots}<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\" data-theme-v2-cssom=\"{cssom_esc}\">{v2_html}</div>"
        ),
    )
    .replace(
        "      </section>\n      <div id=\"v8-attachment-drafts\"",
        &format!("      </section>\n      {feed_slots}\n      <div id=\"v8-attachment-drafts\""),
    )
    .replace(
        "      <form id=\"v8-composer\" class=\"composer\">\n",
        &format!("      {composer_slots}\n      <form id=\"v8-composer\" class=\"composer\">\n"),
    )
    .replace(
        "  </div>\n</div>\n<script src=\"aiagent-app://shell/app.js\" defer></script>",
        &format!("  </div>\n  {bottom_nav_slot}\n</div>\n<script src=\"aiagent-app://shell/app.js\" defer></script>"),
    )
}

/// Renders the iOS WKWebView HTML5 document with Platform 2.0 slots while measuring real
/// per-extension HTML render time (`ir_or_html_ms`) individually into `ExtensionWatchdog` (R12-05).
#[must_use]
pub fn render_ios_shell_html_with_customization_v2_timed(
    session: &IosSession,
    v2_state: &mut MobileCustomizationV2State,
    now_ms: u64,
    flags: client_theme::TelemetryContextFlags,
) -> String {
    let html = render_ios_shell_html(session);
    let cssom_json = render_ios_theme_v2_cssom_json(v2_state);
    let cssom_esc = escape_html(&cssom_json);
    let v2_html = render_ios_extensions_html(v2_state);

    let header_strip_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"chat-header\">{}{}{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "chat.header.widgets", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "chat.header.actions", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "notifications.items", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "command.palette", now_ms, flags),
    );
    let drawer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"navigation-drawer\">{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "navigation.items", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "settings.sections", now_ms, flags),
    );
    let workspace_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"workspace-main\">{}{}{}{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "workspace.panels", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "workspace.dashboard", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "home.layout", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "home.widgets", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "app.routes", now_ms, flags),
    );
    let feed_slots = if session.app.chat.messages.is_empty() {
        format!(
            "<div class=\"v8-slot-anchor-group\" data-anchor=\"message-feed\">{}{}</div>",
            render_mobile_slot_anchor_html_timed(v2_state, "chat.message.actions", now_ms, flags),
            render_mobile_slot_anchor_html_timed(v2_state, "chat.message.footer", now_ms, flags),
        )
    } else {
        String::new()
    };
    let composer_slots = format!(
        "<div class=\"v8-slot-anchor-group\" data-anchor=\"composer-bar\">{}{}</div>",
        render_mobile_slot_anchor_html_timed(v2_state, "composer.actions", now_ms, flags),
        render_mobile_slot_anchor_html_timed(v2_state, "composer.shortcuts", now_ms, flags),
    );
    let bottom_nav_slot = format!(
        "<nav class=\"v8-slot-anchor-group v8-mobile-bottom-nav\" data-anchor=\"bottom-navigation\" aria-label=\"Mobile Bottom Navigation\">{}</nav>",
        render_mobile_slot_anchor_html_timed(v2_state, "mobile.bottom_navigation", now_ms, flags),
    );

    html.replace(
        "  </header>\n",
        &format!("  </header>\n  {header_strip_slots}\n"),
    )
    .replace(
        "    </aside>\n    <main class=\"main-pane\"",
        &format!("      {drawer_slots}\n    </aside>\n    <main class=\"main-pane\""),
    )
    .replace(
        "<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\"></div>",
        &format!(
            "{workspace_slots}<div id=\"v8-customization-v2-host\" class=\"customization-v2-host\" aria-label=\"Customization Platform 2.0\" data-theme-v2-cssom=\"{cssom_esc}\">{v2_html}</div>"
        ),
    )
    .replace(
        "      </section>\n      <div id=\"v8-attachment-drafts\"",
        &format!("      </section>\n      {feed_slots}\n      <div id=\"v8-attachment-drafts\""),
    )
    .replace(
        "      <form id=\"v8-composer\" class=\"composer\">\n",
        &format!("      {composer_slots}\n      <form id=\"v8-composer\" class=\"composer\">\n"),
    )
    .replace(
        "  </div>\n</div>\n<script src=\"aiagent-app://shell/app.js\" defer></script>",
        &format!("  </div>\n  {bottom_nav_slot}\n</div>\n<script src=\"aiagent-app://shell/app.js\" defer></script>"),
    )
}
