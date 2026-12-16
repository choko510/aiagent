//! Strict WebView Bridge Action Contract & JSON Hardening (`bridge_contract`).
//!
//! Enforces 3-way parity between:
//! 1. `client-ui-rs/android/app/src/main/assets/spaces_v8_mobile.html`
//! 2. `client-ui-rs/android/app/src/main/java/com/aiagent/spaces/MainActivity.kt` (`ALLOWED_WEB_ACTIONS`)
//! 3. Rust `client-app-android` (`AndroidCommand` + `WebBridgeActionContract`)
//!
//! Security invariants:
//! - Rejects duplicate JSON keys at any nesting depth (including Unicode-escaped duplicates).
//! - Rejects Unicode-escape bypass attempts targeting privileged actions.
//! - Rejects oversized bridge payloads (`> MAX_WEB_BRIDGE_PAYLOAD_BYTES`).
//! - Rejects all privileged actions (`login_with_token`, `verify_session_with_server`, `logout`,
//!   `set_backend_origin`, `enable_observe`, `authenticate_session`, `reauthorize_session`, etc.)
//!   when invoked from WebView JS.

use client_mobile_shell::customization_v2::{
    ALL_16_STABLE_SLOTS, CustomizationV2ApplyPayload, is_protected_slot_target,
};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Maximum permitted byte length for any JSON payload sent across the WebView bridge (64 KiB).
pub const MAX_WEB_BRIDGE_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum JSON nesting depth allowed in WebView bridge payloads.
const MAX_JSON_DEPTH: usize = 16;

/// Privilege tier for an action in the Android bridge contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeActionPrivilege {
    /// Safe UI interaction permitted from the local bundled WebView (`spaces_v8_mobile.html`).
    WebViewAllowed,
    /// Privileged host/auth/transport operation permitted ONLY from native Kotlin/JNI.
    NativeOnly,
    /// Permanently forbidden legacy or unsafe operation (rejected from all callers).
    Forbidden,
}

/// Formal contract entry for a single bridge action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebBridgeActionContract {
    pub action_type: &'static str,
    pub privilege: BridgeActionPrivilege,
    pub input_schema: &'static str,
    pub requires_auth: bool,
    pub requires_scope: bool,
}

/// Complete, authoritative action contract table for `client-app-android`.
pub const BRIDGE_ACTION_CONTRACTS: &[WebBridgeActionContract] = &[
    // --- WebViewAllowed (must match MainActivity.ALLOWED_WEB_ACTIONS and spaces_v8_mobile.html 100%) ---
    WebBridgeActionContract {
        action_type: "open_home",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "select_space",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{space_id: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "select_channel",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{space_id: string, channel_id: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "toggle_channel_drawer",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "close_channel_drawer",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "cycle_theme",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "update_draft",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{text: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "submit_draft",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{text: string, now_ms: u64}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "composition_start",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "composition_end",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{now_ms: u64}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "fetch_messages",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{channel_id: string, before?: string, after?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "close_right_panel",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "remove_attachment_draft",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{local_id: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "cancel_attachment_upload",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{local_id: string}",
        requires_auth: false,
        requires_scope: false,
    },
    // --- NativeOnly (strictly rejected from WebView JS) ---
    WebBridgeActionContract {
        action_type: "back_pressed",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "set_backend_origin",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{origin_url: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "login_with_token",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{token: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "verify_session_with_server",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{bearer_token?: string, session_cookie?: string, csrf_token?: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "load_workspace",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "submit_approval_decision",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{approval_id: string, approved: bool, now_ms: u64}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "connect_streams",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "open_observe_panel",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string, task_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "observe_check_status",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "observe_start",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "observe_switch_tab",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string, tab_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "observe_close",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "observe_takeover_start",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string, reason?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "observe_takeover_input",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string, kind: string, x?: number, y?: number, text?: string, key?: string, delta_x?: number, delta_y?: number, url?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "observe_takeover_handback",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{session_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "set_theme_json",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{theme_json: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "validate_surface",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{surface_json: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "fetch_models",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "create_personal_chat",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{title: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "update_personal_chat",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{chat_id: string, title?: string, pinned?: bool, archived?: bool}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "delete_personal_chat",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{chat_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "create_space",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{name: string, description?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "update_space",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{space_id: string, name?: string, pinned?: bool, archived?: bool}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "delete_space",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{space_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "create_space_channel",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{space_id: string, name: string, description?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "update_channel",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{space_id: string, channel_id: string, name?: string, pinned?: bool, archived?: bool}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "delete_channel",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{space_id: string, channel_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "list_threads",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{channel_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "create_thread",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{channel_id: string, title: string, root_message_id?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "fetch_thread_messages",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{thread_id: string, before?: string, after?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "send_thread_message",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{thread_id: string, content: string, now_ms: u64}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "list_notes",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{scope_kind: string, scope_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "create_note",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{scope_kind: string, scope_id: string, title: string, body: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "update_note",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{note_id: string, title?: string, body?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "delete_note",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{note_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "workspace_hub_select_section",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{section: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "workspace_hub_set_locale",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{locale: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "workspace_hub_dispatch",
        privilege: BridgeActionPrivilege::WebViewAllowed,
        input_schema: "{action: WorkspaceHubAction}",
        requires_auth: true,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "list_watches",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "create_watch",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{title: string, prompt: string, interval_seconds?: u64, channel_id?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "control_watch",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{watch_id: string, action: string, idempotency_key?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "delete_watch",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{watch_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "refresh_activity",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{filter?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "control_task",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{task_id: string, action: string, idempotency_key: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "download_artifact",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{artifact_id: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "get_studio_state",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "studio_generate",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{package_kind: string, prompt: string, model?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "studio_rollback",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{confirm_reauth: bool, target_release_id?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    // --- Platform 2.0 Customization & Safe Mode (NativeOnly to preserve WebView allowlist) ---
    WebBridgeActionContract {
        action_type: "apply_customization_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{themePatch?: object, loadReferenceExtensions?: bool, safeMode?: bool, configRevision?: u64}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "render_extensions_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "enter_safe_mode_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{reason?: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "exit_safe_mode_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "studio_v2_generate",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{prompt: string, packageKind?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "studio_v2_patch",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{baseReleaseId: string, expectedBaseArtifactSha256: string, prompt: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "studio_v2_rollback",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{targetReleaseId?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "studio_v2_approve",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{releaseId: string, digestSha256?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "studio_v2_activate",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{releaseId: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "extension_v2_toggle",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, enabled: boolean}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "extension_v2_revoke",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, reason?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "extension_v2_quarantine",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, reason?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "extension_v2_recover",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "extension_v2_uninstall",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, purgeStorage?: boolean, force?: boolean}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "marketplace_v2_list",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{visibility?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "marketplace_v2_search",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{query: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "marketplace_v2_install",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{packageId: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "marketplace_v2_publish",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{releaseId: string, visibility?: string, license?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "release_v2_export",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{releaseId: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "release_v2_import",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{bundleJson: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "release_v2_list",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "release_v2_create",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{payloadJson: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "kv_v2_list",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "kv_v2_get",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, key: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "kv_v2_put",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, key: string, valueJson: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "kv_v2_delete",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, key: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "kv_v2_purge",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "compose_v2_preview",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{releaseIds: string[]}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "capability_v2_reconcile",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, operationId?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "reference_v2_list",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "sync_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{configRevision?: number}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "lkg_v2_promote",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{snapshotSha256?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "capability_v2_execute",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{extensionId: string, capability: string, actionId?: string, payloadJson?: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "confirm_capability_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{challengeId: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "cancel_capability_confirm_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "set_declarative_form_input_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{surfaceId: string, extensionId: string, nodeId: string, fieldName?: string, actionId?: string, messageId?: string, valueJson: string}",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "fetch_capability_receipt_v2",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{operationKey: string}",
        requires_auth: true,
        requires_scope: true,
    },
    WebBridgeActionContract {
        action_type: "logout",
        privilege: BridgeActionPrivilege::NativeOnly,
        input_schema: "{}",
        requires_auth: false,
        requires_scope: false,
    },
    // --- Forbidden (rejected from all callers) ---
    WebBridgeActionContract {
        action_type: "authenticate_session",
        privilege: BridgeActionPrivilege::Forbidden,
        input_schema: "forbidden",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "reauthorize_session",
        privilege: BridgeActionPrivilege::Forbidden,
        input_schema: "forbidden",
        requires_auth: false,
        requires_scope: false,
    },
    WebBridgeActionContract {
        action_type: "enable_observe",
        privilege: BridgeActionPrivilege::Forbidden,
        input_schema: "forbidden",
        requires_auth: false,
        requires_scope: false,
    },
];

/// Returns the sorted list of all action names permitted from WebView JS.
#[must_use]
pub fn webview_allowed_action_names() -> Vec<&'static str> {
    BRIDGE_ACTION_CONTRACTS
        .iter()
        .filter(|c| c.privilege == BridgeActionPrivilege::WebViewAllowed)
        .map(|c| c.action_type)
        .collect()
}

/// Looks up the contract entry for an action type name.
#[must_use]
pub fn lookup_action_contract(action_type: &str) -> Option<&'static WebBridgeActionContract> {
    BRIDGE_ACTION_CONTRACTS
        .iter()
        .find(|c| c.action_type == action_type)
}

/// Validates raw JSON input for strictness:
/// 1. Enforces byte size limit (`<= MAX_WEB_BRIDGE_PAYLOAD_BYTES`)
/// 2. Rejects duplicate object keys at any nesting level (including Unicode-escaped duplicates)
/// 3. Enforces maximum nesting depth
/// 4. Requires top-level JSON object with a string `"type"` field
pub fn validate_strict_bridge_json(raw: &str) -> Result<String, String> {
    if raw.len() > MAX_WEB_BRIDGE_PAYLOAD_BYTES {
        return Err(format!(
            "payload_too_large: {} bytes exceeds limit of {} bytes",
            raw.len(),
            MAX_WEB_BRIDGE_PAYLOAD_BYTES
        ));
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let top = StrictTopLevelObject
        .deserialize(&mut de)
        .map_err(|e| format!("invalid_bridge_json: {e}"))?;
    de.end()
        .map_err(|e| format!("trailing_json_characters: {e}"))?;

    top.action_type
        .ok_or_else(|| "missing_or_non_string_action_type".to_owned())
}

/// Validates a WebView-originating bridge JSON payload against size, duplicate-key,
/// Unicode-escape, and `WebViewAllowed` privilege rules.
pub fn validate_webview_bridge_json(raw: &str) -> Result<&'static WebBridgeActionContract, String> {
    let action_type = validate_strict_bridge_json(raw)?;
    let Some(contract) = lookup_action_contract(&action_type) else {
        return Err(format!("unknown_action_denied: {action_type}"));
    };
    match contract.privilege {
        BridgeActionPrivilege::WebViewAllowed => Ok(contract),
        BridgeActionPrivilege::NativeOnly => Err(format!(
            "privileged_action_denied_from_webview: {action_type}"
        )),
        BridgeActionPrivilege::Forbidden => Err(format!("forbidden_action_denied: {action_type}")),
    }
}

struct ParsedTopLevel {
    action_type: Option<String>,
}

struct StrictTopLevelObject;

impl<'de> DeserializeSeed<'de> for StrictTopLevelObject {
    type Value = ParsedTopLevel;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(TopLevelMapVisitor)
    }
}

struct TopLevelMapVisitor;

impl<'de> Visitor<'de> for TopLevelMapVisitor {
    type Value = ParsedTopLevel;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object with unique keys")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        let mut action_type: Option<String> = None;

        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
            }
            if key == "type" {
                let val: serde_json::Value = map.next_value_seed(StrictValueSeed { depth: 1 })?;
                if let Some(s) = val.as_str() {
                    action_type = Some(s.to_owned());
                } else {
                    return Err(de::Error::custom("field 'type' must be a string"));
                }
            } else {
                let _ = map.next_value_seed(StrictValueSeed { depth: 1 })?;
            }
        }

        Ok(ParsedTopLevel { action_type })
    }
}

struct StrictValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        deserializer.deserialize_any(StrictValueVisitor { depth: self.depth })
    }
}

struct StrictValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid JSON value with no duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed {
            depth: self.depth + 1,
        })? {
            out.push(elem);
        }
        Ok(serde_json::Value::Array(out))
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut seen = BTreeSet::new();
        let mut out = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
            }
            let val = map.next_value_seed(StrictValueSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(serde_json::Value::Object(out))
    }
}

/// Validates a native Android Customization Platform 2.0 JSON bridge payload:
/// enforces strict JSON hardening (`MAX_WEB_BRIDGE_PAYLOAD_BYTES`, no duplicate keys, bounded depth)
/// and rejects protected/unknown extension slot targets.
pub fn validate_customization_v2_bridge_json(
    raw: &str,
) -> Result<CustomizationV2ApplyPayload, String> {
    if raw.len() > MAX_WEB_BRIDGE_PAYLOAD_BYTES {
        return Err(format!(
            "payload_too_large: {} bytes exceeds limit of {} bytes",
            raw.len(),
            MAX_WEB_BRIDGE_PAYLOAD_BYTES
        ));
    }
    let mut de = serde_json::Deserializer::from_str(raw);
    let value = StrictValueSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| format!("invalid_bridge_json: {e}"))?;
    de.end()
        .map_err(|e| format!("trailing_json_characters: {e}"))?;

    let payload: CustomizationV2ApplyPayload = serde_json::from_value(value)
        .map_err(|e| format!("invalid_customization_v2_payload: {e}"))?;

    if let Some(contribs) = &payload.contributions {
        for contrib in contribs {
            if is_protected_slot_target(&contrib.slot) {
                return Err(format!(
                    "protected_slot_rejected: '{}' cannot target '{}'",
                    contrib.extension_id, contrib.slot
                ));
            }
            if !ALL_16_STABLE_SLOTS.contains(&contrib.slot.as_str()) {
                return Err(format!(
                    "unknown_slot_rejected: '{}' is not a valid Platform 2.0 slot",
                    contrib.slot
                ));
            }
        }
    }
    Ok(payload)
}
