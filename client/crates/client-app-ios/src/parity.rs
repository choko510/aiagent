//! iOS Product Feature Parity Controller (`client-app-ios::parity`).
//!
//! Completes iOS reachability for:
//! - F2-02: Thread Management (list, create, select, reply with `thread_id`, return to parent
//!   channel, unread/status, history reload, scope isolation)
//! - F2-03: Note Management (list, create, view, update with `expectedRevision`, two-step delete
//!   confirmation, Space/Channel/Thread scope, 403 permission denial, 409 conflict handling)
//! - F2-04: Watch Management (list, create, status, pause, resume, delete, Activity linkage,
//!   scope/permission/error handling — distinct from Task/Run)
//! - F2-05: Declarative Studio Reachability (state, Tier 0/1 generate, preview, approval, release,
//!   enable/disable, quarantine, rollback, safe-start, LKG recovery) while strictly preserving
//!   the CUI-T18 dynamic Guest WASM ban (`wasm_enabled = false`).
//!
//! Every outbound request and inbound response is fenced by [`TransportIdentityEnvelope`] so
//! stale responses across Logout or Origin A -> B -> A switches are deterministically rejected.

use crate::routes::{
    ROUTE_UI_NOTES, ROUTE_UI_STUDIO_GENERATE, ROUTE_UI_STUDIO_ROLLBACK, ROUTE_UI_STUDIO_STATE,
    ROUTE_WATCHES, SessionInstanceId, TransportIdentityEnvelope, TransportIdentityMismatch,
    TransportInstanceId, route_studio_release_action, route_ui_channel_threads, route_ui_note,
    route_ui_notes_scoped, route_ui_thread_messages, route_watch, route_watch_action,
};
use client_core::{ChatMessage, DeliveryStatus, MessageRole, NoteSummary, ThreadSummary};
use client_view_model::{
    WorkspaceActionState, WorkspaceHubAction, WorkspaceHubInput, WorkspaceHubSection,
    WorkspaceHubViewModel, WorkspaceLocale, WorkspacePlatform, WorkspaceWatchVm, escape_html,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Allowlist of iOS WebView JS parity actions synchronized 1-to-1 with
/// `SpacesWebView.swift::Coordinator.allowedWebActions`.
pub const IOS_WEBVIEW_PARITY_ALLOWED_ACTIONS: &[&str] = &[
    // F2-02: Threads
    "list_threads",
    "create_thread",
    "select_thread",
    "reply_in_thread",
    "return_to_parent_channel",
    "reload_thread_history",
    // F2-03: Notes
    "set_note_scope",
    "list_notes",
    "create_note",
    "select_note",
    "update_note",
    "request_delete_note",
    "cancel_delete_note",
    "confirm_delete_note",
    // F2-04: Watches
    "list_watches",
    "create_watch",
    "pause_watch",
    "resume_watch",
    "delete_watch",
    // F2-05: Declarative Studio (CUI-T18 compliant)
    "studio_refresh_state",
    "studio_generate",
    "studio_preview_draft",
    "studio_approve_release",
    "studio_release_action",
    "studio_rollback",
    "studio_enter_safe_start",
    "studio_recover_lkg",
    // SPEC-GAP-0085 / SPEC-GAP-0086: Shared Workspace Hub Parity
    "workspace_hub_select_section",
    "workspace_hub_set_locale",
    "workspace_hub_dispatch",
];

fn validate_id(raw: &str, label: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("invalid {label}"));
    }
    Ok(s.to_owned())
}

fn validate_note_scope(kind: &str) -> Result<&'static str, String> {
    match kind.trim() {
        "space" => Ok("space"),
        "channel" => Ok("channel"),
        "thread" => Ok("thread"),
        "personal_chat" => Ok("personal_chat"),
        other => Err(format!("unsupported note scopeKind '{other}'")),
    }
}

/// Canonical transport request envelope queued for `URLSession` execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosParityTransportRequest {
    pub identity: TransportIdentityEnvelope,
    pub request_kind: String,
    pub method: String,
    pub path: String,
    pub body_json: Option<String>,
    pub idempotency_key: Option<String>,
}

/// Allowed declarative Studio tiers under CUI-T18 on iOS.
///
/// Tier 2 / dynamic Guest WASM is strictly banned under CUI-T18 (distinct from declarative
/// Tier 0/1 Studio reachability).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosStudioTier {
    Tier0Theme,
    Tier1DeclarativeSurface,
}

impl IosStudioTier {
    #[must_use]
    pub const fn package_kind(self) -> &'static str {
        match self {
            Self::Tier0Theme => "client-theme",
            Self::Tier1DeclarativeSurface => "client-ui",
        }
    }

    pub fn parse_cui_t18_checked(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tier0" | "tier_0" | "theme" | "tier0_theme" | "client-theme" => Ok(Self::Tier0Theme),
            "tier1" | "tier_1" | "ui_surface" | "declarative" | "tier1_declarative_surface"
            | "client-ui" => Ok(Self::Tier1DeclarativeSurface),
            "tier2" | "tier_2" | "wasm" | "guest_wasm" | "wasm_plugin" => Err(
                "CUI-T18 dynamic Guest WASM ban: Tier 2 / dynamic WASM execution is prohibited on iOS; use declarative Tier 0 (client-theme) or Tier 1 (client-ui)."
                    .to_owned(),
            ),
            other => Err(format!("unsupported studio tier '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosWatchItem {
    #[serde(alias = "watchId")]
    pub id: String,
    pub title: String,
    pub status: String,
    #[serde(default)]
    pub interval_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosStudioReleaseItem {
    pub release_id: String,
    pub package_kind: String,
    pub status: String,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IosStudioParityState {
    pub revocation_epoch: u64,
    pub wasm_enabled: bool,
    pub cui_t18_guest_wasm_banned: bool,
    pub safe_start_active: bool,
    pub active_release_id: Option<String>,
    pub lkg_release_id: Option<String>,
    pub preview_tier: Option<IosStudioTier>,
    pub preview_draft_json: Option<String>,
    pub releases: Vec<IosStudioReleaseItem>,
    pub last_notice: Option<String>,
    pub last_error: Option<String>,
}

impl Default for IosStudioParityState {
    fn default() -> Self {
        Self {
            revocation_epoch: 0,
            wasm_enabled: false,
            cui_t18_guest_wasm_banned: true,
            safe_start_active: false,
            active_release_id: None,
            lkg_release_id: None,
            preview_tier: None,
            preview_draft_json: None,
            releases: Vec::new(),
            last_notice: None,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IosParityAction {
    // F2-02: Threads
    ListThreads {
        channel_id: String,
    },
    CreateThread {
        channel_id: String,
        title: String,
        #[serde(default)]
        origin_message_id: Option<String>,
    },
    SelectThread {
        thread_id: String,
    },
    ReplyInThread {
        thread_id: String,
        content: String,
        idempotency_key: String,
        #[serde(default)]
        model: Option<String>,
    },
    ReturnToParentChannel,
    ReloadThreadHistory {
        thread_id: String,
    },
    // F2-03: Notes
    SetNoteScope {
        scope_kind: String,
        scope_id: String,
    },
    ListNotes {
        scope_kind: String,
        scope_id: String,
    },
    CreateNote {
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
    },
    SelectNote {
        note_id: String,
    },
    UpdateNote {
        note_id: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        body: Option<String>,
        #[serde(default)]
        expected_revision: Option<i64>,
    },
    RequestDeleteNote {
        note_id: String,
    },
    CancelDeleteNote,
    ConfirmDeleteNote {
        note_id: String,
    },
    // F2-04: Watches
    ListWatches,
    CreateWatch {
        title: String,
        prompt: String,
        #[serde(default)]
        interval_seconds: Option<u64>,
        #[serde(default)]
        channel_id: Option<String>,
    },
    PauseWatch {
        watch_id: String,
        idempotency_key: String,
    },
    ResumeWatch {
        watch_id: String,
        idempotency_key: String,
    },
    DeleteWatch {
        watch_id: String,
    },
    // F2-05: Declarative Studio
    StudioRefreshState,
    StudioGenerate {
        tier: String,
        prompt: String,
    },
    StudioPreviewDraft {
        tier: String,
        draft_json: String,
    },
    StudioApproveRelease {
        release_id: String,
        #[serde(default)]
        artifact_sha256: Option<String>,
    },
    StudioReleaseAction {
        release_id: String,
        action: String,
        #[serde(default)]
        artifact_sha256: Option<String>,
    },
    StudioRollback {
        #[serde(default)]
        target_release_id: Option<String>,
    },
    StudioEnterSafeStart {
        reason: String,
    },
    StudioRecoverLkg,
    // SPEC-GAP-0085 / SPEC-GAP-0086: Shared Workspace Hub Parity
    WorkspaceHubSelectSection {
        section: WorkspaceHubSection,
    },
    WorkspaceHubSetLocale {
        locale: WorkspaceLocale,
    },
    WorkspaceHubDispatch {
        action: WorkspaceHubAction,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosParityDispatchResult {
    pub accepted: bool,
    pub requests: Vec<IosParityTransportRequest>,
    pub error: Option<String>,
}

/// Stateful iOS parity controller fenced by [`TransportIdentityEnvelope`].
#[derive(Debug, Clone)]
pub struct IosParityController {
    pub identity: TransportIdentityEnvelope,
    pub active_channel_id: Option<String>,

    // F2-02: Threads
    pub threads_by_channel: BTreeMap<String, Vec<ThreadSummary>>,
    pub active_thread_id: Option<String>,
    pub thread_messages: Vec<ChatMessage>,
    pub thread_unread_counts: BTreeMap<String, u32>,
    pub thread_error: Option<String>,

    // F2-03: Notes
    pub note_scope_kind: String,
    pub note_scope_id: String,
    pub notes: Vec<NoteSummary>,
    pub note_revisions: BTreeMap<String, i64>,
    pub selected_note_id: Option<String>,
    pub confirm_delete_note_id: Option<String>,
    pub note_conflict_message: Option<String>,
    pub note_error: Option<String>,

    // F2-04: Watches
    pub watches: Vec<IosWatchItem>,
    pub active_watch_count: u32,
    pub linked_activity_refresh_count: u64,
    pub watch_busy_ids: BTreeSet<String>,
    pub watch_error: Option<String>,

    // F2-05: Declarative Studio
    pub studio: IosStudioParityState,

    // SPEC-GAP-0085 / SPEC-GAP-0086: Shared Workspace Hub Parity
    pub workspace_hub_locale: WorkspaceLocale,
    pub workspace_hub_section: WorkspaceHubSection,
    pub workspace_hub_mutation_seq: u64,
    pub workspace_hub_input: WorkspaceHubInput,
    pub workspace_hub_action_state: WorkspaceActionState,
}

impl IosParityController {
    #[must_use]
    pub fn new(canonical_origin: impl Into<String>) -> Self {
        let identity = TransportIdentityEnvelope::new(
            SessionInstanceId::next(),
            TransportInstanceId::next(),
            1,
            canonical_origin,
        );
        Self {
            identity,
            active_channel_id: None,
            threads_by_channel: BTreeMap::new(),
            active_thread_id: None,
            thread_messages: Vec::new(),
            thread_unread_counts: BTreeMap::new(),
            thread_error: None,
            note_scope_kind: "channel".to_owned(),
            note_scope_id: String::new(),
            notes: Vec::new(),
            note_revisions: BTreeMap::new(),
            selected_note_id: None,
            confirm_delete_note_id: None,
            note_conflict_message: None,
            note_error: None,
            watches: Vec::new(),
            active_watch_count: 0,
            linked_activity_refresh_count: 0,
            watch_busy_ids: BTreeSet::new(),
            watch_error: None,
            studio: IosStudioParityState::default(),
            workspace_hub_locale: WorkspaceLocale::Ja,
            workspace_hub_section: WorkspaceHubSection::Autonomy,
            workspace_hub_mutation_seq: 0,
            workspace_hub_input: WorkspaceHubInput::default(),
            workspace_hub_action_state: WorkspaceActionState::Idle,
        }
    }

    /// Rotates [`TransportIdentityEnvelope`] and purges all parity state on logout or origin switch.
    pub fn purge_and_rotate_origin(&mut self, next_origin: impl Into<String>) {
        self.identity = TransportIdentityEnvelope::new(
            SessionInstanceId::next(),
            TransportInstanceId::next(),
            self.identity.session_generation.saturating_add(1),
            next_origin,
        );
        self.active_channel_id = None;
        self.threads_by_channel.clear();
        self.active_thread_id = None;
        self.thread_messages.clear();
        self.thread_unread_counts.clear();
        self.thread_error = None;
        self.note_scope_kind = "channel".to_owned();
        self.note_scope_id.clear();
        self.notes.clear();
        self.note_revisions.clear();
        self.selected_note_id = None;
        self.confirm_delete_note_id = None;
        self.note_conflict_message = None;
        self.note_error = None;
        self.watches.clear();
        self.active_watch_count = 0;
        self.linked_activity_refresh_count = 0;
        self.watch_busy_ids.clear();
        self.watch_error = None;
        self.studio = IosStudioParityState::default();
        self.workspace_hub_section = WorkspaceHubSection::Autonomy;
        self.workspace_hub_input = WorkspaceHubInput::default();
        self.workspace_hub_action_state = WorkspaceActionState::Idle;
    }

    pub fn dispatch(&mut self, action: IosParityAction) -> IosParityDispatchResult {
        match action {
            IosParityAction::ListThreads { channel_id } => {
                match validate_id(&channel_id, "channel_id") {
                    Ok(cid) => {
                        self.active_channel_id = Some(cid.clone());
                        self.thread_error = None;
                        self.accept_single(
                            "threads.list",
                            "GET",
                            route_ui_channel_threads(&cid),
                            None,
                            None,
                        )
                    }
                    Err(e) => self.fail_thread(e),
                }
            }
            IosParityAction::CreateThread {
                channel_id,
                title,
                origin_message_id,
            } => {
                let cid = match validate_id(&channel_id, "channel_id") {
                    Ok(v) => v,
                    Err(e) => return self.fail_thread(e),
                };
                if title.trim().is_empty() {
                    return self.fail_thread("thread title must not be empty".to_owned());
                }
                let mut payload = serde_json::json!({ "title": title.trim() });
                if let Some(oid) = origin_message_id.filter(|s| !s.trim().is_empty()) {
                    payload["originMessageId"] = serde_json::Value::String(oid.trim().to_owned());
                }
                self.thread_error = None;
                self.accept_single(
                    "threads.create",
                    "POST",
                    route_ui_channel_threads(&cid),
                    Some(payload.to_string()),
                    None,
                )
            }
            IosParityAction::SelectThread { thread_id } => {
                match validate_id(&thread_id, "thread_id") {
                    Ok(tid) => {
                        self.active_thread_id = Some(tid.clone());
                        self.thread_unread_counts.remove(&tid);
                        self.thread_messages.clear();
                        self.thread_error = None;
                        self.accept_single(
                            "threads.messages.list",
                            "GET",
                            route_ui_thread_messages(&tid, Some("limit=50")),
                            None,
                            None,
                        )
                    }
                    Err(e) => self.fail_thread(e),
                }
            }
            IosParityAction::ReplyInThread {
                thread_id,
                content,
                idempotency_key,
                model,
            } => {
                let tid = match validate_id(&thread_id, "thread_id") {
                    Ok(v) => v,
                    Err(e) => return self.fail_thread(e),
                };
                if content.trim().is_empty() {
                    return self.fail_thread("thread reply must not be empty".to_owned());
                }
                let mut payload = serde_json::json!({
                    "content": content.trim(),
                    "dispatchTask": true,
                    "idempotencyKey": idempotency_key,
                });
                if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
                    payload["model"] = serde_json::Value::String(m);
                }
                self.thread_error = None;
                self.accept_single(
                    "threads.messages.post",
                    "POST",
                    route_ui_thread_messages(&tid, None),
                    Some(payload.to_string()),
                    Some(idempotency_key),
                )
            }
            IosParityAction::ReturnToParentChannel => {
                self.active_thread_id = None;
                self.thread_messages.clear();
                self.thread_error = None;
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::ReloadThreadHistory { thread_id } => {
                match validate_id(&thread_id, "thread_id") {
                    Ok(tid) => self.accept_single(
                        "threads.messages.list",
                        "GET",
                        route_ui_thread_messages(&tid, Some("limit=50")),
                        None,
                        None,
                    ),
                    Err(e) => self.fail_thread(e),
                }
            }
            IosParityAction::SetNoteScope {
                scope_kind,
                scope_id,
            }
            | IosParityAction::ListNotes {
                scope_kind,
                scope_id,
            } => {
                let sk = match validate_note_scope(&scope_kind) {
                    Ok(v) => v,
                    Err(e) => return self.fail_note(e),
                };
                let sid = match validate_id(&scope_id, "scope_id") {
                    Ok(v) => v,
                    Err(e) => return self.fail_note(e),
                };
                self.note_scope_kind = sk.to_owned();
                self.note_scope_id = sid.clone();
                self.selected_note_id = None;
                self.confirm_delete_note_id = None;
                self.note_conflict_message = None;
                self.note_error = None;
                self.accept_single(
                    "notes.list",
                    "GET",
                    route_ui_notes_scoped(sk, &sid),
                    None,
                    None,
                )
            }
            IosParityAction::CreateNote {
                scope_kind,
                scope_id,
                title,
                body,
            } => {
                let sk = match validate_note_scope(&scope_kind) {
                    Ok(v) => v,
                    Err(e) => return self.fail_note(e),
                };
                let sid = match validate_id(&scope_id, "scope_id") {
                    Ok(v) => v,
                    Err(e) => return self.fail_note(e),
                };
                if title.trim().is_empty() {
                    return self.fail_note("note title must not be empty".to_owned());
                }
                let payload = serde_json::json!({
                    "scopeKind": sk,
                    "scopeId": sid,
                    "title": title.trim(),
                    "body": body,
                });
                self.note_error = None;
                self.accept_single(
                    "notes.create",
                    "POST",
                    ROUTE_UI_NOTES.to_owned(),
                    Some(payload.to_string()),
                    None,
                )
            }
            IosParityAction::SelectNote { note_id } => {
                self.selected_note_id = Some(note_id);
                self.confirm_delete_note_id = None;
                self.note_conflict_message = None;
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::UpdateNote {
                note_id,
                title,
                body,
                expected_revision,
            } => {
                let nid = match validate_id(&note_id, "note_id") {
                    Ok(v) => v,
                    Err(e) => return self.fail_note(e),
                };
                let rev = expected_revision.or_else(|| self.note_revisions.get(&nid).copied());
                let mut obj = serde_json::Map::new();
                if let Some(t) = title {
                    obj.insert("title".to_owned(), serde_json::Value::String(t));
                }
                if let Some(b) = body {
                    obj.insert("body".to_owned(), serde_json::Value::String(b));
                }
                if let Some(r) = rev {
                    obj.insert("expectedRevision".to_owned(), serde_json::Value::from(r));
                }
                self.note_error = None;
                self.accept_single(
                    "notes.update",
                    "PATCH",
                    route_ui_note(&nid),
                    Some(serde_json::Value::Object(obj).to_string()),
                    None,
                )
            }
            IosParityAction::RequestDeleteNote { note_id } => {
                self.confirm_delete_note_id = Some(note_id);
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::CancelDeleteNote => {
                self.confirm_delete_note_id = None;
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::ConfirmDeleteNote { note_id } => {
                if self.confirm_delete_note_id.as_deref() != Some(note_id.as_str()) {
                    return self.fail_note(
                        "explicit delete confirmation required before deleting note".to_owned(),
                    );
                }
                let nid = match validate_id(&note_id, "note_id") {
                    Ok(v) => v,
                    Err(e) => return self.fail_note(e),
                };
                self.note_error = None;
                self.accept_single("notes.delete", "DELETE", route_ui_note(&nid), None, None)
            }
            IosParityAction::ListWatches => {
                self.watch_error = None;
                self.accept_single("watches.list", "GET", ROUTE_WATCHES.to_owned(), None, None)
            }
            IosParityAction::CreateWatch {
                title,
                prompt,
                interval_seconds,
                channel_id,
            } => {
                if title.trim().is_empty() || prompt.trim().is_empty() {
                    return self.fail_watch("watch title and prompt must not be empty".to_owned());
                }
                let mut payload = serde_json::json!({
                    "title": title.trim(),
                    "prompt": prompt.trim(),
                });
                if let Some(iv) = interval_seconds {
                    payload["intervalSeconds"] = serde_json::Value::from(iv);
                }
                if let Some(cid) = channel_id.filter(|s| !s.trim().is_empty()) {
                    payload["channelId"] = serde_json::Value::String(cid);
                }
                self.watch_error = None;
                self.accept_single(
                    "watches.create",
                    "POST",
                    ROUTE_WATCHES.to_owned(),
                    Some(payload.to_string()),
                    None,
                )
            }
            IosParityAction::PauseWatch {
                watch_id,
                idempotency_key,
            } => self.dispatch_watch_control(&watch_id, "pause", idempotency_key),
            IosParityAction::ResumeWatch {
                watch_id,
                idempotency_key,
            } => self.dispatch_watch_control(&watch_id, "resume", idempotency_key),
            IosParityAction::DeleteWatch { watch_id } => {
                let wid = match validate_id(&watch_id, "watch_id") {
                    Ok(v) => v,
                    Err(e) => return self.fail_watch(e),
                };
                self.watch_busy_ids.insert(wid.clone());
                self.watch_error = None;
                self.accept_single("watches.delete", "DELETE", route_watch(&wid), None, None)
            }
            IosParityAction::StudioRefreshState => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                self.studio.last_error = None;
                self.accept_single(
                    "studio.state",
                    "GET",
                    ROUTE_UI_STUDIO_STATE.to_owned(),
                    None,
                    None,
                )
            }
            IosParityAction::StudioGenerate { tier, prompt } => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let parsed = match IosStudioTier::parse_cui_t18_checked(&tier) {
                    Ok(t) => t,
                    Err(e) => return self.fail_studio(e),
                };
                if prompt.trim().is_empty() {
                    return self.fail_studio("studio prompt must not be empty".to_owned());
                }
                self.studio.preview_tier = Some(parsed);
                self.studio.last_error = None;
                let payload = serde_json::json!({
                    "packageKind": parsed.package_kind(),
                    "prompt": prompt.trim(),
                });
                self.accept_single(
                    "studio.generate",
                    "POST",
                    ROUTE_UI_STUDIO_GENERATE.to_owned(),
                    Some(payload.to_string()),
                    None,
                )
            }
            IosParityAction::StudioPreviewDraft { tier, draft_json } => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let parsed = match IosStudioTier::parse_cui_t18_checked(&tier) {
                    Ok(t) => t,
                    Err(e) => return self.fail_studio(e),
                };
                if serde_json::from_str::<serde_json::Value>(&draft_json).is_err() {
                    return self.fail_studio("studio preview draft must be valid JSON".to_owned());
                }
                self.studio.preview_tier = Some(parsed);
                self.studio.preview_draft_json = Some(draft_json);
                self.studio.last_notice = Some("Declarative preview updated".to_owned());
                self.studio.last_error = None;
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::StudioApproveRelease {
                release_id,
                artifact_sha256,
            } => self.dispatch_studio_action(&release_id, "approve", artifact_sha256),
            IosParityAction::StudioReleaseAction {
                release_id,
                action,
                artifact_sha256,
            } => self.dispatch_studio_action(&release_id, &action, artifact_sha256),
            IosParityAction::StudioRollback { target_release_id } => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let mut obj = serde_json::Map::new();
                if let Some(tid) = target_release_id.or_else(|| self.studio.lkg_release_id.clone())
                {
                    obj.insert("releaseId".to_owned(), serde_json::Value::String(tid));
                }
                self.studio.last_error = None;
                self.accept_single(
                    "studio.rollback",
                    "POST",
                    ROUTE_UI_STUDIO_ROLLBACK.to_owned(),
                    Some(serde_json::Value::Object(obj).to_string()),
                    None,
                )
            }
            IosParityAction::StudioEnterSafeStart { reason } => {
                self.studio.safe_start_active = true;
                self.studio.active_release_id = None;
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                self.studio.last_notice = Some(format!("Safe-Start active: {reason}"));
                self.studio.last_error = None;
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::StudioRecoverLkg => {
                self.studio.safe_start_active = false;
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let lkg = self.studio.lkg_release_id.clone();
                self.studio.active_release_id = lkg.clone();
                let payload = match lkg {
                    Some(id) => serde_json::json!({ "releaseId": id }),
                    None => serde_json::json!({}),
                };
                self.studio.last_notice = Some("LKG recovery initiated".to_owned());
                self.studio.last_error = None;
                self.accept_single(
                    "studio.rollback",
                    "POST",
                    ROUTE_UI_STUDIO_ROLLBACK.to_owned(),
                    Some(payload.to_string()),
                    None,
                )
            }
            IosParityAction::WorkspaceHubSelectSection { section } => {
                self.workspace_hub_section = section;
                self.workspace_hub_input.active_section = section;
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::WorkspaceHubSetLocale { locale } => {
                self.workspace_hub_locale = locale;
                IosParityDispatchResult {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            IosParityAction::WorkspaceHubDispatch { action } => {
                match action.canonical_public_route(WorkspacePlatform::Ios) {
                    Ok(route) => {
                        self.workspace_hub_action_state =
                            WorkspaceActionState::PendingServerConfirmation {
                                action_kind: route.action_kind.clone(),
                                request_path: route.path.clone(),
                            };
                        self.workspace_hub_mutation_seq =
                            self.workspace_hub_mutation_seq.saturating_add(1);
                        let idem = format!(
                            "ios-hub-{}-{}-{}",
                            self.identity.session_generation,
                            self.workspace_hub_section.as_str(),
                            self.workspace_hub_mutation_seq
                        );
                        self.accept_single(
                            &format!("workspace_hub:{}", route.action_kind),
                            &route.method,
                            route.path,
                            route.body_json,
                            Some(idem),
                        )
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        self.workspace_hub_action_state = WorkspaceActionState::Failed {
                            detail: msg.clone(),
                        };
                        IosParityDispatchResult {
                            accepted: false,
                            requests: Vec::new(),
                            error: Some(msg),
                        }
                    }
                }
            }
        }
    }

    /// Applies an inbound transport response ONLY after verifying [`TransportIdentityEnvelope`].
    pub fn apply_response(
        &mut self,
        incoming_identity: &TransportIdentityEnvelope,
        request_kind: &str,
        status: u16,
        body: &str,
    ) -> Result<(), TransportIdentityMismatch> {
        self.identity.verify_match(incoming_identity)?;
        if request_kind.starts_with("workspace_hub:") {
            let mut vm = self.project_workspace_hub();
            vm.apply_server_outcome(status, body);
            self.workspace_hub_action_state = vm.action_state;
            return Ok(());
        }
        match request_kind {
            "threads.list" => {
                if !(200..300).contains(&status) {
                    self.thread_error = Some(format!("Thread list failed (HTTP {status})"));
                    return Ok(());
                }
                if let (Some(cid), Ok(val)) = (
                    self.active_channel_id.clone(),
                    serde_json::from_str::<serde_json::Value>(body),
                ) {
                    let list: Vec<ThreadSummary> = val
                        .get("items")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|item| {
                            let id = item.get("id")?.as_str()?.to_owned();
                            let ch = item.get("channelId")?.as_str()?.to_owned();
                            if ch != cid {
                                return None;
                            }
                            Some(ThreadSummary {
                                thread_id: id,
                                channel_id: ch,
                                title: item
                                    .get("title")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("Thread")
                                    .to_owned(),
                                reply_count: 0,
                                archived: item
                                    .get("archived")
                                    .and_then(serde_json::Value::as_bool)
                                    .unwrap_or(false),
                            })
                        })
                        .collect();
                    self.threads_by_channel.insert(cid, list);
                    self.thread_error = None;
                }
            }
            "threads.create" => {
                if !(200..300).contains(&status) {
                    self.thread_error = Some(format!("Create thread failed (HTTP {status})"));
                    return Ok(());
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                    let t = val.get("thread").unwrap_or(&val);
                    if let Some(id) = t.get("id").and_then(serde_json::Value::as_str) {
                        let ch = t
                            .get("channelId")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .or_else(|| self.active_channel_id.clone())
                            .unwrap_or_default();
                        let summary = ThreadSummary {
                            thread_id: id.to_owned(),
                            channel_id: ch.clone(),
                            title: t
                                .get("title")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("Thread")
                                .to_owned(),
                            reply_count: 0,
                            archived: t
                                .get("archived")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false),
                        };
                        self.active_thread_id = Some(id.to_owned());
                        let list = self.threads_by_channel.entry(ch).or_default();
                        if let Some(existing) = list.iter_mut().find(|x| x.thread_id == id) {
                            *existing = summary;
                        } else {
                            list.push(summary);
                        }
                        self.thread_error = None;
                    }
                }
            }
            "threads.messages.post" => {
                if !(200..300).contains(&status) {
                    self.thread_error = Some(format!("Thread reply failed (HTTP {status})"));
                    return Ok(());
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                    let m = val.get("message").unwrap_or(&val);
                    if let Some(id) = m.get("id").and_then(serde_json::Value::as_str) {
                        let tid = m
                            .get("threadId")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .or_else(|| self.active_thread_id.clone());
                        let msg = ChatMessage {
                            id: id.to_owned(),
                            channel_id: m
                                .get("channelId")
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                                .or_else(|| self.active_channel_id.clone())
                                .unwrap_or_default(),
                            thread_id: tid,
                            role: match m
                                .get("role")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("user")
                                .to_ascii_lowercase()
                                .as_str()
                            {
                                "assistant" => MessageRole::Assistant,
                                "system" => MessageRole::System,
                                _ => MessageRole::User,
                            },
                            content: m
                                .get("content")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            created_at: m
                                .get("createdAt")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            updated_at: None,
                            run_id: None,
                            reply_to_message_id: None,
                            artifact_ids: Vec::new(),
                            ui_surface: None,
                            pinned: false,
                            delivery_status: DeliveryStatus::Sent,
                        };
                        if let Some(existing) = self.thread_messages.iter_mut().find(|x| x.id == id)
                        {
                            *existing = msg;
                        } else {
                            self.thread_messages.push(msg);
                        }
                        self.thread_error = None;
                    }
                }
            }
            "threads.messages.list" => {
                if !(200..300).contains(&status) {
                    self.thread_error = Some(format!("Thread messages failed (HTTP {status})"));
                    return Ok(());
                }
                if let (Some(tid), Ok(val)) = (
                    self.active_thread_id.clone(),
                    serde_json::from_str::<serde_json::Value>(body),
                ) {
                    self.thread_messages = val
                        .get("items")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|m| {
                            let id = m.get("id")?.as_str()?.to_owned();
                            Some(ChatMessage {
                                id,
                                channel_id: m
                                    .get("channelId")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                                thread_id: Some(tid.clone()),
                                role: match m
                                    .get("role")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("user")
                                    .to_ascii_lowercase()
                                    .as_str()
                                {
                                    "assistant" => MessageRole::Assistant,
                                    "system" => MessageRole::System,
                                    _ => MessageRole::User,
                                },
                                content: m
                                    .get("content")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                                created_at: m
                                    .get("createdAt")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                                updated_at: None,
                                run_id: None,
                                reply_to_message_id: None,
                                artifact_ids: Vec::new(),
                                ui_surface: None,
                                pinned: false,
                                delivery_status: DeliveryStatus::Sent,
                            })
                        })
                        .collect();
                    self.thread_error = None;
                }
            }
            k if k.starts_with("notes.") => {
                if status == 403 {
                    self.note_error = Some("Permission denied (403) for note operation".to_owned());
                    return Ok(());
                }
                if status == 409 {
                    self.note_conflict_message = Some(
                        "Note update conflict (409): reload latest server revision before saving."
                            .to_owned(),
                    );
                    return Ok(());
                }
                if !(200..300).contains(&status) {
                    self.note_error = Some(format!("Note operation failed (HTTP {status})"));
                    return Ok(());
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                    match k {
                        "notes.list" => {
                            self.note_revisions.clear();
                            self.notes = val
                                .get("items")
                                .and_then(serde_json::Value::as_array)
                                .into_iter()
                                .flatten()
                                .filter_map(|n| self.parse_note(n))
                                .collect();
                        }
                        "notes.create" | "notes.update" => {
                            let n = val.get("note").unwrap_or(&val);
                            if let Some(summary) = self.parse_note(n) {
                                let nid = summary.note_id.clone();
                                if let Some(ex) = self.notes.iter_mut().find(|x| x.note_id == nid) {
                                    *ex = summary;
                                } else {
                                    self.notes.insert(0, summary);
                                }
                                self.selected_note_id = Some(nid);
                            }
                        }
                        "notes.delete" => {
                            if let Some(nid) = val
                                .get("noteId")
                                .or_else(|| val.get("id"))
                                .and_then(serde_json::Value::as_str)
                            {
                                self.notes.retain(|n| n.note_id != nid);
                                self.note_revisions.remove(nid);
                                if self.selected_note_id.as_deref() == Some(nid) {
                                    self.selected_note_id = None;
                                }
                                if self.confirm_delete_note_id.as_deref() == Some(nid) {
                                    self.confirm_delete_note_id = None;
                                }
                            }
                        }
                        _ => {}
                    }
                    self.note_error = None;
                    self.note_conflict_message = None;
                }
            }
            k if k.starts_with("watches.") => {
                self.watch_busy_ids.clear();
                if status == 403 {
                    self.watch_error = Some("Watch permission denied (403)".to_owned());
                    return Ok(());
                }
                if !(200..300).contains(&status) {
                    self.watch_error = Some(format!("Watch operation failed (HTTP {status})"));
                    return Ok(());
                }
                if k == "watches.list"
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(body)
                {
                    let items: Vec<IosWatchItem> = val
                        .get("items")
                        .or_else(|| val.get("watches"))
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|w| {
                            let id = w
                                .get("id")
                                .or_else(|| w.get("watchId"))
                                .and_then(serde_json::Value::as_str)?
                                .to_owned();
                            Some(IosWatchItem {
                                id,
                                title: w
                                    .get("title")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("Watch")
                                    .to_owned(),
                                status: w
                                    .get("status")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("active")
                                    .to_owned(),
                                interval_seconds: w
                                    .get("intervalSeconds")
                                    .and_then(serde_json::Value::as_u64),
                            })
                        })
                        .collect();
                    self.active_watch_count = items
                        .iter()
                        .filter(|w| w.status.eq_ignore_ascii_case("active"))
                        .count() as u32;
                    self.watches = items;
                } else {
                    self.linked_activity_refresh_count =
                        self.linked_activity_refresh_count.saturating_add(1);
                }
                self.watch_error = None;
            }
            k if k.starts_with("studio.") => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                if !(200..300).contains(&status) {
                    self.studio.last_error = Some(format!("Studio failed (HTTP {status})"));
                    return Ok(());
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                    if let Some(ep) = val
                        .get("revocationEpoch")
                        .and_then(serde_json::Value::as_u64)
                    {
                        self.studio.revocation_epoch = self.studio.revocation_epoch.max(ep);
                    }
                    if let Some(arr) = val
                        .get("releases")
                        .or_else(|| val.get("items"))
                        .and_then(serde_json::Value::as_array)
                    {
                        self.studio.releases = arr
                            .iter()
                            .filter_map(|r| {
                                let rid = r
                                    .get("releaseId")
                                    .or_else(|| r.get("id"))
                                    .and_then(serde_json::Value::as_str)?
                                    .to_owned();
                                let st = r
                                    .get("status")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("draft")
                                    .to_owned();
                                if st.eq_ignore_ascii_case("enabled")
                                    || st.eq_ignore_ascii_case("active")
                                {
                                    self.studio.active_release_id = Some(rid.clone());
                                    self.studio.lkg_release_id = Some(rid.clone());
                                }
                                Some(IosStudioReleaseItem {
                                    release_id: rid,
                                    package_kind: r
                                        .get("packageKind")
                                        .and_then(serde_json::Value::as_str)
                                        .unwrap_or("ui_surface")
                                        .to_owned(),
                                    status: st,
                                    artifact_sha256: r
                                        .get("artifactSha256")
                                        .and_then(serde_json::Value::as_str)
                                        .map(ToOwned::to_owned),
                                })
                            })
                            .collect();
                    }
                    self.studio.last_error = None;
                }
            }
            _ => {}
        }
        Ok(())
    }

    #[must_use]
    pub fn render_studio_summary_html(&self) -> String {
        format!(
            "<section id=\"ios-studio-parity\" data-cui-t18-guest-wasm-banned=\"{}\" data-wasm-enabled=\"{}\" data-safe-start=\"{}\"><span>Releases: {}</span></section>",
            self.studio.cui_t18_guest_wasm_banned,
            self.studio.wasm_enabled,
            self.studio.safe_start_active,
            escape_html(&self.studio.releases.len().to_string()),
        )
    }

    fn parse_note(&mut self, n: &serde_json::Value) -> Option<NoteSummary> {
        let id = n.get("id")?.as_str()?.to_owned();
        let rev = n
            .get("revision")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(1);
        self.note_revisions.insert(id.clone(), rev);
        Some(NoteSummary {
            note_id: id,
            scope_kind: n
                .get("scopeKind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&self.note_scope_kind)
                .to_owned(),
            scope_id: n
                .get("scopeId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&self.note_scope_id)
                .to_owned(),
            title: n
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Note")
                .to_owned(),
            content: n
                .get("body")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            updated_at: n
                .get("updatedAt")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        })
    }

    fn dispatch_watch_control(
        &mut self,
        watch_id: &str,
        action: &str,
        idempotency_key: String,
    ) -> IosParityDispatchResult {
        let wid = match validate_id(watch_id, "watch_id") {
            Ok(v) => v,
            Err(e) => return self.fail_watch(e),
        };
        self.watch_busy_ids.insert(wid.clone());
        self.watch_error = None;
        self.accept_single(
            &format!("watches.{action}"),
            "POST",
            route_watch_action(&wid, action),
            Some("{}".to_owned()),
            Some(idempotency_key),
        )
    }

    fn dispatch_studio_action(
        &mut self,
        release_id: &str,
        action: &str,
        artifact_sha256: Option<String>,
    ) -> IosParityDispatchResult {
        self.studio.wasm_enabled = false;
        self.studio.cui_t18_guest_wasm_banned = true;
        let rid = match validate_id(release_id, "release_id") {
            Ok(v) => v,
            Err(e) => return self.fail_studio(e),
        };
        let norm = match action.trim().to_ascii_lowercase().as_str() {
            "approve" => "approve",
            "install" => "install",
            "activate" => "activate",
            "revoke" => "revoke",
            other => return self.fail_studio(format!("unsupported studio action '{other}'")),
        };
        let mut obj = serde_json::Map::new();
        if let Some(sha) = artifact_sha256.filter(|s| !s.trim().is_empty()) {
            obj.insert(
                "expectedArtifactSha256".to_owned(),
                serde_json::Value::String(sha),
            );
        }
        self.studio.last_error = None;
        self.accept_single(
            &format!("studio.release.{norm}"),
            "POST",
            route_studio_release_action(&rid, norm),
            Some(serde_json::Value::Object(obj).to_string()),
            None,
        )
    }

    fn accept_single(
        &self,
        kind: &str,
        method: &str,
        path: String,
        body_json: Option<String>,
        idempotency_key: Option<String>,
    ) -> IosParityDispatchResult {
        IosParityDispatchResult {
            accepted: true,
            requests: vec![IosParityTransportRequest {
                identity: self.identity.clone(),
                request_kind: kind.to_owned(),
                method: method.to_owned(),
                path,
                body_json,
                idempotency_key,
            }],
            error: None,
        }
    }

    fn fail_thread(&mut self, msg: String) -> IosParityDispatchResult {
        self.thread_error = Some(msg.clone());
        IosParityDispatchResult {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }

    fn fail_note(&mut self, msg: String) -> IosParityDispatchResult {
        self.note_error = Some(msg.clone());
        IosParityDispatchResult {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }

    fn fail_watch(&mut self, msg: String) -> IosParityDispatchResult {
        self.watch_error = Some(msg.clone());
        IosParityDispatchResult {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }

    /// Projects iOS parity state into the shared [`WorkspaceHubViewModel`] with `WorkspacePlatform::Ios`.
    #[must_use]
    pub fn project_workspace_hub(&self) -> WorkspaceHubViewModel {
        let mut input = self.workspace_hub_input.clone();
        input.active_section = self.workspace_hub_section;
        input.action_state = self.workspace_hub_action_state.clone();
        if input.autonomy.watches.is_empty() && !self.watches.is_empty() {
            input.autonomy.watches = self
                .watches
                .iter()
                .map(|w| WorkspaceWatchVm {
                    watch_id: w.id.clone(),
                    title: w.title.clone(),
                    status: w.status.clone(),
                    interval_seconds: w.interval_seconds,
                    last_checked_at: None,
                    unread_diff_count: 0,
                })
                .collect();
        }
        WorkspaceHubViewModel::project(input, WorkspacePlatform::Ios, self.workspace_hub_locale)
    }

    /// Renders the shared CSP-safe, localized, accessible Workspace Hub HTML for iOS.
    #[must_use]
    pub fn render_workspace_hub_panel_html(&self) -> String {
        self.project_workspace_hub().render_accessible_html()
    }

    fn fail_studio(&mut self, msg: String) -> IosParityDispatchResult {
        self.studio.last_error = Some(msg.clone());
        IosParityDispatchResult {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f2_02_to_05_ios_parity_and_identity_fencing_and_cui_t18() {
        let mut ctrl = IosParityController::new("https://a.example.com");
        let id_a = ctrl.identity.clone();

        // F2-02: Thread list + create + select + reply + return
        let r = ctrl.dispatch(IosParityAction::ListThreads {
            channel_id: "ch-1".to_owned(),
        });
        assert!(r.accepted);
        assert_eq!(r.requests[0].path, "/v1/ui/channels/ch-1/threads");
        ctrl.apply_response(
            &id_a,
            "threads.list",
            200,
            r#"{"items":[{"id":"th-1","channelId":"ch-1","title":"iOS Thread","archived":false}]}"#,
        )
        .unwrap();
        assert_eq!(ctrl.threads_by_channel["ch-1"].len(), 1);
        let sel = ctrl.dispatch(IosParityAction::SelectThread {
            thread_id: "th-1".to_owned(),
        });
        assert_eq!(
            sel.requests[0].path,
            "/v1/ui/threads/th-1/messages?limit=50"
        );
        let rep = ctrl.dispatch(IosParityAction::ReplyInThread {
            thread_id: "th-1".to_owned(),
            content: "Reply from iOS".to_owned(),
            idempotency_key: "ios-th-1".to_owned(),
            model: None,
        });
        assert_eq!(rep.requests[0].path, "/v1/ui/threads/th-1/messages");
        assert!(
            ctrl.dispatch(IosParityAction::ReturnToParentChannel)
                .accepted
        );
        assert!(ctrl.active_thread_id.is_none());

        // F2-03: Notes CRUD + 409 conflict + 403 denied + two-step delete
        let n = ctrl.dispatch(IosParityAction::CreateNote {
            scope_kind: "channel".to_owned(),
            scope_id: "ch-1".to_owned(),
            title: "iOS Note".to_owned(),
            body: "Body".to_owned(),
        });
        assert_eq!(n.requests[0].path, "/v1/ui/notes");
        ctrl.apply_response(
            &id_a,
            "notes.create",
            201,
            r#"{"note":{"id":"n-1","scopeKind":"channel","scopeId":"ch-1","title":"iOS Note","body":"Body","revision":1}}"#,
        )
        .unwrap();
        ctrl.apply_response(&id_a, "notes.update", 409, "{}")
            .unwrap();
        assert!(ctrl.note_conflict_message.is_some());
        ctrl.apply_response(&id_a, "notes.delete", 403, "{}")
            .unwrap();
        assert!(ctrl.note_error.as_deref().unwrap().contains("403"));
        assert!(
            ctrl.dispatch(IosParityAction::RequestDeleteNote {
                note_id: "n-1".to_owned()
            })
            .accepted
        );
        let del = ctrl.dispatch(IosParityAction::ConfirmDeleteNote {
            note_id: "n-1".to_owned(),
        });
        assert!(del.accepted);
        assert_eq!(del.requests[0].path, "/v1/ui/notes/n-1");

        // F2-04: Watches CRUD + Pause/Resume/Delete + Activity linkage
        let w = ctrl.dispatch(IosParityAction::CreateWatch {
            title: "iOS Watch".to_owned(),
            prompt: "Check latency".to_owned(),
            interval_seconds: Some(1800),
            channel_id: Some("ch-1".to_owned()),
        });
        assert_eq!(w.requests[0].path, "/v1/watches");
        ctrl.apply_response(
            &id_a,
            "watches.list",
            200,
            r#"{"items":[{"watchId":"w-1","title":"iOS Watch","status":"active"}]}"#,
        )
        .unwrap();
        assert_eq!(ctrl.active_watch_count, 1);
        let pause = ctrl.dispatch(IosParityAction::PauseWatch {
            watch_id: "w-1".to_owned(),
            idempotency_key: "wp-ios-1".to_owned(),
        });
        assert_eq!(pause.requests[0].path, "/v1/watches/w-1/pause");
        let resume = ctrl.dispatch(IosParityAction::ResumeWatch {
            watch_id: "w-1".to_owned(),
            idempotency_key: "wr-ios-1".to_owned(),
        });
        assert_eq!(resume.requests[0].path, "/v1/watches/w-1/resume");
        let wdel = ctrl.dispatch(IosParityAction::DeleteWatch {
            watch_id: "w-1".to_owned(),
        });
        assert_eq!(wdel.requests[0].path, "/v1/watches/w-1");

        // F2-05: Declarative Studio Tier 0/1 + release lifecycle + safe-start + LKG + CUI-T18 ban
        let st = ctrl.dispatch(IosParityAction::StudioRefreshState);
        assert_eq!(st.requests[0].path, "/v1/ui/studio/state");
        ctrl.apply_response(
            &id_a,
            "studio.state",
            200,
            r#"{"revocationEpoch":2,"policy":{"wasmEnabled":true},"releases":[{"releaseId":"rel-1","packageKind":"ui_surface","status":"enabled"}]}"#,
        )
        .unwrap();
        // Server attempting wasmEnabled=true is overridden fail-closed by CUI-T18!
        assert!(!ctrl.studio.wasm_enabled);
        assert!(ctrl.studio.cui_t18_guest_wasm_banned);
        assert_eq!(ctrl.studio.lkg_release_id.as_deref(), Some("rel-1"));

        assert!(
            ctrl.dispatch(IosParityAction::StudioGenerate {
                tier: "tier0".to_owned(),
                prompt: "High contrast dark".to_owned()
            })
            .accepted
        );
        let wasm_denied = ctrl.dispatch(IosParityAction::StudioGenerate {
            tier: "tier2".to_owned(),
            prompt: "Run guest wasm".to_owned(),
        });
        assert!(!wasm_denied.accepted);
        assert!(wasm_denied.error.as_deref().unwrap().contains("CUI-T18"));

        for op in ["approve", "install", "activate", "revoke"] {
            let act = ctrl.dispatch(IosParityAction::StudioReleaseAction {
                release_id: "rel-1".to_owned(),
                action: op.to_owned(),
                artifact_sha256: Some("abc123".to_owned()),
            });
            assert!(act.accepted);
            assert_eq!(
                act.requests[0].path,
                format!("/v1/ui/studio/releases/rel-1/{op}")
            );
            assert!(
                act.requests[0]
                    .body_json
                    .as_deref()
                    .unwrap_or("")
                    .contains("expectedArtifactSha256")
            );
        }
        assert!(
            ctrl.dispatch(IosParityAction::StudioEnterSafeStart {
                reason: "safe mode".to_owned()
            })
            .accepted
        );
        assert!(ctrl.studio.safe_start_active);
        let lkg = ctrl.dispatch(IosParityAction::StudioRecoverLkg);
        assert!(lkg.accepted);
        assert!(!ctrl.studio.safe_start_active);
        assert_eq!(lkg.requests[0].path, "/v1/ui/studio/rollback");

        // Origin A -> B -> A: stale response from original A is rejected by TransportIdentityEnvelope!
        ctrl.purge_and_rotate_origin("https://b.example.com");
        ctrl.purge_and_rotate_origin("https://a.example.com");
        assert!(
            ctrl.apply_response(&id_a, "watches.list", 200, "{}")
                .is_err()
        );
        assert!(ctrl.threads_by_channel.is_empty());
        assert!(ctrl.notes.is_empty());
        assert!(ctrl.watches.is_empty());
    }
}
