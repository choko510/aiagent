//! Shared pure-Rust Mobile & iOS Product Parity State Machine (`client-mobile-shell::parity`).
//!
//! Covers:
//! - F2-02: Thread Management (list, create, select, reply with `thread_id`, return to parent
//!   channel, unread/status display, history reload, scope isolation)
//! - F2-03: Note Management (list, create, view, update with `expectedRevision`, two-step delete
//!   confirmation, Space/Channel/Thread scope, 403 permission denial, 409 conflict recovery)
//! - F2-04: Watch Management (list, create, status display, pause, resume, delete, Activity
//!   linkage, scope/permission/error handling — strictly distinct from Task/Run)
//! - F2-05: Declarative Studio Reachability (state, Tier 0/1 generate, preview, approval, release,
//!   enable/disable, quarantine, rollback, safe-start, LKG recovery) while strictly preserving
//!   the CUI-T18 dynamic Guest WASM ban (`wasm_enabled = false`, Tier 2/WASM rejected fail-closed).

use client_core::{ChatMessage, DeliveryStatus, MessageRole, NoteSummary, ThreadSummary};
use client_view_model::{
    WorkspaceActionState, WorkspaceHubAction, WorkspaceHubInput, WorkspaceHubSection,
    WorkspaceHubViewModel, WorkspaceLocale, WorkspacePlatform, WorkspaceWatchVm, escape_html,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical backend routes matching `client-transport::routes` verbatim.
pub mod canonical_routes {
    pub const ROUTE_UI_NOTES: &str = "/v1/ui/notes";
    pub const ROUTE_WATCHES: &str = "/v1/watches";
    pub const ROUTE_UI_STUDIO_STATE: &str = "/v1/ui/studio/state";
    pub const ROUTE_UI_STUDIO_GENERATE: &str = "/v1/ui/studio/generate";
    pub const ROUTE_UI_STUDIO_ROLLBACK: &str = "/v1/ui/studio/rollback";

    #[must_use]
    pub fn route_ui_channel_threads(channel_id: &str) -> String {
        format!("/v1/ui/channels/{channel_id}/threads")
    }

    #[must_use]
    pub fn route_ui_thread_messages(thread_id: &str, query: Option<&str>) -> String {
        match query.filter(|q| !q.is_empty()) {
            Some(qs) => format!("/v1/ui/threads/{thread_id}/messages?{qs}"),
            None => format!("/v1/ui/threads/{thread_id}/messages"),
        }
    }

    #[must_use]
    pub fn route_ui_notes_scoped(scope_kind: &str, scope_id: &str) -> String {
        format!("{ROUTE_UI_NOTES}?scopeKind={scope_kind}&scopeId={scope_id}")
    }

    #[must_use]
    pub fn route_ui_note(note_id: &str) -> String {
        format!("{ROUTE_UI_NOTES}/{note_id}")
    }

    #[must_use]
    pub fn route_watch(watch_id: &str) -> String {
        format!("{ROUTE_WATCHES}/{watch_id}")
    }

    #[must_use]
    pub fn route_watch_action(watch_id: &str, action: &str) -> String {
        format!("{ROUTE_WATCHES}/{watch_id}/{action}")
    }

    #[must_use]
    pub fn route_studio_release_action(release_id: &str, action: &str) -> String {
        format!("/v1/ui/studio/releases/{release_id}/{action}")
    }
}

/// Complete allowlist of WebView JS parity action `type` names permitted across mobile bridges.
///
/// Must stay 1-to-1 synchronized with `SpacesWebView.swift::allowedWebActions` (excluding privileged
/// auth/reauth/observe actions which are always denied from WebView JS).
pub const MOBILE_PARITY_ALLOWED_WEB_ACTIONS: &[&str] = &[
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
    // F2-05: Declarative Studio (CUI-T18 compliant: Tier 0/1 only, zero dynamic Guest WASM)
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

fn validate_path_segment(seg: &str, field: &str) -> Result<String, String> {
    let trimmed = seg.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("invalid {field}"));
    }
    Ok(trimmed.to_owned())
}

fn validate_note_scope_kind(kind: &str) -> Result<&'static str, String> {
    match kind.trim() {
        "space" => Ok("space"),
        "channel" => Ok("channel"),
        "thread" => Ok("thread"),
        "personal_chat" => Ok("personal_chat"),
        other => Err(format!("unsupported note scopeKind '{other}'")),
    }
}

/// Pure-Rust HTTP transport plan emitted by [`MobileParityState::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileParityTransportRequest {
    pub request_kind: String,
    pub method: String,
    pub path: String,
    pub body_json: Option<String>,
    pub idempotency_key: Option<String>,
    pub session_epoch: u64,
}

/// Watch record managed by F2-04 (explicitly distinct from Task/Run).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileWatchItem {
    #[serde(alias = "watchId")]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub interval_seconds: Option<u64>,
}

/// Allowed declarative Studio generation tiers under CUI-T18.
///
/// Tier 2 / dynamic Guest WASM is strictly forbidden by CUI-T18 and rejected fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileStudioTier {
    Tier0Theme,
    Tier1DeclarativeSurface,
}

impl MobileStudioTier {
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
                "CUI-T18 policy violation: dynamic Guest WASM / Tier 2 execution is banned on mobile/iOS; use Tier 0 (theme) or Tier 1 (declarative surface)."
                    .to_owned(),
            ),
            other => Err(format!("unsupported studio tier '{other}'")),
        }
    }
}

/// Studio release lifecycle entry projected for mobile/iOS Studio UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileStudioRelease {
    pub release_id: String,
    pub package_kind: String,
    pub status: String,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

/// Declarative Studio state for F2-05 (with CUI-T18 dynamic Guest WASM ban enforced).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileStudioState {
    pub revocation_epoch: u64,
    /// Hard invariant: always `false` under CUI-T18.
    pub wasm_enabled: bool,
    /// Hard invariant: always `true` under CUI-T18.
    pub cui_t18_guest_wasm_banned: bool,
    pub safe_start_active: bool,
    pub active_release_id: Option<String>,
    pub lkg_release_id: Option<String>,
    pub preview_draft_json: Option<String>,
    pub preview_tier: Option<MobileStudioTier>,
    pub releases: Vec<MobileStudioRelease>,
    pub last_notice: Option<String>,
    pub last_error: Option<String>,
}

impl Default for MobileStudioState {
    fn default() -> Self {
        Self {
            revocation_epoch: 0,
            wasm_enabled: false,
            cui_t18_guest_wasm_banned: true,
            safe_start_active: false,
            active_release_id: None,
            lkg_release_id: None,
            preview_draft_json: None,
            preview_tier: None,
            releases: Vec::new(),
            last_notice: None,
            last_error: None,
        }
    }
}

/// Typed parity actions dispatched from mobile/iOS WebView JS or native harnesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MobileParityAction {
    // --- F2-02: Threads ---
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

    // --- F2-03: Notes ---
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

    // --- F2-04: Watches ---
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

    // --- F2-05: Declarative Studio ---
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
    // --- SPEC-GAP-0085 / SPEC-GAP-0086: Shared Workspace Hub Parity ---
    WorkspaceHubSelectSection {
        section: WorkspaceHubSection,
    },
    WorkspaceHubSetLocale {
        locale: WorkspaceLocale,
    },
    WorkspaceHubDispatch {
        platform: WorkspacePlatform,
        action: WorkspaceHubAction,
    },
}

/// Outcome returned by [`MobileParityState::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileParityDispatchOutcome {
    pub accepted: bool,
    pub requests: Vec<MobileParityTransportRequest>,
    pub error: Option<String>,
}

/// Complete mobile/iOS parity state for Threads, Notes, Watches, and Declarative Studio.
#[derive(Debug, Clone, Default)]
pub struct MobileParityState {
    pub session_epoch: u64,
    pub active_channel_id: Option<String>,

    // F2-02: Threads
    pub threads_by_channel: BTreeMap<String, Vec<ThreadSummary>>,
    pub active_thread_id: Option<String>,
    pub thread_messages: Vec<ChatMessage>,
    pub thread_unread_counts: BTreeMap<String, u32>,
    pub thread_error: Option<String>,

    // F2-03: Notes (Python Backend = Sole Source of Truth)
    pub note_scope_kind: String,
    pub note_scope_id: String,
    pub notes: Vec<NoteSummary>,
    pub note_revisions: BTreeMap<String, i64>,
    pub selected_note_id: Option<String>,
    pub confirm_delete_note_id: Option<String>,
    pub note_conflict_message: Option<String>,
    pub note_error: Option<String>,

    // F2-04: Watches (distinct from Task/Run)
    pub watches: Vec<MobileWatchItem>,
    pub active_watch_count: u32,
    pub linked_activity_refresh_count: u64,
    pub watch_busy_ids: BTreeSet<String>,
    pub watch_error: Option<String>,

    // F2-05: Declarative Studio
    pub studio: MobileStudioState,

    // SPEC-GAP-0085 / SPEC-GAP-0086: Shared Workspace Hub Parity
    pub workspace_hub_locale: WorkspaceLocale,
    pub workspace_hub_section: WorkspaceHubSection,
    pub workspace_hub_mutation_seq: u64,
    pub workspace_hub_input: WorkspaceHubInput,
    pub workspace_hub_action_state: WorkspaceActionState,
}

impl MobileParityState {
    #[must_use]
    pub fn new(session_epoch: u64) -> Self {
        Self {
            session_epoch,
            note_scope_kind: "channel".to_owned(),
            ..Self::default()
        }
    }

    /// Synchronously purges all user/tenant/workspace-scoped parity state on logout or origin switch.
    pub fn purge(&mut self, next_session_epoch: u64) {
        self.session_epoch = next_session_epoch;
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
        self.studio = MobileStudioState::default();
        self.workspace_hub_section = WorkspaceHubSection::default();
        self.workspace_hub_input = WorkspaceHubInput::default();
        self.workspace_hub_action_state = WorkspaceActionState::Idle;
    }

    /// Pure deterministic reducer converting a [`MobileParityAction`] into state updates and
    /// canonical Backend HTTP requests.
    pub fn dispatch(&mut self, action: MobileParityAction) -> MobileParityDispatchOutcome {
        let epoch = self.session_epoch;
        match action {
            // --- F2-02: Threads ---
            MobileParityAction::ListThreads { channel_id } => {
                match validate_path_segment(&channel_id, "channel_id") {
                    Ok(cid) => {
                        self.active_channel_id = Some(cid.clone());
                        self.thread_error = None;
                        MobileParityDispatchOutcome {
                            accepted: true,
                            requests: vec![MobileParityTransportRequest {
                                request_kind: "threads.list".to_owned(),
                                method: "GET".to_owned(),
                                path: canonical_routes::route_ui_channel_threads(&cid),
                                body_json: None,
                                idempotency_key: None,
                                session_epoch: epoch,
                            }],
                            error: None,
                        }
                    }
                    Err(e) => self.reject_thread(e),
                }
            }
            MobileParityAction::CreateThread {
                channel_id,
                title,
                origin_message_id,
            } => {
                let cid = match validate_path_segment(&channel_id, "channel_id") {
                    Ok(v) => v,
                    Err(e) => return self.reject_thread(e),
                };
                let trimmed = title.trim();
                if trimmed.is_empty() {
                    return self.reject_thread("thread title must not be empty".to_owned());
                }
                let mut body = serde_json::json!({ "title": trimmed });
                if let Some(oid) = origin_message_id.filter(|s| !s.trim().is_empty()) {
                    body["originMessageId"] = serde_json::Value::String(oid.trim().to_owned());
                }
                self.thread_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "threads.create".to_owned(),
                        method: "POST".to_owned(),
                        path: canonical_routes::route_ui_channel_threads(&cid),
                        body_json: Some(body.to_string()),
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::SelectThread { thread_id } => {
                match validate_path_segment(&thread_id, "thread_id") {
                    Ok(tid) => {
                        self.active_thread_id = Some(tid.clone());
                        self.thread_unread_counts.remove(&tid);
                        self.thread_messages.clear();
                        self.thread_error = None;
                        MobileParityDispatchOutcome {
                            accepted: true,
                            requests: vec![MobileParityTransportRequest {
                                request_kind: "threads.messages.list".to_owned(),
                                method: "GET".to_owned(),
                                path: canonical_routes::route_ui_thread_messages(
                                    &tid,
                                    Some("limit=50"),
                                ),
                                body_json: None,
                                idempotency_key: None,
                                session_epoch: epoch,
                            }],
                            error: None,
                        }
                    }
                    Err(e) => self.reject_thread(e),
                }
            }
            MobileParityAction::ReplyInThread {
                thread_id,
                content,
                idempotency_key,
                model,
            } => {
                let tid = match validate_path_segment(&thread_id, "thread_id") {
                    Ok(v) => v,
                    Err(e) => return self.reject_thread(e),
                };
                let trimmed = content.trim();
                if trimmed.is_empty() {
                    return self.reject_thread("thread reply must not be empty".to_owned());
                }
                let mut payload = serde_json::json!({
                    "content": trimmed,
                    "dispatchTask": true,
                    "idempotencyKey": idempotency_key,
                });
                if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
                    payload["model"] = serde_json::Value::String(m);
                }
                self.thread_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "threads.messages.post".to_owned(),
                        method: "POST".to_owned(),
                        path: canonical_routes::route_ui_thread_messages(&tid, None),
                        body_json: Some(payload.to_string()),
                        idempotency_key: Some(idempotency_key),
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::ReturnToParentChannel => {
                self.active_thread_id = None;
                self.thread_messages.clear();
                self.thread_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::ReloadThreadHistory { thread_id } => {
                match validate_path_segment(&thread_id, "thread_id") {
                    Ok(tid) => {
                        self.thread_error = None;
                        MobileParityDispatchOutcome {
                            accepted: true,
                            requests: vec![MobileParityTransportRequest {
                                request_kind: "threads.messages.list".to_owned(),
                                method: "GET".to_owned(),
                                path: canonical_routes::route_ui_thread_messages(
                                    &tid,
                                    Some("limit=50"),
                                ),
                                body_json: None,
                                idempotency_key: None,
                                session_epoch: epoch,
                            }],
                            error: None,
                        }
                    }
                    Err(e) => self.reject_thread(e),
                }
            }

            // --- F2-03: Notes ---
            MobileParityAction::SetNoteScope {
                scope_kind,
                scope_id,
            } => {
                let sk = match validate_note_scope_kind(&scope_kind) {
                    Ok(v) => v,
                    Err(e) => return self.reject_note(e),
                };
                let sid = match validate_path_segment(&scope_id, "scope_id") {
                    Ok(v) => v,
                    Err(e) => return self.reject_note(e),
                };
                self.note_scope_kind = sk.to_owned();
                self.note_scope_id = sid.clone();
                self.selected_note_id = None;
                self.confirm_delete_note_id = None;
                self.note_conflict_message = None;
                self.note_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "notes.list".to_owned(),
                        method: "GET".to_owned(),
                        path: canonical_routes::route_ui_notes_scoped(sk, &sid),
                        body_json: None,
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::ListNotes {
                scope_kind,
                scope_id,
            } => self.dispatch(MobileParityAction::SetNoteScope {
                scope_kind,
                scope_id,
            }),
            MobileParityAction::CreateNote {
                scope_kind,
                scope_id,
                title,
                body,
            } => {
                let sk = match validate_note_scope_kind(&scope_kind) {
                    Ok(v) => v,
                    Err(e) => return self.reject_note(e),
                };
                let sid = match validate_path_segment(&scope_id, "scope_id") {
                    Ok(v) => v,
                    Err(e) => return self.reject_note(e),
                };
                if title.trim().is_empty() {
                    return self.reject_note("note title must not be empty".to_owned());
                }
                let payload = serde_json::json!({
                    "scopeKind": sk,
                    "scopeId": sid,
                    "title": title.trim(),
                    "body": body,
                });
                self.note_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "notes.create".to_owned(),
                        method: "POST".to_owned(),
                        path: canonical_routes::ROUTE_UI_NOTES.to_owned(),
                        body_json: Some(payload.to_string()),
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::SelectNote { note_id } => {
                self.selected_note_id = Some(note_id);
                self.confirm_delete_note_id = None;
                self.note_conflict_message = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::UpdateNote {
                note_id,
                title,
                body,
                expected_revision,
            } => {
                let nid = match validate_path_segment(&note_id, "note_id") {
                    Ok(v) => v,
                    Err(e) => return self.reject_note(e),
                };
                let rev = expected_revision.or_else(|| self.note_revisions.get(&nid).copied());
                let mut payload = serde_json::Map::new();
                if let Some(t) = title {
                    payload.insert("title".to_owned(), serde_json::Value::String(t));
                }
                if let Some(b) = body {
                    payload.insert("body".to_owned(), serde_json::Value::String(b));
                }
                if let Some(r) = rev {
                    payload.insert("expectedRevision".to_owned(), serde_json::Value::from(r));
                }
                self.note_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "notes.update".to_owned(),
                        method: "PATCH".to_owned(),
                        path: canonical_routes::route_ui_note(&nid),
                        body_json: Some(serde_json::Value::Object(payload).to_string()),
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::RequestDeleteNote { note_id } => {
                self.confirm_delete_note_id = Some(note_id);
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::CancelDeleteNote => {
                self.confirm_delete_note_id = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::ConfirmDeleteNote { note_id } => {
                if self.confirm_delete_note_id.as_deref() != Some(note_id.as_str()) {
                    return self.reject_note(
                        "explicit delete confirmation required before deleting note".to_owned(),
                    );
                }
                let nid = match validate_path_segment(&note_id, "note_id") {
                    Ok(v) => v,
                    Err(e) => return self.reject_note(e),
                };
                self.note_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "notes.delete".to_owned(),
                        method: "DELETE".to_owned(),
                        path: canonical_routes::route_ui_note(&nid),
                        body_json: None,
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }

            // --- F2-04: Watches ---
            MobileParityAction::ListWatches => {
                self.watch_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "watches.list".to_owned(),
                        method: "GET".to_owned(),
                        path: canonical_routes::ROUTE_WATCHES.to_owned(),
                        body_json: None,
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::CreateWatch {
                title,
                prompt,
                interval_seconds,
                channel_id,
            } => {
                if title.trim().is_empty() || prompt.trim().is_empty() {
                    return self
                        .reject_watch("watch title and prompt must not be empty".to_owned());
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
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "watches.create".to_owned(),
                        method: "POST".to_owned(),
                        path: canonical_routes::ROUTE_WATCHES.to_owned(),
                        body_json: Some(payload.to_string()),
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::PauseWatch {
                watch_id,
                idempotency_key,
            } => self.dispatch_watch_control(&watch_id, "pause", idempotency_key),
            MobileParityAction::ResumeWatch {
                watch_id,
                idempotency_key,
            } => self.dispatch_watch_control(&watch_id, "resume", idempotency_key),
            MobileParityAction::DeleteWatch { watch_id } => {
                let wid = match validate_path_segment(&watch_id, "watch_id") {
                    Ok(v) => v,
                    Err(e) => return self.reject_watch(e),
                };
                self.watch_busy_ids.insert(wid.clone());
                self.watch_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "watches.delete".to_owned(),
                        method: "DELETE".to_owned(),
                        path: canonical_routes::route_watch(&wid),
                        body_json: None,
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }

            // --- F2-05: Declarative Studio (CUI-T18 compliant) ---
            MobileParityAction::StudioRefreshState => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                self.studio.last_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "studio.state".to_owned(),
                        method: "GET".to_owned(),
                        path: canonical_routes::ROUTE_UI_STUDIO_STATE.to_owned(),
                        body_json: None,
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::StudioGenerate { tier, prompt } => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let parsed_tier = match MobileStudioTier::parse_cui_t18_checked(&tier) {
                    Ok(t) => t,
                    Err(e) => return self.reject_studio(e),
                };
                if prompt.trim().is_empty() {
                    return self.reject_studio("studio prompt must not be empty".to_owned());
                }
                let payload = serde_json::json!({
                    "packageKind": parsed_tier.package_kind(),
                    "prompt": prompt.trim(),
                });
                self.studio.preview_tier = Some(parsed_tier);
                self.studio.last_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "studio.generate".to_owned(),
                        method: "POST".to_owned(),
                        path: canonical_routes::ROUTE_UI_STUDIO_GENERATE.to_owned(),
                        body_json: Some(payload.to_string()),
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::StudioPreviewDraft { tier, draft_json } => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let parsed_tier = match MobileStudioTier::parse_cui_t18_checked(&tier) {
                    Ok(t) => t,
                    Err(e) => return self.reject_studio(e),
                };
                if serde_json::from_str::<serde_json::Value>(&draft_json).is_err() {
                    return self
                        .reject_studio("studio preview draft must be valid JSON".to_owned());
                }
                self.studio.preview_tier = Some(parsed_tier);
                self.studio.preview_draft_json = Some(draft_json);
                self.studio.last_notice = Some("Declarative preview updated".to_owned());
                self.studio.last_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::StudioApproveRelease {
                release_id,
                artifact_sha256,
            } => self.dispatch_studio_release_action(&release_id, "approve", artifact_sha256),
            MobileParityAction::StudioReleaseAction {
                release_id,
                action,
                artifact_sha256,
            } => self.dispatch_studio_release_action(&release_id, &action, artifact_sha256),
            MobileParityAction::StudioRollback { target_release_id } => {
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let mut payload = serde_json::Map::new();
                if let Some(tid) = target_release_id.or_else(|| self.studio.lkg_release_id.clone())
                {
                    payload.insert("releaseId".to_owned(), serde_json::Value::String(tid));
                }
                self.studio.last_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "studio.rollback".to_owned(),
                        method: "POST".to_owned(),
                        path: canonical_routes::ROUTE_UI_STUDIO_ROLLBACK.to_owned(),
                        body_json: Some(serde_json::Value::Object(payload).to_string()),
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::StudioEnterSafeStart { reason } => {
                self.studio.safe_start_active = true;
                self.studio.active_release_id = None;
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                self.studio.last_notice = Some(format!("Safe-Start active: {reason}"));
                self.studio.last_error = None;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::StudioRecoverLkg => {
                self.studio.safe_start_active = false;
                self.studio.wasm_enabled = false;
                self.studio.cui_t18_guest_wasm_banned = true;
                let lkg = self.studio.lkg_release_id.clone();
                self.studio.active_release_id = lkg.clone();
                self.studio.last_notice = Some(match &lkg {
                    Some(id) => format!("Recovered LKG release {id}"),
                    None => "Recovered built-in LKG baseline".to_owned(),
                });
                self.studio.last_error = None;
                let payload = match lkg {
                    Some(id) => serde_json::json!({ "releaseId": id }),
                    None => serde_json::json!({}),
                };
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: vec![MobileParityTransportRequest {
                        request_kind: "studio.rollback".to_owned(),
                        method: "POST".to_owned(),
                        path: canonical_routes::ROUTE_UI_STUDIO_ROLLBACK.to_owned(),
                        body_json: Some(payload.to_string()),
                        idempotency_key: None,
                        session_epoch: epoch,
                    }],
                    error: None,
                }
            }
            MobileParityAction::WorkspaceHubSelectSection { section } => {
                self.workspace_hub_section = section;
                self.workspace_hub_input.active_section = section;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::WorkspaceHubSetLocale { locale } => {
                self.workspace_hub_locale = locale;
                MobileParityDispatchOutcome {
                    accepted: true,
                    requests: Vec::new(),
                    error: None,
                }
            }
            MobileParityAction::WorkspaceHubDispatch { platform, action } => {
                if platform == WorkspacePlatform::DesktopWindows {
                    let msg =
                        "DesktopWindows local execution is forbidden in mobile shell".to_owned();
                    self.workspace_hub_action_state = WorkspaceActionState::Failed {
                        detail: msg.clone(),
                    };
                    return MobileParityDispatchOutcome {
                        accepted: false,
                        requests: Vec::new(),
                        error: Some(msg),
                    };
                }
                match action.canonical_public_route(platform) {
                    Ok(route) => {
                        self.workspace_hub_action_state =
                            WorkspaceActionState::PendingServerConfirmation {
                                action_kind: route.action_kind.clone(),
                                request_path: route.path.clone(),
                            };
                        MobileParityDispatchOutcome {
                            accepted: true,
                            requests: vec![MobileParityTransportRequest {
                                request_kind: route.action_kind,
                                method: route.method,
                                path: route.path,
                                body_json: route.body_json,
                                idempotency_key: Some({
                                    self.workspace_hub_mutation_seq =
                                        self.workspace_hub_mutation_seq.saturating_add(1);
                                    format!(
                                        "mob-hub-{}-{}-{}",
                                        self.session_epoch,
                                        self.workspace_hub_section.as_str(),
                                        self.workspace_hub_mutation_seq
                                    )
                                }),
                                session_epoch: self.session_epoch,
                            }],
                            error: None,
                        }
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        self.workspace_hub_action_state = WorkspaceActionState::Failed {
                            detail: msg.clone(),
                        };
                        MobileParityDispatchOutcome {
                            accepted: false,
                            requests: Vec::new(),
                            error: Some(msg),
                        }
                    }
                }
            }
        }
    }

    fn dispatch_watch_control(
        &mut self,
        watch_id: &str,
        action: &str,
        idempotency_key: String,
    ) -> MobileParityDispatchOutcome {
        let wid = match validate_path_segment(watch_id, "watch_id") {
            Ok(v) => v,
            Err(e) => return self.reject_watch(e),
        };
        self.watch_busy_ids.insert(wid.clone());
        self.watch_error = None;
        MobileParityDispatchOutcome {
            accepted: true,
            requests: vec![MobileParityTransportRequest {
                request_kind: format!("watches.{action}"),
                method: "POST".to_owned(),
                path: canonical_routes::route_watch_action(&wid, action),
                body_json: Some("{}".to_owned()),
                idempotency_key: Some(idempotency_key),
                session_epoch: self.session_epoch,
            }],
            error: None,
        }
    }

    fn dispatch_studio_release_action(
        &mut self,
        release_id: &str,
        action: &str,
        artifact_sha256: Option<String>,
    ) -> MobileParityDispatchOutcome {
        self.studio.wasm_enabled = false;
        self.studio.cui_t18_guest_wasm_banned = true;
        let rid = match validate_path_segment(release_id, "release_id") {
            Ok(v) => v,
            Err(e) => return self.reject_studio(e),
        };
        let norm_action = match action.trim().to_ascii_lowercase().as_str() {
            "approve" => "approve",
            "install" => "install",
            "activate" => "activate",
            "revoke" => "revoke",
            other => {
                return self.reject_studio(format!("unsupported studio release action '{other}'"));
            }
        };
        let mut payload = serde_json::Map::new();
        if let Some(sha) = artifact_sha256.filter(|s| !s.trim().is_empty()) {
            payload.insert(
                "expectedArtifactSha256".to_owned(),
                serde_json::Value::String(sha),
            );
        }
        self.studio.last_error = None;
        MobileParityDispatchOutcome {
            accepted: true,
            requests: vec![MobileParityTransportRequest {
                request_kind: format!("studio.release.{norm_action}"),
                method: "POST".to_owned(),
                path: canonical_routes::route_studio_release_action(&rid, norm_action),
                body_json: Some(serde_json::Value::Object(payload).to_string()),
                idempotency_key: None,
                session_epoch: self.session_epoch,
            }],
            error: None,
        }
    }

    fn reject_thread(&mut self, msg: String) -> MobileParityDispatchOutcome {
        self.thread_error = Some(msg.clone());
        MobileParityDispatchOutcome {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }

    fn reject_note(&mut self, msg: String) -> MobileParityDispatchOutcome {
        self.note_error = Some(msg.clone());
        MobileParityDispatchOutcome {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }

    fn reject_watch(&mut self, msg: String) -> MobileParityDispatchOutcome {
        self.watch_error = Some(msg.clone());
        MobileParityDispatchOutcome {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }

    fn reject_studio(&mut self, msg: String) -> MobileParityDispatchOutcome {
        self.studio.last_error = Some(msg.clone());
        MobileParityDispatchOutcome {
            accepted: false,
            requests: Vec::new(),
            error: Some(msg),
        }
    }

    // --- Response Reducers (strictly session_epoch-fenced) ---

    pub fn apply_threads_json(
        &mut self,
        session_epoch: u64,
        channel_id: &str,
        status: u16,
        body: &str,
    ) -> bool {
        if session_epoch != self.session_epoch {
            return false;
        }
        if !(200..300).contains(&status) {
            self.thread_error = Some(format!("Thread list failed (HTTP {status})"));
            return true;
        }
        if self.active_channel_id.as_deref() != Some(channel_id) {
            return false;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
            self.thread_error = Some("Invalid thread list JSON".to_owned());
            return true;
        };
        let items = val
            .get("items")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let list: Vec<ThreadSummary> = items
            .into_iter()
            .filter_map(|item| {
                let id = item.get("id")?.as_str()?.to_owned();
                let cid = item.get("channelId")?.as_str()?.to_owned();
                if cid != channel_id {
                    return None;
                }
                let title = item
                    .get("title")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Thread")
                    .to_owned();
                let archived = item
                    .get("archived")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                Some(ThreadSummary {
                    thread_id: id,
                    channel_id: cid,
                    title,
                    reply_count: 0,
                    archived,
                })
            })
            .collect();
        self.threads_by_channel.insert(channel_id.to_owned(), list);
        self.thread_error = None;
        true
    }

    pub fn apply_thread_messages_json(
        &mut self,
        session_epoch: u64,
        thread_id: &str,
        status: u16,
        body: &str,
    ) -> bool {
        if session_epoch != self.session_epoch {
            return false;
        }
        if !(200..300).contains(&status) {
            self.thread_error = Some(format!("Thread messages failed (HTTP {status})"));
            return true;
        }
        if self.active_thread_id.as_deref() != Some(thread_id) {
            return false;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
            self.thread_error = Some("Invalid thread messages JSON".to_owned());
            return true;
        };
        let items = val
            .get("items")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let msgs: Vec<ChatMessage> = items
            .into_iter()
            .filter_map(|m| {
                let id = m.get("id")?.as_str()?.to_owned();
                let channel_id = m
                    .get("channelId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let role = match m
                    .get("role")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("user")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "assistant" => MessageRole::Assistant,
                    "system" => MessageRole::System,
                    _ => MessageRole::User,
                };
                let content = m
                    .get("content")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                Some(ChatMessage {
                    id,
                    channel_id,
                    thread_id: Some(thread_id.to_owned()),
                    role,
                    content,
                    created_at: m
                        .get("createdAt")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    updated_at: None,
                    run_id: m
                        .get("runId")
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned),
                    reply_to_message_id: None,
                    artifact_ids: Vec::new(),
                    ui_surface: None,
                    pinned: false,
                    delivery_status: DeliveryStatus::Sent,
                })
            })
            .collect();
        for threads in self.threads_by_channel.values_mut() {
            if let Some(th) = threads.iter_mut().find(|t| t.thread_id == thread_id) {
                th.reply_count = msgs.len() as u32;
            }
        }
        self.thread_messages = msgs;
        self.thread_error = None;
        true
    }

    pub fn apply_note_response(
        &mut self,
        session_epoch: u64,
        request_kind: &str,
        status: u16,
        body: &str,
    ) -> bool {
        if session_epoch != self.session_epoch {
            return false;
        }
        if status == 403 {
            self.note_error = Some("Permission denied (403) for note operation".to_owned());
            return true;
        }
        if status == 409 {
            self.note_conflict_message = Some(
                "Note update conflict (409): server has a newer revision. Reload before saving."
                    .to_owned(),
            );
            return true;
        }
        if !(200..300).contains(&status) {
            self.note_error = Some(format!("Note operation failed (HTTP {status})"));
            return true;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
            self.note_error = Some("Invalid note JSON response".to_owned());
            return true;
        };
        match request_kind {
            "notes.list" => {
                let items = val
                    .get("items")
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                self.note_revisions.clear();
                self.notes = items
                    .into_iter()
                    .filter_map(|n| self.parse_note_value(&n))
                    .collect();
                self.note_error = None;
                self.note_conflict_message = None;
            }
            "notes.create" | "notes.update" => {
                let note_val = val.get("note").unwrap_or(&val);
                if let Some(summary) = self.parse_note_value(note_val) {
                    let nid = summary.note_id.clone();
                    if let Some(existing) = self.notes.iter_mut().find(|n| n.note_id == nid) {
                        *existing = summary;
                    } else {
                        self.notes.insert(0, summary);
                    }
                    self.selected_note_id = Some(nid);
                    self.note_error = None;
                    self.note_conflict_message = None;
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
                self.note_error = None;
                self.note_conflict_message = None;
            }
            _ => {}
        }
        true
    }

    fn parse_note_value(&mut self, n: &serde_json::Value) -> Option<NoteSummary> {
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

    pub fn apply_watch_response(
        &mut self,
        session_epoch: u64,
        request_kind: &str,
        status: u16,
        body: &str,
    ) -> bool {
        if session_epoch != self.session_epoch {
            return false;
        }
        self.watch_busy_ids.clear();
        if status == 403 {
            self.watch_error = Some("Watch permission denied (403)".to_owned());
            return true;
        }
        if !(200..300).contains(&status) {
            self.watch_error = Some(format!("Watch operation failed (HTTP {status})"));
            return true;
        }
        if request_kind == "watches.list"
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(body)
        {
            let arr = val
                .get("items")
                .or_else(|| val.get("watches"))
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let id = item
                    .get("id")
                    .or_else(|| item.get("watchId"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if id.is_empty() {
                    continue;
                }
                out.push(MobileWatchItem {
                    id,
                    title: item
                        .get("title")
                        .or_else(|| item.get("name"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("Watch")
                        .to_owned(),
                    status: item
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("active")
                        .to_owned(),
                    interval_seconds: item
                        .get("intervalSeconds")
                        .and_then(serde_json::Value::as_u64),
                });
            }
            self.active_watch_count = out
                .iter()
                .filter(|w| {
                    let s = w.status.to_ascii_lowercase();
                    s == "active" || s == "running" || s == "enabled"
                })
                .count() as u32;
            self.watches = out;
        } else {
            // Mutations (create, pause, resume, delete) increment Activity linkage refresh counter.
            self.linked_activity_refresh_count =
                self.linked_activity_refresh_count.saturating_add(1);
        }
        self.watch_error = None;
        true
    }

    pub fn apply_studio_response(
        &mut self,
        session_epoch: u64,
        request_kind: &str,
        status: u16,
        body: &str,
    ) -> bool {
        if session_epoch != self.session_epoch {
            return false;
        }
        // CUI-T18 invariant: never allow server payload to enable dynamic Guest WASM.
        self.studio.wasm_enabled = false;
        self.studio.cui_t18_guest_wasm_banned = true;

        if !(200..300).contains(&status) {
            self.studio.last_error = Some(format!("Studio operation failed (HTTP {status})"));
            return true;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
            self.studio.last_error = Some("Invalid Studio JSON response".to_owned());
            return true;
        };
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
                    let release_id = r
                        .get("releaseId")
                        .or_else(|| r.get("id"))
                        .and_then(serde_json::Value::as_str)?
                        .to_owned();
                    let status_str = r
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("draft")
                        .to_owned();
                    if status_str.eq_ignore_ascii_case("enabled")
                        || status_str.eq_ignore_ascii_case("active")
                    {
                        self.studio.active_release_id = Some(release_id.clone());
                        self.studio.lkg_release_id = Some(release_id.clone());
                    }
                    Some(MobileStudioRelease {
                        release_id,
                        package_kind: r
                            .get("packageKind")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("ui_surface")
                            .to_owned(),
                        status: status_str,
                        artifact_sha256: r
                            .get("artifactSha256")
                            .and_then(serde_json::Value::as_str)
                            .map(ToOwned::to_owned),
                        title: r
                            .get("title")
                            .and_then(serde_json::Value::as_str)
                            .map(ToOwned::to_owned),
                    })
                })
                .collect();
        }
        if request_kind == "studio.generate" {
            self.studio.preview_draft_json = Some(body.to_owned());
            self.studio.last_notice = Some("Declarative Studio draft generated".to_owned());
        } else if request_kind.starts_with("studio.release.") {
            self.studio.last_notice = Some(format!("Completed {request_kind}"));
        } else if request_kind == "studio.rollback" {
            self.studio.safe_start_active = false;
            self.studio.last_notice = Some("Studio rolled back to LKG".to_owned());
        }
        self.studio.last_error = None;
        true
    }

    // --- Accessible Mobile HTML Renderers (escaped, >= 44pt touch targets) ---

    #[must_use]
    pub fn render_threads_panel_html(&self) -> String {
        let empty = Vec::new();
        let threads = self
            .active_channel_id
            .as_deref()
            .and_then(|cid| self.threads_by_channel.get(cid))
            .unwrap_or(&empty);
        let mut items = String::new();
        for th in threads {
            let unread = self
                .thread_unread_counts
                .get(&th.thread_id)
                .copied()
                .unwrap_or(0);
            items.push_str(&format!(
                "<li data-thread-id=\"{}\"><button type=\"button\" class=\"touch-btn\" data-action=\"select_thread\" data-thread-id=\"{}\">{} ({}, unread: {unread})</button></li>",
                escape_html(&th.thread_id),
                escape_html(&th.thread_id),
                escape_html(&th.title),
                if th.archived { "archived" } else { "open" },
            ));
        }
        let back_btn = if self.active_thread_id.is_some() {
            "<button type=\"button\" class=\"touch-btn\" data-action=\"return_to_parent_channel\">Back to Channel</button>"
        } else {
            ""
        };
        format!(
            "<section id=\"v8-mobile-threads\" aria-label=\"Threads\">{back_btn}<ul role=\"list\">{items}</ul></section>"
        )
    }

    #[must_use]
    pub fn render_notes_panel_html(&self) -> String {
        let mut items = String::new();
        for note in &self.notes {
            let rev = self.note_revisions.get(&note.note_id).copied().unwrap_or(1);
            items.push_str(&format!(
                "<li data-note-id=\"{}\" data-note-rev=\"{rev}\"><button type=\"button\" class=\"touch-btn\" data-action=\"select_note\" data-note-id=\"{}\">{}</button></li>",
                escape_html(&note.note_id),
                escape_html(&note.note_id),
                escape_html(&note.title),
            ));
        }
        let conflict = self
            .note_conflict_message
            .as_deref()
            .map(|m| {
                format!(
                    "<p role=\"alert\" data-note-conflict=\"1\">{}</p>",
                    escape_html(m)
                )
            })
            .unwrap_or_default();
        let err = self
            .note_error
            .as_deref()
            .map(|m| {
                format!(
                    "<p role=\"alert\" data-note-error=\"1\">{}</p>",
                    escape_html(m)
                )
            })
            .unwrap_or_default();
        format!(
            "<section id=\"v8-mobile-notes\" aria-label=\"Notes\" data-note-scope-kind=\"{}\" data-note-scope-id=\"{}\">{err}{conflict}<ul role=\"list\">{items}</ul></section>",
            escape_html(&self.note_scope_kind),
            escape_html(&self.note_scope_id),
        )
    }

    #[must_use]
    pub fn render_watches_panel_html(&self) -> String {
        let mut items = String::new();
        for w in &self.watches {
            let action = if w.status.eq_ignore_ascii_case("paused") {
                "resume_watch"
            } else {
                "pause_watch"
            };
            items.push_str(&format!(
                "<li data-watch-id=\"{}\" data-watch-status=\"{}\"><span>{}</span><button type=\"button\" class=\"touch-btn\" data-action=\"{action}\" data-watch-id=\"{}\">{action}</button><button type=\"button\" class=\"touch-btn\" data-action=\"delete_watch\" data-watch-id=\"{}\">Delete</button></li>",
                escape_html(&w.id),
                escape_html(&w.status),
                escape_html(&w.title),
                escape_html(&w.id),
                escape_html(&w.id),
            ));
        }
        format!(
            "<section id=\"v8-mobile-watches\" aria-label=\"Watches\" data-active-watches=\"{}\"><ul role=\"list\">{items}</ul></section>",
            self.active_watch_count
        )
    }

    #[must_use]
    pub fn render_studio_panel_html(&self) -> String {
        let mut rels = String::new();
        for r in &self.studio.releases {
            rels.push_str(&format!(
                "<li data-release-id=\"{}\" data-release-status=\"{}\"><span>{} ({})</span>\
                 <button type=\"button\" class=\"touch-btn\" data-action=\"studio_approve_release\" data-release-id=\"{}\">Approve</button>\
                 <button type=\"button\" class=\"touch-btn\" data-action=\"studio_release_action\" data-studio-op=\"enable\" data-release-id=\"{}\">Enable</button>\
                 <button type=\"button\" class=\"touch-btn\" data-action=\"studio_release_action\" data-studio-op=\"disable\" data-release-id=\"{}\">Disable</button>\
                 <button type=\"button\" class=\"touch-btn\" data-action=\"studio_release_action\" data-studio-op=\"quarantine\" data-release-id=\"{}\">Quarantine</button></li>",
                escape_html(&r.release_id),
                escape_html(&r.status),
                escape_html(&r.release_id),
                escape_html(&r.package_kind),
                escape_html(&r.release_id),
                escape_html(&r.release_id),
                escape_html(&r.release_id),
                escape_html(&r.release_id),
            ));
        }
        format!(
            "<section id=\"v8-mobile-studio\" aria-label=\"Declarative Studio\" data-cui-t18-guest-wasm-banned=\"{}\" data-wasm-enabled=\"{}\" data-safe-start=\"{}\">\
             <button type=\"button\" class=\"touch-btn\" data-action=\"studio_refresh_state\">Refresh Studio</button>\
             <button type=\"button\" class=\"touch-btn\" data-action=\"studio_rollback\">Rollback</button>\
             <button type=\"button\" class=\"touch-btn\" data-action=\"studio_recover_lkg\">Recover LKG</button>\
             <ul role=\"list\">{rels}</ul></section>",
            self.studio.cui_t18_guest_wasm_banned,
            self.studio.wasm_enabled,
            self.studio.safe_start_active,
        )
    }
    /// Applies an authoritative backend response for a Workspace Hub mutation (zero fake success).
    pub fn apply_workspace_hub_response(
        &mut self,
        platform: WorkspacePlatform,
        response_session_epoch: u64,
        status_code: u16,
        detail: &str,
    ) -> bool {
        if response_session_epoch != self.session_epoch {
            return false;
        }
        let mut vm = self.project_workspace_hub(platform);
        vm.apply_server_outcome(status_code, detail);
        self.workspace_hub_action_state = vm.action_state;
        true
    }

    /// Projects mobile parity state into the shared [`WorkspaceHubViewModel`] for Android or iOS.
    #[must_use]
    pub fn project_workspace_hub(&self, platform: WorkspacePlatform) -> WorkspaceHubViewModel {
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
        WorkspaceHubViewModel::project(input, platform, self.workspace_hub_locale)
    }

    /// Renders the shared CSP-safe, localized, accessible Workspace Hub HTML for Android / iOS.
    #[must_use]
    pub fn render_workspace_hub_panel_html(&self, platform: WorkspacePlatform) -> String {
        self.project_workspace_hub(platform)
            .render_accessible_html()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f2_mobile_parity_threads_notes_watches_and_declarative_studio_cui_t18() {
        let mut st = MobileParityState::new(1);

        // F2-02: Thread list -> select -> reply -> return to parent channel
        let out = st.dispatch(MobileParityAction::ListThreads {
            channel_id: "ch-1".to_owned(),
        });
        assert!(out.accepted);
        assert_eq!(out.requests[0].path, "/v1/ui/channels/ch-1/threads");
        assert!(st.apply_threads_json(
            1,
            "ch-1",
            200,
            r#"{"items":[{"id":"th-1","channelId":"ch-1","title":"Mobile Thread","archived":false}]}"#
        ));
        let sel = st.dispatch(MobileParityAction::SelectThread {
            thread_id: "th-1".to_owned(),
        });
        assert_eq!(
            sel.requests[0].path,
            "/v1/ui/threads/th-1/messages?limit=50"
        );
        let rep = st.dispatch(MobileParityAction::ReplyInThread {
            thread_id: "th-1".to_owned(),
            content: "Hello from iOS".to_owned(),
            idempotency_key: "idem-1".to_owned(),
            model: None,
        });
        assert_eq!(rep.requests[0].path, "/v1/ui/threads/th-1/messages");
        assert!(st.render_threads_panel_html().contains("Back to Channel"));
        let _ = st.dispatch(MobileParityAction::ReturnToParentChannel);
        assert!(st.active_thread_id.is_none());

        // F2-03: Notes CRUD + 409 conflict + 403 permission + two-step delete
        let n_list = st.dispatch(MobileParityAction::ListNotes {
            scope_kind: "space".to_owned(),
            scope_id: "sp-1".to_owned(),
        });
        assert_eq!(
            n_list.requests[0].path,
            "/v1/ui/notes?scopeKind=space&scopeId=sp-1"
        );
        assert!(st.apply_note_response(
            1,
            "notes.create",
            201,
            r#"{"note":{"id":"n-1","scopeKind":"space","scopeId":"sp-1","title":"Spec","body":"v1","revision":1}}"#
        ));
        assert!(st.apply_note_response(1, "notes.update", 409, "{}"));
        assert!(st.note_conflict_message.is_some());
        assert!(st.apply_note_response(1, "notes.delete", 403, "{}"));
        assert!(st.note_error.as_deref().unwrap().contains("403"));
        // Unconfirmed delete must be rejected
        assert!(
            !st.dispatch(MobileParityAction::ConfirmDeleteNote {
                note_id: "n-1".to_owned()
            })
            .accepted
        );
        assert!(
            st.dispatch(MobileParityAction::RequestDeleteNote {
                note_id: "n-1".to_owned()
            })
            .accepted
        );
        let del = st.dispatch(MobileParityAction::ConfirmDeleteNote {
            note_id: "n-1".to_owned(),
        });
        assert!(del.accepted);
        assert_eq!(del.requests[0].path, "/v1/ui/notes/n-1");

        // F2-04: Watches CRUD + Pause/Resume/Delete + Activity linkage
        let w_create = st.dispatch(MobileParityAction::CreateWatch {
            title: "Build".to_owned(),
            prompt: "Watch CI".to_owned(),
            interval_seconds: Some(3600),
            channel_id: Some("ch-1".to_owned()),
        });
        assert_eq!(w_create.requests[0].path, "/v1/watches");
        assert!(st.apply_watch_response(
            1,
            "watches.list",
            200,
            r#"{"items":[{"watchId":"w-1","title":"Build","status":"active"}]}"#
        ));
        assert_eq!(st.active_watch_count, 1);
        let w_pause = st.dispatch(MobileParityAction::PauseWatch {
            watch_id: "w-1".to_owned(),
            idempotency_key: "wp-1".to_owned(),
        });
        assert_eq!(w_pause.requests[0].path, "/v1/watches/w-1/pause");
        assert!(st.apply_watch_response(1, "watches.pause", 200, "{}"));
        assert_eq!(st.linked_activity_refresh_count, 1);

        // F2-05: Declarative Studio Tier 0/1 allowed, Tier 2/WASM rejected by CUI-T18
        let s_gen = st.dispatch(MobileParityAction::StudioGenerate {
            tier: "tier1".to_owned(),
            prompt: "Compact card".to_owned(),
        });
        assert!(s_gen.accepted);
        assert_eq!(s_gen.requests[0].path, "/v1/ui/studio/generate");

        let s_wasm = st.dispatch(MobileParityAction::StudioGenerate {
            tier: "wasm".to_owned(),
            prompt: "Dynamic plugin".to_owned(),
        });
        assert!(!s_wasm.accepted);
        assert!(s_wasm.error.as_deref().unwrap().contains("CUI-T18"));
        assert!(!st.studio.wasm_enabled);
        assert!(st.studio.cui_t18_guest_wasm_banned);

        // Safe-start and LKG recovery
        assert!(
            st.dispatch(MobileParityAction::StudioEnterSafeStart {
                reason: "crash-loop guard".to_owned()
            })
            .accepted
        );
        assert!(st.studio.safe_start_active);
        let lkg = st.dispatch(MobileParityAction::StudioRecoverLkg);
        assert!(lkg.accepted);
        assert!(!st.studio.safe_start_active);
        assert_eq!(lkg.requests[0].path, "/v1/ui/studio/rollback");

        // Purge clears all state
        st.purge(2);
        assert!(st.threads_by_channel.is_empty());
        assert!(st.notes.is_empty());
        assert!(st.watches.is_empty());
        assert!(st.studio.cui_t18_guest_wasm_banned);
        assert!(!st.studio.wasm_enabled);
    }
}
