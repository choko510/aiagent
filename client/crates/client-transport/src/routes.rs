//! Canonical Backend API route constants/builders and cross-platform transport identity envelopes.
//!
//! Single source of truth for REST/SSE endpoint paths shared across Desktop (Windows/Linux),
//! Web (WASM), Android, and iOS so platform workers cannot drift from the Python Backend contract.
//!
//! Also provides monotonic, non-reused [`SessionInstanceId`] and [`TransportInstanceId`] types
//! plus [`TransportIdentityEnvelope`] to guarantee that stale responses from an earlier session,
//! origin, or transport instance can NEVER contaminate the active session (including A->B->A
//! origin switches or FFI handle reuse).

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

// ============================================================================
// Canonical Backend API Routes (Python Backend = Source of Truth)
// ============================================================================

pub const ROUTE_WELL_KNOWN_DISCOVERY: &str = "/.well-known/aiagent-md";
pub const ROUTE_AUTH_LOGIN: &str = "/v1/auth/session";
pub const ROUTE_AUTH_SESSION: &str = "/v1/auth/session";
pub const ROUTE_AUTH_SETUP_STATUS: &str = "/v1/auth/setup-status";
pub const ROUTE_AUTH_SETUP: &str = "/v1/auth/setup";
pub const ROUTE_AUTH_PASSWORD_LOGIN: &str = "/v1/auth/password-login";
pub const ROUTE_MODELS: &str = "/v1/models";
pub const ROUTE_MODELS_HEALTH: &str = "/v1/models/health";
pub const ROUTE_UI_CHATS: &str = "/v1/ui/chats";
pub const ROUTE_UI_SPACES: &str = "/v1/ui/spaces";
pub const ROUTE_CHANNELS_STANDALONE: &str = "/v1/ui/chats";
pub const ROUTE_UI_NOTES: &str = "/v1/ui/notes";
pub const ROUTE_UI_ACTIVITY: &str = "/v1/ui/activity";
pub const ROUTE_WATCHES: &str = "/v1/watches";
pub const ROUTE_MULTIMODAL_UPLOADS: &str = "/v1/multimodal/uploads";
pub const ROUTE_ASR_UPLOADS: &str = "/v1/asr/uploads";
pub const ROUTE_ARTIFACTS_GENERATED: &str = "/v1/artifacts/generated";
pub const ROUTE_UI_STUDIO_STATE: &str = "/v1/ui/studio/state";
pub const ROUTE_UI_STUDIO_GENERATE: &str = "/v1/ui/studio/generate";
pub const ROUTE_UI_STUDIO_SPACE_PROPOSAL: &str = "/v1/ui/studio/space-proposal";
pub const ROUTE_UI_STUDIO_ROLLBACK: &str = "/v1/ui/studio/rollback";

#[must_use]
pub fn route_ui_chat(chat_id: &str) -> String {
    format!("{ROUTE_UI_CHATS}/{chat_id}")
}

#[must_use]
pub fn route_ui_space(space_id: &str) -> String {
    format!("{ROUTE_UI_SPACES}/{space_id}")
}

#[must_use]
pub fn route_ui_space_channels(space_id: &str) -> String {
    format!("{ROUTE_UI_SPACES}/{space_id}/channels")
}

#[must_use]
pub fn route_ui_channel(channel_id: &str) -> String {
    format!("/v1/ui/channels/{channel_id}")
}

#[must_use]
pub fn route_ui_channel_messages(channel_id: &str, query_string: Option<&str>) -> String {
    match query_string.filter(|q| !q.is_empty()) {
        Some(qs) => format!("/v1/ui/channels/{channel_id}/messages?{qs}"),
        None => format!("/v1/ui/channels/{channel_id}/messages"),
    }
}

#[must_use]
pub fn route_ui_channel_stream(channel_id: &str, query_string: Option<&str>) -> String {
    match query_string.filter(|q| !q.is_empty()) {
        Some(qs) => format!("/v1/ui/channels/{channel_id}/stream?{qs}"),
        None => format!("/v1/ui/channels/{channel_id}/stream"),
    }
}

#[must_use]
pub fn route_ui_channel_threads(channel_id: &str) -> String {
    format!("/v1/ui/channels/{channel_id}/threads")
}

#[must_use]
pub fn route_ui_thread_messages(thread_id: &str, query_string: Option<&str>) -> String {
    match query_string.filter(|q| !q.is_empty()) {
        Some(qs) => format!("/v1/ui/threads/{thread_id}/messages?{qs}"),
        None => format!("/v1/ui/threads/{thread_id}/messages"),
    }
}

#[must_use]
pub fn route_ui_note(note_id: &str) -> String {
    format!("{ROUTE_UI_NOTES}/{note_id}")
}

#[must_use]
pub fn route_ui_notes_scoped(scope_kind: &str, scope_id: &str) -> String {
    format!("{ROUTE_UI_NOTES}?scopeKind={scope_kind}&scopeId={scope_id}")
}

#[must_use]
pub fn route_ui_activity(filter: &str, limit: usize) -> String {
    format!("{ROUTE_UI_ACTIVITY}?filter={filter}&limit={limit}")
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
pub fn route_task_action(task_id: &str, action: &str) -> String {
    format!("/v1/tasks/{task_id}/{action}")
}

#[must_use]
pub fn route_approval_decision(approval_id: &str) -> String {
    format!("/v1/approvals/{approval_id}/decision")
}

#[must_use]
pub fn route_multimodal_upload_chunk(upload_id: &str, chunk_index: usize) -> String {
    format!("{ROUTE_MULTIMODAL_UPLOADS}/{upload_id}/chunks/{chunk_index}")
}

#[must_use]
pub fn route_multimodal_upload_complete(upload_id: &str) -> String {
    format!("{ROUTE_MULTIMODAL_UPLOADS}/{upload_id}/complete")
}

#[must_use]
pub fn route_asr_upload_chunk(upload_id: &str, chunk_index: usize) -> String {
    format!("{ROUTE_ASR_UPLOADS}/{upload_id}/chunks/{chunk_index}")
}

#[must_use]
pub fn route_asr_upload_complete(upload_id: &str) -> String {
    format!("{ROUTE_ASR_UPLOADS}/{upload_id}/complete")
}

#[must_use]
pub fn route_artifact_download(artifact_id: &str) -> String {
    format!("{ROUTE_ARTIFACTS_GENERATED}/{artifact_id}/download")
}

#[must_use]
pub fn route_studio_release_action(release_id: &str, action: &str) -> String {
    format!("/v1/ui/studio/releases/{release_id}/{action}")
}

// ============================================================================
// Monotonic Non-Reused Session & Transport Identity Envelopes
// ============================================================================

static NEXT_SESSION_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_TRANSPORT_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// Process-unique, strictly monotonic, never-reused identifier for a client session instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionInstanceId(u64);

impl SessionInstanceId {
    /// Allocates a brand-new, never-reused session instance identifier.
    #[must_use]
    pub fn next() -> Self {
        Self(NEXT_SESSION_INSTANCE_ID.fetch_add(1, Ordering::Relaxed))
    }

    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Process-unique, strictly monotonic, never-reused identifier for a platform transport adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TransportInstanceId(u64);

impl TransportInstanceId {
    /// Allocates a brand-new, never-reused transport instance identifier.
    #[must_use]
    pub fn next() -> Self {
        Self(NEXT_TRANSPORT_INSTANCE_ID.fetch_add(1, Ordering::Relaxed))
    }

    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Reason a transport response or SSE event was rejected as stale/mismatched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportIdentityMismatch {
    SessionInstanceMismatch {
        expected: SessionInstanceId,
        actual: SessionInstanceId,
    },
    TransportInstanceMismatch {
        expected: TransportInstanceId,
        actual: TransportInstanceId,
    },
    GenerationMismatch {
        expected: u64,
        actual: u64,
    },
    OriginMismatch {
        expected: String,
        actual: String,
    },
}

/// Full identity envelope stamped on every outbound request and verified on every inbound
/// response/SSE event before mutating session state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportIdentityEnvelope {
    pub session_instance_id: SessionInstanceId,
    pub transport_instance_id: TransportInstanceId,
    pub session_generation: u64,
    pub canonical_origin: String,
}

impl TransportIdentityEnvelope {
    #[must_use]
    pub fn new(
        session_instance_id: SessionInstanceId,
        transport_instance_id: TransportInstanceId,
        session_generation: u64,
        canonical_origin: impl Into<String>,
    ) -> Self {
        Self {
            session_instance_id,
            transport_instance_id,
            session_generation,
            canonical_origin: canonical_origin.into(),
        }
    }

    /// Strictly verifies that `incoming` matches `self` on ALL four dimensions:
    /// session instance ID, transport instance ID, generation counter, and canonical origin.
    pub fn verify_match(&self, incoming: &Self) -> Result<(), TransportIdentityMismatch> {
        if self.session_instance_id != incoming.session_instance_id {
            return Err(TransportIdentityMismatch::SessionInstanceMismatch {
                expected: self.session_instance_id,
                actual: incoming.session_instance_id,
            });
        }
        if self.transport_instance_id != incoming.transport_instance_id {
            return Err(TransportIdentityMismatch::TransportInstanceMismatch {
                expected: self.transport_instance_id,
                actual: incoming.transport_instance_id,
            });
        }
        if self.session_generation != incoming.session_generation {
            return Err(TransportIdentityMismatch::GenerationMismatch {
                expected: self.session_generation,
                actual: incoming.session_generation,
            });
        }
        if self.canonical_origin != incoming.canonical_origin {
            return Err(TransportIdentityMismatch::OriginMismatch {
                expected: self.canonical_origin.clone(),
                actual: incoming.canonical_origin.clone(),
            });
        }
        Ok(())
    }
}

// --- R10 Unified Rust-only Routes (Settings, Console, Marketplace, Extensions, Multimodal, Studio) ---
pub const ROUTE_SYSTEM_STATUS: &str = "/v1/system/status";
pub const ROUTE_SYSTEM_UPDATE_STATUS: &str = "/v1/system/update/status";
pub const ROUTE_SYSTEM_UPDATE_CHECK: &str = "/v1/system/update/check";
pub const ROUTE_SYSTEM_UPDATE_APPLY: &str = "/v1/system/update/apply";
pub const ROUTE_ACCOUNT_ME: &str = "/v1/account/me";
pub const ROUTE_ACCOUNT_PROFILE: &str = "/v1/account/profile";
pub const ROUTE_ACCOUNT_PASSWORD: &str = "/v1/account/password";
pub const ROUTE_ACCOUNT_SESSIONS: &str = "/v1/account/sessions";
pub const ROUTE_ADMIN_USERS: &str = "/v1/admin/users";
pub const ROUTE_EMBEDDING_MODELS: &str = "/v1/embedding/models";

#[must_use]
pub fn account_session_item(session_id: &str) -> String {
    format!(
        "/v1/account/sessions/{}",
        percent_encode_component(session_id)
    )
}

#[must_use]
pub fn admin_user_item(user_id: &str) -> String {
    format!("/v1/admin/users/{}", percent_encode_component(user_id))
}

#[must_use]
pub fn admin_user_reset_password(user_id: &str) -> String {
    format!(
        "/v1/admin/users/{}/reset-password",
        percent_encode_component(user_id)
    )
}

#[must_use]
pub fn embedding_model_download(model_id: &str) -> String {
    format!(
        "/v1/embedding/models/{}/download",
        percent_encode_component(model_id)
    )
}

#[must_use]
pub fn embedding_model_activate(model_id: &str) -> String {
    format!(
        "/v1/embedding/models/{}/activate",
        percent_encode_component(model_id)
    )
}

#[must_use]
pub fn embedding_model_item(model_id: &str) -> String {
    format!(
        "/v1/embedding/models/{}",
        percent_encode_component(model_id)
    )
}
pub const ROUTE_STEP4_CAPABILITIES: &str = "/v1/step4/capabilities";
pub const ROUTE_WEB_EXTRACTION_ARTIFACTS: &str = "/v1/web-extraction/artifacts";
pub const ROUTE_INTELLIGENCE_STATUS: &str = "/v1/intelligence/status";
pub const ROUTE_RESOURCES: &str = "/v1/resources";
pub const ROUTE_TASKS: &str = "/v1/tasks";
pub const ROUTE_CAMPAIGNS: &str = "/v1/campaigns";
pub const ROUTE_GOALS: &str = "/v1/goals";
pub const ROUTE_SCHEDULES: &str = "/v1/schedules";
pub const ROUTE_INTELLIGENCE_RADAR_AUTONOMOUS: &str = "/v1/intelligence/radar/autonomous";
pub const ROUTE_INTELLIGENCE_RADAR_FRONTIERS: &str = "/v1/intelligence/radar/frontiers";
pub const ROUTE_NOTIFICATIONS_EVALUATE: &str = "/v1/notifications/evaluate";
pub const ROUTE_NOTIFICATIONS_DIGEST_FLUSH: &str = "/v1/notifications/digest/flush";
pub const ROUTE_MEMORY_CONSENTS: &str = "/v1/memory/consents";
pub const ROUTE_MEMORY_SEMANTIC_STATUS: &str = "/v1/memory/semantic/status";
pub const ROUTE_MEMORY_SEMANTIC_REINDEX: &str = "/v1/memory/semantic/reindex";
pub const ROUTE_BROWSER_SESSIONS: &str = "/v1/browser/sessions";
pub const ROUTE_NOTIFICATIONS_BINDINGS: &str = "/v1/notifications/bindings";
pub const ROUTE_NOTIFICATIONS_OUTBOX: &str = "/v1/notifications";
pub const ROUTE_DEVICES: &str = "/v1/devices";
pub const ROUTE_CONNECTORS: &str = "/v1/connectors/providers";
pub const ROUTE_X_CONNECTOR_STATUS: &str = "/v1/connectors/x/status";
pub const ROUTE_X_CONNECTOR_HANDOFF_START: &str = "/v1/connectors/x/handoff/start";
pub const ROUTE_X_CONNECTOR_HANDOFF_COMPLETE: &str = "/v1/connectors/x/handoff/complete";
pub const ROUTE_X_CONNECTOR_HANDOFF_ABORT: &str = "/v1/connectors/x/handoff/abort";
pub const ROUTE_X_CONNECTOR_DISCONNECT: &str = "/v1/connectors/x/disconnect";
pub const ROUTE_X_CONNECTOR_MONITORS: &str = "/v1/connectors/x/monitors";
pub const ROUTE_EVENTS_SUBSCRIPTIONS: &str = "/v1/events/subscriptions";
pub const ROUTE_DEVELOPMENT_PROJECTS: &str = "/v1/development/projects";
pub const ROUTE_DEVELOPMENT_CYCLES: &str = "/v1/development/cycles";
pub const ROUTE_DEVELOPMENT_NTLINT_CANDIDATES: &str = "/v1/development/cycles";
pub const ROUTE_MARKETPLACE_CATALOG: &str = "/v1/marketplace/items";
pub const ROUTE_EXTENSIONS_SKILLS: &str = "/v1/extensions/skills/installations";
pub const ROUTE_MCP_PROVIDERS: &str = "/v1/mcp/providers";
pub const ROUTE_MULTIMODAL_CAPABILITIES: &str = "/v1/multimodal/capabilities";
pub const ROUTE_UI_ARTIFACTS: &str = "/v1/ui/artifacts";
pub const ROUTE_UI_STUDIO_RELEASES: &str = "/v1/ui/studio/releases";

#[must_use]
pub fn route_task(task_id: &str) -> String {
    format!("/v1/tasks/{task_id}")
}

#[must_use]
pub fn route_task_steer(task_id: &str) -> String {
    format!("/v1/tasks/{task_id}/steer")
}

#[must_use]
pub fn route_task_memory(task_id: &str) -> String {
    format!("/v1/tasks/{task_id}/memory")
}

#[must_use]
pub fn route_task_context_policy(task_id: &str) -> String {
    format!("/v1/tasks/{task_id}/context-policy")
}

#[must_use]
pub fn route_campaign(campaign_id: &str) -> String {
    format!("{ROUTE_CAMPAIGNS}/{campaign_id}")
}

#[must_use]
pub fn route_campaign_action(campaign_id: &str, action: &str) -> String {
    format!("/v1/campaigns/{campaign_id}/{action}")
}

pub fn route_goal(goal_id: &str) -> Result<String, &'static str> {
    Ok(format!("{ROUTE_GOALS}/{}", validate_segment(goal_id)?))
}

pub fn route_goal_action(goal_id: &str, action: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_GOALS}/{}/{}",
        validate_segment(goal_id)?,
        validate_segment(action)?
    ))
}

pub fn route_schedule(schedule_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_SCHEDULES}/{}",
        validate_segment(schedule_id)?
    ))
}

pub fn route_schedule_action(schedule_id: &str, action: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_SCHEDULES}/{}/{}",
        validate_segment(schedule_id)?,
        validate_segment(action)?
    ))
}

#[must_use]
pub fn route_browser_takeover(session_id: &str, action: &str) -> String {
    format!("/v1/browser/sessions/{session_id}/takeover/{action}")
}

#[must_use]
pub fn route_x_provider_toggle(provider_id: &str) -> String {
    format!("/v1/connectors/x/providers/{provider_id}/toggle")
}

#[must_use]
pub fn route_x_monitor_action(subscription_id: &str, action: &str) -> String {
    format!("/v1/connectors/x/monitors/{subscription_id}/{action}")
}

#[must_use]
pub fn route_device_action(device_id: &str, action: &str) -> String {
    format!("/v1/devices/{device_id}/{action}")
}

#[must_use]
pub fn route_connector_action(connector_id: &str, action: &str) -> String {
    format!("/v1/connectors/providers/{connector_id}/{action}")
}

#[must_use]
pub fn route_event_subscription_action(sub_id: &str, action: &str) -> String {
    format!("/v1/events/subscriptions/{sub_id}/{action}")
}

#[must_use]
pub fn route_extension_skill_action(skill_id: &str, action: &str) -> String {
    format!("/v1/extensions/skills/installations/{skill_id}/{action}")
}

#[must_use]
pub fn route_mcp_provider_action(provider_id: &str, action: &str) -> String {
    format!("/v1/mcp/providers/{provider_id}/{action}")
}

#[must_use]
pub fn route_multimodal_artifact(artifact_id: &str) -> String {
    format!("/v1/multimodal/artifacts/{artifact_id}")
}

#[must_use]
pub fn route_multimodal_artifact_jobs(artifact_id: &str) -> String {
    format!("/v1/multimodal/artifacts/{artifact_id}/jobs")
}

#[must_use]
pub fn route_multimodal_job_run(job_id: &str) -> String {
    format!("/v1/multimodal/jobs/{job_id}/run")
}

#[must_use]
pub fn route_multimodal_artifact_context(artifact_id: &str) -> String {
    format!("/v1/multimodal/artifacts/{artifact_id}/context")
}

#[must_use]
pub fn route_multimodal_artifact_ask(artifact_id: &str) -> String {
    format!("/v1/multimodal/artifacts/{artifact_id}/answer")
}

#[must_use]
pub fn route_artifact_preview(artifact_id: &str) -> String {
    format!("/v1/artifacts/generated/{artifact_id}/preview")
}

#[must_use]
pub fn route_studio_release_export(release_id: &str) -> String {
    format!("/v1/ui/studio/releases/{release_id}/export")
}

// --- R11 Strict Path-Segment Validator & Additional Parity Routes ---

/// Validates a dynamic URL path segment to prevent path traversal, query injection,
/// or control-character smuggling across all workspace REST calls.
pub fn validate_segment(seg: &str) -> Result<&str, &'static str> {
    let trimmed = seg.trim();
    if trimmed.is_empty() {
        return Err("path segment must not be empty");
    }
    if trimmed.len() > 128 {
        return Err("path segment exceeds maximum length (128)");
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err("path segment must not contain path traversal");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@' | b'+'))
    {
        return Err("path segment contains forbidden characters");
    }
    Ok(trimmed)
}

pub const ROUTE_MARKETPLACE_INSTALL_SKILL: &str = "/v1/marketplace/skills/stage";
pub const ROUTE_SKILLS_STAGE_GITHUB: &str = "/v1/extensions/skills/ingest-source";
pub const ROUTE_SKILLS_STAGE_CLAWHUB: &str = "/v1/extensions/skills/ingest-source";
pub const ROUTE_SKILLS_STAGE_ZIP: &str = "/v1/extensions/skills/ingest-source";
pub const ROUTE_SKILLS_INGEST_JOBS: &str = "/v1/extensions/skills/ingest";
pub const ROUTE_MCP_DISCOVER: &str = "/v1/mcp/providers/discover";
pub const ROUTE_APPROVALS: &str = "/v1/ui/activity";
pub const ROUTE_LIVE_SESSIONS: &str = "/v1/browser/sessions";
pub const ROUTE_WEB_EXTRACTION_EXTRACT: &str = "/v1/web-extraction/jobs";
pub const ROUTE_INTELLIGENCE_ANALYZE: &str = "/v1/intelligence/analyze";
pub const ROUTE_INTELLIGENCE_RADAR: &str = "/v1/intelligence/radar/plan";
pub const ROUTE_NOTIFICATIONS_SEND: &str = "/v1/notifications";
pub const ROUTE_CHANGE_SNAPSHOTS: &str = "/v1/watches";
pub const ROUTE_EVENT_DELIVERIES: &str = "/v1/events/subscriptions";
pub const ROUTE_MEMORY_ITEMS: &str = "/v1/memory/managed/retrieve";
// ── CAMP-B: Self-Improving Skills, Hooks, Recipes, Plugins & Memory Approvals (R12) ──
pub const ROUTE_LEARNING_POLICY: &str = "/v1/learning/policy";
pub const ROUTE_LEARNING_EXPERIENCES: &str = "/v1/learning/experiences";
pub const ROUTE_LEARNING_CANDIDATES: &str = "/v1/learning/candidates";
pub const ROUTE_EXTENSIONS_HOOKS: &str = "/v1/extensions/hooks";
pub const ROUTE_EXTENSIONS_RECIPES: &str = "/v1/extensions/recipes";
pub const ROUTE_EXTENSIONS_PLUGINS: &str = "/v1/extensions/plugins";
pub const ROUTE_MEMORY_MANAGED_APPROVALS: &str = "/v1/memory/managed/approvals";
pub const ROUTE_FEEDBACK_RECEIPTS: &str = "/v1/feedback-learning/receipts";
pub const ROUTE_FEEDBACK_ERASE: &str = "/v1/feedback-learning/erase";
pub const ROUTE_BROWSER_LEARNED_ACTIONS: &str = "/v1/browser/learned-actions";

pub fn route_marketplace_item_detail(item_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_MARKETPLACE_CATALOG}/{}",
        validate_segment(item_id)?
    ))
}

pub fn route_skill_ingest_job(job_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/marketplace/jobs/{}",
        validate_segment(job_id)?
    ))
}

pub fn route_skill_ingest_job_action(job_id: &str, action: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/marketplace/jobs/{}/{}",
        validate_segment(job_id)?,
        validate_segment(action)?
    ))
}

pub fn route_memory_item(item_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/memory/consents/{}",
        validate_segment(item_id)?
    ))
}

pub fn route_memory_item_action(item_id: &str, action: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/memory/consents/{}/{}",
        validate_segment(item_id)?,
        validate_segment(action)?
    ))
}

pub fn route_artifact_item(artifact_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_ARTIFACTS_GENERATED}/{}",
        validate_segment(artifact_id)?
    ))
}

pub fn route_artifact_action(artifact_id: &str, action: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_ARTIFACTS_GENERATED}/{}/{}",
        validate_segment(artifact_id)?,
        validate_segment(action)?
    ))
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Builds `GET /v1/idempotency/receipts/{operation_key}?operationName={operation_name}`
/// with RFC 3986 percent-encoded path and query segments.
#[must_use]
pub fn idempotency_receipt(operation_key: &str, operation_name: &str) -> String {
    format!(
        "/v1/idempotency/receipts/{}?operationName={}",
        percent_encode_component(operation_key),
        percent_encode_component(operation_name),
    )
}

/// Builds `GET /v1/idempotency/receipts/{operation_key}?operationName={operation_name}&extensionId={extension_id}`
/// with RFC 3986 percent-encoded path and query segments.
#[must_use]
pub fn idempotency_receipt_with_extension(
    operation_key: &str,
    operation_name: &str,
    extension_id: &str,
) -> String {
    format!(
        "/v1/idempotency/receipts/{}?operationName={}&extensionId={}",
        percent_encode_component(operation_key),
        percent_encode_component(operation_name),
        percent_encode_component(extension_id),
    )
}

// --- R4-Cloud Server-Mediated Remote Windows Device Routes (`/v1/devices/*`) ---
pub const ROUTE_DEVICES_CAPABILITIES: &str = "/v1/devices/capabilities";
pub const ROUTE_DEVICES_PAIR_START: &str = "/v1/devices/pair/start";
pub const ROUTE_DEVICES_PAIR_ATTACH: &str = "/v1/devices/pair/attach";
pub const ROUTE_DEVICES_PAIR_APPROVE: &str = "/v1/devices/pair/approve";

pub fn route_device_detail(device_id: &str) -> Result<String, &'static str> {
    Ok(format!("{ROUTE_DEVICES}/{}", validate_segment(device_id)?))
}

pub fn route_device_consents(device_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_DEVICES}/{}/consents",
        validate_segment(device_id)?
    ))
}

pub fn route_device_dispatches(device_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_DEVICES}/{}/dispatches",
        validate_segment(device_id)?
    ))
}

pub fn route_device_control(device_id: &str, action: &str) -> Result<String, &'static str> {
    let valid_action = match action {
        "pause" | "resume" | "emergency-stop" | "revoke" => action,
        _ => return Err("unsupported remote device control action"),
    };
    Ok(format!(
        "{ROUTE_DEVICES}/{}/{valid_action}",
        validate_segment(device_id)?
    ))
}

// --- CAMP-K Phase K2 Privacy Lifecycle Routes (`/v1/privacy/*`) ---
pub const ROUTE_PRIVACY_INVENTORY: &str = "/v1/privacy/inventory";
pub const ROUTE_PRIVACY_JOBS: &str = "/v1/privacy/jobs";
pub const ROUTE_PRIVACY_DSAR_EXPORT: &str = "/v1/privacy/dsar/export";
pub const ROUTE_PRIVACY_ERASURE_PREVIEW: &str = "/v1/privacy/erasure/preview";
pub const ROUTE_PRIVACY_LEGAL_HOLDS: &str = "/v1/privacy/legal-holds";
pub const ROUTE_PRIVACY_RETENTION_POLICIES: &str = "/v1/privacy/retention-policies";
pub const ROUTE_PRIVACY_RETENTION_GC_RUN: &str = "/v1/privacy/retention-gc/run";

pub fn route_privacy_job(job_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_PRIVACY_JOBS}/{}",
        validate_segment(job_id)?
    ))
}

pub fn route_privacy_dsar_cancel(job_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/privacy/dsar/{}/cancel",
        validate_segment(job_id)?
    ))
}

pub fn route_privacy_dsar_download(job_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/privacy/dsar/{}/download",
        validate_segment(job_id)?
    ))
}

pub fn route_privacy_erasure_confirm(job_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/privacy/erasure/{}/confirm",
        validate_segment(job_id)?
    ))
}

pub fn route_privacy_erasure_retry(job_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/privacy/erasure/{}/resume",
        validate_segment(job_id)?
    ))
}

pub fn route_privacy_legal_hold_release(hold_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_PRIVACY_LEGAL_HOLDS}/{}/release",
        validate_segment(hold_id)?
    ))
}

// --- Browser Live Observation & Takeover Routes (`/v1/browser/sessions/*`) ---

pub fn route_browser_live_observation(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/live-observation",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_observation_snapshot(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/observation",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_observations(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/observations",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_observation_subscription(
    session_id: &str,
    subscription_id: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/observations/{}",
        validate_segment(session_id)?,
        validate_segment(subscription_id)?
    ))
}

pub fn route_browser_observation_tab(
    session_id: &str,
    subscription_id: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/observations/{}/tab",
        validate_segment(session_id)?,
        validate_segment(subscription_id)?
    ))
}

pub fn route_browser_observation_close(
    session_id: &str,
    subscription_id: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/observations/{}/close",
        validate_segment(session_id)?,
        validate_segment(subscription_id)?
    ))
}

pub fn route_browser_observation_frames(
    session_id: &str,
    subscription_id: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/observations/{}/frames",
        validate_segment(session_id)?,
        validate_segment(subscription_id)?
    ))
}

pub fn route_browser_takeover_status(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/status",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_ticket(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/ticket",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_redeem(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/redeem",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_input(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/input",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_handback(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/handback",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_start(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/start",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_authenticate(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/authenticate",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_complete(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/complete",
        validate_segment(session_id)?
    ))
}

pub fn route_browser_takeover_abort(session_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/browser/sessions/{}/takeover/abort",
        validate_segment(session_id)?
    ))
}

pub fn route_development_ntlint_candidates(
    project_id: &str,
    cycle_id: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/development/projects/{}/cycles/{}/ntlint/candidates",
        validate_segment(project_id)?,
        validate_segment(cycle_id)?
    ))
}

pub fn route_watch_changes(watch_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/watches/{}/changes",
        validate_segment(watch_id)?
    ))
}

pub fn route_event_subscription_deliveries(subscription_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "/v1/events/subscriptions/{}/deliveries",
        validate_segment(subscription_id)?
    ))
}

pub fn route_privacy_erasure_resume(job_id: &str) -> Result<String, &'static str> {
    route_privacy_erasure_retry(job_id)
}

// --- v0.4 AI Connection Management, LiteLLM SDK & Official CLI Routes ---
pub const ROUTE_AI_PROVIDERS: &str = "/v1/ai-providers";
pub const ROUTE_AI_CONNECTIONS: &str = "/v1/ai-connections";
pub const ROUTE_AI_LOCAL_ALLOWLIST: &str = "/v1/ai-local-allowlist";
pub const ROUTE_CLI_CONNECTIONS: &str = "/v1/cli-connections";
pub const ROUTE_CLI_CONNECTION_IMPORTS: &str = "/v1/cli-connections/imports";

pub fn route_ai_connection(connection_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_AI_CONNECTIONS}/{}",
        validate_segment(connection_id)?
    ))
}

pub fn route_ai_connection_action(
    connection_id: &str,
    action: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_AI_CONNECTIONS}/{}/{}",
        validate_segment(connection_id)?,
        validate_segment(action)?
    ))
}

pub fn route_ai_connection_models(connection_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_AI_CONNECTIONS}/{}/models",
        validate_segment(connection_id)?
    ))
}

pub fn route_ai_connection_model_override(
    connection_id: &str,
    model_id: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_AI_CONNECTIONS}/{}/models/{}/override",
        validate_segment(connection_id)?,
        percent_encode_component(model_id)
    ))
}

pub fn route_cli_connection(connection_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_CLI_CONNECTIONS}/{}",
        validate_segment(connection_id)?
    ))
}

pub fn route_cli_connection_action(
    connection_id: &str,
    action: &str,
) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_CLI_CONNECTIONS}/{}/{}",
        validate_segment(connection_id)?,
        validate_segment(action)?
    ))
}

pub fn route_cli_connection_import_ticket(ticket_id: &str) -> Result<String, &'static str> {
    Ok(format!(
        "{ROUTE_CLI_CONNECTION_IMPORTS}/{}",
        validate_segment(ticket_id)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_routes_match_python_backend_contract() {
        assert_eq!(ROUTE_MODELS, "/v1/models");
        assert_eq!(ROUTE_AUTH_LOGIN, "/v1/auth/session");
        assert_eq!(ROUTE_AUTH_SESSION, "/v1/auth/session");
        assert_eq!(route_ui_chat("c1"), "/v1/ui/chats/c1");
        assert_eq!(
            route_ui_channel_messages("ch1", None),
            "/v1/ui/channels/ch1/messages"
        );
        assert_eq!(
            route_ui_channel_messages("ch1", Some("limit=50")),
            "/v1/ui/channels/ch1/messages?limit=50"
        );
        assert_eq!(
            route_ui_channel_stream("ch1", Some("last_event_id=9")),
            "/v1/ui/channels/ch1/stream?last_event_id=9"
        );
        assert_eq!(
            route_multimodal_upload_chunk("up1", 0),
            "/v1/multimodal/uploads/up1/chunks/0"
        );
        assert_eq!(
            route_multimodal_upload_complete("up1"),
            "/v1/multimodal/uploads/up1/complete"
        );
        assert_eq!(
            route_artifact_download("art1"),
            "/v1/artifacts/generated/art1/download"
        );
        assert_eq!(route_approval_decision("ap1"), "/v1/approvals/ap1/decision");
    }

    #[test]
    fn identity_envelope_rejects_a_to_b_to_a_and_stale_generation() {
        let s1 = SessionInstanceId::next();
        let s2 = SessionInstanceId::next();
        assert_ne!(s1, s2);

        let t1 = TransportInstanceId::next();
        let t2 = TransportInstanceId::next();
        assert_ne!(t1, t2);

        // Origin A -> B -> A with new session instance ID still rejects old A response!
        let old_a = TransportIdentityEnvelope::new(s1, t1, 1, "https://a.example.com");
        let new_a = TransportIdentityEnvelope::new(s2, t2, 1, "https://a.example.com");
        assert!(matches!(
            new_a.verify_match(&old_a),
            Err(TransportIdentityMismatch::SessionInstanceMismatch { .. })
        ));

        // Same session/transport/origin, stale generation rejects.
        let gen2 = TransportIdentityEnvelope::new(s2, t2, 2, "https://a.example.com");
        assert!(matches!(
            gen2.verify_match(&new_a),
            Err(TransportIdentityMismatch::GenerationMismatch {
                expected: 2,
                actual: 1
            })
        ));
    }

    #[test]
    fn validate_segment_accepts_safe_ids_and_rejects_traversal() {
        assert_eq!(
            validate_segment("skill_123-v1.0").unwrap(),
            "skill_123-v1.0"
        );
        assert!(validate_segment("").is_err());
        assert!(validate_segment("..").is_err());
        assert!(validate_segment("a/../b").is_err());
        assert!(validate_segment("a/b").is_err());
        assert!(validate_segment("id?admin=1").is_err());
        assert!(validate_segment("id#frag").is_err());
        assert!(validate_segment("id%2fbad").is_err());
        assert!(validate_segment(&"x".repeat(129)).is_err());
    }

    #[test]
    fn idempotency_receipt_route_encodes_path_and_query_cleanly() {
        assert_eq!(
            idempotency_receipt("idem-msg-abc123", "chat.send_message"),
            "/v1/idempotency/receipts/idem-msg-abc123?operationName=chat.send_message"
        );
        assert_eq!(
            idempotency_receipt("key/with?special=1", "approval decision"),
            "/v1/idempotency/receipts/key%2Fwith%3Fspecial%3D1?operationName=approval%20decision"
        );
        assert_eq!(
            idempotency_receipt_with_extension(
                "idem-v2c-abc123",
                "ui.v2.capability",
                "aiagent.cost-tracker"
            ),
            "/v1/idempotency/receipts/idem-v2c-abc123?operationName=ui.v2.capability&extensionId=aiagent.cost-tracker"
        );
        assert_eq!(
            idempotency_receipt_with_extension("k&1", "ui.v2.capability", "ext/a?b=c"),
            "/v1/idempotency/receipts/k%261?operationName=ui.v2.capability&extensionId=ext%2Fa%3Fb%3Dc"
        );
    }

    #[test]
    fn embedding_model_routes_encode_model_id() {
        assert_eq!(
            embedding_model_item("harrier-oss-v1-0.6b-int8"),
            "/v1/embedding/models/harrier-oss-v1-0.6b-int8"
        );
        assert_eq!(
            embedding_model_download("harrier-oss-v1-0.6b-q4"),
            "/v1/embedding/models/harrier-oss-v1-0.6b-q4/download"
        );
        assert_eq!(
            embedding_model_activate("harrier-oss-v1-0.6b-q4"),
            "/v1/embedding/models/harrier-oss-v1-0.6b-q4/activate"
        );
        assert_eq!(
            embedding_model_item("bad/id?x=1"),
            "/v1/embedding/models/bad%2Fid%3Fx%3D1"
        );
    }
}
