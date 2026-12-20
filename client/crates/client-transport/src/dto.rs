pub use crate::ai_connections::{
    AiConnectionDto, AiConnectionModelDto, AiFieldVisibilityRuleDto, AiProviderDefinitionDto,
    AiProviderFieldDto, AiProviderFieldOptionDto, AiProvidersResponseDto, CliConnectionDto,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemsEnvelope<T> {
    #[serde(default)]
    pub schema_version: Option<String>,
    pub items: Vec<T>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthSessionDto {
    #[serde(default)]
    pub schema_version: Option<String>,
    pub authenticated: bool,
    #[serde(default)]
    pub auth_mode: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub role_code: Option<String>,
    #[serde(default)]
    pub is_admin: Option<bool>,
    #[serde(default)]
    pub must_change_password: Option<bool>,
    #[serde(default)]
    pub csrf_token: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

impl fmt::Debug for AuthSessionDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSessionDto")
            .field("schema_version", &self.schema_version)
            .field("authenticated", &self.authenticated)
            .field("auth_mode", &self.auth_mode)
            .field("tenant_id", &self.tenant_id)
            .field("user_id", &self.user_id)
            .field("workspace_id", &self.workspace_id)
            .field("role_code", &self.role_code)
            .field("is_admin", &self.is_admin)
            .field("must_change_password", &self.must_change_password)
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalChatDto {
    pub id: String,
    #[serde(default)]
    pub kind: Option<String>,
    pub title: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub accent: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub default_channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_chat_recall_scope: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceDto {
    pub id: String,
    #[serde(default)]
    pub kind: Option<String>,
    pub name: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub accent: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub default_channel_id: Option<String>,
    #[serde(default)]
    pub channel_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_chat_recall_scope: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelDto {
    pub id: String,
    pub space_id: String,
    #[serde(default)]
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub origin_channel_id: Option<String>,
    #[serde(default)]
    pub origin_message_id: Option<String>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageDto {
    pub id: String,
    pub space_id: String,
    pub channel_id: String,
    #[serde(default)]
    pub thread_id: Option<String>,
    pub role: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub reply_to_message_id: Option<String>,
    #[serde(default)]
    pub delivery_status: Option<String>,
    #[serde(default)]
    pub artifact_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_channel_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_message_ids: Vec<String>,
    #[serde(default)]
    pub ui_surface: Option<Value>,
    #[serde(default)]
    pub proposal_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityBadgeCounts {
    #[serde(default)]
    pub pending_approvals: u64,
    #[serde(default)]
    pub running_runs: u64,
    #[serde(default)]
    pub active_watches: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityItemDto {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub watch_id: Option<String>,
    #[serde(default)]
    pub tool_key: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reconciliation_required: bool,
    #[serde(default)]
    pub unknown_effect_count: u64,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub space_id: Option<String>,
    #[serde(default)]
    pub channel_id: Option<String>,
    #[serde(default)]
    pub chat_id: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityResponseDto {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub filter: String,
    #[serde(default)]
    pub badge_counts: ActivityBadgeCounts,
    #[serde(default)]
    pub items: Vec<ActivityItemDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioReleaseDto {
    pub id: String,
    #[serde(default)]
    pub draft_id: Option<String>,
    pub package_kind: String,
    pub extension_id: String,
    pub version: String,
    pub title: String,
    pub status: String,
    #[serde(default)]
    pub artifact: Value,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
    #[serde(default)]
    pub approved_capabilities: Vec<String>,
    #[serde(default)]
    pub is_lkg: bool,
    #[serde(default)]
    pub crash_count: u64,
    #[serde(default)]
    pub quarantine_reason: Option<String>,
    #[serde(default)]
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioQuarantineEventDto {
    pub release_id: String,
    pub extension_id: String,
    pub package_kind: String,
    #[serde(default)]
    pub crash_count: u64,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioPolicyDto {
    #[serde(default)]
    pub wasm_enabled: bool,
    #[serde(default)]
    pub tier2_disabled_reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioStateDto {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub active_theme_release: Option<StudioReleaseDto>,
    #[serde(default)]
    pub active_widget_releases: Vec<StudioReleaseDto>,
    #[serde(default)]
    pub lkg_theme_release: Option<StudioReleaseDto>,
    #[serde(default)]
    pub revocation_epoch: u64,
    #[serde(default)]
    pub quarantine_events: Vec<StudioQuarantineEventDto>,
    #[serde(default)]
    pub policy: StudioPolicyDto,
}

// ---------------------------------------------------------------------------
// Spaces V8 Product Read/Write DTOs (R1-B)
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequestDto {
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

impl fmt::Debug for LoginRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequestDto")
            .field("token", &"<REDACTED>")
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePersonalChatRequest {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePersonalChatRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalChatEnvelope {
    pub chat: PersonalChatDto,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSpaceRequest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSpaceResponse {
    pub space: SpaceDto,
    #[serde(default)]
    pub default_channel: Option<ChannelDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSpaceRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceEnvelope {
    pub space: SpaceDto,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateChannelRequest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateChannelRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelEnvelope {
    pub channel: ChannelDto,
}

/// Keyset pagination metadata (`UiMessagePageInfoDto`, Migration 0055).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessagePageInfoDto {
    #[serde(default)]
    pub limit: usize,
    #[serde(default)]
    pub has_more_older: bool,
    #[serde(default)]
    pub has_more_newer: bool,
    #[serde(default)]
    pub oldest_cursor: Option<String>,
    #[serde(default)]
    pub newest_cursor: Option<String>,
    #[serde(default)]
    pub next_before_cursor: Option<String>,
    #[serde(default)]
    pub next_after_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveRunDto {
    pub run_id: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default, alias = "status")]
    pub state: String,
    #[serde(default)]
    pub reply_to_message_id: Option<String>,
    #[serde(default)]
    pub provisional_content: String,
    #[serde(default)]
    pub chunk_ids: Vec<String>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessagePageDto {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub items: Vec<MessageDto>,
    #[serde(default)]
    pub active_runs: Vec<ActiveRunDto>,
    #[serde(default)]
    pub page_info: MessagePageInfoDto,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessagePageQuery {
    pub before: Option<String>,
    pub after: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageRequest {
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_channel_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_message_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatch_task: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to_message_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendMessageResponse {
    #[serde(default)]
    pub schema_version: Option<String>,
    pub message: MessageDto,
    #[serde(default)]
    pub replayed: bool,
    #[serde(default)]
    pub task_dispatch_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadDto {
    pub id: String,
    pub channel_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub root_message_id: Option<String>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateThreadRequest {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_message_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadEnvelope {
    pub thread: ThreadDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteDto {
    pub id: String,
    #[serde(default)]
    pub scope_kind: String,
    #[serde(default)]
    pub scope_id: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateNoteRequest {
    pub scope_kind: String,
    pub scope_id: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateNoteRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteEnvelope {
    pub note: NoteDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDecisionRequest {
    pub schema_version: String,
    pub decision: String,
    pub request_sha256: String,
    pub record_version: i64,
    pub goal_revision: i64,
    pub idempotency_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDecisionResponse {
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub replayed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskControlRequest {
    pub idempotency_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instruction: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchDto {
    #[serde(alias = "watchId")]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub interval_seconds: Option<u64>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWatchRequest {
    pub title: String,
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
}

// ---------------------------------------------------------------------------
// 3-Step Attachment Upload (`/v1/multimodal/uploads`) & Artifact Download
// ---------------------------------------------------------------------------

pub const MAX_ATTACHMENT_CHUNK_BYTES: usize = 1 << 20; // 1 MiB

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentUploadInitRequest {
    pub file_name: String,
    pub declared_media_type: String,
    pub byte_length: u64,
    pub sha256: String,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentUploadInitResponse {
    pub upload_id: String,
    #[serde(default)]
    pub max_chunk_bytes: Option<usize>,
    #[serde(default)]
    pub chunk_bytes: Option<usize>,
    #[serde(default)]
    pub expected_bytes: Option<u64>,
    #[serde(default)]
    pub received_bytes: Option<u64>,
    #[serde(default)]
    pub chunk_count: Option<u32>,
    #[serde(default)]
    pub received_indices: Vec<u32>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

impl AttachmentUploadInitResponse {
    /// Returns the effective chunk size clamped to `1..=MAX_ATTACHMENT_CHUNK_BYTES`.
    #[must_use]
    pub fn effective_chunk_bytes(&self) -> usize {
        self.max_chunk_bytes
            .or(self.chunk_bytes)
            .unwrap_or(MAX_ATTACHMENT_CHUNK_BYTES)
            .clamp(1, MAX_ATTACHMENT_CHUNK_BYTES)
    }

    /// Returns whether chunk `index` is explicitly reported as received by the server.
    ///
    /// Deliberately does NOT infer completeness from `chunk_count` or `received_bytes` alone,
    /// because out-of-order chunk uploads can leave gaps (e.g. chunk 1 present while chunk 0
    /// is missing). When `received_indices` is omitted, callers fall back to idempotent replay.
    #[must_use]
    pub fn is_chunk_received(&self, index: u32, _chunk_size: usize) -> bool {
        self.received_indices.contains(&index)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultimodalUploadLimitsDto {
    #[serde(default)]
    pub max_file_bytes: Option<u64>,
    #[serde(default)]
    pub max_task_bytes: Option<u64>,
    #[serde(default)]
    pub max_task_files: Option<usize>,
    #[serde(default)]
    pub max_chunk_bytes: Option<usize>,
    #[serde(default)]
    pub max_request_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultimodalCapabilitiesDto {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub upload_limits: Option<MultimodalUploadLimitsDto>,
    #[serde(default)]
    pub max_file_bytes: Option<u64>,
    #[serde(default)]
    pub max_task_bytes: Option<u64>,
    #[serde(default)]
    pub max_task_files: Option<usize>,
    #[serde(default)]
    pub max_chunk_bytes: Option<usize>,
    #[serde(default)]
    pub max_request_bytes: Option<u64>,
}

impl MultimodalCapabilitiesDto {
    /// Resolves server upload limits from either `uploadLimits` or top-level compatibility fields.
    #[must_use]
    pub fn resolved_limits(&self) -> MultimodalUploadLimitsDto {
        let nested = self.upload_limits.as_ref();
        MultimodalUploadLimitsDto {
            max_file_bytes: nested
                .and_then(|l| l.max_file_bytes)
                .or(self.max_file_bytes),
            max_task_bytes: nested
                .and_then(|l| l.max_task_bytes)
                .or(self.max_task_bytes),
            max_task_files: nested
                .and_then(|l| l.max_task_files)
                .or(self.max_task_files),
            max_chunk_bytes: nested
                .and_then(|l| l.max_chunk_bytes)
                .or(self.max_chunk_bytes),
            max_request_bytes: nested
                .and_then(|l| l.max_request_bytes)
                .or(self.max_request_bytes),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentChunkAckDto {
    pub upload_id: String,
    #[serde(default)]
    pub index: u32,
    #[serde(default)]
    pub received_bytes: usize,
    #[serde(default)]
    pub chunk_count: Option<u32>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentUploadCompleteResponse {
    pub artifact_id: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub byte_length: Option<u64>,
    #[serde(default)]
    pub media_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedArtifact {
    pub content_type: Option<String>,
    pub bytes: Vec<u8>,
}

// ---------------------------------------------------------------------------
// LLM Studio Gateway RPC (`/v1/ui/studio/*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioGenerateRequest {
    pub package_kind: String,
    pub prompt: String,
    #[serde(default)]
    pub generation_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioGenerateResponse {
    #[serde(default)]
    pub release: Option<StudioReleaseDto>,
    #[serde(default)]
    pub generation_mode: Option<String>,
    #[serde(default)]
    pub ai_generated: bool,
    #[serde(default)]
    pub model_used: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub usage: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioPreviewRequest {
    pub prompt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioPreviewResponse {
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub mutated: bool,
    #[serde(default)]
    pub proposal: Value,
    #[serde(default)]
    pub model_used: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioLifecycleRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_artifact_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioRollbackRequest {
    pub confirm_reauth: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_release_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioReleaseActionResponse {
    #[serde(default)]
    pub release: Option<StudioReleaseDto>,
    #[serde(default)]
    pub revocation_epoch: Option<u64>,
    #[serde(default)]
    pub status: Option<String>,
}

#[cfg(test)]
mod hf01_dto_tests {
    use super::*;

    #[test]
    fn message_dto_and_active_run_dto_deserialize_backend_hf01_fields() {
        let msg_json = r#"{
            "id": "m-1",
            "spaceId": "s-1",
            "channelId": "c-1",
            "role": "assistant",
            "content": "hello",
            "runId": "r-1",
            "replyToMessageId": "u-1",
            "deliveryStatus": "final"
        }"#;
        let msg: MessageDto = serde_json::from_str(msg_json).expect("parse MessageDto");
        assert_eq!(msg.reply_to_message_id.as_deref(), Some("u-1"));
        assert_eq!(msg.delivery_status.as_deref(), Some("final"));

        let run_json = r#"{
            "runId": "r-2",
            "taskId": "t-2",
            "replyToMessageId": "u-2",
            "status": "RUNNING",
            "provisionalContent": "partial text",
            "chunkIds": ["att-1:1", "att-1:2"],
            "nextCursor": "WyIyMDI2LTEyLTA5VDEwOjAwOjAwKzAwOjAwIiwiYXR0LTEiLDJd"
        }"#;
        let run: ActiveRunDto = serde_json::from_str(run_json).expect("parse ActiveRunDto");
        assert_eq!(run.state, "RUNNING");
        assert_eq!(run.provisional_content, "partial text");
        assert_eq!(run.chunk_ids, vec!["att-1:1", "att-1:2"]);
        assert_eq!(
            run.next_cursor.as_deref(),
            Some("WyIyMDI2LTEyLTA5VDEwOjAwOjAwKzAwOjAwIiwiYXR0LTEiLDJd")
        );
    }

    #[test]
    fn attachment_upload_init_response_accepts_chunk_bytes_alias_and_resume_fields() {
        let json = r#"{
            "uploadId": "up_123",
            "chunkBytes": 262144,
            "expectedBytes": 1048576,
            "receivedBytes": 524288,
            "chunkCount": 2,
            "state": "OPEN"
        }"#;
        let resp: AttachmentUploadInitResponse =
            serde_json::from_str(json).expect("parse AttachmentUploadInitResponse");
        assert_eq!(resp.upload_id, "up_123");
        assert_eq!(resp.chunk_bytes, Some(262_144));
        assert_eq!(resp.effective_chunk_bytes(), 262_144);
        assert_eq!(resp.state.as_deref(), Some("OPEN"));

        // Both chunkBytes and maxChunkBytes (and both state and status) present simultaneously
        // must deserialize cleanly without serde duplicate-field errors.
        let both_json = r#"{
            "uploadId": "up_both",
            "chunkBytes": 131072,
            "maxChunkBytes": 262144,
            "state": "open",
            "status": "open"
        }"#;
        let both_resp: AttachmentUploadInitResponse =
            serde_json::from_str(both_json).expect("parse both chunkBytes and maxChunkBytes");
        assert_eq!(both_resp.effective_chunk_bytes(), 262_144);
        assert_eq!(both_resp.state.as_deref(), Some("open"));
        assert_eq!(both_resp.status.as_deref(), Some("open"));
        // Without explicit receivedIndices, never guess from chunkCount / receivedBytes.
        assert!(!resp.is_chunk_received(0, 262_144));
        assert!(!resp.is_chunk_received(1, 262_144));
        assert!(!resp.is_chunk_received(2, 262_144));

        let with_indices = r#"{
            "uploadId": "up_456",
            "maxChunkBytes": 524288,
            "receivedIndices": [0, 2],
            "status": "OPEN"
        }"#;
        let resp2: AttachmentUploadInitResponse =
            serde_json::from_str(with_indices).expect("parse with receivedIndices");
        assert!(resp2.is_chunk_received(0, 524_288));
        assert!(!resp2.is_chunk_received(1, 524_288));
        assert!(resp2.is_chunk_received(2, 524_288));
    }

    #[test]
    fn multimodal_capabilities_dto_resolves_nested_and_top_level_limits() {
        let nested_json = r#"{
            "enabled": true,
            "uploadLimits": {
                "maxFileBytes": 20971520,
                "maxTaskBytes": 83886080,
                "maxTaskFiles": 10,
                "maxChunkBytes": 262144,
                "maxRequestBytes": 67108864
            }
        }"#;
        let dto: MultimodalCapabilitiesDto =
            serde_json::from_str(nested_json).expect("parse nested capabilities");
        let limits = dto.resolved_limits();
        assert_eq!(limits.max_file_bytes, Some(20_971_520));
        assert_eq!(limits.max_task_bytes, Some(83_886_080));
        assert_eq!(limits.max_task_files, Some(10));
        assert_eq!(limits.max_chunk_bytes, Some(262_144));
        assert_eq!(limits.max_request_bytes, Some(67_108_864));

        let flat_json = r#"{
            "enabled": true,
            "maxFileBytes": 15728640,
            "maxTaskBytes": 62914560
        }"#;
        let dto2: MultimodalCapabilitiesDto =
            serde_json::from_str(flat_json).expect("parse flat capabilities");
        let limits2 = dto2.resolved_limits();
        assert_eq!(limits2.max_file_bytes, Some(15_728_640));
        assert_eq!(limits2.max_task_bytes, Some(62_914_560));
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSearchHitDto {
    pub channel_id: String,
    pub space_id: String,
    #[serde(default)]
    pub space_title: String,
    #[serde(default)]
    pub channel_title: String,
    pub message_id: String,
    pub role: String,
    pub excerpt: String,
    #[serde(default)]
    pub score: f64,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSearchResponse {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub items: Vec<ChatSearchHitDto>,
}
