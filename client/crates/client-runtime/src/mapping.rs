use crate::sync::LiveSyncPayload;
use client_core::{
    Action, ActivityBadgeCounts as CoreActivityBadgeCounts, ActivityItem, ActivityItemKind,
    AuthMode, Capabilities, ChannelSummary, ChatMessage, DeliveryStatus, KeysetPageInfo,
    MessageRole, NoteSummary, PersonalChatSummary, RemoteDeviceCapabilities, RemoteDeviceConsent,
    RemoteDeviceDetail, RemoteDeviceDispatch, RemoteDevicePairingSession, RemoteDeviceSummary,
    SpaceSummary, SseEventKind, SseIncomingEvent, StudioPackageKind, StudioReleaseRecord,
    StudioReleaseStatus, ThreadSummary,
};
use client_transport::{
    ActivityItemDto, ActivityResponseDto, ChannelDto, ChatSseEvent, DeviceCapabilitiesDto,
    DeviceConsentDto, DeviceDetailResponseDto, DeviceDispatchDto, DevicePairStartResponseDto,
    DeviceSummaryDto, MessageDto, MessagePageInfoDto, NoteDto, PersonalChatDto, SpaceDto,
    StudioReleaseDto, ThreadDto,
};
use client_ui_model::validate_surface_value;

#[must_use]
pub fn dto_to_core_message(dto: &MessageDto) -> ChatMessage {
    let role = match dto.role.as_str() {
        "user" => MessageRole::User,
        "system" => MessageRole::System,
        _ => MessageRole::Assistant,
    };
    let ui_surface = dto
        .ui_surface
        .as_ref()
        .and_then(|val| validate_surface_value(val).value);
    ChatMessage {
        id: dto.id.clone(),
        channel_id: dto.channel_id.clone(),
        thread_id: dto.thread_id.clone(),
        role,
        content: dto.content.clone(),
        created_at: dto.created_at.clone().unwrap_or_default(),
        updated_at: None,
        reply_to_message_id: None,
        run_id: dto.run_id.clone(),
        delivery_status: DeliveryStatus::Sent,
        artifact_ids: dto.artifact_ids.clone(),
        ui_surface,
        pinned: false,
    }
}

#[must_use]
pub fn core_to_dto_message(msg: &ChatMessage, space_id: &str) -> MessageDto {
    let role = match msg.role {
        MessageRole::User => "user",
        MessageRole::Assistant => "assistant",
        MessageRole::System => "system",
    };
    MessageDto {
        id: msg.id.clone(),
        space_id: space_id.to_string(),
        channel_id: msg.channel_id.clone(),
        thread_id: msg.thread_id.clone(),
        role: role.to_string(),
        content: msg.content.clone(),
        task_id: None,
        run_id: msg.run_id.clone(),
        reply_to_message_id: None,
        delivery_status: None,
        artifact_ids: msg.artifact_ids.clone(),
        referenced_channel_ids: Vec::new(),
        referenced_message_ids: Vec::new(),
        ui_surface: msg
            .ui_surface
            .as_ref()
            .and_then(|s| serde_json::to_value(s).ok()),
        proposal_id: None,
        idempotency_key: None,
        created_at: if msg.created_at.is_empty() {
            None
        } else {
            Some(msg.created_at.clone())
        },
    }
}

#[must_use]
pub fn dto_to_core_page_info(info: &MessagePageInfoDto) -> KeysetPageInfo {
    KeysetPageInfo {
        limit: info.limit as u32,
        has_more_before: info.has_more_older,
        has_more_after: info.has_more_newer,
        oldest_cursor: info.oldest_cursor.clone(),
        newest_cursor: info.newest_cursor.clone(),
        next_before_cursor: info.next_before_cursor.clone(),
        next_after_cursor: info.next_after_cursor.clone(),
    }
}

#[must_use]
pub fn dto_to_core_space(dto: &SpaceDto) -> SpaceSummary {
    SpaceSummary {
        space_id: dto.id.clone(),
        name: dto.name.clone(),
        default_channel_id: dto.default_channel_id.clone(),
        pinned: dto.pinned,
        archived: dto.archived,
    }
}

#[must_use]
pub fn dto_to_core_channel(dto: &ChannelDto) -> ChannelSummary {
    ChannelSummary {
        channel_id: dto.id.clone(),
        space_id: dto.space_id.clone(),
        name: dto.name.clone(),
        topic: if dto.description.is_empty() {
            None
        } else {
            Some(dto.description.clone())
        },
        unread_count: 0,
        pinned: dto.pinned,
        archived: dto.archived,
    }
}

#[must_use]
pub fn dto_to_core_chat(dto: &PersonalChatDto) -> PersonalChatSummary {
    PersonalChatSummary {
        chat_id: dto.id.clone(),
        channel_id: dto
            .default_channel_id
            .clone()
            .unwrap_or_else(|| dto.id.clone()),
        title: dto.title.clone(),
        pinned: dto.pinned,
        archived: dto.archived,
        updated_at: dto.updated_at.clone().unwrap_or_default(),
    }
}

#[must_use]
pub fn dto_to_core_thread(dto: &ThreadDto) -> ThreadSummary {
    ThreadSummary {
        thread_id: dto.id.clone(),
        channel_id: dto.channel_id.clone(),
        title: dto.title.clone(),
        reply_count: 0,
        archived: dto.archived,
    }
}

#[must_use]
pub fn dto_to_core_note(dto: &NoteDto) -> NoteSummary {
    NoteSummary {
        note_id: dto.id.clone(),
        scope_kind: dto.scope_kind.clone(),
        scope_id: dto.scope_id.clone(),
        title: dto.title.clone(),
        content: dto.body.clone(),
        updated_at: dto.updated_at.clone().unwrap_or_default(),
    }
}

#[must_use]
pub fn dto_to_core_activity(
    dto: &ActivityResponseDto,
) -> (Vec<ActivityItem>, CoreActivityBadgeCounts) {
    let items = dto
        .items
        .iter()
        .map(dto_to_core_activity_item)
        .collect::<Vec<_>>();
    let counts = CoreActivityBadgeCounts {
        pending_approvals: dto.badge_counts.pending_approvals as u32,
        running_runs: dto.badge_counts.running_runs as u32,
        active_watches: dto.badge_counts.active_watches as u32,
    };
    (items, counts)
}

#[must_use]
pub fn dto_to_core_activity_item(dto: &ActivityItemDto) -> ActivityItem {
    let kind = match dto.kind.as_str() {
        "approval" => ActivityItemKind::Approval,
        "watch" => ActivityItemKind::Watch,
        "completed" => ActivityItemKind::Completed,
        "system" => ActivityItemKind::System,
        _ => ActivityItemKind::Run,
    };
    ActivityItem {
        id: dto.id.clone(),
        kind,
        title: dto.title.clone(),
        status: dto.status.clone(),
        created_at: dto.created_at.clone().unwrap_or_default(),
        task_id: dto.task_id.clone(),
        channel_id: dto.channel_id.clone(),
    }
}

#[must_use]
pub fn dto_to_core_studio_release(dto: &StudioReleaseDto) -> StudioReleaseRecord {
    let package_kind = match dto.package_kind.as_str() {
        "client-theme" | "client_theme" => StudioPackageKind::ClientTheme,
        "ephemeral-reply" | "ephemeral_reply" => StudioPackageKind::EphemeralReply,
        _ => StudioPackageKind::ClientUi,
    };
    let status = match dto.status.as_str() {
        "draft" => StudioReleaseStatus::Draft,
        "generating" => StudioReleaseStatus::Generating,
        "preview_ready" | "preview" => StudioReleaseStatus::PreviewReady,
        "approved" => StudioReleaseStatus::Approved,
        "installed" => StudioReleaseStatus::Installed,
        "active" => StudioReleaseStatus::Active,
        "disabled" => StudioReleaseStatus::Disabled,
        "quarantined" => StudioReleaseStatus::Quarantined,
        "revoked" => StudioReleaseStatus::Revoked,
        _ => StudioReleaseStatus::Draft,
    };
    StudioReleaseRecord {
        release_id: dto.id.clone(),
        package_kind,
        artifact_sha256: dto.artifact_sha256.clone().unwrap_or_default(),
        status,
        capabilities: dto.approved_capabilities.clone(),
        revocation_epoch: dto.revocation_epoch,
    }
}

#[must_use]
pub fn chat_sse_to_incoming_event(
    event_id: Option<String>,
    ev: ChatSseEvent,
) -> Option<SseIncomingEvent> {
    let kind = match ev {
        ChatSseEvent::MessageDelta {
            run_id,
            task_id,
            reply_to_message_id,
            chunk_id,
            cursor,
            seq,
            delta,
        } => SseEventKind::MessageDelta {
            run_id,
            task_id,
            reply_to_message_id,
            chunk_id: chunk_id.unwrap_or_else(|| format!("chunk-{}", seq.unwrap_or(0))),
            cursor: cursor.unwrap_or_default(),
            seq: seq.unwrap_or(0),
            delta,
        },
        ChatSseEvent::RunState {
            run_id,
            task_id,
            state,
            cursor,
        } => SseEventKind::RunState {
            run_id,
            task_id,
            state,
            cursor,
        },
        ChatSseEvent::MessageFinal { message } => SseEventKind::MessageFinal {
            message: Box::new(dto_to_core_message(&message)),
        },
        ChatSseEvent::Unknown { .. } => return None,
    };
    Some(SseIncomingEvent {
        event_id,
        received_at_ms: 0,
        kind,
    })
}

#[must_use]
pub fn make_login_action(payload: &LiveSyncPayload, _bearer: Option<String>) -> Action {
    let mode = match payload.auth_mode.as_str() {
        "bearer" => AuthMode::BearerToken,
        _ => AuthMode::SessionCookie,
    };
    Action::LoginSucceeded {
        auth_mode: mode,
        principal_label: Some(payload.auth_label.clone()),
        account_id: payload.user_id.clone(),
        tenant_id: payload.tenant_id.clone(),
        workspace_id: payload.workspace_id.clone(),
        revocation_epoch: payload.studio.revocation_epoch,
        capabilities: Capabilities {
            can_send_messages: true,
            can_approve: false,
            can_manage_studio: false,
            can_observe_browser: false,
            can_takeover_browser: false,
            can_manage_devices: false,
            can_use_marketplace: false,
            can_use_ntlint: false,
            wasm_guest_enabled: false,
        },
        csrf_token: None,
        expires_at_ms: None,
    }
}

#[must_use]
pub fn dto_to_core_device_capabilities(dto: &DeviceCapabilitiesDto) -> RemoteDeviceCapabilities {
    RemoteDeviceCapabilities {
        state: dto.state.clone(),
        enabled: dto.enabled,
        reason: dto.reason.clone(),
        real_drivers_flag_enabled: dto.real_drivers_flag_enabled,
        management_available: dto.management_available,
        profile: dto.profile.clone(),
        real_drivers_default_off: dto.real_drivers_default_off,
        real_drivers_wired: dto.real_drivers_wired,
        mode: dto.mode.clone(),
        production_ready: dto.production_ready,
    }
}

#[must_use]
pub fn dto_to_core_device_summary(dto: &DeviceSummaryDto) -> RemoteDeviceSummary {
    RemoteDeviceSummary {
        device_id: dto.device_id.clone(),
        identity_id: dto.identity_id.clone(),
        display_name: dto.display_name.clone(),
        origin: dto.origin.clone(),
        device_claim_epoch: dto.device_claim_epoch,
        connection_generation: dto.connection_generation,
        revocation_generation: dto.revocation_generation,
        online: dto.online,
        paused: dto.paused,
        emergency_stopped: dto.emergency_stopped,
        revoked: dto.revoked,
        last_seen_at: dto.last_seen_at.clone(),
        updated_at: dto.updated_at.clone(),
    }
}

#[must_use]
pub fn dto_to_core_device_consent(dto: &DeviceConsentDto) -> RemoteDeviceConsent {
    RemoteDeviceConsent {
        capability_kind: dto.capability_kind.clone(),
        granted: dto.granted,
        target_scope_json: serde_json::to_string(&dto.target_scope)
            .unwrap_or_else(|_| "{}".to_owned()),
        consent_version: dto.consent_version,
        expires_at: dto.expires_at.clone(),
        revoked_at: dto.revoked_at.clone(),
        updated_at: dto.updated_at.clone(),
    }
}

#[must_use]
pub fn dto_to_core_device_dispatch(dto: &DeviceDispatchDto) -> RemoteDeviceDispatch {
    RemoteDeviceDispatch {
        dispatch_id: dto.dispatch_id.clone(),
        tool_intent_id: dto.tool_intent_id.clone(),
        operation: dto.operation.clone(),
        status: dto.status.clone(),
        window_identity: dto.window_identity.clone(),
        window_generation: dto.window_generation.clone(),
        receipt_ref: dto.receipt_ref.clone(),
        expires_at: dto.expires_at.clone(),
        created_at: dto.created_at.clone(),
        updated_at: dto.updated_at.clone(),
    }
}

#[must_use]
pub fn dto_to_core_device_detail(dto: &DeviceDetailResponseDto) -> RemoteDeviceDetail {
    RemoteDeviceDetail {
        device: dto_to_core_device_summary(&dto.device),
        consents: dto
            .consents
            .iter()
            .map(dto_to_core_device_consent)
            .collect(),
        dispatches: dto
            .dispatches
            .iter()
            .map(dto_to_core_device_dispatch)
            .collect(),
        unknown_count: dto.unknown_count,
    }
}

#[must_use]
pub fn dto_to_core_pairing_session(
    dto: &DevicePairStartResponseDto,
    display_name: String,
    origin: String,
) -> RemoteDevicePairingSession {
    RemoteDevicePairingSession {
        pairing_id: dto.pairing_id.clone(),
        identity_id: dto.identity_id.clone(),
        device_id: dto.device_id.clone(),
        display_name,
        origin,
        pairing_token_hex: dto.pairing_token_hex.clone(),
        expires_at: dto.expires_at.clone(),
        state: "WAITING_DEVICE".to_owned(),
    }
}
