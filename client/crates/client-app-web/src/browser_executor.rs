//! Live Browser Network & Effect Executor (`browser_executor`).
//!
//! - Shared (host + wasm32) request builders and `session_epoch`-fenced DTO reducers
//!   for all Spaces V8 endpoints (`/v1/auth/session`, `/v1/ui/chats`, `/v1/ui/spaces`,
//!   `/v1/ui/spaces/{id}/channels`, `/v1/ui/channels/{id}/messages`,
//!   `/v1/ui/channels/{id}/stream`, `/v1/ui/activity`, `/v1/ui/studio/*`,
//!   `/v1/approvals/{id}/decision`, `/v1/tasks/{id}/cancel`, `/v1/multimodal/uploads*`,
//!   `/v1/artifacts/generated/{id}/download`).
//! - `#[cfg(target_arch = "wasm32")]` live execution via `web_sys::Window::fetch_with_request`
//!   (`credentials: "include"` + same-origin verification + `X-CSRF-Token`),
//!   `ReadableStreamDefaultReader` incremental SSE streaming, `web_sys::WebSocket`
//!   Observe stream (fail-closed `production_hard_off` default), 3-step attachment uploads,
//!   and safe inert `Blob` / Object URL artifact downloads.

use crate::WebAppController;
use crate::browser_adapter::{
    BrowserAdapterError, FetchRequestPlan, HttpMethod, build_same_origin_fetch_plan,
};
use client_core::{
    Action, ActiveRunSnapshot, ActivityBadgeCounts, ActivityItem, ActivityItemKind, ApprovalItem,
    ApprovalSettleResult, ApprovalStatus, ArtifactDownloadState, ArtifactItem,
    ArtifactPreviewState, AuthStatus, Capabilities, ChannelSummary, ChatMessage, DeliveryStatus,
    Effect, KeysetPageInfo, MessageRole, NoteSummary, PersonalChatSummary, SpaceSummary,
    StreamDeltaInput, StudioPackageKind, StudioReleaseRecord, StudioReleaseStatus, ThreadSummary,
};
use client_transport::routes;
use client_transport::{
    ActivityResponseDto, ApprovalDecisionRequest, AttachmentUploadInitRequest, AuthSessionDto,
    ChannelDto, ChatSseEvent, CreateChannelRequest, CreateNoteRequest, CreatePersonalChatRequest,
    CreateSpaceRequest, CreateThreadRequest, CreateWatchRequest, LoginRequestDto,
    MAX_ATTACHMENT_CHUNK_BYTES, MessageDto, MessagePageDto, MessagePageQuery,
    MultimodalCapabilitiesDto, NoteDto, PersonalChatDto, SendMessageRequest, SendMessageResponse,
    SpaceDto, StudioGenerateRequest, StudioLifecycleRequest, StudioReleaseDto,
    StudioRollbackRequest, StudioStateDto, TaskControlRequest, ThreadDto, UpdateNoteRequest,
    UpdatePersonalChatRequest, WatchDto, sha256_hex,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Serialized HTTP request specification ready for browser `fetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebApiRequest {
    pub plan: FetchRequestPlan,
    pub body_json: Option<String>,
    pub allow_missing_csrf_for_login: bool,
}

impl WebApiRequest {
    fn from_plan(plan: FetchRequestPlan, body_json: Option<String>) -> Self {
        Self {
            plan,
            body_json,
            allow_missing_csrf_for_login: false,
        }
    }
}

/// Builds a same-origin `GET /v1/ui/v2/...` request (`credentials: "include"`).
pub fn build_v2_get_request(
    app_origin: &str,
    path: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(app_origin, path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

/// Builds a same-origin `POST /v1/ui/v2/...` request with CSRF + JSON body + optional Idempotency-Key.
pub fn build_v2_post_request(
    app_origin: &str,
    path: &str,
    csrf_token: Option<&str>,
    body_json: String,
    idempotency_key: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let mut plan = build_same_origin_fetch_plan(app_origin, path, HttpMethod::Post, csrf_token)?;
    if let Some(key) = idempotency_key
        && !key.is_empty()
    {
        plan.headers
            .insert("Idempotency-Key".to_owned(), key.to_owned());
    }
    Ok(WebApiRequest::from_plan(plan, Some(body_json)))
}

/// Builds a same-origin `PUT /v1/ui/v2/...` request with CSRF + JSON body + optional Idempotency-Key.
pub fn build_v2_put_request(
    app_origin: &str,
    path: &str,
    csrf_token: Option<&str>,
    body_json: String,
    idempotency_key: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let mut plan = build_same_origin_fetch_plan(app_origin, path, HttpMethod::Put, csrf_token)?;
    if let Some(key) = idempotency_key
        && !key.is_empty()
    {
        plan.headers
            .insert("Idempotency-Key".to_owned(), key.to_owned());
    }
    Ok(WebApiRequest::from_plan(plan, Some(body_json)))
}

/// Builds a same-origin `DELETE /v1/ui/v2/...` request with CSRF + optional Idempotency-Key.
pub fn build_v2_delete_request(
    app_origin: &str,
    path: &str,
    csrf_token: Option<&str>,
    idempotency_key: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let mut plan = build_same_origin_fetch_plan(app_origin, path, HttpMethod::Delete, csrf_token)?;
    if let Some(key) = idempotency_key
        && !key.is_empty()
    {
        plan.headers
            .insert("Idempotency-Key".to_owned(), key.to_owned());
    }
    Ok(WebApiRequest::from_plan(plan, None))
}

/// Pure same-origin request builder covering all Platform 2.0 (`/v1/ui/v2/*`) Web endpoints (C-P0-02).
#[allow(clippy::too_many_arguments)]
pub fn build_v2_canonical_action_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    action: &str,
    ext_id: Option<&str>,
    release_id: Option<&str>,
    key: Option<&str>,
    body_json: Option<String>,
    idempotency_key: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    use client_transport::customization_v2 as v2;
    let body = body_json.unwrap_or_else(|| "{}".to_owned());
    match action {
        "uninstall" => build_v2_post_request(
            app_origin,
            &v2::route_ui_v2_extension_uninstall(ext_id.unwrap_or_default()),
            csrf_token,
            body,
            idempotency_key,
        ),
        "marketplace-list" => {
            build_v2_get_request(app_origin, &v2::route_ui_v2_marketplace_packages(key))
        }
        "marketplace-publish" => build_v2_post_request(
            app_origin,
            v2::ROUTE_UI_V2_MARKETPLACE_PUBLISH,
            csrf_token,
            body,
            idempotency_key,
        ),
        "kv-list" => build_v2_get_request(
            app_origin,
            &v2::route_ui_v2_kv_list(ext_id.unwrap_or_default()),
        ),
        "kv-get" => build_v2_get_request(
            app_origin,
            &v2::route_ui_v2_extension_storage_key(
                ext_id.unwrap_or_default(),
                key.unwrap_or_default(),
            ),
        ),
        "kv-put" => build_v2_put_request(
            app_origin,
            &v2::route_ui_v2_extension_storage_key(
                ext_id.unwrap_or_default(),
                key.unwrap_or_default(),
            ),
            csrf_token,
            body,
            idempotency_key,
        ),
        "kv-delete" => build_v2_delete_request(
            app_origin,
            &v2::route_ui_v2_extension_storage_key(
                ext_id.unwrap_or_default(),
                key.unwrap_or_default(),
            ),
            csrf_token,
            idempotency_key,
        ),
        "release-export" => build_v2_get_request(
            app_origin,
            &v2::route_ui_v2_release_export(release_id.unwrap_or_default()),
        ),
        "release-import" => build_v2_post_request(
            app_origin,
            v2::ROUTE_UI_V2_IMPORT,
            csrf_token,
            body,
            idempotency_key,
        ),
        "compose-preview" => build_v2_post_request(
            app_origin,
            v2::ROUTE_UI_V2_COMPOSE_PREVIEW,
            csrf_token,
            body,
            idempotency_key,
        ),
        "capability-receipt" => {
            let op_key = key.filter(|s| !s.trim().is_empty()).unwrap_or("op-default");
            let ext = ext_id.unwrap_or_default();
            let path = v2::route_ui_v2_capability_receipt(op_key, ext)
                .map_err(BrowserAdapterError::InvalidHeaderValue)?;
            build_v2_get_request(app_origin, &path)
        }
        "capabilities-reconcile" => build_v2_post_request(
            app_origin,
            v2::ROUTE_UI_V2_CAPABILITIES_RECONCILE,
            csrf_token,
            body,
            idempotency_key,
        ),
        "reference-extensions" => {
            build_v2_get_request(app_origin, v2::ROUTE_UI_V2_REFERENCE_EXTENSIONS)
        }
        "releases-list" => {
            build_v2_get_request(app_origin, &v2::route_ui_v2_releases_for_extension(ext_id))
        }
        "releases-create" => build_v2_post_request(
            app_origin,
            v2::ROUTE_UI_V2_RELEASES,
            csrf_token,
            body,
            idempotency_key,
        ),
        other => Err(BrowserAdapterError::InvalidHeaderValue(format!(
            "unsupported v2 action: {other}"
        ))),
    }
}

/// Builds a same-origin `GET /v1/auth/session` probe request (`credentials: "include"`).
pub fn build_auth_session_get(app_origin: &str) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_AUTH_SESSION,
        HttpMethod::Get,
        None,
    )?;
    Ok(WebApiRequest::from_plan(plan, None))
}

/// Builds a same-origin `POST /v1/auth/session` login request.
///
/// Login bootstraps the session cookie and CSRF token, so `X-CSRF-Token` is attached when
/// already present and omitted only when unauthenticated.
pub fn build_auth_session_login(
    app_origin: &str,
    token: &str,
    ttl_seconds: Option<u64>,
    existing_csrf: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(BrowserAdapterError::InvalidHeaderValue(
            "login token must not be empty".to_owned(),
        ));
    }
    let mut plan = if let Some(csrf) = existing_csrf.filter(|s| !s.trim().is_empty()) {
        build_same_origin_fetch_plan(
            app_origin,
            routes::ROUTE_AUTH_SESSION,
            HttpMethod::Post,
            Some(csrf),
        )?
    } else {
        // Validate same-origin URL via GET builder, then convert to POST for unauthenticated login bootstrap.
        let mut p = build_same_origin_fetch_plan(
            app_origin,
            routes::ROUTE_AUTH_SESSION,
            HttpMethod::Get,
            None,
        )?;
        p.method = HttpMethod::Post;
        p.headers
            .insert("Content-Type".to_owned(), "application/json".to_owned());
        p
    };
    plan.headers
        .insert("Content-Type".to_owned(), "application/json".to_owned());
    let body = serde_json::to_string(&LoginRequestDto {
        token: trimmed.to_owned(),
        ttl_seconds,
    })
    .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest {
        plan,
        body_json: Some(body),
        allow_missing_csrf_for_login: true,
    })
}

/// Response DTO for `GET /v1/auth/setup-status`.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthSetupStatusDto {
    #[serde(default)]
    pub needs_setup: bool,
    #[serde(default)]
    pub password_auth_enabled: bool,
}

/// Request DTO for `POST /v1/auth/setup` and `POST /v1/auth/password-login`.
#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordAuthRequestDto {
    pub username: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

impl std::fmt::Debug for PasswordAuthRequestDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordAuthRequestDto")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("ttl_seconds", &self.ttl_seconds)
            .finish()
    }
}

/// Builds a same-origin `GET /v1/auth/setup-status` probe request.
pub fn build_auth_setup_status_get(app_origin: &str) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_AUTH_SETUP_STATUS,
        HttpMethod::Get,
        None,
    )?;
    Ok(WebApiRequest::from_plan(plan, None))
}

fn build_password_auth_post(
    app_origin: &str,
    route: &str,
    username: &str,
    password: &str,
    ttl_seconds: Option<u64>,
    existing_csrf: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let trimmed_user = username.trim();
    if trimmed_user.is_empty() || password.is_empty() {
        return Err(BrowserAdapterError::InvalidHeaderValue(
            "username and password must not be empty".to_owned(),
        ));
    }
    let mut plan = if let Some(csrf) = existing_csrf.filter(|s| !s.trim().is_empty()) {
        build_same_origin_fetch_plan(app_origin, route, HttpMethod::Post, Some(csrf))?
    } else {
        let mut p = build_same_origin_fetch_plan(app_origin, route, HttpMethod::Get, None)?;
        p.method = HttpMethod::Post;
        p.headers
            .insert("Content-Type".to_owned(), "application/json".to_owned());
        p
    };
    plan.headers
        .insert("Content-Type".to_owned(), "application/json".to_owned());
    let body = serde_json::to_string(&PasswordAuthRequestDto {
        username: trimmed_user.to_owned(),
        password: password.to_owned(),
        ttl_seconds,
    })
    .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest {
        plan,
        body_json: Some(body),
        allow_missing_csrf_for_login: true,
    })
}

/// Builds a same-origin `POST /v1/auth/setup` initial administrator creation request.
pub fn build_auth_initial_setup(
    app_origin: &str,
    username: &str,
    password: &str,
    ttl_seconds: Option<u64>,
    existing_csrf: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    build_password_auth_post(
        app_origin,
        routes::ROUTE_AUTH_SETUP,
        username,
        password,
        ttl_seconds,
        existing_csrf,
    )
}

/// Builds a same-origin `POST /v1/auth/password-login` username/password login request.
pub fn build_auth_password_login(
    app_origin: &str,
    username: &str,
    password: &str,
    ttl_seconds: Option<u64>,
    existing_csrf: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    build_password_auth_post(
        app_origin,
        routes::ROUTE_AUTH_PASSWORD_LOGIN,
        username,
        password,
        ttl_seconds,
        existing_csrf,
    )
}

/// Builds a same-origin `DELETE /v1/auth/session` logout request (requires `X-CSRF-Token`).
pub fn build_auth_session_logout(
    app_origin: &str,
    csrf_token: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_AUTH_SESSION,
        HttpMethod::Delete,
        csrf_token,
    )?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_list_chats_request(app_origin: &str) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan =
        build_same_origin_fetch_plan(app_origin, routes::ROUTE_UI_CHATS, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_create_chat_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    req: &CreatePersonalChatRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_UI_CHATS,
        HttpMethod::Post,
        csrf_token,
    )?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_patch_chat_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    chat_id: &str,
    req: &UpdatePersonalChatRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_ui_chat(&validate_segment(chat_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Patch, csrf_token)?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_delete_chat_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    chat_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_ui_chat(&validate_segment(chat_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Delete, csrf_token)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_list_spaces_request(app_origin: &str) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan =
        build_same_origin_fetch_plan(app_origin, routes::ROUTE_UI_SPACES, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_create_space_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    req: &CreateSpaceRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_UI_SPACES,
        HttpMethod::Post,
        csrf_token,
    )?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_list_channels_request(
    app_origin: &str,
    space_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_ui_space_channels(&validate_segment(space_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_create_channel_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    space_id: &str,
    req: &CreateChannelRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_ui_space_channels(&validate_segment(space_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_list_messages_request(
    app_origin: &str,
    channel_id: &str,
    query: &MessagePageQuery,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_ch = validate_segment(channel_id)?;
    let mut params = Vec::new();
    if let Some(ref before) = query.before {
        params.push(format!("before={}", encode_query_component(before)));
    }
    if let Some(ref after) = query.after {
        params.push(format!("after={}", encode_query_component(after)));
    }
    if let Some(limit) = query.limit {
        params.push(format!("limit={}", limit.clamp(1, 200)));
    }
    let qs = params.join("&");
    let path = routes::route_ui_channel_messages(
        &clean_ch,
        if qs.is_empty() {
            None
        } else {
            Some(qs.as_str())
        },
    );
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_post_message_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    channel_id: &str,
    idempotency_key: &str,
    req: &SendMessageRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_ch = validate_segment(channel_id)?;
    let clean_idem = validate_header_value(idempotency_key)?;
    let path = routes::route_ui_channel_messages(&clean_ch, None);
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    plan.headers
        .insert("Idempotency-Key".to_owned(), clean_idem);
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_list_activity_request(
    app_origin: &str,
    filter: &str,
    limit: usize,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let filter_val = match filter {
        "all" | "approvals" | "runs" | "watches" | "notifications" => filter,
        _ => "all",
    };
    let path = routes::route_ui_activity(filter_val, limit.clamp(1, 200));
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_studio_state_request(app_origin: &str) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_UI_STUDIO_STATE,
        HttpMethod::Get,
        None,
    )?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_studio_generate_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    req: &StudioGenerateRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_UI_STUDIO_GENERATE,
        HttpMethod::Post,
        csrf_token,
    )?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_studio_release_action_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    release_id: &str,
    action: &str,
    req: &StudioLifecycleRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_id = validate_segment(release_id)?;
    let clean_action = match action {
        "approve" | "install" | "activate" | "revoke" => action,
        other => {
            return Err(BrowserAdapterError::InvalidDeepLink(format!(
                "unsupported studio action '{other}'"
            )));
        }
    };
    let path = routes::route_studio_release_action(&clean_id, clean_action);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_studio_rollback_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    req: &StudioRollbackRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_UI_STUDIO_ROLLBACK,
        HttpMethod::Post,
        csrf_token,
    )?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_approval_decision_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    approval_id: &str,
    req: &ApprovalDecisionRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_id = validate_segment(approval_id)?;
    let clean_idem = validate_header_value(&req.idempotency_key)?;
    let path = routes::route_approval_decision(&clean_id);
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    plan.headers
        .insert("Idempotency-Key".to_owned(), clean_idem);
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_cancel_task_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    task_id: &str,
    idempotency_key: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_id = validate_segment(task_id)?;
    let clean_idem = validate_header_value(idempotency_key)?;
    let path = routes::route_task_action(&clean_id, "cancel");
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    plan.headers
        .insert("Idempotency-Key".to_owned(), clean_idem.clone());
    let body = serde_json::to_string(&TaskControlRequest {
        idempotency_key: clean_idem,
        instruction: None,
    })
    .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

/// Fetches server multimodal upload limits (`GET /v1/multimodal/capabilities`).
pub fn build_multimodal_capabilities_request(
    app_origin: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_MULTIMODAL_CAPABILITIES,
        HttpMethod::Get,
        None,
    )?;
    Ok(WebApiRequest::from_plan(plan, None))
}

/// Applies server-advertised multimodal upload limits onto `ctrl.pick_policy`
/// when `session_epoch` matches.
pub fn apply_multimodal_capabilities_response(
    ctrl: &mut WebAppController,
    expected_epoch: u64,
    dto: &MultimodalCapabilitiesDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(expected_epoch)
    {
        return false;
    }
    let limits = dto.resolved_limits();
    ctrl.pick_policy.apply_server_limits(
        limits.max_file_bytes,
        limits.max_task_bytes,
        limits.max_task_files,
    );
    true
}

/// Returns whether an HTTP status from chunk/complete upload is transient and safe to retry.
#[must_use]
pub fn is_retryable_upload_status(status: u16) -> bool {
    status == 429 || (500..=599).contains(&status)
}

/// Formats a user-facing upload HTTP error message, highlighting HTTP 413 proxy/server limits.
#[must_use]
pub fn format_upload_http_error(status: u16, stage: &str) -> String {
    match status {
        413 => format!(
            "{stage}: ファイルまたはチャンクが容量上限を超えました (HTTP 413: サーバーまたは Cloudflare 等のプロキシ制限)"
        ),
        429 => format!(
            "{stage}: リクエストが集中しています。しばらく待ってから再試行してください (HTTP 429)"
        ),
        502..=504 => {
            format!("{stage}: サーバーまたはプロキシが一時的に応答しませんでした (HTTP {status})")
        }
        _ => format!("{stage}: HTTP {status}"),
    }
}

/// 3-Step Attachment Upload Step 1 (pre-hashed metadata variant for streaming uploads):
/// `POST /v1/multimodal/uploads`
pub fn build_attachment_upload_init_request_with_meta(
    app_origin: &str,
    csrf_token: Option<&str>,
    file_name: &str,
    declared_media_type: &str,
    byte_length: u64,
    sha256_hex_digest: &str,
    idempotency_key: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_idem = validate_header_value(idempotency_key)?;
    let mut plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_MULTIMODAL_UPLOADS,
        HttpMethod::Post,
        csrf_token,
    )?;
    plan.headers
        .insert("Idempotency-Key".to_owned(), clean_idem.clone());
    let req = AttachmentUploadInitRequest {
        file_name: file_name.to_owned(),
        declared_media_type: declared_media_type.to_owned(),
        byte_length,
        sha256: sha256_hex_digest.to_owned(),
        idempotency_key: clean_idem,
    };
    let body = serde_json::to_string(&req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

/// 3-Step Attachment Upload Step 1: `POST /v1/multimodal/uploads`
pub fn build_attachment_upload_init_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    file_name: &str,
    declared_media_type: &str,
    bytes: &[u8],
    idempotency_key: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let digest = sha256_hex(bytes);
    build_attachment_upload_init_request_with_meta(
        app_origin,
        csrf_token,
        file_name,
        declared_media_type,
        bytes.len() as u64,
        &digest,
        idempotency_key,
    )
}

/// 3-Step Attachment Upload Step 2: `PUT /v1/multimodal/uploads/{upload_id}/chunks/{index}`
pub fn build_attachment_upload_chunk_plan(
    app_origin: &str,
    csrf_token: Option<&str>,
    upload_id: &str,
    chunk_index: u32,
    chunk_bytes: &[u8],
) -> Result<FetchRequestPlan, BrowserAdapterError> {
    let clean_id = validate_segment(upload_id)?;
    let path = routes::route_multimodal_upload_chunk(&clean_id, chunk_index as usize);
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Put, csrf_token)?;
    plan.headers.insert(
        "Content-Type".to_owned(),
        "application/octet-stream".to_owned(),
    );
    plan.headers
        .insert("X-Chunk-SHA256".to_owned(), sha256_hex(chunk_bytes));
    Ok(plan)
}

/// 3-Step Attachment Upload Step 3: `POST /v1/multimodal/uploads/{upload_id}/complete`
pub fn build_attachment_upload_complete_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    upload_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_id = validate_segment(upload_id)?;
    let path = routes::route_multimodal_upload_complete(&clean_id);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    Ok(WebApiRequest::from_plan(plan, Some("{}".to_owned())))
}

/// Safe artifact download path: `GET /v1/artifacts/generated/{artifact_id}/download`
pub fn build_artifact_download_plan(
    app_origin: &str,
    artifact_id: &str,
) -> Result<FetchRequestPlan, BrowserAdapterError> {
    let clean_id = validate_segment(artifact_id)?;
    let path = routes::route_artifact_download(&clean_id);
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    plan.headers.insert("Accept".to_owned(), "*/*".to_owned());
    Ok(plan)
}

/// Computes chunk slices for 3-step upload respecting `MAX_ATTACHMENT_CHUNK_BYTES`.
#[must_use]
pub fn split_attachment_chunks(bytes: &[u8], max_chunk_bytes: Option<usize>) -> Vec<&[u8]> {
    let chunk_size = max_chunk_bytes
        .unwrap_or(MAX_ATTACHMENT_CHUNK_BYTES)
        .clamp(1, MAX_ATTACHMENT_CHUNK_BYTES);
    bytes.chunks(chunk_size).collect()
}

// ============================================================================
/// Builds a same-origin `GET /v1/models` request to populate `#v8-model-select`.
pub fn build_list_models_request(app_origin: &str) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan =
        build_same_origin_fetch_plan(app_origin, routes::ROUTE_MODELS, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

/// Builds a same-origin `GET /v1/ui/artifacts` request for the Artifacts right panel.
pub fn build_list_artifacts_request(
    app_origin: &str,
    limit: usize,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = format!("/v1/ui/artifacts?limit={}", limit.clamp(1, 200));
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}
/// Builds a same-origin `GET /v1/tasks/{task_id}` request to hydrate approval `requestSha256` & `recordVersion`.
pub fn build_get_task_request(
    app_origin: &str,
    task_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_id = validate_segment(task_id)?;
    let path = format!("/v1/tasks/{clean_id}");
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

/// Builds a same-origin `GET /v1/ui/studio/releases` request.
pub fn build_studio_list_releases_request(
    app_origin: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan =
        build_same_origin_fetch_plan(app_origin, "/v1/ui/studio/releases", HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioSpaceProposalRequest {
    pub prompt: String,
    pub generation_mode: String,
}

/// Builds a same-origin `POST /v1/ui/studio/space-proposal` request.
pub fn build_studio_space_proposal_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    prompt: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_UI_STUDIO_SPACE_PROPOSAL,
        HttpMethod::Post,
        csrf_token,
    )?;
    let body = serde_json::to_string(&StudioSpaceProposalRequest {
        prompt: prompt.to_owned(),
        generation_mode: "auto".to_owned(),
    })
    .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

/// Wire payload matching Python backend `ApprovalDecisionCommandV1` (`schemaVersion: "1.0"`,
/// `decision: "APPROVED"|"REJECTED"`, `requestSha256`, `expectedRecordVersion`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendApprovalDecisionPayload {
    pub schema_version: String,
    pub decision: String,
    pub request_sha256: String,
    pub expected_record_version: String,
}

pub fn build_backend_approval_decision_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    approval_id: &str,
    decision: &str,
    request_sha256: &str,
    expected_record_version: u64,
    idempotency_key: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_id = validate_segment(approval_id)?;
    let clean_idem = validate_header_value(idempotency_key)?;
    let norm_decision = match decision.to_ascii_uppercase().as_str() {
        "APPROVE" | "APPROVED" => "APPROVED",
        "REJECT" | "REJECTED" => "REJECTED",
        other => {
            return Err(BrowserAdapterError::InvalidHeaderValue(format!(
                "unsupported approval decision '{other}'"
            )));
        }
    };
    let path = routes::route_approval_decision(&clean_id);
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    plan.headers
        .insert("Idempotency-Key".to_owned(), clean_idem);
    let body = serde_json::to_string(&BackendApprovalDecisionPayload {
        schema_version: "1.0".to_owned(),
        decision: norm_decision.to_owned(),
        request_sha256: request_sha256.to_owned(),
        expected_record_version: expected_record_version.max(1).to_string(),
    })
    .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

// ============================================================================
// F2-02: Web Thread Management (Canonical Backend Thread APIs)
// ============================================================================

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadListEnvelopeDto {
    #[serde(default)]
    pub items: Vec<ThreadDto>,
}

pub fn build_list_threads_request(
    app_origin: &str,
    channel_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_ui_channel_threads(&validate_segment(channel_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_create_thread_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    channel_id: &str,
    req: &CreateThreadRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let trimmed = req.title.trim();
    if trimmed.is_empty() {
        return Err(BrowserAdapterError::InvalidHeaderValue(
            "thread title must not be empty".to_owned(),
        ));
    }
    let path = routes::route_ui_channel_threads(&validate_segment(channel_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    let mut payload = serde_json::json!({ "title": trimmed });
    if let Some(ref origin_id) = req.root_message_id
        && !origin_id.trim().is_empty()
    {
        payload["originMessageId"] = serde_json::Value::String(origin_id.trim().to_owned());
    }
    let body = serde_json::to_string(&payload)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_list_thread_messages_request(
    app_origin: &str,
    thread_id: &str,
    query: &MessagePageQuery,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_tid = validate_segment(thread_id)?;
    let mut params = Vec::new();
    if let Some(ref before) = query.before {
        params.push(format!("before={}", encode_query_component(before)));
    }
    if let Some(ref after) = query.after {
        params.push(format!("after={}", encode_query_component(after)));
    }
    if let Some(limit) = query.limit {
        params.push(format!("limit={}", limit.clamp(1, 200)));
    }
    let qs = params.join("&");
    let path = routes::route_ui_thread_messages(
        &clean_tid,
        if qs.is_empty() {
            None
        } else {
            Some(qs.as_str())
        },
    );
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_post_thread_message_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    thread_id: &str,
    req: &SendMessageRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_tid = validate_segment(thread_id)?;
    let path = routes::route_ui_thread_messages(&clean_tid, None);
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    if let Some(ref idem) = req.idempotency_key {
        plan.headers
            .insert("Idempotency-Key".to_owned(), validate_header_value(idem)?);
    }
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn apply_threads_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    channel_id: &str,
    items: &[ThreadDto],
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    if ctrl.state.chat.channel_id.as_deref() != Some(channel_id) {
        return false;
    }
    let list: Vec<ThreadSummary> = items
        .iter()
        .filter(|t| t.channel_id == channel_id)
        .map(|t| ThreadSummary {
            thread_id: t.id.clone(),
            channel_id: t.channel_id.clone(),
            title: t.title.clone(),
            reply_count: 0,
            archived: t.archived,
        })
        .collect();
    ctrl.state
        .navigation
        .threads_by_channel
        .insert(channel_id.to_owned(), list);
    ctrl.thread_error = None;
    ctrl.thread_loading = false;
    true
}

pub fn apply_thread_created_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    channel_id: &str,
    thread: &ThreadDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    if ctrl.state.chat.channel_id.as_deref() != Some(channel_id) {
        return false;
    }
    let summary = ThreadSummary {
        thread_id: thread.id.clone(),
        channel_id: thread.channel_id.clone(),
        title: thread.title.clone(),
        reply_count: 0,
        archived: thread.archived,
    };
    let entry = ctrl
        .state
        .navigation
        .threads_by_channel
        .entry(channel_id.to_owned())
        .or_default();
    if let Some(existing) = entry.iter_mut().find(|t| t.thread_id == summary.thread_id) {
        *existing = summary;
    } else {
        entry.insert(0, summary);
    }
    select_thread(ctrl, &thread.id);
    ctrl.thread_error = None;
    true
}

pub fn select_thread(ctrl: &mut WebAppController, thread_id: &str) {
    ctrl.active_thread_id = Some(thread_id.to_owned());
    ctrl.state.chat.thread_id = Some(thread_id.to_owned());
    ctrl.thread_unread_counts.remove(thread_id);
    ctrl.thread_messages.clear();
    ctrl.thread_error = None;
    let _ = ctrl.dispatch(Action::OpenRightPanel {
        panel: client_core::RightPanel::Thread {
            thread_id: thread_id.to_owned(),
        },
    });
}

pub fn return_to_parent_channel(ctrl: &mut WebAppController) {
    ctrl.active_thread_id = None;
    ctrl.state.chat.thread_id = None;
    ctrl.thread_messages.clear();
    ctrl.thread_error = None;
    let _ = ctrl.dispatch(Action::CloseRightPanel);
}

pub fn apply_thread_messages_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    thread_id: &str,
    page: &MessagePageDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    if ctrl.active_thread_id.as_deref() != Some(thread_id) {
        return false;
    }
    let msgs: Vec<ChatMessage> = page
        .items
        .iter()
        .map(|dto| ChatMessage {
            id: dto.id.clone(),
            channel_id: dto.channel_id.clone(),
            thread_id: dto.thread_id.clone().or_else(|| Some(thread_id.to_owned())),
            role: match dto.role.to_ascii_lowercase().as_str() {
                "user" => MessageRole::User,
                "assistant" => MessageRole::Assistant,
                "system" => MessageRole::System,
                _ => MessageRole::System,
            },
            content: dto.content.clone(),
            created_at: dto.created_at.clone().unwrap_or_default(),
            updated_at: None,
            run_id: dto.run_id.clone(),
            reply_to_message_id: None,
            artifact_ids: dto.artifact_ids.clone(),
            ui_surface: None,
            pinned: false,
            delivery_status: DeliveryStatus::Sent,
        })
        .collect();
    for threads in ctrl.state.navigation.threads_by_channel.values_mut() {
        if let Some(th) = threads.iter_mut().find(|t| t.thread_id == thread_id) {
            th.reply_count = msgs.len() as u32;
        }
    }
    ctrl.thread_messages = msgs;
    ctrl.thread_loading = false;
    ctrl.thread_error = None;
    true
}

pub fn apply_thread_reply_sent(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    thread_id: &str,
    resp: &SendMessageResponse,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    if ctrl.active_thread_id.as_deref() != Some(thread_id) {
        return false;
    }
    let dto = &resp.message;
    let msg = ChatMessage {
        id: dto.id.clone(),
        channel_id: dto.channel_id.clone(),
        thread_id: dto.thread_id.clone().or_else(|| Some(thread_id.to_owned())),
        role: match dto.role.to_ascii_lowercase().as_str() {
            "user" => MessageRole::User,
            "assistant" => MessageRole::Assistant,
            "system" => MessageRole::System,
            _ => MessageRole::System,
        },
        content: dto.content.clone(),
        created_at: dto.created_at.clone().unwrap_or_default(),
        updated_at: None,
        run_id: dto.run_id.clone(),
        reply_to_message_id: None,
        artifact_ids: dto.artifact_ids.clone(),
        ui_surface: None,
        pinned: false,
        delivery_status: DeliveryStatus::Sent,
    };
    if !ctrl.thread_messages.iter().any(|m| m.id == msg.id) {
        ctrl.thread_messages.push(msg);
    }
    for threads in ctrl.state.navigation.threads_by_channel.values_mut() {
        if let Some(th) = threads.iter_mut().find(|t| t.thread_id == thread_id) {
            th.reply_count = ctrl.thread_messages.len() as u32;
        }
    }
    ctrl.thread_error = None;
    true
}

// ============================================================================
// F2-03: Web Note Management (Python Backend = Sole Source of Truth)
// ============================================================================

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteListEnvelopeDto {
    #[serde(default)]
    pub items: Vec<NoteDto>,
}

fn validate_note_scope_kind(scope_kind: &str) -> Result<&'static str, BrowserAdapterError> {
    match scope_kind.trim() {
        "space" => Ok("space"),
        "channel" => Ok("channel"),
        "thread" => Ok("thread"),
        "personal_chat" => Ok("personal_chat"),
        other => Err(BrowserAdapterError::InvalidHeaderValue(format!(
            "unsupported note scopeKind '{other}'"
        ))),
    }
}

pub fn build_list_notes_request(
    app_origin: &str,
    scope_kind: &str,
    scope_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let kind = validate_note_scope_kind(scope_kind)?;
    let sid = validate_segment(scope_id)?;
    let path = routes::route_ui_notes_scoped(kind, &sid);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_create_note_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    req: &CreateNoteRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let kind = validate_note_scope_kind(&req.scope_kind)?;
    let sid = validate_segment(&req.scope_id)?;
    let title = req.title.trim();
    if title.is_empty() {
        return Err(BrowserAdapterError::InvalidHeaderValue(
            "note title must not be empty".to_owned(),
        ));
    }
    let normalized = CreateNoteRequest {
        scope_kind: kind.to_owned(),
        scope_id: sid,
        title: title.to_owned(),
        body: req.body.clone(),
    };
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_UI_NOTES,
        HttpMethod::Post,
        csrf_token,
    )?;
    let body = serde_json::to_string(&normalized)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_update_note_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    note_id: &str,
    req: &UpdateNoteRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_ui_note(&validate_segment(note_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Patch, csrf_token)?;
    let body = serde_json::to_string(req)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_delete_note_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    note_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_ui_note(&validate_segment(note_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Delete, csrf_token)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn apply_notes_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    scope_kind: &str,
    scope_id: &str,
    items: &[NoteDto],
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.note_scope_kind = scope_kind.to_owned();
    ctrl.note_scope_id = scope_id.to_owned();
    ctrl.note_revisions.clear();
    ctrl.state.navigation.notes = items
        .iter()
        .map(|n| {
            ctrl.note_revisions.insert(n.id.clone(), n.revision);
            NoteSummary {
                note_id: n.id.clone(),
                scope_kind: n.scope_kind.clone(),
                scope_id: n.scope_id.clone(),
                title: n.title.clone(),
                content: n.body.clone(),
                updated_at: n.updated_at.clone().unwrap_or_default(),
            }
        })
        .collect();
    if let Some(ref sel) = ctrl.selected_note_id
        && !ctrl
            .state
            .navigation
            .notes
            .iter()
            .any(|n| &n.note_id == sel)
    {
        ctrl.selected_note_id = None;
    }
    ctrl.note_error = None;
    ctrl.note_conflict_message = None;
    true
}

pub fn apply_note_upserted_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    note: &NoteDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.note_revisions.insert(note.id.clone(), note.revision);
    let summary = NoteSummary {
        note_id: note.id.clone(),
        scope_kind: note.scope_kind.clone(),
        scope_id: note.scope_id.clone(),
        title: note.title.clone(),
        content: note.body.clone(),
        updated_at: note.updated_at.clone().unwrap_or_default(),
    };
    if let Some(existing) = ctrl
        .state
        .navigation
        .notes
        .iter_mut()
        .find(|n| n.note_id == summary.note_id)
    {
        *existing = summary;
    } else {
        ctrl.state.navigation.notes.insert(0, summary);
    }
    ctrl.selected_note_id = Some(note.id.clone());
    ctrl.note_error = None;
    ctrl.note_conflict_message = None;
    true
}

pub fn apply_note_deleted_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    note_id: &str,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.state.navigation.notes.retain(|n| n.note_id != note_id);
    ctrl.note_revisions.remove(note_id);
    if ctrl.selected_note_id.as_deref() == Some(note_id) {
        ctrl.selected_note_id = None;
    }
    if ctrl.confirm_delete_note_id.as_deref() == Some(note_id) {
        ctrl.confirm_delete_note_id = None;
    }
    ctrl.note_error = None;
    ctrl.note_conflict_message = None;
    true
}

pub fn apply_note_http_error(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    status: u16,
    detail: &str,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    match status {
        403 => {
            ctrl.note_error = Some(format!("Permission denied (403): {detail}"));
        }
        409 => {
            ctrl.note_conflict_message = Some(format!(
                "Note update conflict (409): server has a newer revision. Reload before saving. ({detail})"
            ));
        }
        _ => {
            ctrl.note_error = Some(format!("Note operation failed (HTTP {status}): {detail}"));
        }
    }
    true
}

// ============================================================================
// F2-04: Web Watch Management (Distinct from Task / Run)
// ============================================================================

pub fn build_list_watches_request(app_origin: &str) -> Result<WebApiRequest, BrowserAdapterError> {
    let plan =
        build_same_origin_fetch_plan(app_origin, routes::ROUTE_WATCHES, HttpMethod::Get, None)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn build_create_watch_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    req: &CreateWatchRequest,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let title = req.title.trim();
    let prompt = req.prompt.trim();
    if title.is_empty() || prompt.is_empty() {
        return Err(BrowserAdapterError::InvalidHeaderValue(
            "watch title and prompt must not be empty".to_owned(),
        ));
    }
    let normalized = CreateWatchRequest {
        title: title.to_owned(),
        prompt: prompt.to_owned(),
        interval_seconds: req.interval_seconds,
        channel_id: req.channel_id.clone(),
    };
    let plan = build_same_origin_fetch_plan(
        app_origin,
        routes::ROUTE_WATCHES,
        HttpMethod::Post,
        csrf_token,
    )?;
    let body = serde_json::to_string(&normalized)
        .map_err(|e| BrowserAdapterError::InvalidHeaderValue(e.to_string()))?;
    Ok(WebApiRequest::from_plan(plan, Some(body)))
}

pub fn build_control_watch_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    watch_id: &str,
    action: &str,
    idempotency_key: Option<&str>,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let clean_id = validate_segment(watch_id)?;
    let norm_action = match action.trim().to_ascii_lowercase().as_str() {
        "pause" => "pause",
        "resume" => "resume",
        other => {
            return Err(BrowserAdapterError::InvalidHeaderValue(format!(
                "unsupported watch action '{other}'"
            )));
        }
    };
    let path = routes::route_watch_action(&clean_id, norm_action);
    let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Post, csrf_token)?;
    if let Some(idem) = idempotency_key {
        plan.headers
            .insert("Idempotency-Key".to_owned(), validate_header_value(idem)?);
    }
    Ok(WebApiRequest::from_plan(plan, Some("{}".to_owned())))
}

pub fn build_delete_watch_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    watch_id: &str,
) -> Result<WebApiRequest, BrowserAdapterError> {
    let path = routes::route_watch(&validate_segment(watch_id)?);
    let plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Delete, csrf_token)?;
    Ok(WebApiRequest::from_plan(plan, None))
}

pub fn parse_watches_list_value(raw: &serde_json::Value) -> Vec<WatchDto> {
    let arr = raw
        .get("items")
        .or_else(|| raw.get("watches"))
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
        let title = item
            .get("title")
            .or_else(|| item.get("name"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Watch")
            .to_owned();
        let status = item
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("active")
            .to_owned();
        let interval_seconds = item
            .get("intervalSeconds")
            .or_else(|| item.get("interval_seconds"))
            .and_then(serde_json::Value::as_u64);
        let created_at = item
            .get("createdAt")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let updated_at = item
            .get("updatedAt")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        out.push(WatchDto {
            id,
            title,
            status,
            interval_seconds,
            created_at,
            updated_at,
        });
    }
    out
}

pub fn apply_watches_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    watches: Vec<WatchDto>,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    let active_count = watches
        .iter()
        .filter(|w| {
            let s = w.status.to_ascii_lowercase();
            s == "active" || s == "running" || s == "enabled"
        })
        .count();
    ctrl.state.workspace.watches = watches
        .iter()
        .map(|w| client_core::product_workspace::WatchItem {
            id: w.id.clone(),
            name: w.title.clone(),
            schedule: w
                .interval_seconds
                .map(|s| format!("{s}s"))
                .unwrap_or_default(),
            status: w.status.clone(),
            enabled: matches!(
                w.status.to_ascii_lowercase().as_str(),
                "active" | "running" | "enabled"
            ),
            last_run_at: w.updated_at.clone().unwrap_or_default(),
        })
        .collect();
    ctrl.watches = watches;
    ctrl.state.activity.badge_counts.active_watches = active_count as u32;
    ctrl.watch_error = None;
    ctrl.watch_busy_ids.clear();
    true
}

pub fn apply_watch_http_error(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    status: u16,
    detail: &str,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.watch_busy_ids.clear();
    if status == 403 {
        ctrl.watch_error = Some(format!("Watch permission denied (403): {detail}"));
    } else {
        ctrl.watch_error = Some(format!("Watch operation failed (HTTP {status}): {detail}"));
    }
    true
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskApprovalDto {
    pub id: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub request_sha256: String,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub record_version: serde_json::Value,
    #[serde(default)]
    pub goal_revision: serde_json::Value,
    #[serde(default)]
    pub expired: bool,
    #[serde(default = "default_true")]
    pub action_available: bool,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub disclosure: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskDetailDto {
    #[serde(default)]
    pub approvals: Vec<TaskApprovalDto>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioReleasesListDto {
    #[serde(default)]
    pub items: Vec<StudioReleaseDto>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioSpaceProposalResponseDto {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

fn parse_u64_json(val: &serde_json::Value, fallback: u64) -> u64 {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(fallback)
}

/// Applies hydrated approvals from `GET /v1/tasks/{task_id}` into `ctrl.state.activity.approvals`,
/// reconciling any `UnknownRequiresReconcile` items with authoritative backend state.
pub fn apply_task_approvals_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    task_id: &str,
    dto: &TaskDetailDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    for ap in &dto.approvals {
        let status = if ap.expired {
            ApprovalStatus::Expired
        } else {
            match ap.decision.to_ascii_uppercase().as_str() {
                "APPROVED" => ApprovalStatus::Approved,
                "REJECTED" => ApprovalStatus::Rejected,
                "EXPIRED" | "REVOKED" => ApprovalStatus::Expired,
                _ => ApprovalStatus::Pending,
            }
        };
        let item = ApprovalItem {
            approval_id: ap.id.clone(),
            task_id: task_id.to_owned(),
            summary: if ap.summary.is_empty() {
                ap.tool.clone()
            } else {
                ap.summary.clone()
            },
            request_sha256: ap.request_sha256.clone(),
            record_version: parse_u64_json(&ap.record_version, 1),
            goal_revision: parse_u64_json(&ap.goal_revision, 1),
            status,
            expires_at_ms: None,
            idempotency_key: None,
            last_error: None,
        };
        if !ap.action_available || ap.disclosure.is_some() {
            let disc_str = ap
                .disclosure
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap_or_default())
                .unwrap_or_default();
            ctrl.approval_disclosures
                .insert(ap.id.clone(), (ap.action_available, disc_str));
        }
        ctrl.state.activity.upsert_approval(item);
    }
    let _ = reconcile_unresolved_from_task_approvals(ctrl, &dto.approvals, 0);
    ctrl.state.activity.recompute_badges();
    true
}

/// Applies `GET /v1/ui/studio/releases` items into `ctrl.studio_releases`.
pub fn apply_studio_releases_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    items: &[StudioReleaseDto],
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.studio_releases = items.iter().map(dto_to_studio_release).collect();
    true
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogEntryDto {
    pub model: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub selectable: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogResponseDto {
    #[serde(default)]
    pub gateway_connected: Option<bool>,
    #[serde(default)]
    pub models: Vec<ModelCatalogEntryDto>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactListEntryDto {
    #[serde(alias = "id")]
    pub artifact_id: String,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub media_type: Option<String>,
    #[serde(default)]
    pub byte_length: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactListResponseDto {
    #[serde(default)]
    pub items: Vec<ArtifactListEntryDto>,
}

/// Exhaustively maps every `client_core::Effect` variant to its browser executor handler name.
/// Compile-time exhaustive (zero `_ =>` wildcard) to enforce C-05.
#[must_use]
pub const fn classify_effect_handler(effect: &Effect) -> &'static str {
    match effect {
        Effect::CancelAllInFlightRequests { .. } => "cancel_all_in_flight_requests",
        Effect::CloseSseStream => "close_sse_stream",
        Effect::CloseBrowserObserveSocket => "close_browser_observe_socket",
        Effect::PurgeSecretStore => "purge_secret_store",
        Effect::PurgeKvPrefix { .. } => "purge_kv_prefix",
        Effect::RevokeObjectUrls { .. } => "revoke_object_urls",
        Effect::FetchChannelMessages { .. } => "fetch_channel_messages",
        Effect::CreatePersonalChatAndPostMessage { .. } => "create_personal_chat_and_post_message",
        Effect::PostMessage { .. } => "post_message",
        Effect::ConnectSseStream { .. } => "connect_sse_stream",
        Effect::ReloadFullSnapshot { .. } => "reload_full_snapshot",
        Effect::PostApprovalDecision { .. } => "post_approval_decision",
        Effect::PersistStudioRelease { .. } => "persist_studio_release",
        Effect::RollbackStudioToLkg { .. } => "rollback_studio_to_lkg",
        Effect::FetchRemoteDevices { .. } => "fetch_remote_devices",
        Effect::FetchRemoteDeviceDetail { .. } => "fetch_remote_device_detail",
        Effect::StartRemoteDevicePairing { .. } => "start_remote_device_pairing",
        Effect::ApproveRemoteDevicePairing { .. } => "approve_remote_device_pairing",
        Effect::ControlRemoteDevice { .. } => "control_remote_device",
        Effect::UpdateRemoteDeviceConsent { .. } => "update_remote_device_consent",
        Effect::SubmitRemoteDeviceTask { .. } => "submit_remote_device_task",
        Effect::EmitNotice { .. } => "emit_notice",
    }
}

/// Applies `GET /v1/models` response to `WebAppController::available_models` and default `selected_model`.
pub fn apply_models_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    dto: &ModelCatalogResponseDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    if dto.gateway_connected == Some(false) {
        ctrl.available_models.clear();
        ctrl.state.chat.selected_model = None;
        return true;
    }
    let mut models: Vec<String> = dto
        .models
        .iter()
        .filter(|m| m.enabled || m.selectable)
        .map(|m| m.model.clone())
        .collect();
    if models.is_empty() {
        models = dto.models.iter().map(|m| m.model.clone()).collect();
    }
    if !models.is_empty() {
        ctrl.available_models = models;
        if ctrl
            .state
            .chat
            .selected_model
            .as_ref()
            .is_none_or(|cur| !ctrl.available_models.contains(cur))
        {
            ctrl.state.chat.selected_model = ctrl.available_models.first().cloned();
        }
    }
    true
}

/// Applies `GET /v1/ui/artifacts` response into `ctrl.state.activity.artifacts`.
pub fn apply_artifacts_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    dto: &ArtifactListResponseDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    for it in &dto.items {
        if it.artifact_id.trim().is_empty() {
            continue;
        }
        let fname = it
            .file_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("artifact-{}.bin", it.artifact_id));
        let mime = it
            .mime_type
            .clone()
            .or_else(|| it.media_type.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        ctrl.state.activity.artifacts.insert(
            it.artifact_id.clone(),
            ArtifactItem {
                artifact_id: it.artifact_id.clone(),
                file_name: fname,
                mime_type: mime,
                byte_length: it.byte_length.unwrap_or(0),
                preview_state: ArtifactPreviewState::NotLoaded,
                download_state: ArtifactDownloadState::Idle,
            },
        );
    }
    true
}

// Pure DTO -> WebAppController State Reducers (session_epoch-fenced)
// ============================================================================

/// Applies a `GET/POST /v1/auth/session` response to [`WebAppController`].
/// Returns `true` if the session is authenticated.
pub fn apply_auth_session_response(ctrl: &mut WebAppController, dto: &AuthSessionDto) -> bool {
    if !dto.authenticated {
        ctrl.login_error = None;
        if ctrl.state.session.is_authenticated() {
            let _ = ctrl.dispatch(Action::LogoutAndPurge { reason: None });
        } else {
            ctrl.state.session.status = AuthStatus::Unauthenticated;
            ctrl.customization_v2.purge_on_logout();
        }
        ctrl.login_status_message =
            "認証が必要です。トークンを入力してログインしてください。".to_owned();
        return false;
    }

    let principal = dto.user_id.clone().unwrap_or_else(|| "operator".to_owned());
    let account_id = dto
        .user_id
        .clone()
        .unwrap_or_else(|| "account-default".to_owned());
    let workspace_id = dto
        .workspace_id
        .clone()
        .unwrap_or_else(|| "ws-default".to_owned());

    let caps = Capabilities {
        can_send_messages: true,
        can_approve: true,
        can_manage_studio: true,
        can_observe_browser: false, // fail-closed unless explicitly granted
        can_takeover_browser: false,
        can_manage_devices: true,
        can_use_marketplace: true,
        can_use_ntlint: true,
        wasm_guest_enabled: false, // CUI-T18 hard-off
    };

    ctrl.set_authenticated_session(
        &principal,
        &account_id,
        &workspace_id,
        caps,
        dto.csrf_token.as_deref(),
    );
    if let Some(ref tenant_id) = dto.tenant_id {
        ctrl.state.session.scope.tenant_id = Some(tenant_id.clone());
    }
    ctrl.login_error = None;
    ctrl.login_status_message = "ログイン済み".to_owned();
    true
}

/// Applies `GET /v1/ui/chats` response if `session_epoch` matches.
pub fn apply_chats_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    items: &[PersonalChatDto],
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.state.navigation.personal_chats = items
        .iter()
        .map(|c| PersonalChatSummary {
            chat_id: c.id.clone(),
            channel_id: c
                .default_channel_id
                .clone()
                .unwrap_or_else(|| format!("ch-{}", c.id)),
            title: c.title.clone(),
            pinned: c.pinned,
            archived: c.archived,
            updated_at: c.updated_at.clone().unwrap_or_default(),
        })
        .collect();
    true
}

/// Applies `GET /v1/ui/spaces` response if `session_epoch` matches.
pub fn apply_spaces_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    items: &[SpaceDto],
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.state.navigation.spaces = items
        .iter()
        .map(|s| SpaceSummary {
            space_id: s.id.clone(),
            name: s.name.clone(),
            default_channel_id: s.default_channel_id.clone(),
            pinned: s.pinned,
            archived: s.archived,
        })
        .collect();
    true
}

/// Applies `GET /v1/ui/spaces/{space_id}/channels` response if `session_epoch` matches.
pub fn apply_channels_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    space_id: &str,
    items: &[ChannelDto],
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    let mapped: Vec<ChannelSummary> = items
        .iter()
        .map(|c| ChannelSummary {
            channel_id: c.id.clone(),
            space_id: c.space_id.clone(),
            name: c.name.clone(),
            topic: if c.description.is_empty() {
                None
            } else {
                Some(c.description.clone())
            },
            unread_count: 0,
            pinned: c.pinned,
            archived: c.archived,
        })
        .collect();
    ctrl.state
        .navigation
        .channels_by_space
        .insert(space_id.to_owned(), mapped);
    true
}

/// Converts a wire [`MessageDto`] into a `client_core::ChatMessage`.
#[must_use]
pub fn dto_to_chat_message(dto: &MessageDto) -> ChatMessage {
    let role = match dto.role.to_ascii_lowercase().as_str() {
        "user" => MessageRole::User,
        "system" => MessageRole::System,
        _ => MessageRole::Assistant,
    };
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
        ui_surface: None,
        pinned: false,
    }
}

/// Applies `GET /v1/ui/channels/{id}/messages` Keyset page if `session_epoch` matches.
pub fn apply_messages_page_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    channel_id: &str,
    page: &MessagePageDto,
    preserve_older: bool,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    if ctrl.state.chat.channel_id.as_deref() != Some(channel_id) {
        return false;
    }
    let items: Vec<ChatMessage> = page.items.iter().map(dto_to_chat_message).collect();
    let active_runs: Vec<ActiveRunSnapshot> = page
        .active_runs
        .iter()
        .map(|ar| ActiveRunSnapshot {
            run_id: ar.run_id.clone(),
            task_id: ar.task_id.clone(),
            reply_to_message_id: ar.reply_to_message_id.clone(),
            status: ar.state.clone(),
            provisional_content: ar.provisional_content.clone(),
            chunk_ids: ar.chunk_ids.clone(),
            next_cursor: ar.next_cursor.clone(),
        })
        .collect();
    let page_info = KeysetPageInfo {
        limit: page.page_info.limit as u32,
        has_more_before: page.page_info.has_more_older,
        has_more_after: page.page_info.has_more_newer,
        oldest_cursor: page.page_info.oldest_cursor.clone(),
        newest_cursor: page.page_info.newest_cursor.clone(),
        next_before_cursor: page.page_info.next_before_cursor.clone(),
        next_after_cursor: page.page_info.next_after_cursor.clone(),
    };
    let recommended_cursor =
        ctrl.state
            .chat
            .hydrate_page(items, active_runs, page_info, preserve_older);
    // Mirror hydrated active streams with provisional text into `stream-{run_id}` rows.
    let hydrated_thread_id = ctrl.state.chat.thread_id.clone();
    let hydrated_stream_msgs: Vec<ChatMessage> = ctrl
        .state
        .chat
        .active_streams
        .values()
        .filter(|buf| !buf.accumulated_text.is_empty())
        .map(|buf| ChatMessage {
            id: format!("stream-{}", buf.run_id),
            channel_id: channel_id.to_owned(),
            thread_id: hydrated_thread_id.clone(),
            role: MessageRole::Assistant,
            content: buf.accumulated_text.clone(),
            created_at: "streaming".to_owned(),
            updated_at: None,
            reply_to_message_id: buf.reply_to_message_id.clone(),
            run_id: Some(buf.run_id.clone()),
            delivery_status: DeliveryStatus::Sending,
            artifact_ids: Vec::new(),
            ui_surface: None,
            pinned: false,
        })
        .collect();
    for stream_msg in hydrated_stream_msgs {
        ctrl.state.chat.upsert_message(stream_msg);
    }
    let _ = reconcile_unresolved_from_messages_page(ctrl, &page.items, 0);
    if !preserve_older && let Some(cursor) = recommended_cursor {
        ctrl.sse.seed_cursor_if_empty(&cursor);
    }
    true
}

/// Applies `GET /v1/ui/activity` response if `session_epoch` matches.
pub fn apply_activity_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    resp: &ActivityResponseDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    let items: Vec<ActivityItem> = resp
        .items
        .iter()
        .map(|it| {
            let kind = match it.kind.to_ascii_lowercase().as_str() {
                "approval" => ActivityItemKind::Approval,
                "watch" => ActivityItemKind::Watch,
                "completed" => ActivityItemKind::Completed,
                "system" | "notification" => ActivityItemKind::System,
                _ => ActivityItemKind::Run,
            };
            ActivityItem {
                id: it.id.clone(),
                kind,
                title: it.title.clone(),
                status: it.status.clone(),
                created_at: it.created_at.clone().unwrap_or_default(),
                task_id: it.task_id.clone(),
                channel_id: it.channel_id.clone(),
            }
        })
        .collect();
    let badge_counts = ActivityBadgeCounts {
        pending_approvals: resp.badge_counts.pending_approvals as u32,
        running_runs: resp.badge_counts.running_runs as u32,
        active_watches: resp.badge_counts.active_watches as u32,
    };
    let _ = ctrl.dispatch(Action::ActivityLoaded {
        session_epoch,
        items,
        badge_counts,
    });
    true
}

fn dto_to_studio_release(dto: &StudioReleaseDto) -> StudioReleaseRecord {
    let package_kind = match dto.package_kind.to_ascii_lowercase().as_str() {
        "client-ui" | "client_ui" => StudioPackageKind::ClientUi,
        "ephemeral-reply" | "ephemeral_reply" => StudioPackageKind::EphemeralReply,
        _ => StudioPackageKind::ClientTheme,
    };
    let status = match dto.status.to_ascii_lowercase().as_str() {
        "approved" => StudioReleaseStatus::Approved,
        "installed" => StudioReleaseStatus::Installed,
        "active" => StudioReleaseStatus::Active,
        "revoked" => StudioReleaseStatus::Revoked,
        "quarantined" => StudioReleaseStatus::Quarantined,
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

/// Applies `GET /v1/ui/studio/state` response (always enforcing CUI-T18 `wasm_enabled = false`).
pub fn apply_studio_state_response(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    dto: &StudioStateDto,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    ctrl.state.studio.wasm_enabled = dto.policy.wasm_enabled && client_core::unlock_all_enabled();
    if !ctrl.state.studio.wasm_enabled {
        ctrl.state.browser_observe.production_hard_off = true;
    }
    ctrl.state.studio.revocation_epoch = dto.revocation_epoch;
    ctrl.state.studio.active_theme_release =
        dto.active_theme_release.as_ref().map(dto_to_studio_release);
    ctrl.state.studio.lkg_theme_release = dto.lkg_theme_release.as_ref().map(dto_to_studio_release);
    ctrl.state.studio.active_widget_releases = dto
        .active_widget_releases
        .iter()
        .map(dto_to_studio_release)
        .collect();
    ctrl.state.studio.quarantined_release_ids = dto
        .quarantine_events
        .iter()
        .map(|q| q.release_id.clone())
        .collect();
    true
}

/// Result of applying a single live [`ChatSseEvent`] to [`WebAppController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChatSseApplyResult {
    /// `true` when chat state changed for the active stream.
    pub changed: bool,
    /// `true` when a cursor-less `RunState` after Layer-2 eviction requires an authoritative snapshot reload.
    pub needs_authoritative_snapshot: bool,
}

/// Returns `true` iff the controller is authenticated at `session_epoch` and currently
/// viewing `channel_id`, so spawning or continuing an SSE stream for `channel_id` is current.
#[must_use]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn should_spawn_sse_for_channel(
    ctrl: &WebAppController,
    session_epoch: u64,
    channel_id: &str,
) -> bool {
    matches!(ctrl.state.session.status, AuthStatus::Authenticated)
        && ctrl
            .state
            .session
            .scope
            .matches_session_epoch(session_epoch)
        && ctrl.state.chat.channel_id.as_deref() == Some(channel_id)
}

/// Returns `true` iff [`should_spawn_sse_for_channel`] holds and `ctrl.state.chat.stream_epoch`
/// still matches `expected_stream_epoch`.
#[must_use]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn is_sse_response_current(
    ctrl: &WebAppController,
    session_epoch: u64,
    channel_id: &str,
    expected_stream_epoch: u64,
) -> bool {
    should_spawn_sse_for_channel(ctrl, session_epoch, channel_id)
        && ctrl.state.chat.stream_epoch == expected_stream_epoch
}

/// Applies a live parsed [`ChatSseEvent`] (`MessageDelta`, `RunState`, `MessageFinal`)
/// into `WebAppController` chat state if `session_epoch` matches.
pub fn apply_chat_sse_event(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    channel_id: &str,
    event: ChatSseEvent,
) -> bool {
    let stream_epoch = ctrl.state.chat.stream_epoch;
    let res = apply_chat_sse_event_with_stream_epoch(
        ctrl,
        session_epoch,
        stream_epoch,
        channel_id,
        event,
    );
    res.changed || res.needs_authoritative_snapshot
}

pub fn apply_chat_sse_event_with_stream_epoch(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    expected_stream_epoch: u64,
    channel_id: &str,
    event: ChatSseEvent,
) -> ChatSseApplyResult {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
        || ctrl.state.chat.stream_epoch != expected_stream_epoch
    {
        return ChatSseApplyResult::default();
    }
    if let Some(active_ch) = ctrl.state.chat.channel_id.as_deref()
        && active_ch != channel_id
    {
        return ChatSseApplyResult::default();
    }
    match event {
        ChatSseEvent::MessageDelta {
            run_id,
            task_id,
            reply_to_message_id,
            chunk_id,
            cursor,
            seq,
            delta,
        } => {
            let effective_seq = seq.unwrap_or_else(|| {
                ctrl.state
                    .chat
                    .active_streams
                    .get(&run_id)
                    .map(|s| s.last_seq.saturating_add(1))
                    .unwrap_or(1)
            });
            let effective_chunk_id =
                chunk_id.unwrap_or_else(|| format!("{run_id}-seq-{effective_seq}"));
            ctrl.state.chat.apply_stream_delta_with_epoch(
                expected_stream_epoch,
                StreamDeltaInput {
                    run_id: run_id.clone(),
                    task_id,
                    reply_to_message_id,
                    chunk_id: effective_chunk_id,
                    cursor,
                    seq: effective_seq,
                    delta,
                },
            );
            // Mirror accumulated streaming text into a live streaming ChatMessage row.
            if let Some(buf) = ctrl.state.chat.active_streams.get(&run_id) {
                let stream_msg = ChatMessage {
                    id: format!("stream-{run_id}"),
                    channel_id: channel_id.to_owned(),
                    thread_id: ctrl.state.chat.thread_id.clone(),
                    role: MessageRole::Assistant,
                    content: buf.accumulated_text.clone(),
                    created_at: "streaming".to_owned(),
                    updated_at: None,
                    reply_to_message_id: buf.reply_to_message_id.clone(),
                    run_id: Some(run_id),
                    delivery_status: DeliveryStatus::Sending,
                    artifact_ids: Vec::new(),
                    ui_surface: None,
                    pinned: false,
                };
                ctrl.state.chat.upsert_message(stream_msg);
            }
            ChatSseApplyResult {
                changed: true,
                needs_authoritative_snapshot: false,
            }
        }
        ChatSseEvent::RunState {
            run_id,
            task_id,
            state,
            cursor,
        } => {
            let outcome = ctrl.state.chat.apply_run_state_with_epoch_and_cursor(
                expected_stream_epoch,
                run_id,
                task_id,
                state,
                cursor,
            );
            ChatSseApplyResult {
                changed: outcome == client_core::RunStateApplyOutcome::Applied,
                needs_authoritative_snapshot: outcome
                    == client_core::RunStateApplyOutcome::NeedsAuthoritativeSnapshot,
            }
        }
        ChatSseEvent::MessageFinal { message } => {
            let chat_msg = dto_to_chat_message(&message);
            ctrl.state
                .chat
                .apply_message_final_with_epoch(expected_stream_epoch, chat_msg);
            ChatSseApplyResult {
                changed: true,
                needs_authoritative_snapshot: false,
            }
        }
        ChatSseEvent::Unknown { .. } => ChatSseApplyResult::default(),
    }
}

/// Settles an approval decision as `OutcomeUnknown` (`TransportUnknown`), locking resubmission
/// until server reconciliation confirms state.
pub fn apply_approval_outcome_unknown(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    approval_id: &str,
    logical_op_id: &str,
    reason: &str,
    now_ms: u64,
) {
    let _ = ctrl.dispatch(Action::ApprovalDecisionSettled {
        session_epoch,
        approval_id: approval_id.to_owned(),
        logical_op_id: logical_op_id.to_owned(),
        result: ApprovalSettleResult::TransportUnknown {
            reason: reason.to_owned(),
        },
        now_ms,
    });
}

fn validate_segment(seg: &str) -> Result<String, BrowserAdapterError> {
    let s = seg.trim();
    if s.is_empty()
        || s.len() > 128
        || s == "."
        || s == ".."
        || s.contains("..")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(BrowserAdapterError::InvalidDeepLink(format!(
            "invalid path segment '{s}'"
        )));
    }
    Ok(s.to_owned())
}

fn validate_header_value(val: &str) -> Result<String, BrowserAdapterError> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n']) {
        return Err(BrowserAdapterError::InvalidHeaderValue(
            "header value is empty or contains CRLF".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Helper to build a query header map for tests and diagnostics.
#[must_use]
pub fn redacted_request_headers(plan: &FetchRequestPlan) -> BTreeMap<String, String> {
    plan.headers
        .iter()
        .map(|(k, v)| {
            if k.eq_ignore_ascii_case("X-CSRF-Token") || k.eq_ignore_ascii_case("Authorization") {
                (k.clone(), "<REDACTED>".to_owned())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

// ============================================================================
// R11-Final: Logical Idempotency & Secret-Free Unresolved Snapshot Persistence
// (Shared host + wasm32 so unit/integration tests exercise the exact product path)
// ============================================================================

/// Browser `localStorage` / `sessionStorage` key for secret-free unresolved idempotency snapshots.
pub const UNRESOLVED_IDEMPOTENCY_STORAGE_KEY: &str = "aiagent.v8.idempotency.unresolved.v1";

/// Maximum number of unresolved snapshots persisted in browser storage.
pub const MAX_PERSISTED_UNRESOLVED_SNAPSHOTS: usize = 256;

/// Handle returned by [`begin_workspace_idempotent_op`] for settling a tracked mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceIdempotencyHandle {
    pub base_id: String,
    pub scoped_op: String,
    pub key: String,
}

/// Settlement outcome for a tracked workspace mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceIdempotencySettlement {
    Succeeded,
    ProtocolErrorAfterPossibleCommit {
        http_status: u16,
        reason: String,
    },
    FailedDefinitive {
        http_status: Option<u16>,
        reason: String,
    },
    FailedRetryable {
        http_status: Option<u16>,
        reason: String,
    },
    Unknown {
        reason: String,
    },
    Cancelled {
        reason: String,
    },
}

/// Builds the persistent multi-tenant isolation scope for logical workspace mutations.
///
/// Intentionally separates UI/reconnect `session_epoch` fencing (`session_epoch: 0`) from
/// logical operation identity so screen navigation, page reload, reconnect, and multi-tab
/// match the exact same unresolved operation while strictly isolating `tenant_id`,
/// `account_id`, `workspace_id`, and `revocation_epoch`.
#[must_use]
pub fn workspace_logical_scope(ctrl: &WebAppController) -> client_core::SessionScopeKey {
    let sc = &ctrl.state.session.scope;
    client_core::SessionScopeKey {
        tenant_id: sc.tenant_id.clone().unwrap_or_default(),
        account_id: sc.account_id.clone().unwrap_or_default(),
        workspace_id: sc.workspace_id.clone().unwrap_or_default(),
        session_epoch: 0,
        revocation_epoch: sc.revocation_epoch,
    }
}

/// Maps a workspace action or form label to its canonical [`client_core::OperationKind`].
#[must_use]
pub fn workspace_operation_kind(action_or_label: &str) -> client_core::OperationKind {
    use client_core::OperationKind;
    match action_or_label {
        "create_task" | "mm_handoff_task" => OperationKind::TaskCreate,
        "task_approval_decide" => OperationKind::ApprovalDecision,
        "console_task" | "task_steer" => OperationKind::TaskControl,
        "mcp_credentials" => OperationKind::Custom("mcp_credential_set".to_owned()),
        "mm_upload" | "mm-upload" | "chat_upload" | "chat-upload" => OperationKind::UploadInit,
        s if s.starts_with("task_") => OperationKind::TaskControl,
        s if s.starts_with("skill_") || s.starts_with("mkt_") => OperationKind::SkillLifecycle,
        s if s.starts_with("mcp_") => OperationKind::McpLifecycle,
        s if s.starts_with("device_") => OperationKind::DeviceControl,
        s if s.starts_with("memory_") => OperationKind::MemoryControl,
        s if s.starts_with("campaign_") => OperationKind::CampaignControl,
        s if s.starts_with("notify_") => OperationKind::NotificationControl,
        s if s.starts_with("event_") => OperationKind::EventControl,
        s if s.starts_with("artifact_") => OperationKind::ArtifactControl,
        s if s.starts_with("connector_") => OperationKind::ConnectorControl,
        s if s.starts_with("intelligence_") => OperationKind::IntelligenceControl,
        s if s.starts_with("dev_") => OperationKind::DevelopmentControl,
        s if s.starts_with("browser_") => OperationKind::BrowserTakeover,
        s if s.starts_with("mm_") => OperationKind::MultimodalControl,
        other => OperationKind::Custom(other.to_owned()),
    }
}

/// Builds a deterministic logical operation ID for a workspace action.
/// Never includes `boot_nonce`, `request_generation`, or `session_epoch`.
#[must_use]
pub fn build_workspace_action_logical_id(
    action: &str,
    target_id: &str,
    extra: Option<&str>,
    payload_json: Option<&str>,
) -> (String, String) {
    let payload_fingerprint_src = format!(
        "{action}:{target_id}:{}:{}",
        extra.unwrap_or(""),
        payload_json.unwrap_or("")
    );
    let payload_sha = sha256_hex(payload_fingerprint_src.as_bytes());
    let base_logical_id = format!("ws:action:{action}:{target_id}:{payload_sha}");
    (base_logical_id, payload_fingerprint_src)
}

/// Builds a deterministic logical operation ID for a SHA-256-verified confirmed intent.
/// Never includes `boot_nonce`, `request_generation`, or `session_epoch`.
#[must_use]
pub fn build_confirmed_intent_logical_id(intent_id: &str, computed_sha: &str) -> String {
    format!("ws:confirmed:{intent_id}:{computed_sha}")
}

/// Builds a deterministic logical operation ID for a workspace form submission.
/// Never includes `boot_nonce`, `request_generation`, or `session_epoch`.
#[must_use]
pub fn build_form_submit_logical_id(label: &str, route: &str, body_sha: &str) -> String {
    format!("ws:form:{label}:{route}:{body_sha}")
}

/// Builds a deterministic logical operation ID for a multimodal workspace upload.
#[must_use]
pub fn build_multimodal_upload_logical_id(file_name: &str, file_sha: &str) -> String {
    format!("ws:mm-upload:{file_name}:{file_sha}")
}

/// Builds a deterministic logical operation ID for a chat attachment upload.
#[must_use]
pub fn build_chat_upload_logical_id(file_name: &str, file_sha: &str) -> String {
    format!("ws:chat-upload:{file_name}:{file_sha}")
}

/// Builds a deterministic logical operation ID for a Skill ZIP upload.
#[must_use]
pub fn build_skill_zip_upload_logical_id(file_name: &str, zip_sha: &str) -> String {
    format!("ws:skill-zip:{file_name}:{zip_sha}")
}

/// Builds a deterministic logical operation ID for console task creation.
#[must_use]
pub fn build_create_task_logical_id(body_sha: &str) -> String {
    format!("ws:create_task:{body_sha}")
}

/// Builds a deterministic logical operation ID for console task control (pause/resume/cancel).
#[must_use]
pub fn build_console_task_logical_id(task_id: &str, suffix: &str) -> String {
    format!("ws:console_task:{task_id}:{suffix}")
}

/// Builds a deterministic logical operation ID for device emergency stop.
#[must_use]
pub fn build_device_estop_logical_id(device_id: &str) -> String {
    format!("ws:device_estop:{device_id}")
}

/// Begins a logical workspace mutation via `AppState::idempotency`, independent of UI
/// `request_generation`, `boot_nonce`, and reconnect `session_epoch`.
pub fn begin_workspace_idempotent_op(
    ctrl: &mut WebAppController,
    base_logical_id: &str,
    kind: client_core::OperationKind,
    payload_bytes: &[u8],
    now_ms: u64,
) -> Result<WorkspaceIdempotencyHandle, client_core::IdempotencyError> {
    if let Some(reason) = ctrl.state.idempotency.storage_fault() {
        return Err(client_core::IdempotencyError::StorageFault {
            reason: reason.to_owned(),
        });
    }
    // P1-01 defense-in-depth Layer 3: prefix-level unresolved guard prevents any other
    // generation (e.g. attempt=0) from bypassing an existing unresolved lock on attempt=N.
    if let Some(existing) = ctrl
        .state
        .idempotency
        .find_unresolved_for_base(base_logical_id)
    {
        return match existing.outcome {
            client_core::OperationOutcome::Pending => {
                Err(client_core::IdempotencyError::AlreadyInFlight {
                    logical_op_id: existing.logical_op_id.clone(),
                    idempotency_key: existing.idempotency_key.clone(),
                })
            }
            client_core::OperationOutcome::ProtocolErrorAfterPossibleCommit {
                http_status, ..
            } => Err(client_core::IdempotencyError::ProtocolErrorLocked {
                logical_op_id: existing.logical_op_id.clone(),
                idempotency_key: existing.idempotency_key.clone(),
                http_status,
            }),
            _ => Err(client_core::IdempotencyError::LockedUnknown {
                logical_op_id: existing.logical_op_id.clone(),
                idempotency_key: existing.idempotency_key.clone(),
            }),
        };
    }
    let scope = workspace_logical_scope(ctrl);
    let attempt_gen = ctrl.state.idempotency.current_generation(base_logical_id);
    let scoped_op = format!("{base_logical_id}:attempt={attempt_gen}");
    let is_approval = kind == client_core::OperationKind::ApprovalDecision;
    let key =
        ctrl.state
            .idempotency
            .begin_scoped(&scoped_op, kind, payload_bytes, &scope, now_ms)?;
    if is_approval
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(payload_bytes)
        && let Some(dec) = val
            .get("decision")
            .or_else(|| val.get("requestedDecision"))
            .and_then(|v| v.as_str())
    {
        let approval_id = val
            .get("approvalId")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| {
                base_logical_id
                    .strip_prefix("ws:action:task_approval_decide:")
                    .and_then(|rest| rest.split(':').next())
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        if !approval_id.is_empty() {
            let expected_record_version = val
                .get("expectedRecordVersion")
                .or_else(|| val.get("recordVersion"))
                .and_then(parse_record_version_u64)
                .unwrap_or(0);
            let request_sha256 = val
                .get("requestSha256")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let actor_user_id = ctrl
                .state
                .session
                .scope
                .account_id
                .clone()
                .unwrap_or_default();
            let _ = ctrl.state.idempotency.set_approval_expectation(
                &scoped_op,
                client_core::ApprovalDecisionExpectation {
                    approval_id,
                    requested_decision: normalize_approval_decision(dec).to_owned(),
                    expected_record_version,
                    request_sha256,
                    actor_user_id,
                },
            );
        }
    }
    Ok(WorkspaceIdempotencyHandle {
        base_id: base_logical_id.to_owned(),
        scoped_op,
        key,
    })
}

/// Attaches an explicit [`client_core::ApprovalDecisionExpectation`] to a tracked approval
/// operation so strict reconciliation verifies decision, actor, digest, and version.
pub fn record_approval_expectation(
    ctrl: &mut WebAppController,
    logical_op_id: &str,
    expectation: client_core::ApprovalDecisionExpectation,
) -> bool {
    ctrl.state
        .idempotency
        .set_approval_expectation(logical_op_id, expectation)
}

/// Returns `true` when `capability_id` is a read-only hydration capability that does not
/// perform backend side effects and therefore should not acquire a mutation lock.
#[must_use]
pub fn is_readonly_v2_capability(capability_id: &str) -> bool {
    matches!(
        capability_id.trim(),
        "context.usage.read" | "usage.summary.read" | "agent.task.read"
    )
}

/// Computes the deterministic, wall-clock-independent logical operation ID and payload SHA-256
/// for a Customization V2 side-effect capability (`ws:v2cap:{extension_id}:{capability_id}:{payload_sha256}`).
#[must_use]
pub fn build_v2_capability_logical_id(
    extension_id: &str,
    capability_id: &str,
    payload: &serde_json::Value,
) -> (String, String) {
    let payload_str = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned());
    let payload_sha256 = sha256_hex(payload_str.as_bytes());
    let logical_id = format!("ws:v2cap:{extension_id}:{capability_id}:{payload_sha256}");
    (logical_id, payload_sha256)
}

/// Begins a tracked Customization V2 side-effect capability operation in the unified
/// `ctrl.state.idempotency` tracker and attaches its [`client_core::V2CapabilityExpectation`].
pub fn begin_v2_capability_idempotent_op(
    ctrl: &mut WebAppController,
    extension_id: &str,
    capability_id: &str,
    release_sha256: &str,
    revocation_epoch: u64,
    payload: &serde_json::Value,
    now_ms: u64,
) -> Result<
    (
        WorkspaceIdempotencyHandle,
        client_core::V2CapabilityExpectation,
    ),
    client_core::IdempotencyError,
> {
    let payload_str = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned());
    let payload_sha256 = sha256_hex(payload_str.as_bytes());
    let base_logical_id = format!("ws:v2cap:{extension_id}:{capability_id}:{payload_sha256}");
    let handle = begin_workspace_idempotent_op(
        ctrl,
        &base_logical_id,
        client_core::OperationKind::CustomizationV2Capability,
        payload_str.as_bytes(),
        now_ms,
    )?;
    let expectation = client_core::V2CapabilityExpectation {
        extension_id: extension_id.to_owned(),
        capability_id: capability_id.to_owned(),
        operation_id: handle.key.clone(),
        payload_sha256,
        artifact_sha256: release_sha256.to_owned(),
        release_sha256: release_sha256.to_owned(),
        revocation_epoch,
    };
    let _ = ctrl
        .state
        .idempotency
        .set_v2_capability_expectation(&handle.scoped_op, expectation.clone());
    Ok((handle, expectation))
}

/// Attaches an explicit [`client_core::V2CapabilityExpectation`] to a tracked Customization V2
/// capability operation for strict receipt reconciliation.
pub fn record_v2_capability_expectation(
    ctrl: &mut WebAppController,
    logical_op_id: &str,
    expectation: client_core::V2CapabilityExpectation,
) -> bool {
    ctrl.state
        .idempotency
        .set_v2_capability_expectation(logical_op_id, expectation)
}

/// Outcome of classifying a Customization V2 `POST /v1/ui/v2/capabilities/execute` HTTP response
/// against strict 2xx schema/identity/success validation and error-code-aware HTTP 409 rules.
#[derive(Debug, Clone, PartialEq)]
pub enum V2CapabilityExecuteSettlementDecision {
    /// HTTP 2xx passed JSON, schema, success-state, and operation-identity checks.
    Succeeded(serde_json::Value),
    /// HTTP 409 `USER_CONFIRMATION_REQUIRED` / `CONFIRMATION_REQUIRED` with valid challenge.
    ConfirmationRequired(Box<client_transport::CapabilityConfirmChallenge>),
    /// Side-effect outcome is unknown or in-progress (including 409 `IDEMPOTENCY_IN_PROGRESS` /
    /// `IDEMPOTENCY_OUTCOME_UNKNOWN` / `STALE_EXECUTION_LEASE` / unrecognized 409, 408/429/5xx,
    /// invalid JSON, or 2xx schema/identity/success violation): MUST preserve unresolved lock.
    PreserveLock {
        settlement: WorkspaceIdempotencySettlement,
        reason: String,
    },
    /// Definitive non-ambiguous failure (e.g. 409 `IDEMPOTENCY_KEY_CONFLICT`, 400/403/404/422).
    FailedDefinitive { http_status: u16, reason: String },
}

/// Pure, session-independent classifier for `POST /v1/ui/v2/capabilities/execute` HTTP responses.
#[must_use]
pub fn classify_v2_capability_execute_response(
    status: u16,
    raw_body: &str,
    expected_extension_id: &str,
    expected_capability_id: &str,
    expected_operation_id: Option<&str>,
    is_side_effect: bool,
) -> V2CapabilityExecuteSettlementDecision {
    if (200..300).contains(&status) {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_body) else {
            let reason = format!("capability-execute returned invalid JSON on HTTP {status}");
            return V2CapabilityExecuteSettlementDecision::PreserveLock {
                settlement: WorkspaceIdempotencySettlement::ProtocolErrorAfterPossibleCommit {
                    http_status: status,
                    reason: reason.clone(),
                },
                reason,
            };
        };
        if let Err(err) = client_transport::validate_v2_capability_2xx_response(
            expected_extension_id,
            expected_capability_id,
            expected_operation_id,
            is_side_effect,
            &val,
        ) {
            let reason =
                format!("capability-execute HTTP {status} response validation failed: {err}");
            return V2CapabilityExecuteSettlementDecision::PreserveLock {
                settlement: WorkspaceIdempotencySettlement::ProtocolErrorAfterPossibleCommit {
                    http_status: status,
                    reason: reason.clone(),
                },
                reason,
            };
        }
        return V2CapabilityExecuteSettlementDecision::Succeeded(val);
    }

    if status == 409 {
        return match client_transport::classify_v2_capability_409_error(raw_body) {
            client_transport::V2Capability409Classification::ConfirmationRequired(challenge) => {
                V2CapabilityExecuteSettlementDecision::ConfirmationRequired(challenge)
            }
            client_transport::V2Capability409Classification::PreserveLockUnknown {
                reason, ..
            } => V2CapabilityExecuteSettlementDecision::PreserveLock {
                settlement: WorkspaceIdempotencySettlement::Unknown {
                    reason: reason.clone(),
                },
                reason,
            },
            client_transport::V2Capability409Classification::DefinitiveFailure {
                reason, ..
            } => V2CapabilityExecuteSettlementDecision::FailedDefinitive {
                http_status: 409,
                reason,
            },
        };
    }

    let msg = format!("capability-execute failed (HTTP {status}): {raw_body}");
    let is_unknown_status = status == 408 || status == 429 || status >= 500;
    if is_unknown_status {
        V2CapabilityExecuteSettlementDecision::PreserveLock {
            settlement: WorkspaceIdempotencySettlement::Unknown {
                reason: msg.clone(),
            },
            reason: msg,
        }
    } else {
        V2CapabilityExecuteSettlementDecision::FailedDefinitive {
            http_status: status,
            reason: msg,
        }
    }
}

/// Applies a session-fenced `POST /v1/ui/v2/capabilities/execute` HTTP response to `ctrl`.
///
/// Returns `Ok(Some(settled_op_id))` when the tracked operation settled to a terminal/retryable
/// state that may be pruned from unresolved storage, `Ok(None)` when the unresolved lock MUST
/// remain persisted (or no side-effect handle exists), and `Err("stale_session_epoch")` when
/// `session_epoch` no longer matches (zero state mutations performed).
#[allow(clippy::too_many_arguments)]
pub fn apply_v2_capability_execute_response_fenced(
    ctrl: &mut WebAppController,
    expected_epoch: u64,
    handle: Option<&WorkspaceIdempotencyHandle>,
    extension_id: &str,
    capability_id: &str,
    stable_op_id: &str,
    is_side_effect: bool,
    payload: &serde_json::Value,
    message_scope: Option<&client_transport::client_ui_model::MessageExtensionScopeKey>,
    status: u16,
    raw_body: &str,
    now_ms: u64,
) -> Result<Option<String>, &'static str> {
    if !ctrl.state.session.is_authenticated()
        || !ctrl
            .state
            .session
            .scope
            .matches_session_epoch(expected_epoch)
    {
        return Err("stale_session_epoch");
    }

    match classify_v2_capability_execute_response(
        status,
        raw_body,
        extension_id,
        capability_id,
        Some(stable_op_id),
        is_side_effect,
    ) {
        V2CapabilityExecuteSettlementDecision::Succeeded(val) => {
            let settled_id = if let Some(h) = handle {
                settle_workspace_idempotent_op(
                    ctrl,
                    h,
                    &WorkspaceIdempotencySettlement::Succeeded,
                    now_ms,
                );
                Some(h.scoped_op.clone())
            } else {
                None
            };
            let result_val = val
                .get("result")
                .or_else(|| val.get("output"))
                .unwrap_or(&val);
            if let Some(sk) = message_scope
                && (sk.session_epoch != ctrl.state.session.scope.session_epoch
                    || !ctrl
                        .state
                        .chat
                        .messages
                        .iter()
                        .any(|m| m.id == sk.message_id))
            {
                return Ok(settled_id);
            }
            if let Some(active) = ctrl.customization_v2.pending_confirmation_state.active()
                && active.operation_identity.operation_id == stable_op_id
            {
                let active_gen = ctrl.customization_v2.active_confirmation_generation();
                let _ = ctrl
                    .customization_v2
                    .complete_pending_confirmation(active_gen);
            }
            if let Err(err) = ctrl.customization_v2.apply_capability_result(
                extension_id,
                capability_id,
                result_val,
                message_scope,
            ) {
                ctrl.customization_v2.fail_pending(&err);
            }
            Ok(settled_id)
        }
        V2CapabilityExecuteSettlementDecision::ConfirmationRequired(challenge) => {
            let settled_id = if let Some(h) = handle {
                settle_workspace_idempotent_op(
                    ctrl,
                    h,
                    &WorkspaceIdempotencySettlement::FailedRetryable {
                        http_status: Some(409),
                        reason: "user confirmation required".to_owned(),
                    },
                    now_ms,
                );
                Some(h.scoped_op.clone())
            } else {
                None
            };
            if let Err(guard_err) = ctrl.customization_v2.open_pending_confirmation(
                (*challenge).clone(),
                payload.clone(),
                expected_epoch,
                message_scope.cloned(),
                Some(stable_op_id.to_owned()),
            ) {
                ctrl.customization_v2.fail_pending(&guard_err.to_string());
            }
            Ok(settled_id)
        }
        V2CapabilityExecuteSettlementDecision::PreserveLock { settlement, reason } => {
            if let Some(h) = handle {
                settle_workspace_idempotent_op(ctrl, h, &settlement, now_ms);
            }
            if is_side_effect {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    client_core::ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(reason.clone());
            }
            ctrl.customization_v2.fail_pending(&reason);
            Ok(None)
        }
        V2CapabilityExecuteSettlementDecision::FailedDefinitive {
            http_status,
            reason,
        } => {
            let settled_id = if let Some(h) = handle {
                settle_workspace_idempotent_op(
                    ctrl,
                    h,
                    &WorkspaceIdempotencySettlement::FailedDefinitive {
                        http_status: Some(http_status),
                        reason: reason.clone(),
                    },
                    now_ms,
                );
                Some(h.scoped_op.clone())
            } else {
                None
            };
            ctrl.customization_v2.fail_pending(&reason);
            Ok(settled_id)
        }
    }
}

/// Settles a chat `SendMessage` operation as `Succeeded` and advances `completed_gen` for its
/// base logical ID (stripping `:attempt=<N>`) ONLY when `mark_succeeded` succeeds.
pub fn settle_chat_message_succeeded_in_controller(
    ctrl: &mut WebAppController,
    logical_op_id: &str,
    now_ms: u64,
) -> bool {
    if ctrl
        .state
        .idempotency
        .mark_succeeded(logical_op_id, now_ms)
        .is_ok()
    {
        let base_op_id = logical_op_id
            .rsplit_once(":attempt=")
            .map_or(logical_op_id, |(base, _)| base);
        let _ = ctrl
            .state
            .idempotency
            .allocate_generation(base_op_id, now_ms);
        true
    } else {
        false
    }
}

/// Settles a tracked logical workspace mutation in `AppState::idempotency`.
///
/// Advances `completed_gen` ONLY on confirmed `Succeeded` so a subsequent legitimate new
/// execution of the same logical action is permitted while `InFlight`, `Unknown`,
/// `ProtocolErrorAfterPossibleCommit`, `FailedDefinitive`, and `Cancelled` remain locked.
pub fn settle_workspace_idempotent_op(
    ctrl: &mut WebAppController,
    handle: &WorkspaceIdempotencyHandle,
    settlement: &WorkspaceIdempotencySettlement,
    now_ms: u64,
) {
    match settlement {
        WorkspaceIdempotencySettlement::Succeeded => {
            if ctrl
                .state
                .idempotency
                .mark_succeeded(&handle.scoped_op, now_ms)
                .is_ok()
            {
                let _ = ctrl
                    .state
                    .idempotency
                    .allocate_generation(&handle.base_id, now_ms);
            }
        }
        WorkspaceIdempotencySettlement::ProtocolErrorAfterPossibleCommit {
            http_status,
            reason,
        } => {
            let _ = ctrl
                .state
                .idempotency
                .mark_protocol_error_after_possible_commit(
                    &handle.scoped_op,
                    *http_status,
                    reason.clone(),
                    now_ms,
                );
        }
        WorkspaceIdempotencySettlement::FailedDefinitive {
            http_status,
            reason,
        } => {
            let _ = ctrl.state.idempotency.mark_failed_definitive(
                &handle.scoped_op,
                *http_status,
                None,
                reason.clone(),
                now_ms,
            );
        }
        WorkspaceIdempotencySettlement::FailedRetryable {
            http_status,
            reason,
        } => {
            let _ = ctrl.state.idempotency.mark_failed_retryable_with_status(
                &handle.scoped_op,
                *http_status,
                reason.clone(),
                now_ms,
            );
        }
        WorkspaceIdempotencySettlement::Unknown { reason } => {
            let _ = ctrl
                .state
                .idempotency
                .mark_unknown(&handle.scoped_op, reason.clone(), now_ms);
        }
        WorkspaceIdempotencySettlement::Cancelled { reason } => {
            let _ =
                ctrl.state
                    .idempotency
                    .mark_cancelled(&handle.scoped_op, reason.clone(), now_ms);
        }
    }
}

/// Classifies an HTTP error status into a definitive vs retryable settlement and applies it.
pub fn settle_workspace_idempotent_http_error(
    ctrl: &mut WebAppController,
    handle: &WorkspaceIdempotencyHandle,
    status: u16,
    detail: &str,
    now_ms: u64,
) {
    let settlement = match status {
        400 | 401 | 403 | 404 | 409 | 422 => WorkspaceIdempotencySettlement::FailedDefinitive {
            http_status: Some(status),
            reason: detail.to_owned(),
        },
        408 | 429 | 500 | 502 | 503 | 504 => WorkspaceIdempotencySettlement::FailedRetryable {
            http_status: Some(status),
            reason: detail.to_owned(),
        },
        s if (400..500).contains(&s) => WorkspaceIdempotencySettlement::FailedDefinitive {
            http_status: Some(s),
            reason: detail.to_owned(),
        },
        _ => WorkspaceIdempotencySettlement::FailedRetryable {
            http_status: Some(status),
            reason: detail.to_owned(),
        },
    };
    settle_workspace_idempotent_op(ctrl, handle, &settlement, now_ms);
}

/// Maximum number of `completed_gen` counters persisted in `localStorage`.
/// Unresolved operations and their corresponding `completed_gen` entries are NEVER evicted.
pub const MAX_PERSISTED_COMPLETED_GEN_ENTRIES: usize = 512;

/// Per-scope persisted generation counters and monotonic floor (v3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopedGenerationState {
    #[serde(default)]
    pub generation_floor: u64,
    #[serde(default)]
    pub generation_floor_updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub updated_at_ms: BTreeMap<String, u64>,
}

/// Versioned secret-free persistence envelope (v3) for account-isolated unresolved
/// idempotency snapshots and per-scope monotonic `completed_gen` counters + `generation_floor`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedIdempotencyState {
    pub version: u32,
    #[serde(default)]
    pub unresolved: Vec<client_core::UnresolvedOperationSnapshot>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scoped_completed_gen: BTreeMap<String, ScopedGenerationState>,
    /// Legacy v2 unscoped `completed_gen` retained for safe v2 -> v3 migration.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub completed_gen: BTreeMap<String, u64>,
    /// Legacy v2 unscoped `completed_gen_updated_at_ms` retained for safe v2 -> v3 migration.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub completed_gen_updated_at_ms: BTreeMap<String, u64>,
}

/// Decodes the versioned secret-free persistence envelope (with backwards-compatible
/// support for legacy v1 bare-array JSON and v2 unscoped `completed_gen` JSON).
///
/// - Empty/whitespace input returns an empty v3 state.
/// - Corrupt/malformed JSON returns `Err(...)` (fail-closed; NEVER silently treated as empty).
/// - Unresolved operations are NEVER evicted or truncated.
pub fn decode_persisted_idempotency_state_json(
    raw: &str,
) -> Result<PersistedIdempotencyState, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(PersistedIdempotencyState {
            version: 3,
            unresolved: Vec::new(),
            scoped_completed_gen: BTreeMap::new(),
            completed_gen: BTreeMap::new(),
            completed_gen_updated_at_ms: BTreeMap::new(),
        });
    }
    let mut state = if trimmed.starts_with('[') {
        let unresolved =
            serde_json::from_str::<Vec<client_core::UnresolvedOperationSnapshot>>(trimmed)
                .map_err(|e| format!("corrupt idempotency storage JSON: {e}"))?;
        PersistedIdempotencyState {
            version: 1,
            unresolved,
            scoped_completed_gen: BTreeMap::new(),
            completed_gen: BTreeMap::new(),
            completed_gen_updated_at_ms: BTreeMap::new(),
        }
    } else {
        serde_json::from_str::<PersistedIdempotencyState>(trimmed)
            .map_err(|e| format!("corrupt idempotency storage JSON: {e}"))?
    };
    state.unresolved.retain(|snap| {
        snap.outcome.is_unresolved()
            && !snap.logical_op_id.trim().is_empty()
            && !snap.idempotency_key.trim().is_empty()
            && !snap.payload_sha256.trim().is_empty()
            && !snap.scope_fingerprint.trim().is_empty()
    });
    Ok(state)
}

/// Decodes secret-free unresolved operation snapshots from persisted storage JSON.
/// Returns `Err(...)` on malformed/corrupt JSON (fail-closed) and NEVER evicts unresolved entries.
pub fn decode_unresolved_snapshots_json(
    raw: &str,
) -> Result<Vec<client_core::UnresolvedOperationSnapshot>, String> {
    decode_persisted_idempotency_state_json(raw).map(|s| s.unresolved)
}

/// Encodes secret-free unresolved operation snapshots for browser storage persistence.
/// Returns `None` when there are no unresolved snapshots to persist (caller removes the key).
/// Unresolved snapshots are NEVER evicted or truncated.
#[must_use]
pub fn encode_unresolved_snapshots_json(
    snapshots: &[client_core::UnresolvedOperationSnapshot],
) -> Option<String> {
    let unresolved: Vec<client_core::UnresolvedOperationSnapshot> = snapshots
        .iter()
        .filter(|s| s.outcome.is_unresolved())
        .cloned()
        .collect();
    if unresolved.is_empty() {
        return None;
    }
    serde_json::to_string(&unresolved).ok()
}

/// Restores secret-free unresolved operation snapshots and per-scope `completed_gen` counters
/// and `generation_floor` from persisted JSON into `ctrl.state.idempotency`. On corrupt JSON,
/// sets fail-closed `storage_fault` on `ctrl.state.idempotency` and returns `Err(...)`.
pub fn restore_unresolved_snapshots_from_json(
    ctrl: &mut WebAppController,
    raw_json: &str,
    now_ms: u64,
) -> Result<usize, String> {
    sync_unresolved_snapshots_from_storage_json(ctrl, Some(raw_json), now_ms)
}

/// Synchronizes `ctrl.state.idempotency` with shared storage:
/// - Restores per-scope `generation_floor` and `completed_gen` monotonically for the active
///   authenticated scope (and migrates legacy v2 unscoped `completed_gen` into the active scope).
/// - Restores unresolved snapshots ONLY when `ctrl.state.session.is_authenticated()`, filtered
///   strictly to `workspace_logical_scope(ctrl).fingerprint()` so cross-account snapshots never leak.
/// - Keeps restored unresolved ops conservatively locked (`UnknownLocked`) until explicitly reconciled.
/// - NEVER treats missing storage records as proof of operation completion.
/// - On corrupt JSON, records fail-closed `storage_fault` and returns `Err(...)`.
pub fn sync_unresolved_snapshots_from_storage_json(
    ctrl: &mut WebAppController,
    raw_json: Option<&str>,
    now_ms: u64,
) -> Result<usize, String> {
    let Some(raw) = raw_json else {
        return Ok(0);
    };
    let persisted = match decode_persisted_idempotency_state_json(raw) {
        Ok(state) => state,
        Err(reason) => {
            ctrl.state.idempotency.set_storage_fault(reason.clone());
            return Err(reason);
        }
    };
    let mut restored = 0usize;
    if ctrl.state.session.is_authenticated() {
        let scope_fp = workspace_logical_scope(ctrl).fingerprint();
        // Detect whether legacy v2 unresolved snapshots unambiguously belong to a different account
        // so legacy unscoped `completed_gen` is NEVER leaked across accounts during v2 -> v3 migration.
        let legacy_owner_is_other_scope = persisted.version < 3
            && !persisted.unresolved.is_empty()
            && persisted
                .unresolved
                .iter()
                .all(|snap| snap.scope_fingerprint != scope_fp);
        if !persisted.unresolved.is_empty() {
            restored = ctrl
                .state
                .idempotency
                .restore_unresolved_snapshots_for_scope(
                    persisted.unresolved,
                    Some(&scope_fp),
                    now_ms,
                );
        }
        if let Some(scoped) = persisted.scoped_completed_gen.get(&scope_fp) {
            ctrl.state.idempotency.restore_generation_floor(
                scoped.generation_floor,
                scoped.generation_floor_updated_at_ms,
            );
            if !scoped.entries.is_empty() {
                let entries: BTreeMap<String, (u64, u64)> = scoped
                    .entries
                    .iter()
                    .map(|(base_id, gen_num)| {
                        let ts = scoped.updated_at_ms.get(base_id).copied().unwrap_or(now_ms);
                        (base_id.clone(), (*gen_num, ts))
                    })
                    .collect();
                ctrl.state
                    .idempotency
                    .restore_completed_generations_with_timestamps(entries, now_ms);
            }
        }
        // Safe v2 -> v3 migration: import legacy unscoped completed_gen ONLY when payload is
        // pre-v3, has not already been migrated to scoped_completed_gen, and does not belong
        // exclusively to another account's unresolved snapshots.
        if persisted.version < 3
            && persisted.scoped_completed_gen.is_empty()
            && !persisted.completed_gen.is_empty()
            && !legacy_owner_is_other_scope
        {
            let entries: BTreeMap<String, (u64, u64)> = persisted
                .completed_gen
                .into_iter()
                .map(|(base_id, gen_num)| {
                    let ts = persisted
                        .completed_gen_updated_at_ms
                        .get(&base_id)
                        .copied()
                        .unwrap_or(now_ms);
                    (base_id, (gen_num, ts))
                })
                .collect();
            ctrl.state
                .idempotency
                .restore_completed_generations_with_timestamps(entries, now_ms);
        }
        if ctrl.state.idempotency.unresolved_count() > 0
            && ctrl.state.workspace.safe_start.reconciliation_status
                == client_core::ReconciliationUiStatus::Idle
        {
            ctrl.state.workspace.safe_start.reconciliation_status =
                client_core::ReconciliationUiStatus::UnknownLocked;
        }
    }
    if now_ms > 0 {
        let _ = ctrl
            .state
            .idempotency
            .prune_expired_completed_generations(now_ms);
    }
    Ok(restored)
}

fn has_unresolved_in_scope(
    by_key: &BTreeMap<(String, String), client_core::UnresolvedOperationSnapshot>,
    scope_fp: &str,
    base_id: &str,
) -> bool {
    if by_key.contains_key(&(scope_fp.to_owned(), base_id.to_owned())) {
        return true;
    }
    let prefix = format!("{base_id}:attempt=");
    by_key
        .keys()
        .any(|(s, op_id)| s == scope_fp && op_id.starts_with(&prefix))
}

fn merge_generation_entry(
    target: &mut ScopedGenerationState,
    base_id: String,
    gen_num: u64,
    ts: u64,
) {
    match target.entries.get(&base_id).copied() {
        Some(prev) if prev > gen_num => {}
        Some(prev) if prev == gen_num => {
            if ts > 0 {
                target
                    .updated_at_ms
                    .entry(base_id)
                    .and_modify(|t| *t = (*t).max(ts))
                    .or_insert(ts);
            }
        }
        _ => {
            target.entries.insert(base_id.clone(), gen_num);
            if ts > 0 {
                target.updated_at_ms.insert(base_id, ts);
            }
        }
    }
}

fn merge_generation_floor(target: &mut ScopedGenerationState, floor: u64, ts: u64) {
    if floor > target.generation_floor {
        target.generation_floor = floor;
        target.generation_floor_updated_at_ms = target.generation_floor_updated_at_ms.max(ts);
    } else if floor == target.generation_floor && floor > 0 {
        target.generation_floor_updated_at_ms = target.generation_floor_updated_at_ms.max(ts);
    }
}

/// Merges existing persisted snapshots and per-scope `completed_gen` + `generation_floor`
/// (e.g. from concurrent tabs or other accounts) with the current controller's state using
/// strictly account-isolated composite keys `(scope_fingerprint, logical_op_id)`.
///
/// - `settled_logical_op_id` ONLY removes the entry matching BOTH `active_scope_fp` and
///   `settled_logical_op_id`, NEVER touching another account's entry with the same `logical_op_id`.
/// - When `now_ms > 0`, prunes expired `completed_gen` entries per scope without advancing
///   `generation_floor`.
/// - When any scope exceeds [`MAX_PERSISTED_COMPLETED_GEN_ENTRIES`] (512), evicts the oldest
///   non-unresolved entries and advances that scope's monotonic `generation_floor` for every
///   non-expired evicted entry so ZERO generation rollback or key reuse can occur.
/// - Emits v3 JSON envelope (`version: 3`).
pub fn merge_and_encode_unresolved_snapshots_at(
    existing_raw: Option<&str>,
    ctrl: &WebAppController,
    settled_logical_op_id: Option<&str>,
    now_ms: u64,
) -> Result<Option<String>, String> {
    let active_scope_fp = workspace_logical_scope(ctrl).fingerprint();
    let mut by_key: BTreeMap<(String, String), client_core::UnresolvedOperationSnapshot> =
        BTreeMap::new();
    let mut scoped_gen: BTreeMap<String, ScopedGenerationState> = BTreeMap::new();

    if let Some(raw) = existing_raw {
        let existing = decode_persisted_idempotency_state_json(raw)?;
        let existing_scoped_empty = existing.scoped_completed_gen.is_empty();
        for (scope_fp, state) in existing.scoped_completed_gen {
            let entry = scoped_gen.entry(scope_fp).or_default();
            merge_generation_floor(
                entry,
                state.generation_floor,
                state.generation_floor_updated_at_ms,
            );
            for (base_id, gen_num) in state.entries {
                let ts = state.updated_at_ms.get(&base_id).copied().unwrap_or(now_ms);
                merge_generation_entry(entry, base_id, gen_num, ts);
            }
        }
        // Safe v2 -> v3 migration: migrate legacy unscoped completed_gen ONLY from pre-v3
        // payloads without existing scoped_completed_gen, attributing to the sole unresolved
        // owner scope if present (never leaking into an unrelated account on switch).
        if existing.version < 3 && existing_scoped_empty && !existing.completed_gen.is_empty() {
            let distinct_scopes: std::collections::BTreeSet<&str> = existing
                .unresolved
                .iter()
                .map(|s| s.scope_fingerprint.as_str())
                .collect();
            let target_scope = if distinct_scopes.len() == 1 {
                distinct_scopes.into_iter().next().map(str::to_owned)
            } else if ctrl.state.session.is_authenticated()
                && (distinct_scopes.is_empty()
                    || distinct_scopes.contains(active_scope_fp.as_str()))
            {
                Some(active_scope_fp.clone())
            } else {
                None
            };
            if let Some(target_fp) = target_scope {
                let target_entry = scoped_gen.entry(target_fp).or_default();
                for (base_id, gen_num) in existing.completed_gen {
                    let ts = existing
                        .completed_gen_updated_at_ms
                        .get(&base_id)
                        .copied()
                        .unwrap_or(now_ms);
                    merge_generation_entry(target_entry, base_id, gen_num, ts);
                }
            }
        }
        for snap in existing.unresolved {
            if snap.scope_fingerprint == active_scope_fp {
                if settled_logical_op_id == Some(snap.logical_op_id.as_str()) {
                    continue;
                }
                if let Some(local) = ctrl.state.idempotency.get(&snap.logical_op_id)
                    && !local.outcome.is_unresolved()
                    && local.scope_fingerprint == snap.scope_fingerprint
                {
                    continue;
                }
            }
            by_key.insert(
                (snap.scope_fingerprint.clone(), snap.logical_op_id.clone()),
                snap,
            );
        }
    }

    let (local_floor, local_floor_ts) = ctrl.state.idempotency.generation_floor();
    let local_gens = ctrl
        .state
        .idempotency
        .completed_generations_with_timestamps();
    if local_floor > 0 || !local_gens.is_empty() {
        let active_entry = scoped_gen.entry(active_scope_fp.clone()).or_default();
        merge_generation_floor(active_entry, local_floor, local_floor_ts);
        for (base_id, (gen_num, ts)) in local_gens {
            let effective_ts = if ts == 0 { now_ms } else { ts };
            merge_generation_entry(active_entry, base_id, gen_num, effective_ts);
        }
    }

    for snap in ctrl.state.idempotency.unresolved_snapshots() {
        if snap.scope_fingerprint == active_scope_fp
            && settled_logical_op_id == Some(snap.logical_op_id.as_str())
        {
            continue;
        }
        by_key.insert(
            (snap.scope_fingerprint.clone(), snap.logical_op_id.clone()),
            snap,
        );
    }

    for (scope_fp, state) in &mut scoped_gen {
        if now_ms > 0 {
            let expired: Vec<String> = state
                .entries
                .keys()
                .filter(|base_id| {
                    let ts = state.updated_at_ms.get(*base_id).copied().unwrap_or(0);
                    let ttl = client_core::IdempotencyTracker::completed_gen_retention_ms(base_id);
                    now_ms.saturating_sub(ts) >= ttl
                        && !has_unresolved_in_scope(&by_key, scope_fp, base_id)
                })
                .cloned()
                .collect();
            for key in expired {
                state.entries.remove(&key);
                state.updated_at_ms.remove(&key);
            }
        }
        if state.entries.len() > MAX_PERSISTED_COMPLETED_GEN_ENTRIES {
            let excess = state.entries.len() - MAX_PERSISTED_COMPLETED_GEN_ENTRIES;
            let mut evictable: Vec<(u64, String)> = state
                .entries
                .keys()
                .filter(|base_id| !has_unresolved_in_scope(&by_key, scope_fp, base_id))
                .map(|base_id| {
                    let ts = state.updated_at_ms.get(base_id).copied().unwrap_or(0);
                    (ts, base_id.clone())
                })
                .collect();
            evictable.sort();
            for (ts, key) in evictable.into_iter().take(excess) {
                if let Some(evicted_gen) = state.entries.remove(&key) {
                    let ttl = client_core::IdempotencyTracker::completed_gen_retention_ms(&key);
                    let still_within_ttl = now_ms == 0 || now_ms.saturating_sub(ts) < ttl;
                    if still_within_ttl {
                        merge_generation_floor(state, evicted_gen, ts);
                    }
                }
                state.updated_at_ms.remove(&key);
            }
        }
    }
    scoped_gen.retain(|_, state| !state.entries.is_empty() || state.generation_floor > 0);

    if by_key.is_empty() && scoped_gen.is_empty() {
        return Ok(None);
    }
    let state = PersistedIdempotencyState {
        version: 3,
        unresolved: by_key.into_values().collect(),
        scoped_completed_gen: scoped_gen,
        completed_gen: BTreeMap::new(),
        completed_gen_updated_at_ms: BTreeMap::new(),
    };
    serde_json::to_string(&state)
        .map(Some)
        .map_err(|e| format!("failed to serialize idempotency storage state: {e}"))
}

/// Backward-compatible wrapper around [`merge_and_encode_unresolved_snapshots_at`]
/// that skips time-based expiry pruning (`now_ms = 0`) while still enforcing capacity bounds.
pub fn merge_and_encode_unresolved_snapshots(
    existing_raw: Option<&str>,
    ctrl: &WebAppController,
    settled_logical_op_id: Option<&str>,
) -> Result<Option<String>, String> {
    merge_and_encode_unresolved_snapshots_at(existing_raw, ctrl, settled_logical_op_id, 0)
}

// ============================================================================
// Fix 1 (P1): Safe Independent Path for Device Emergency Stop
// ============================================================================

/// Outcome of a device emergency-stop fan-out across paired devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceEmergencyStopOutcome {
    Confirmed {
        confirmed_count: usize,
    },
    NoDevicesConfirmed,
    Failed {
        confirmed_count: usize,
        failed_count: usize,
        reason: String,
    },
    Unknown {
        confirmed_count: usize,
        unknown_count: usize,
        reason: String,
    },
}

/// Prepares an emergency-stop request on a safe independent path that bypasses
/// `ctrl.state.idempotency` (works even under `storage_fault` or the 256 unresolved cap)
/// while still requiring an authenticated session. NEVER sets `emergency_stopped = true`
/// prematurely.
pub fn prepare_device_emergency_stop(
    ctrl: &mut WebAppController,
) -> Result<(u64, Option<String>), String> {
    if !ctrl.state.session.is_authenticated() {
        return Err("authentication required for device emergency stop".to_owned());
    }
    let detail = "デバイス緊急停止を要求中...".to_owned();
    ctrl.state.workspace.safe_start.emergency_stop_status =
        client_core::EmergencyStopStatus::Requesting;
    ctrl.state.workspace.safe_start.emergency_stopped = false;
    ctrl.state.workspace.safe_start.emergency_stop_detail = Some(detail.clone());
    ctrl.state.workspace.feedback_banner = Some(detail);
    ctrl.state.workspace.error_banner = None;
    Ok((
        ctrl.state.session.scope.session_epoch,
        ctrl.csrf_token_str().map(str::to_owned),
    ))
}

/// Builds `POST /v1/devices/{device_id}/emergency-stop` with CSRF token, body `"{}"`,
/// and NO `Idempotency-Key` (matching the naturally idempotent Backend contract).
pub fn build_device_emergency_stop_request(
    origin: &str,
    device_id: &str,
    csrf_token: Option<&str>,
) -> Result<WebApiRequest, String> {
    let clean_id = validate_segment(device_id).map_err(|e| format!("invalid device_id: {e:?}"))?;
    let stop_path = format!(
        "{}/{clean_id}/emergency-stop",
        client_transport::routes::ROUTE_DEVICES
    );
    let mut plan = build_same_origin_fetch_plan(origin, &stop_path, HttpMethod::Post, csrf_token)
        .map_err(|e| format!("fetch plan error: {e:?}"))?;
    plan.headers
        .insert("content-type".to_owned(), "application/json".to_owned());
    Ok(WebApiRequest::from_plan(plan, Some("{}".to_owned())))
}

/// Returns `true` iff the Backend response explicitly confirms `device.emergencyStopped == true`.
#[must_use]
pub fn parse_device_emergency_stop_confirmed(val: &serde_json::Value) -> bool {
    val.get("device")
        .and_then(|d| d.get("emergencyStopped"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

/// Applies the final emergency-stop outcome to `ctrl` if `session_epoch` still matches.
/// Sets `emergency_stopped = true` ONLY when `Confirmed { confirmed_count }` with `confirmed_count > 0`.
pub fn apply_device_emergency_stop_results(
    ctrl: &mut WebAppController,
    session_epoch: u64,
    outcome: DeviceEmergencyStopOutcome,
) -> bool {
    if !ctrl
        .state
        .session
        .scope
        .matches_session_epoch(session_epoch)
    {
        return false;
    }
    match outcome {
        DeviceEmergencyStopOutcome::Confirmed { confirmed_count } if confirmed_count > 0 => {
            let detail =
                format!("デバイス緊急停止を確認しました ({confirmed_count} 台停止確認済み)");
            ctrl.state.workspace.safe_start.emergency_stopped = true;
            ctrl.state.workspace.safe_start.emergency_stop_status =
                client_core::EmergencyStopStatus::Confirmed;
            ctrl.state.workspace.safe_start.emergency_stop_detail = Some(detail.clone());
            ctrl.state.workspace.feedback_banner = Some(detail);
            ctrl.state.workspace.error_banner = None;
        }
        DeviceEmergencyStopOutcome::Confirmed { .. }
        | DeviceEmergencyStopOutcome::NoDevicesConfirmed => {
            let detail = "停止対象のデバイスはありませんでした".to_owned();
            ctrl.state.workspace.safe_start.emergency_stopped = false;
            ctrl.state.workspace.safe_start.emergency_stop_status =
                client_core::EmergencyStopStatus::Idle;
            ctrl.state.workspace.safe_start.emergency_stop_detail = Some(detail.clone());
            ctrl.state.workspace.feedback_banner = Some(detail);
            ctrl.state.workspace.error_banner = None;
        }
        DeviceEmergencyStopOutcome::Failed {
            confirmed_count,
            failed_count,
            reason,
        } => {
            let detail = format!(
                "デバイス緊急停止に失敗しました (確認: {confirmed_count}, 失敗: {failed_count}): {reason}"
            );
            ctrl.state.workspace.safe_start.emergency_stopped = false;
            ctrl.state.workspace.safe_start.emergency_stop_status =
                client_core::EmergencyStopStatus::Failed;
            ctrl.state.workspace.safe_start.emergency_stop_detail = Some(detail.clone());
            ctrl.state.workspace.feedback_banner = None;
            ctrl.state.workspace.error_banner = Some(detail);
        }
        DeviceEmergencyStopOutcome::Unknown {
            confirmed_count,
            unknown_count,
            reason,
        } => {
            let detail = format!(
                "デバイス緊急停止の結果が不明です (確認: {confirmed_count}, 不明: {unknown_count}): {reason}"
            );
            ctrl.state.workspace.safe_start.emergency_stopped = false;
            ctrl.state.workspace.safe_start.emergency_stop_status =
                client_core::EmergencyStopStatus::Unknown;
            ctrl.state.workspace.safe_start.emergency_stop_detail = Some(detail.clone());
            ctrl.state.workspace.feedback_banner = None;
            ctrl.state.workspace.error_banner = Some(detail);
        }
    }
    true
}

// ============================================================================
// Fix 3 (P2): Authoritative Reconciliation via Existing Backend APIs
// ============================================================================

/// Reconciles unresolved `OperationKind::SendMessage` operations in `ctrl.state.idempotency`
/// matching the active workspace scope against authoritative `MessageDto::idempotency_key`
/// values returned by `GET /v1/ui/channels/{id}/messages`.
pub fn reconcile_unresolved_from_messages_page(
    ctrl: &mut WebAppController,
    items: &[MessageDto],
    now_ms: u64,
) -> Vec<String> {
    let mut msg_by_idem_key: BTreeMap<&str, &str> = BTreeMap::new();
    for msg in items {
        if let Some(ref key) = msg.idempotency_key
            && !key.trim().is_empty()
        {
            msg_by_idem_key.insert(key.as_str(), msg.id.as_str());
        }
    }
    if msg_by_idem_key.is_empty() {
        return Vec::new();
    }
    let scope_fp = workspace_logical_scope(ctrl).fingerprint();
    let matches: Vec<(String, String)> = ctrl
        .state
        .idempotency
        .unresolved_snapshots()
        .into_iter()
        .filter(|snap| {
            snap.kind == client_core::OperationKind::SendMessage
                && snap.scope_fingerprint == scope_fp
        })
        .filter_map(|snap| {
            msg_by_idem_key
                .get(snap.idempotency_key.as_str())
                .map(|msg_id| (snap.logical_op_id, (*msg_id).to_owned()))
        })
        .collect();
    let mut settled = Vec::new();
    for (op_id, msg_id) in matches {
        if ctrl
            .state
            .idempotency
            .reconcile_outcome(
                &op_id,
                client_core::ReconciliationResult::ConfirmedSucceeded {
                    receipt_ref: Some(msg_id),
                },
                now_ms,
            )
            .is_ok()
        {
            let base_id = op_id
                .rsplit_once(":attempt=")
                .map_or(op_id.as_str(), |(base, _)| base);
            let _ = ctrl.state.idempotency.allocate_generation(base_id, now_ms);
            settled.push(op_id);
        }
    }
    settled
}

fn parse_record_version_u64(val: &serde_json::Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    val.as_str().and_then(|s| s.trim().parse::<u64>().ok())
}

fn normalize_approval_decision(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "APPROVE" | "APPROVED" => "APPROVED",
        "REJECT" | "REJECTED" | "DENY" | "DENIED" => "REJECTED",
        "EXPIRED" => "EXPIRED",
        "REVOKED" => "REVOKED",
        "PENDING" => "PENDING",
        _ => "",
    }
}

fn approval_op_targets_id(logical_op_id: &str, approval_id: &str) -> bool {
    if approval_id.is_empty() {
        return false;
    }
    let base = logical_op_id
        .rsplit_once(":attempt=")
        .map_or(logical_op_id, |(b, _)| b);
    if base == approval_id {
        return true;
    }
    if base.strip_prefix("appr-") == Some(approval_id)
        || base.strip_prefix("approval:") == Some(approval_id)
    {
        return true;
    }
    let suffix = format!(":{approval_id}");
    if base.ends_with(&suffix) {
        return true;
    }
    let middle = format!(":{approval_id}:");
    base.contains(&middle)
}

/// Evaluates an approval record returned by the Backend (`GET /v1/tasks/{id}` or
/// `GET /v1/idempotency/receipts/{key}?operationName=approval.decision`) against the
/// operation's [`client_core::ApprovalDecisionExpectation`].
///
/// Returns `Some((is_own_success, ReconciliationResult))` when terminal, or `None` when
/// the operation must remain conservatively locked (`PENDING` or legacy snapshot without expectation).
fn evaluate_approval_reconciliation(
    expectation: Option<&client_core::ApprovalDecisionExpectation>,
    ap_id: &str,
    ap_decision: &str,
    ap_request_sha256: &str,
    ap_record_version: &serde_json::Value,
    ap_expired: bool,
    ap_decided_by: Option<&str>,
) -> Option<(bool, client_core::ReconciliationResult)> {
    let norm_decision = normalize_approval_decision(ap_decision);
    if ap_expired || norm_decision == "EXPIRED" {
        return Some((
            false,
            client_core::ReconciliationResult::ConfirmedFailedDefinitive {
                http_status: None,
                error_code: Some("APPROVAL_EXPIRED".to_owned()),
                reason: format!("approval {ap_id} expired on server"),
            },
        ));
    }
    if norm_decision == "REVOKED" {
        return Some((
            false,
            client_core::ReconciliationResult::ConfirmedFailedDefinitive {
                http_status: None,
                error_code: Some("APPROVAL_REVOKED".to_owned()),
                reason: format!("approval {ap_id} revoked on server"),
            },
        ));
    }
    if norm_decision == "PENDING" || norm_decision.is_empty() {
        return None;
    }
    // Terminal APPROVED / REJECTED: strictly verify expectation; legacy snapshot without
    // expectation stays conservatively locked instead of blindly marking Succeeded.
    let exp = expectation?;
    let expected_decision = normalize_approval_decision(&exp.requested_decision);
    // Fail closed if expectation is incomplete: never allow empty fields to bypass strict verification.
    if exp.approval_id.trim().is_empty()
        || expected_decision.is_empty()
        || exp.request_sha256.trim().is_empty()
        || exp.expected_record_version == 0
        || exp.actor_user_id.trim().is_empty()
    {
        return None;
    }
    let id_ok = ap_id == exp.approval_id;
    let decision_ok = norm_decision == expected_decision;
    let sha_ok = ap_request_sha256 == exp.request_sha256;
    let version_ok = parse_record_version_u64(ap_record_version)
        == Some(exp.expected_record_version.saturating_add(1));
    let actor_ok = ap_decided_by.is_some_and(|actor| actor == exp.actor_user_id);

    if id_ok && decision_ok && sha_ok && version_ok && actor_ok {
        Some((
            true,
            client_core::ReconciliationResult::ConfirmedSucceeded {
                receipt_ref: Some(ap_id.to_owned()),
            },
        ))
    } else {
        Some((
            false,
            client_core::ReconciliationResult::ConfirmedFailedDefinitive {
                http_status: None,
                error_code: Some("APPROVAL_DECISION_CONFLICT".to_owned()),
                reason: format!(
                    "approval {ap_id} server state conflicts with expected decision/actor/version/digest"
                ),
            },
        ))
    }
}

/// Reconciles unresolved `OperationKind::ApprovalDecision` operations in `ctrl.state.idempotency`
/// matching the active workspace scope against terminal approval statuses returned by
/// `GET /v1/tasks/{id}`. `PENDING` approvals and legacy snapshots without expectations remain locked.
pub fn reconcile_unresolved_from_task_approvals(
    ctrl: &mut WebAppController,
    approvals: &[TaskApprovalDto],
    now_ms: u64,
) -> Vec<String> {
    if approvals.is_empty() {
        return Vec::new();
    }
    let scope_fp = workspace_logical_scope(ctrl).fingerprint();
    let unresolved: Vec<client_core::UnresolvedOperationSnapshot> = ctrl
        .state
        .idempotency
        .unresolved_snapshots()
        .into_iter()
        .filter(|snap| {
            snap.kind == client_core::OperationKind::ApprovalDecision
                && snap.scope_fingerprint == scope_fp
        })
        .collect();
    if unresolved.is_empty() {
        return Vec::new();
    }
    let mut to_reconcile: Vec<(String, bool, client_core::ReconciliationResult)> = Vec::new();
    for snap in unresolved {
        for ap in approvals {
            let targets = snap.approval_expectation.as_ref().map_or_else(
                || approval_op_targets_id(&snap.logical_op_id, &ap.id),
                |exp| exp.approval_id == ap.id,
            );
            if !targets {
                continue;
            }
            if let Some((is_succeeded, res)) = evaluate_approval_reconciliation(
                snap.approval_expectation.as_ref(),
                &ap.id,
                &ap.decision,
                &ap.request_sha256,
                &ap.record_version,
                ap.expired,
                ap.decided_by.as_deref(),
            ) {
                to_reconcile.push((snap.logical_op_id.clone(), is_succeeded, res));
                break;
            }
        }
    }
    let mut settled = Vec::new();
    for (op_id, is_succeeded, res) in to_reconcile {
        if ctrl
            .state
            .idempotency
            .reconcile_outcome(&op_id, res, now_ms)
            .is_ok()
        {
            if is_succeeded && let Some((base_id, _)) = op_id.rsplit_once(":attempt=") {
                let _ = ctrl.state.idempotency.allocate_generation(base_id, now_ms);
            }
            settled.push(op_id);
        }
    }
    settled
}

// ============================================================================
// R11-Final: Generic Backend Receipt API & Reconciliation Contract
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptApprovalDto {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub request_sha256: String,
    #[serde(default)]
    pub record_version: serde_json::Value,
    #[serde(default)]
    pub expired: bool,
    #[serde(default)]
    pub decided_by: Option<String>,
}

/// Authenticated tenant/user/workspace scope echoed by Backend idempotency receipt responses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptScopeDto {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub workspace_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptLookupDto {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub outcome_classification: Option<String>,
    #[serde(default)]
    pub operation_name: String,
    #[serde(default)]
    pub operation_key: String,
    #[serde(default)]
    pub extension_id: Option<String>,
    #[serde(default)]
    pub capability_id: Option<String>,
    #[serde(default)]
    pub operation_id: Option<String>,
    #[serde(default)]
    pub payload_sha256: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub scope: Option<ReceiptScopeDto>,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub authoritative_proof: bool,
    #[serde(default)]
    pub absence_proves_not_executed: bool,
    #[serde(default)]
    pub approval: Option<ReceiptApprovalDto>,
}

fn receipt_operation_name_for_kind_and_id(
    kind: &client_core::OperationKind,
    logical_op_id: &str,
) -> Option<&'static str> {
    use client_core::OperationKind;
    let base = logical_op_id
        .rsplit_once(":attempt=")
        .map_or(logical_op_id, |(b, _)| b);

    if *kind == OperationKind::CustomizationV2Capability || base.starts_with("ws:v2cap:") {
        return Some("ui.v2.capability");
    }
    if *kind == OperationKind::SendMessage || base.starts_with("web-msg-") {
        return Some("chat.send_message");
    }
    if *kind == OperationKind::TaskCreate
        || base.starts_with("console-task:")
        || base.starts_with("ws:create_task:")
    {
        return Some("task.submit");
    }
    if *kind == OperationKind::ApprovalDecision
        || base.starts_with("appr-")
        || base.starts_with("approval:")
    {
        return Some("approval.decision");
    }
    if base.starts_with("mmi-upload:")
        || base.starts_with("ws:mm-upload:")
        || base.starts_with("ws:chat-upload:")
        || *kind == OperationKind::UploadInit
    {
        return Some("multimodal.upload");
    }
    // Only Marketplace jobs (`mkt:*` / `*:mkt_*`) write to `agent.marketplace_jobs`.
    // Direct MCP registry ops (`mcp:*` / `OperationKind::McpLifecycle` without `mkt:`/`:mkt_`)
    // do NOT write to `agent.marketplace_jobs` and must fail closed (`None` -> Unreconcilable).
    if base.starts_with("mkt:") || base.contains(":mkt_") {
        return Some("marketplace.job");
    }
    if base.starts_with("skill:")
        || base.starts_with("ws:skill-zip:")
        || *kind == OperationKind::SkillLifecycle
    {
        return Some("skill.lifecycle");
    }
    if base.starts_with("artifact:") || *kind == OperationKind::ArtifactControl {
        return Some("artifact.job");
    }
    // Restrict `space.proposal` strictly to space-proposal operations (NOT `ws:studio_generate:*`
    // or `ws:studio_release:*`, which do not write to `agent.ui_space_proposals`).
    if base.starts_with("space-proposal:")
        || base.starts_with("ws:studio_space_proposal:")
        || base.contains("space-proposal")
    {
        return Some("space.proposal");
    }
    None
}

/// Maps an unresolved operation snapshot to its authoritative Backend receipt `operationName`,
/// or `None` when the mutation family has no dedicated Backend idempotency receipt table.
#[must_use]
pub fn receipt_operation_name_for_snapshot(
    snap: &client_core::UnresolvedOperationSnapshot,
) -> Option<&'static str> {
    receipt_operation_name_for_kind_and_id(&snap.kind, &snap.logical_op_id)
}

/// Builds a same-origin `GET /v1/idempotency/receipts/{operation_key}?operationName=...`
/// request for `snap`, or returns `Ok(None)` when `snap` belongs to an unreconcilable family.
pub fn build_receipt_lookup_request(
    origin: &str,
    snap: &client_core::UnresolvedOperationSnapshot,
) -> Result<Option<WebApiRequest>, String> {
    let Some(operation_name) = receipt_operation_name_for_snapshot(snap) else {
        return Ok(None);
    };
    let path = if operation_name == "ui.v2.capability" {
        let Some(ext_id) = snap
            .v2_capability_expectation
            .as_ref()
            .map(|e| e.extension_id.trim())
            .filter(|id| !id.is_empty())
        else {
            return Ok(None);
        };
        if client_transport::routes::validate_segment(ext_id).is_err() {
            return Ok(None);
        }
        client_transport::routes::idempotency_receipt_with_extension(
            snap.idempotency_key.as_str(),
            "ui.v2.capability",
            ext_id,
        )
    } else if operation_name == "approval.decision" {
        let Some(approval_id) = snap
            .approval_expectation
            .as_ref()
            .map(|e| e.approval_id.trim())
            .filter(|id| !id.is_empty())
        else {
            return Ok(None);
        };
        client_transport::routes::idempotency_receipt(approval_id, operation_name)
    } else {
        client_transport::routes::idempotency_receipt(snap.idempotency_key.as_str(), operation_name)
    };
    let plan = build_same_origin_fetch_plan(origin, &path, HttpMethod::Get, None)
        .map_err(|e| format!("receipt lookup fetch plan error: {e:?}"))?;
    Ok(Some(WebApiRequest::from_plan(plan, None)))
}

fn verify_v2_capability_receipt_strict(
    ctrl: &WebAppController,
    op: &client_core::TrackedOperation,
    receipt: &ReceiptLookupDto,
) -> Result<(), &'static str> {
    let Some(exp) = op.v2_capability_expectation.as_ref() else {
        return Err("missing v2_capability_expectation on tracked operation");
    };
    if exp.extension_id.trim().is_empty()
        || exp.capability_id.trim().is_empty()
        || exp.operation_id.trim().is_empty()
        || exp.payload_sha256.trim().is_empty()
        || exp.artifact_sha256.trim().is_empty()
    {
        return Err("incomplete v2_capability_expectation on tracked operation");
    }
    if receipt.extension_id.as_deref().map(str::trim) != Some(exp.extension_id.trim()) {
        return Err("receipt extensionId mismatch");
    }
    if receipt.capability_id.as_deref().map(str::trim) != Some(exp.capability_id.trim()) {
        return Err("receipt capabilityId mismatch");
    }
    if receipt.operation_id.as_deref().map(str::trim) != Some(exp.operation_id.trim()) {
        return Err("receipt operationId mismatch");
    }
    if receipt.payload_sha256.as_deref().map(str::trim) != Some(exp.payload_sha256.trim()) {
        return Err("receipt payloadSha256 mismatch");
    }
    if receipt.artifact_sha256.as_deref().map(str::trim) != Some(exp.artifact_sha256.trim()) {
        return Err("receipt artifactSha256 mismatch");
    }
    let Some(ref scope) = receipt.scope else {
        return Err("receipt scope missing");
    };
    let session_tenant = ctrl
        .state
        .session
        .scope
        .tenant_id
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let session_user = ctrl
        .state
        .session
        .scope
        .account_id
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let session_workspace = ctrl
        .state
        .session
        .scope
        .workspace_id
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    if session_tenant.is_empty() || session_user.is_empty() || session_workspace.is_empty() {
        return Err("authenticated session scope incomplete");
    }
    if scope.tenant_id.trim() != session_tenant
        || scope.user_id.trim() != session_user
        || scope.workspace_id.trim() != session_workspace
    {
        return Err("receipt scope mismatch");
    }
    Ok(())
}

/// Applies an authoritative Backend [`ReceiptLookupDto`] to an unresolved operation in
/// `ctrl.state.idempotency` and updates `ctrl.state.workspace.safe_start.reconciliation_status`.
///
/// Strict fail-closed verification:
/// - `receipt.operation_key` and `receipt.operation_name` MUST match the tracked operation.
/// - `COMMITTED` / `COMMITTED_SUCCESS` / `COMMITTED_FAILURE` REQUIRE `authoritative_proof == true`.
/// - `ui.v2.capability` additionally verifies `extensionId`, `capabilityId`, `operationId`,
///   `payloadSha256`, `artifactSha256`, and authenticated `scope` (`tenantId`, `userId`, `workspaceId`).
/// - `COMMITTED_FAILURE`, `RECONCILED_NOT_EXECUTED`, and `httpStatus >= 400` settle as
///   `ConfirmedFailedDefinitive` (NEVER `ConfirmedSucceeded`, NEVER advancing `completed_gen`).
/// - `IN_PROGRESS`, `OUTCOME_UNKNOWN`, `NOT_FOUND`, and `EXPIRED` keep the operation locked.
pub fn apply_receipt_reconciliation(
    ctrl: &mut WebAppController,
    logical_op_id: &str,
    receipt: &ReceiptLookupDto,
    now_ms: u64,
) -> client_core::ReconciliationUiStatus {
    use client_core::{OperationKind, ReconciliationResult, ReconciliationUiStatus};

    let Some(op) = ctrl.state.idempotency.get(logical_op_id).cloned() else {
        return ReconciliationUiStatus::Idle;
    };
    if !op.outcome.is_unresolved() {
        return ReconciliationUiStatus::Idle;
    }

    if op.kind == OperationKind::CustomizationV2Capability {
        ctrl.customization_v2.last_capability_receipt = serde_json::to_value(receipt).ok();
    }

    let expected_op_name = receipt_operation_name_for_kind_and_id(&op.kind, &op.logical_op_id);
    if let Some(exp_name) = expected_op_name
        && receipt.operation_name.trim() != exp_name
    {
        ctrl.state.workspace.safe_start.reconciliation_status =
            ReconciliationUiStatus::UnknownLocked;
        ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
            "操作 '{logical_op_id}' のレシート operationName 不一致のためロックを維持します"
        ));
        return ReconciliationUiStatus::UnknownLocked;
    }

    let expected_lookup_key = if expected_op_name == Some("approval.decision") {
        op.approval_expectation
            .as_ref()
            .map(|e| e.approval_id.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(op.idempotency_key.as_str())
    } else {
        op.idempotency_key.as_str()
    };
    if receipt.operation_key.trim().is_empty()
        || receipt.operation_key.trim() != expected_lookup_key
    {
        ctrl.state.workspace.safe_start.reconciliation_status =
            ReconciliationUiStatus::UnknownLocked;
        ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
            "操作 '{logical_op_id}' のレシート operationKey 不一致のためロックを維持します"
        ));
        return ReconciliationUiStatus::UnknownLocked;
    }

    let status = receipt.status.trim().to_ascii_uppercase();
    let outcome_cls = receipt
        .outcome_classification
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    if status == "OUTCOME_UNKNOWN" || outcome_cls.as_deref() == Some("OUTCOME_UNKNOWN") {
        ctrl.state.workspace.safe_start.reconciliation_status =
            ReconciliationUiStatus::UnknownLocked;
        ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
            "操作 '{logical_op_id}' はサーバー側でも結果不明 (OUTCOME_UNKNOWN) のためロックを維持します"
        ));
        return ReconciliationUiStatus::UnknownLocked;
    }

    let is_v2_cap = receipt.operation_name.trim() == "ui.v2.capability"
        || op.kind == OperationKind::CustomizationV2Capability;

    match status.as_str() {
        "RECONCILED_NOT_EXECUTED" => {
            if !receipt.authoritative_proof {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "操作 '{logical_op_id}' のレシートは authoritativeProof=false のためロックを維持します"
                ));
                return ReconciliationUiStatus::UnknownLocked;
            }
            if is_v2_cap
                && let Err(reason) = verify_v2_capability_receipt_strict(ctrl, &op, receipt)
            {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "V2 機能操作 '{logical_op_id}' の厳格照合に失敗したためロックを維持します ({reason})"
                ));
                return ReconciliationUiStatus::UnknownLocked;
            }
            let _ = ctrl.state.idempotency.reconcile_outcome(
                logical_op_id,
                ReconciliationResult::ConfirmedFailedDefinitive {
                    http_status: receipt.http_status,
                    error_code: Some("RECONCILED_NOT_EXECUTED".to_owned()),
                    reason: "authoritative receipt confirmed operation was not executed".to_owned(),
                },
                now_ms,
            );
            ctrl.state.workspace.safe_start.reconciliation_status =
                ReconciliationUiStatus::Unreconcilable;
            ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                "操作 '{logical_op_id}' はサーバー側で未実行確定 (RECONCILED_NOT_EXECUTED) しました"
            ));
            ReconciliationUiStatus::Unreconcilable
        }
        "COMMITTED" => {
            if !receipt.authoritative_proof {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "操作 '{logical_op_id}' のレシートは authoritativeProof=false のためロックを維持します"
                ));
                return ReconciliationUiStatus::UnknownLocked;
            }

            if receipt.operation_name.trim() == "approval.decision"
                || op.kind == OperationKind::ApprovalDecision
            {
                let Some(ref ap) = receipt.approval else {
                    ctrl.state.workspace.safe_start.reconciliation_status =
                        ReconciliationUiStatus::UnknownLocked;
                    ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                        "承認操作 '{logical_op_id}' の照合詳細が不足しているためロックを維持します"
                    ));
                    return ReconciliationUiStatus::UnknownLocked;
                };
                let effective_ap_id = if ap.id.is_empty() {
                    receipt.resource_id.as_deref().unwrap_or("")
                } else {
                    ap.id.as_str()
                };
                let Some((is_own_success, result)) = evaluate_approval_reconciliation(
                    op.approval_expectation.as_ref(),
                    effective_ap_id,
                    &ap.decision,
                    &ap.request_sha256,
                    &ap.record_version,
                    ap.expired,
                    ap.decided_by.as_deref(),
                ) else {
                    ctrl.state.workspace.safe_start.reconciliation_status =
                        ReconciliationUiStatus::UnknownLocked;
                    ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                        "承認操作 '{logical_op_id}' は未確定のためロックを維持します"
                    ));
                    return ReconciliationUiStatus::UnknownLocked;
                };
                if ctrl
                    .state
                    .idempotency
                    .reconcile_outcome(logical_op_id, result, now_ms)
                    .is_ok()
                {
                    if is_own_success {
                        let base_id = logical_op_id
                            .rsplit_once(":attempt=")
                            .map_or(logical_op_id, |(base, _)| base);
                        let _ = ctrl.state.idempotency.allocate_generation(base_id, now_ms);
                        ctrl.state.workspace.safe_start.reconciliation_status =
                            ReconciliationUiStatus::ConfirmedCommitted;
                        ctrl.state.workspace.safe_start.reconciliation_detail =
                            Some(format!("承認操作 '{logical_op_id}' の確定を確認しました"));
                        return ReconciliationUiStatus::ConfirmedCommitted;
                    }
                    ctrl.state.workspace.safe_start.reconciliation_status =
                        ReconciliationUiStatus::Unreconcilable;
                    ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                        "承認操作 '{logical_op_id}' はサーバー状態と競合または失効しています"
                    ));
                    return ReconciliationUiStatus::Unreconcilable;
                }
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                return ReconciliationUiStatus::UnknownLocked;
            }

            if is_v2_cap
                && let Err(reason) = verify_v2_capability_receipt_strict(ctrl, &op, receipt)
            {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "V2 機能操作 '{logical_op_id}' の厳格照合に失敗したためロックを維持します ({reason})"
                ));
                return ReconciliationUiStatus::UnknownLocked;
            }

            if outcome_cls.as_deref() == Some("IN_PROGRESS") {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::InProgress;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "操作 '{logical_op_id}' はサーバー側で処理中のためロックを維持します"
                ));
                return ReconciliationUiStatus::InProgress;
            }

            // Terminal failure classification: COMMITTED_FAILURE or httpStatus >= 400 MUST settle
            // as ConfirmedFailedDefinitive and NEVER advance completed_gen as success.
            let is_committed_failure = outcome_cls.as_deref() == Some("COMMITTED_FAILURE")
                || receipt.http_status.is_some_and(|code| code >= 400);
            if is_committed_failure {
                let code = receipt.http_status;
                let err_code = code
                    .map(|c| format!("RECEIPT_HTTP_{c}"))
                    .unwrap_or_else(|| "COMMITTED_FAILURE".to_owned());
                let _ = ctrl.state.idempotency.reconcile_outcome(
                    logical_op_id,
                    ReconciliationResult::ConfirmedFailedDefinitive {
                        http_status: code,
                        error_code: Some(err_code),
                        reason: match code {
                            Some(c) => {
                                format!("authoritative receipt reported terminal failure HTTP {c}")
                            }
                            None => "authoritative receipt reported COMMITTED_FAILURE".to_owned(),
                        },
                    },
                    now_ms,
                );
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::Unreconcilable;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(match code {
                    Some(c) => {
                        format!("操作 '{logical_op_id}' はサーバー側で失敗確定 (HTTP {c}) しました")
                    }
                    None => format!(
                        "操作 '{logical_op_id}' はサーバー側で失敗確定 (COMMITTED_FAILURE) しました"
                    ),
                });
                return ReconciliationUiStatus::Unreconcilable;
            }

            if let Some(code) = receipt.http_status
                && !(200..=299).contains(&code)
            {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "操作 '{logical_op_id}' のレシート HTTP {code} は確定成功ではないためロックを維持します"
                ));
                return ReconciliationUiStatus::UnknownLocked;
            }

            if is_v2_cap && outcome_cls.as_deref() != Some("COMMITTED_SUCCESS") {
                let cls_label = outcome_cls.as_deref().unwrap_or("<missing>");
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "V2 機能操作 '{logical_op_id}' のレシート分類 '{cls_label}' は確定成功ではないためロックを維持します"
                ));
                return ReconciliationUiStatus::UnknownLocked;
            }
            if let Some(ref cls) = outcome_cls
                && cls != "COMMITTED_SUCCESS"
            {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                    "操作 '{logical_op_id}' のレシート分類 '{cls}' は未対応のためロックを維持します"
                ));
                return ReconciliationUiStatus::UnknownLocked;
            }

            if ctrl
                .state
                .idempotency
                .reconcile_outcome(
                    logical_op_id,
                    ReconciliationResult::ConfirmedSucceeded {
                        receipt_ref: receipt.resource_id.clone(),
                    },
                    now_ms,
                )
                .is_ok()
            {
                let base_id = logical_op_id
                    .rsplit_once(":attempt=")
                    .map_or(logical_op_id, |(base, _)| base);
                let _ = ctrl.state.idempotency.allocate_generation(base_id, now_ms);
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::ConfirmedCommitted;
                ctrl.state.workspace.safe_start.reconciliation_detail =
                    Some(format!("操作 '{logical_op_id}' の確定を確認しました"));
                ReconciliationUiStatus::ConfirmedCommitted
            } else {
                ctrl.state.workspace.safe_start.reconciliation_status =
                    ReconciliationUiStatus::UnknownLocked;
                ReconciliationUiStatus::UnknownLocked
            }
        }
        "IN_PROGRESS" => {
            ctrl.state.workspace.safe_start.reconciliation_status =
                ReconciliationUiStatus::InProgress;
            ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                "操作 '{logical_op_id}' はサーバー側で処理中のためロックを維持します"
            ));
            ReconciliationUiStatus::InProgress
        }
        "NOT_FOUND" | "EXPIRED" => {
            ctrl.state.workspace.safe_start.reconciliation_status =
                ReconciliationUiStatus::Unreconcilable;
            ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                "操作 '{logical_op_id}' のレシートは {status} のため自動再実行せずロックを維持します"
            ));
            ReconciliationUiStatus::Unreconcilable
        }
        _ => {
            ctrl.state.workspace.safe_start.reconciliation_status =
                ReconciliationUiStatus::UnknownLocked;
            ctrl.state.workspace.safe_start.reconciliation_detail = Some(format!(
                "操作 '{logical_op_id}' の照合結果が不明なためロックを維持します"
            ));
            ReconciliationUiStatus::UnknownLocked
        }
    }
}

/// Builds a same-origin [`WebApiRequest`] for any [`client_view_model::WorkspaceHubAction`]
/// using `canonical_public_route(WorkspacePlatform::Web)`.
pub fn build_workspace_hub_action_request(
    app_origin: &str,
    csrf_token: Option<&str>,
    action: &client_view_model::WorkspaceHubAction,
) -> Result<(WebApiRequest, String), String> {
    let route = action
        .canonical_public_route(client_view_model::WorkspacePlatform::Web)
        .map_err(|e| e.to_string())?;
    let method = match route.method.as_str() {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PATCH" => HttpMethod::Patch,
        "DELETE" => HttpMethod::Delete,
        other => return Err(format!("unsupported HTTP method {other}")),
    };
    let mut plan = build_same_origin_fetch_plan(
        app_origin,
        &route.path,
        method,
        if matches!(method, HttpMethod::Get) {
            None
        } else {
            csrf_token
        },
    )
    .map_err(|e| format!("workspace hub fetch plan error: {e:?}"))?;
    if !matches!(method, HttpMethod::Get) {
        let idem_key = format!(
            "whub-web-{}",
            sha256_hex(
                format!(
                    "{}:{}:{}",
                    route.method,
                    route.path,
                    route.body_json.as_deref().unwrap_or("")
                )
                .as_bytes()
            )
            .chars()
            .take(24)
            .collect::<String>()
        );
        plan.headers.insert("Idempotency-Key".to_owned(), idem_key);
    }
    if route.body_json.is_some() {
        plan.headers
            .insert("Content-Type".to_owned(), "application/json".to_owned());
    }
    Ok((WebApiRequest::from_plan(plan, route.body_json), route.path))
}

/// Builds same-origin GET requests for the Workspace Hub domain endpoints
/// (`/v1/goals`, `/v1/feedback-learning`, `/v1/channels/telegram/status`).
pub fn build_workspace_hub_domain_get_requests(
    app_origin: &str,
) -> Result<Vec<(&'static str, WebApiRequest)>, BrowserAdapterError> {
    let paths = [
        client_transport::routes::ROUTE_GOALS,
        "/v1/feedback-learning",
        "/v1/channels/telegram/status",
    ];
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let plan = build_same_origin_fetch_plan(app_origin, path, HttpMethod::Get, None)?;
        out.push((path, WebApiRequest::from_plan(plan, None)));
    }
    Ok(out)
}

// ============================================================================
// Live WASM Browser Execution Layer (`#[cfg(target_arch = "wasm32")]`)
// ============================================================================

#[cfg(target_arch = "wasm32")]
pub mod wasm_net {
    use super::*;
    use crate::browser_adapter::{BrowserObserveAdapter, BrowserSseAction, prepare_safe_download};
    use client_core::{Effect, PrimarySection};
    use client_transport::{
        ApprovalDecisionResponse, AttachmentUploadCompleteResponse, AttachmentUploadInitResponse,
        CreateSpaceResponse, ItemsEnvelope, PersonalChatEnvelope, SendMessageResponse, SseParser,
        StudioGenerateResponse, StudioReleaseActionResponse,
    };
    use js_sys::{Array, ArrayBuffer, Object, Reflect, Uint8Array};
    use serde::de::DeserializeOwned;
    use std::cell::RefCell;
    use wasm_bindgen::JsCast;
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::{JsFuture, spawn_local};
    use web_sys::{
        BinaryType, Blob, BlobPropertyBag, Headers, HtmlAnchorElement, MessageEvent,
        ReadableStreamDefaultReader, Request, RequestCredentials, RequestInit, Response, Url,
        WebSocket,
    };

    pub type ControllerAccessor = fn(&mut dyn FnMut(&mut WebAppController));

    /// Owned WebSocket + event closure handles dropped cleanly on close/logout (zero `forget()`).
    pub struct ObserveWsHandle {
        pub ws: WebSocket,
        _on_message: Closure<dyn FnMut(MessageEvent)>,
        _on_error: Closure<dyn FnMut(web_sys::Event)>,
        _on_close: Closure<dyn FnMut(web_sys::Event)>,
    }

    impl Drop for ObserveWsHandle {
        fn drop(&mut self) {
            self.ws.set_onmessage(None);
            self.ws.set_onerror(None);
            self.ws.set_onclose(None);
            let _ = self.ws.close();
        }
    }

    /// Active SSE stream reader + monotonic generation counter for cancellation.
    #[derive(Default)]
    pub struct ActiveSseHandle {
        pub generation: u64,
        pub channel_id: Option<String>,
        pub reader: Option<ReadableStreamDefaultReader>,
    }

    impl ActiveSseHandle {
        pub fn cancel(&mut self) {
            self.generation = self.generation.saturating_add(1);
            self.channel_id = None;
            if let Some(reader) = self.reader.take() {
                let _ = reader.cancel();
            }
        }
    }

    thread_local! {
        static ACTIVE_SSE: RefCell<ActiveSseHandle> = RefCell::new(ActiveSseHandle::default());
        static ACTIVE_OBSERVE_WS: RefCell<Option<ObserveWsHandle>> = const { RefCell::new(None) };
        static PROGRAMMATIC_HASHES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// Updates `window.location.hash` programmatically without triggering a duplicate
    /// `hashchange` deep-link dispatch (which would otherwise cancel an in-flight SSE stream).
    pub fn set_programmatic_hash(win: &web_sys::Window, hash: &str) {
        let current = win.location().hash().unwrap_or_default();
        if current == hash {
            return;
        }
        PROGRAMMATIC_HASHES.with(|q| {
            let mut list = q.borrow_mut();
            if list.len() >= 16 {
                list.remove(0);
            }
            list.push(hash.to_owned());
        });
        let _ = win.location().set_hash(hash);
    }

    /// Returns `true` if `hash` matches a recent programmatic `set_programmatic_hash` call.
    pub fn consume_programmatic_hash(hash: &str) -> bool {
        PROGRAMMATIC_HASHES.with(|q| {
            let mut list = q.borrow_mut();
            if let Some(pos) = list.iter().position(|h| h == hash) {
                list.drain(..=pos);
                true
            } else {
                false
            }
        })
    }

    pub fn app_origin() -> Result<String, String> {
        let win = web_sys::window().ok_or_else(|| "window unavailable".to_owned())?;
        win.location()
            .origin()
            .map_err(|e| format!("location.origin failed: {e:?}"))
    }

    pub fn close_sse_stream() {
        ACTIVE_SSE.with(|s| s.borrow_mut().cancel());
    }

    pub fn close_observe_ws() {
        ACTIVE_OBSERVE_WS.with(|w| {
            let _ = w.borrow_mut().take();
        });
    }

    pub fn revoke_object_urls(urls: &[String]) {
        for url in urls {
            let _ = Url::revoke_object_url(url);
        }
    }

    /// Executes a validated same-origin `fetch` with `credentials: "include"`.
    pub async fn execute_fetch_raw(
        plan: &FetchRequestPlan,
        body_text: Option<&str>,
        body_bytes: Option<&[u8]>,
    ) -> Result<Response, String> {
        let win = web_sys::window().ok_or_else(|| "window unavailable".to_owned())?;
        let init = RequestInit::new();
        init.set_method(plan.method.as_str());
        init.set_credentials(RequestCredentials::Include);

        let headers = Headers::new().map_err(|e| format!("Headers::new failed: {e:?}"))?;
        for (k, v) in &plan.headers {
            headers
                .set(k, v)
                .map_err(|e| format!("Headers::set({k}) failed: {e:?}"))?;
        }
        init.set_headers(&headers);

        if let Some(text) = body_text {
            init.set_body(&JsValue::from_str(text));
        } else if let Some(bytes) = body_bytes {
            let arr = Uint8Array::from(bytes);
            init.set_body(&arr.into());
        }

        let request = Request::new_with_str_and_init(&plan.url, &init)
            .map_err(|e| format!("Request::new failed: {e:?}"))?;
        let resp_val = JsFuture::from(win.fetch_with_request(&request))
            .await
            .map_err(|e| format!("fetch failed: {e:?}"))?;
        resp_val
            .dyn_into::<Response>()
            .map_err(|_| "fetch response cast failed".to_owned())
    }

    pub async fn execute_api_json<T: DeserializeOwned>(
        req: &WebApiRequest,
    ) -> Result<(u16, Option<T>), String> {
        let resp = execute_fetch_raw(&req.plan, req.body_json.as_deref(), None).await?;
        let status = resp.status();
        let text_promise = resp
            .text()
            .map_err(|e| format!("resp.text failed: {e:?}"))?;
        let text_val = JsFuture::from(text_promise)
            .await
            .map_err(|e| format!("resp.text await failed: {e:?}"))?;
        let text = text_val.as_string().unwrap_or_default();
        if !(200..300).contains(&status) {
            return Ok((status, None));
        }
        if text.trim().is_empty() {
            return Ok((status, None));
        }
        let parsed = serde_json::from_str::<T>(&text)
            .map_err(|e| format!("JSON decode failed (HTTP {status}): {e}"))?;
        Ok((status, Some(parsed)))
    }

    /// Like `execute_api_json`, but preserves the raw response text for non-2xx responses
    /// (needed for HTTP 409 `USER_CONFIRMATION_REQUIRED` confirmation challenges in R11-01).
    pub async fn execute_api_text(req: &WebApiRequest) -> Result<(u16, String), String> {
        let resp = execute_fetch_raw(&req.plan, req.body_json.as_deref(), None).await?;
        let status = resp.status();
        let text_promise = resp
            .text()
            .map_err(|e| format!("resp.text failed: {e:?}"))?;
        let text_val = JsFuture::from(text_promise)
            .await
            .map_err(|e| format!("resp.text await failed: {e:?}"))?;
        let text = text_val.as_string().unwrap_or_default();
        Ok((status, text))
    }

    /// Probes `GET /v1/auth/session` on startup. If authenticated, fetches live
    /// `/v1/ui/chats`, `/v1/ui/spaces`, `/v1/ui/activity`, and `/v1/ui/studio/state`.
    pub fn spawn_bootstrap_session(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                with_ctrl(&mut |c| {
                    c.login_status_message = "ブラウザ環境を初期化できませんでした。".to_owned();
                });
                patch_ui();
                return;
            };
            let Ok(req) = build_auth_session_get(&origin) else {
                return;
            };
            match execute_api_json::<AuthSessionDto>(&req).await {
                Ok((200, Some(dto))) => {
                    let mut epoch = 0;
                    let mut authed = false;
                    with_ctrl(&mut |c| {
                        authed = apply_auth_session_response(c, &dto);
                        epoch = c.state.session.scope.session_epoch;
                    });
                    patch_ui();
                    if authed {
                        restore_unresolved_idempotency_from_storage(with_ctrl);
                        fetch_initial_workspace_data(&origin, epoch, with_ctrl, patch_ui).await;
                        let mut deep_task: Option<String> = None;
                        with_ctrl(&mut |c| {
                            if let Some(ref tid) = c.state.workspace.selected_task_id {
                                deep_task = Some(tid.clone());
                                c.state.navigation.section = PrimarySection::Console;
                                c.state.workspace.active_tab = client_core::WorkspaceTab::Console;
                                c.state.workspace.active_console_sub_tab =
                                    client_core::ConsoleSubTab::Tasks;
                            }
                        });
                        if let Some(tid) = deep_task {
                            patch_ui();
                            spawn_workspace_action(
                                "task_inspect".to_owned(),
                                tid,
                                None,
                                None,
                                with_ctrl,
                                patch_ui,
                            );
                        }
                    }
                }
                Ok(_) => {
                    let setup_status = match build_auth_setup_status_get(&origin) {
                        Ok(sreq) => match execute_api_json::<AuthSetupStatusDto>(&sreq).await {
                            Ok((200, Some(s))) => Some(s),
                            _ => None,
                        },
                        Err(_) => None,
                    };
                    let mut updated = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.status == AuthStatus::Authenticated || c.login_busy {
                            return;
                        }
                        updated = true;
                        c.state.session.status = AuthStatus::Unauthenticated;
                        if let Some(st) = &setup_status {
                            c.needs_initial_setup = st.needs_setup;
                            c.password_auth_enabled = st.password_auth_enabled;
                            if !c.login_mode_user_selected {
                                if st.needs_setup {
                                    c.login_mode = crate::LoginViewMode::Setup;
                                    c.login_status_message =
                                        "初回セットアップ: 管理者ユーザー名とパスワードを作成してください。"
                                            .to_owned();
                                } else if st.password_auth_enabled {
                                    c.login_mode = crate::LoginViewMode::Password;
                                    c.login_status_message =
                                        "ユーザー名とパスワードを入力してログインしてください。"
                                            .to_owned();
                                } else {
                                    c.login_mode = crate::LoginViewMode::Token;
                                    c.login_status_message =
                                        "未認証です。アクセストークンを入力してログインしてください。"
                                            .to_owned();
                                }
                            }
                        } else if !c.login_mode_user_selected {
                            c.login_status_message =
                                "未認証です。アクセストークンを入力してログインしてください。"
                                    .to_owned();
                        }
                    });
                    if updated {
                        patch_ui();
                    }
                }
                Err(err) => {
                    let mut updated = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.status == AuthStatus::Authenticated || c.login_busy {
                            return;
                        }
                        updated = true;
                        c.state.session.status = AuthStatus::Unauthenticated;
                        if !c.login_mode_user_selected {
                            c.login_status_message =
                                "セッション確認に失敗しました。トークンでログインしてください。"
                                    .to_owned();
                        }
                        c.login_error = Some(err.clone());
                    });
                    if updated {
                        patch_ui();
                    }
                }
            }
        });
    }

    /// Executes `POST /v1/auth/session` with user-entered token, then loads workspace data.
    pub fn spawn_login_with_token(token: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut existing_csrf = None;
            with_ctrl(&mut |c| {
                c.login_busy = true;
                c.login_error = None;
                c.login_status_message = "ログイン中...".to_owned();
                existing_csrf = c.csrf_token_str().map(str::to_owned);
            });
            patch_ui();

            let req =
                match build_auth_session_login(&origin, &token, None, existing_csrf.as_deref()) {
                    Ok(r) => r,
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            c.login_busy = false;
                            c.login_error = Some(err.to_string());
                        });
                        patch_ui();
                        return;
                    }
                };

            match execute_api_json::<AuthSessionDto>(&req).await {
                Ok((status, Some(dto))) if (200..300).contains(&status) && dto.authenticated => {
                    let mut epoch = 0;
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        let _ = apply_auth_session_response(c, &dto);
                        epoch = c.state.session.scope.session_epoch;
                    });
                    restore_unresolved_idempotency_from_storage(with_ctrl);
                    patch_ui();
                    fetch_initial_workspace_data(&origin, epoch, with_ctrl, patch_ui).await;
                }
                Ok((status, _)) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(format!(
                            "ログインに失敗しました (HTTP {status})。トークンを確認してください。"
                        ));
                        c.login_status_message = "未認証".to_owned();
                    });
                    patch_ui();
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(format!("通信エラー: {err}"));
                        c.login_status_message = "未認証".to_owned();
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Executes `POST /v1/auth/setup` to provision the initial admin user and establish a Web session.
    pub fn spawn_initial_setup(
        username: String,
        password: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut existing_csrf = None;
            with_ctrl(&mut |c| {
                c.login_busy = true;
                c.login_error = None;
                c.login_status_message = "管理者アカウントを作成しています...".to_owned();
                existing_csrf = c.csrf_token_str().map(str::to_owned);
            });
            patch_ui();

            let req = match build_auth_initial_setup(
                &origin,
                &username,
                &password,
                None,
                existing_csrf.as_deref(),
            ) {
                Ok(r) => r,
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(err.to_string());
                    });
                    patch_ui();
                    return;
                }
            };

            match execute_api_json::<AuthSessionDto>(&req).await {
                Ok((status, Some(dto))) if (200..300).contains(&status) && dto.authenticated => {
                    let mut epoch = 0;
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.needs_initial_setup = false;
                        c.password_auth_enabled = true;
                        c.login_mode = crate::LoginViewMode::Password;
                        let _ = apply_auth_session_response(c, &dto);
                        epoch = c.state.session.scope.session_epoch;
                    });
                    restore_unresolved_idempotency_from_storage(with_ctrl);
                    patch_ui();
                    fetch_initial_workspace_data(&origin, epoch, with_ctrl, patch_ui).await;
                }
                Ok((409, _)) => {
                    let setup_status = match build_auth_setup_status_get(&origin) {
                        Ok(sreq) => match execute_api_json::<AuthSetupStatusDto>(&sreq).await {
                            Ok((200, Some(s))) => Some(s),
                            _ => None,
                        },
                        Err(_) => None,
                    };
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.needs_initial_setup = false;
                        let pw_enabled = setup_status
                            .as_ref()
                            .map(|s| s.password_auth_enabled)
                            .unwrap_or(c.password_auth_enabled);
                        c.password_auth_enabled = pw_enabled;
                        c.login_mode = if pw_enabled {
                            crate::LoginViewMode::Password
                        } else {
                            crate::LoginViewMode::Token
                        };
                        c.login_error = Some(
                            "初期セットアップはすでに完了しています。ログインしてください。"
                                .to_owned(),
                        );
                        c.login_status_message = "セットアップ済み".to_owned();
                    });
                    patch_ui();
                }
                Ok((422, _)) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(
                            "ユーザー名（英数字・._- 2〜64文字）またはパスワード（8文字以上）を確認してください。"
                                .to_owned(),
                        );
                        c.login_status_message = "初回セットアップ".to_owned();
                    });
                    patch_ui();
                }
                Ok((status, _)) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error =
                            Some(format!("セットアップに失敗しました (HTTP {status})。"));
                        c.login_status_message = "初回セットアップ".to_owned();
                    });
                    patch_ui();
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(format!("通信エラー: {err}"));
                        c.login_status_message = "初回セットアップ".to_owned();
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Executes `POST /v1/auth/password-login` with username and password, then loads workspace data.
    pub fn spawn_login_with_password(
        username: String,
        password: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut existing_csrf = None;
            with_ctrl(&mut |c| {
                c.login_busy = true;
                c.login_error = None;
                c.login_status_message = "ログイン中...".to_owned();
                existing_csrf = c.csrf_token_str().map(str::to_owned);
            });
            patch_ui();

            let req = match build_auth_password_login(
                &origin,
                &username,
                &password,
                None,
                existing_csrf.as_deref(),
            ) {
                Ok(r) => r,
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(err.to_string());
                    });
                    patch_ui();
                    return;
                }
            };

            match execute_api_json::<AuthSessionDto>(&req).await {
                Ok((status, Some(dto))) if (200..300).contains(&status) && dto.authenticated => {
                    let mut epoch = 0;
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.password_auth_enabled = true;
                        let _ = apply_auth_session_response(c, &dto);
                        epoch = c.state.session.scope.session_epoch;
                    });
                    restore_unresolved_idempotency_from_storage(with_ctrl);
                    patch_ui();
                    fetch_initial_workspace_data(&origin, epoch, with_ctrl, patch_ui).await;
                }
                Ok((429, _)) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(
                            "ログイン試行回数が上限に達しました。しばらく待ってから再度お試しください。"
                                .to_owned(),
                        );
                        c.login_status_message = "ロック中".to_owned();
                    });
                    patch_ui();
                }
                Ok((status, _)) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(format!(
                            "ログインに失敗しました (HTTP {status})。ユーザー名とパスワードを確認してください。"
                        ));
                        c.login_status_message = "未認証".to_owned();
                    });
                    patch_ui();
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.login_busy = false;
                        c.login_error = Some(format!("通信エラー: {err}"));
                        c.login_status_message = "未認証".to_owned();
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Executes `DELETE /v1/auth/session` and purges all scoped state, SSE, WS, and Object URLs.
    pub fn spawn_logout_and_purge(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(origin) = app_origin()
                && let Ok(req) = build_auth_session_logout(&origin, csrf.as_deref())
            {
                match execute_fetch_raw(&req.plan, None, None).await {
                    Ok(resp) if resp.status() >= 500 => {
                        let status = resp.status();
                        with_ctrl(&mut |c| {
                            c.state.workspace.feedback_banner = None;
                            c.state.workspace.error_banner = Some(format!(
                                "ログアウトに失敗しました (HTTP {status})。セッションは維持されています。"
                            ));
                        });
                        patch_ui();
                        return;
                    }
                    Err(e) => {
                        with_ctrl(&mut |c| {
                            c.state.workspace.feedback_banner = None;
                            c.state.workspace.error_banner = Some(format!(
                                "ログアウト通信に失敗しました ({e})。セッションは維持されています。"
                            ));
                        });
                        patch_ui();
                        return;
                    }
                    Ok(_) => {}
                }
            }
            close_sse_stream();
            close_task_sse_stream();
            close_campaign_sse_stream();
            close_observe_ws();
            let mut urls_to_revoke = Vec::new();
            with_ctrl(&mut |c| {
                let _ = c.dispatch(Action::LogoutAndPurge { reason: None });
                urls_to_revoke = c.purge_ephemeral_ui_state();
                c.login_mode_user_selected = false;
                c.login_status_message =
                    "ログアウトしました。再度ログインしてください。".to_owned();
            });
            if let Some(win) = web_sys::window() {
                set_programmatic_hash(&win, "");
                scrub_url_query_params(&win);
            }
            revoke_object_urls(&urls_to_revoke);
            patch_ui();
            if let Ok(origin) = app_origin()
                && let Ok(sreq) = build_auth_setup_status_get(&origin)
                && let Ok((200, Some(st))) = execute_api_json::<AuthSetupStatusDto>(&sreq).await
            {
                let mut updated = false;
                with_ctrl(&mut |c| {
                    if c.state.session.status == AuthStatus::Authenticated
                        || c.login_busy
                        || c.login_mode_user_selected
                    {
                        return;
                    }
                    updated = true;
                    c.needs_initial_setup = st.needs_setup;
                    c.password_auth_enabled = st.password_auth_enabled;
                    c.login_mode = if st.needs_setup {
                        crate::LoginViewMode::Setup
                    } else if st.password_auth_enabled {
                        crate::LoginViewMode::Password
                    } else {
                        crate::LoginViewMode::Token
                    };
                });
                if updated {
                    patch_ui();
                }
            }
        });
    }

    /// Fetches `/v1/ui/chats`, `/v1/ui/spaces`, `/v1/ui/activity`, and `/v1/ui/studio/state`.
    pub async fn fetch_initial_workspace_data(
        origin: &str,
        session_epoch: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        if let Ok(req) = build_list_chats_request(origin)
            && let Ok((200, Some(env))) =
                execute_api_json::<ItemsEnvelope<PersonalChatDto>>(&req).await
        {
            with_ctrl(&mut |c| {
                let _ = apply_chats_response(c, session_epoch, &env.items);
            });
        }

        let mut space_ids = Vec::new();
        if let Ok(req) = build_list_spaces_request(origin)
            && let Ok((200, Some(env))) = execute_api_json::<ItemsEnvelope<SpaceDto>>(&req).await
        {
            space_ids = env.items.iter().map(|s| s.id.clone()).collect();
            with_ctrl(&mut |c| {
                let _ = apply_spaces_response(c, session_epoch, &env.items);
            });
        }

        for sid in &space_ids {
            if let Ok(req) = build_list_channels_request(origin, sid)
                && let Ok((200, Some(env))) =
                    execute_api_json::<ItemsEnvelope<ChannelDto>>(&req).await
            {
                with_ctrl(&mut |c| {
                    let _ = apply_channels_response(c, session_epoch, sid, &env.items);
                });
            }
        }

        if let Ok(req) = build_list_activity_request(origin, "all", 50)
            && let Ok((200, Some(dto))) = execute_api_json::<ActivityResponseDto>(&req).await
        {
            with_ctrl(&mut |c| {
                let _ = apply_activity_response(c, session_epoch, &dto);
            });
        }

        if let Ok(req) = build_studio_state_request(origin)
            && let Ok((200, Some(dto))) = execute_api_json::<StudioStateDto>(&req).await
        {
            with_ctrl(&mut |c| {
                let _ = apply_studio_state_response(c, session_epoch, &dto);
            });
        }

        if let Ok(req) = build_workspace_api_request(
            origin,
            HttpMethod::Get,
            client_transport::routes::ROUTE_ACCOUNT_ME,
            None,
            None,
            None,
        ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
            && (200..300).contains(&status)
        {
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == session_epoch {
                    apply_account_me_value(&mut c.state.workspace, &val);
                    if c.state.workspace.account.must_change_password {
                        c.select_settings_section(client_core::SettingsSectionId::Account);
                    }
                }
            });
        }

        if let Ok(req) = build_list_models_request(origin)
            && let Ok((200, Some(dto))) = execute_api_json::<ModelCatalogResponseDto>(&req).await
        {
            with_ctrl(&mut |c| {
                let _ = apply_models_response(c, session_epoch, &dto);
            });
        }

        if let Ok(req) = build_multimodal_capabilities_request(origin)
            && let Ok((200, Some(dto))) = execute_api_json::<MultimodalCapabilitiesDto>(&req).await
        {
            with_ctrl(&mut |c| {
                let _ = apply_multimodal_capabilities_response(c, session_epoch, &dto);
            });
        }

        if let Ok(req) = build_list_artifacts_request(origin, 50)
            && let Ok((200, Some(dto))) = execute_api_json::<ArtifactListResponseDto>(&req).await
        {
            with_ctrl(&mut |c| {
                let _ = apply_artifacts_response(c, session_epoch, &dto);
            });
        }

        // Restore active chat/channel from URL hash on reload (or active channel messages).
        let hash = web_sys::window()
            .and_then(|w| w.location().hash().ok())
            .unwrap_or_default();
        let mut restore_effects: Vec<Effect> = Vec::new();
        if !hash.trim().is_empty() && hash != "#" && hash != "#/" {
            with_ctrl(&mut |c| {
                if c.state.session.scope.matches_session_epoch(session_epoch)
                    && let Ok((_, eff)) = c.apply_deep_link(&hash)
                {
                    restore_effects = eff;
                }
            });
        } else {
            with_ctrl(&mut |c| {
                if c.state.session.scope.matches_session_epoch(session_epoch)
                    && matches!(c.state.navigation.section, PrimarySection::Home)
                    && c.state.chat.messages.is_empty()
                    && let Some(first_chat) = c.state.navigation.personal_chats.first().cloned()
                {
                    let was_history_open = c.state.navigation.history_overlay.is_open;
                    restore_effects = c.dispatch(Action::SelectPersonalChat {
                        chat_id: first_chat.chat_id,
                        channel_id: first_chat.channel_id,
                    });
                    if was_history_open {
                        c.state.navigation.history_overlay.is_open = true;
                    }
                }
            });
        }

        fetch_v2_state_inner(origin, session_epoch, with_ctrl, patch_ui).await;
        patch_ui();
        if !restore_effects.is_empty() {
            spawn_execute_effects(restore_effects, with_ctrl, patch_ui);
        }
    }

    /// Refreshes `/v1/ui/activity` and hydrates approval metadata from `/v1/tasks/{task_id}`.
    pub fn spawn_refresh_activity(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_list_activity_request(&origin, "all", 50)
                && let Ok((200, Some(dto))) = execute_api_json::<ActivityResponseDto>(&req).await
            {
                let mut approval_task_ids: Vec<String> = Vec::new();
                for it in &dto.items {
                    if it.kind.eq_ignore_ascii_case("approval")
                        && let Some(ref tid) = it.task_id
                        && !approval_task_ids.contains(tid)
                    {
                        approval_task_ids.push(tid.clone());
                    }
                }
                with_ctrl(&mut |c| {
                    let _ = apply_activity_response(c, epoch, &dto);
                });
                for tid in approval_task_ids {
                    if let Ok(treq) = build_get_task_request(&origin, &tid)
                        && let Ok((200, Some(tdto))) =
                            execute_api_json::<TaskDetailDto>(&treq).await
                    {
                        let now = ws_now_ms();
                        let mut settled_ops = Vec::new();
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.matches_session_epoch(epoch) {
                                settled_ops = reconcile_unresolved_from_task_approvals(
                                    c,
                                    &tdto.approvals,
                                    now,
                                );
                            }
                            let _ = apply_task_approvals_response(c, epoch, &tid, &tdto);
                        });
                        for op_id in settled_ops {
                            let _ =
                                persist_unresolved_idempotency_to_storage(with_ctrl, Some(&op_id));
                        }
                    }
                }
                patch_ui();
            }
        });
    }

    /// Refreshes `/v1/ui/studio/state` and `/v1/ui/studio/releases`.
    pub fn spawn_refresh_studio(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_studio_state_request(&origin)
                && let Ok((200, Some(dto))) = execute_api_json::<StudioStateDto>(&req).await
            {
                with_ctrl(&mut |c| {
                    let _ = apply_studio_state_response(c, epoch, &dto);
                });
            }
            if let Ok(rel_req) = build_studio_list_releases_request(&origin)
                && let Ok((200, Some(rel_dto))) =
                    execute_api_json::<StudioReleasesListDto>(&rel_req).await
            {
                with_ctrl(&mut |c| {
                    let _ = apply_studio_releases_response(c, epoch, &rel_dto.items);
                });
            }
            patch_ui();
        });
    }

    /// Refreshes `/v1/ui/artifacts` on demand when opening the Artifacts right panel.
    pub fn spawn_refresh_artifacts(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_list_artifacts_request(&origin, 50)
                && let Ok((200, Some(dto))) =
                    execute_api_json::<ArtifactListResponseDto>(&req).await
            {
                with_ctrl(&mut |c| {
                    let _ = apply_artifacts_response(c, epoch, &dto);
                });
                patch_ui();
            }
        });
    }

    /// Executes `client_core::Effect` commands against real browser APIs.
    pub fn spawn_execute_effects(
        effects: Vec<Effect>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        if effects.is_empty() {
            return;
        }
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            for effect in effects {
                let _handler_name = classify_effect_handler(&effect);
                match effect {
                    Effect::CancelAllInFlightRequests { reason } => {
                        close_sse_stream();
                        close_observe_ws();
                        with_ctrl(&mut |c| {
                            c.last_notice = Some(format!("Cancelled in-flight requests: {reason}"));
                        });
                    }
                    Effect::CloseSseStream => close_sse_stream(),
                    Effect::CloseBrowserObserveSocket => close_observe_ws(),
                    Effect::PurgeSecretStore => {
                        with_ctrl(&mut |c| {
                            c.state.session.csrf_token = None;
                        });
                    }
                    Effect::PurgeKvPrefix { prefix } => {
                        if let Some(win) = web_sys::window()
                            && let Ok(storage) =
                                Reflect::get(&win, &JsValue::from_str("sessionStorage"))
                            && storage.is_object()
                            && let Ok(keys_arr) =
                                Object::keys(&storage.clone().into()).dyn_into::<Array>()
                            && let Ok(remove_fn) =
                                Reflect::get(&storage, &JsValue::from_str("removeItem"))
                            && let Ok(func) = remove_fn.dyn_into::<js_sys::Function>()
                        {
                            for idx in 0..keys_arr.length() {
                                if let Some(key) = keys_arr.get(idx).as_string()
                                    && key.starts_with(&prefix)
                                {
                                    let _ = func.call1(&storage, &JsValue::from_str(&key));
                                }
                            }
                        }
                    }
                    Effect::RevokeObjectUrls { urls } => revoke_object_urls(&urls),
                    Effect::FetchChannelMessages {
                        session_epoch,
                        channel_id,
                        before,
                        after,
                        ..
                    } => {
                        let preserve_older = before.is_some();
                        let query = MessagePageQuery {
                            before,
                            after,
                            limit: Some(50),
                        };
                        if let Ok(req) = build_list_messages_request(&origin, &channel_id, &query)
                            && let Ok((200, Some(page))) =
                                execute_api_json::<MessagePageDto>(&req).await
                        {
                            let now = ws_now_ms();
                            let mut settled_ops = Vec::new();
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(session_epoch)
                                    && c.state.chat.channel_id.as_deref()
                                        == Some(channel_id.as_str())
                                {
                                    settled_ops = reconcile_unresolved_from_messages_page(
                                        c,
                                        &page.items,
                                        now,
                                    );
                                }
                                let _ = apply_messages_page_response(
                                    c,
                                    session_epoch,
                                    &channel_id,
                                    &page,
                                    preserve_older,
                                );
                            });
                            for op_id in settled_ops {
                                let _ = persist_unresolved_idempotency_to_storage(
                                    with_ctrl,
                                    Some(&op_id),
                                );
                            }
                            patch_ui();
                        } else {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(session_epoch) {
                                    c.state.chat.authoritative_resync_pending = false;
                                }
                            });
                        }
                    }
                    Effect::CreatePersonalChatAndPostMessage {
                        session_epoch,
                        chat_id: provisional_chat_id,
                        channel_id: _provisional_channel_id,
                        content,
                        model,
                        artifact_ids,
                        idempotency_key,
                        logical_op_id,
                    } => {
                        let mut csrf = None;
                        with_ctrl(&mut |c| {
                            csrf = c.csrf_token_str().map(str::to_owned);
                        });
                        // Persist Pending message lock before network dispatch so reload/multi-tab
                        // sees the unresolved idempotency entry immediately; fail-closed if storage fails.
                        if let Err(reason) =
                            persist_unresolved_idempotency_to_storage(with_ctrl, None)
                        {
                            with_ctrl(&mut |c| {
                                c.last_notice = Some(reason.clone());
                            });
                            patch_ui();
                            continue;
                        }
                        let title: String = content.chars().take(48).collect();
                        let create_req = CreatePersonalChatRequest {
                            title: if title.trim().is_empty() {
                                "New Chat".to_owned()
                            } else {
                                title
                            },
                            ..CreatePersonalChatRequest::default()
                        };
                        match build_create_chat_request(&origin, csrf.as_deref(), &create_req) {
                            Err(err) => {
                                settle_chat_message_idempotency_definitive(
                                    with_ctrl,
                                    &logical_op_id,
                                    err.to_string(),
                                );
                            }
                            Ok(req) => match execute_api_json::<PersonalChatEnvelope>(&req).await {
                                Ok((status, Some(env))) if (200..300).contains(&status) => {
                                    let real_chat_id = env.chat.id.clone();
                                    let ch_id = env
                                        .chat
                                        .default_channel_id
                                        .clone()
                                        .unwrap_or_else(|| format!("ch-{real_chat_id}"));
                                    with_ctrl(&mut |c| {
                                        if c.state
                                            .session
                                            .scope
                                            .matches_session_epoch(session_epoch)
                                        {
                                            c.state.navigation.personal_chats.retain(|x| {
                                                x.chat_id != provisional_chat_id
                                                    && x.chat_id != real_chat_id
                                            });
                                            c.state.navigation.personal_chats.insert(
                                                0,
                                                PersonalChatSummary {
                                                    chat_id: real_chat_id.clone(),
                                                    channel_id: ch_id.clone(),
                                                    title: env.chat.title.clone(),
                                                    pinned: env.chat.pinned,
                                                    archived: env.chat.archived,
                                                    updated_at: env
                                                        .chat
                                                        .updated_at
                                                        .clone()
                                                        .unwrap_or_default(),
                                                },
                                            );
                                            c.state.navigation.section =
                                                PrimarySection::PersonalChat {
                                                    chat_id: real_chat_id.clone(),
                                                    channel_id: ch_id.clone(),
                                                };
                                            c.state.chat.channel_id = Some(ch_id.clone());
                                        }
                                    });
                                    if let Some(win) = web_sys::window() {
                                        set_programmatic_hash(
                                            &win,
                                            &format!("#/chat/{real_chat_id}"),
                                        );
                                    }
                                    let send_req = SendMessageRequest {
                                        content,
                                        model,
                                        artifact_ids,
                                        idempotency_key: Some(idempotency_key.clone()),
                                        dispatch_task: Some(true),
                                        reply_to_message_id: None,
                                        referenced_channel_ids: Vec::new(),
                                        referenced_message_ids: Vec::new(),
                                    };
                                    match build_post_message_request(
                                        &origin,
                                        csrf.as_deref(),
                                        &ch_id,
                                        &idempotency_key,
                                        &send_req,
                                    ) {
                                        Err(err) => {
                                            settle_chat_message_idempotency_definitive(
                                                with_ctrl,
                                                &logical_op_id,
                                                err.to_string(),
                                            );
                                        }
                                        Ok(msg_req) => {
                                            match execute_api_json::<SendMessageResponse>(&msg_req)
                                                .await
                                            {
                                                Ok((mstatus, Some(resp)))
                                                    if (200..300).contains(&mstatus) =>
                                                {
                                                    settle_chat_message_idempotency_succeeded(
                                                        with_ctrl,
                                                        &logical_op_id,
                                                    );
                                                    with_ctrl(&mut |c| {
                                                        if c.state
                                                            .session
                                                            .scope
                                                            .matches_session_epoch(session_epoch)
                                                        {
                                                            c.state.chat.remove_message_by_id(
                                                                &logical_op_id,
                                                            );
                                                            c.state.chat.upsert_message(
                                                                dto_to_chat_message(&resp.message),
                                                            );
                                                        }
                                                    });
                                                }
                                                Ok((mstatus, None))
                                                    if (200..300).contains(&mstatus) =>
                                                {
                                                    settle_chat_message_idempotency_unknown(
                                                        with_ctrl,
                                                        &logical_op_id,
                                                        format!(
                                                            "HTTP {mstatus} missing message payload"
                                                        ),
                                                    );
                                                }
                                                Ok((mstatus, _)) => {
                                                    settle_chat_message_idempotency_http_error(
                                                        with_ctrl,
                                                        &logical_op_id,
                                                        mstatus,
                                                        "post message rejected",
                                                    );
                                                }
                                                Err(err) => {
                                                    settle_chat_message_idempotency_unknown(
                                                        with_ctrl,
                                                        &logical_op_id,
                                                        err,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    patch_ui();
                                    spawn_sse_stream(
                                        origin.clone(),
                                        session_epoch,
                                        ch_id,
                                        with_ctrl,
                                        patch_ui,
                                    );
                                }
                                Ok((status, None)) if (200..300).contains(&status) => {
                                    settle_chat_message_idempotency_unknown(
                                        with_ctrl,
                                        &logical_op_id,
                                        format!("HTTP {status} missing chat payload"),
                                    );
                                }
                                Ok((status, _)) => {
                                    settle_chat_message_idempotency_http_error(
                                        with_ctrl,
                                        &logical_op_id,
                                        status,
                                        "create personal chat rejected",
                                    );
                                }
                                Err(err) => {
                                    settle_chat_message_idempotency_unknown(
                                        with_ctrl,
                                        &logical_op_id,
                                        err,
                                    );
                                }
                            },
                        }
                    }
                    Effect::PostMessage {
                        session_epoch,
                        channel_id,
                        thread_id,
                        content,
                        model,
                        artifact_ids,
                        idempotency_key,
                        logical_op_id,
                    } => {
                        let mut csrf = None;
                        with_ctrl(&mut |c| {
                            csrf = c.csrf_token_str().map(str::to_owned);
                        });
                        // Persist Pending message lock before network dispatch so reload/multi-tab
                        // sees the unresolved idempotency entry immediately; fail-closed if storage fails.
                        if let Err(reason) =
                            persist_unresolved_idempotency_to_storage(with_ctrl, None)
                        {
                            with_ctrl(&mut |c| {
                                c.last_notice = Some(reason.clone());
                            });
                            patch_ui();
                            continue;
                        }
                        let send_req = SendMessageRequest {
                            content,
                            model,
                            artifact_ids,
                            idempotency_key: Some(idempotency_key.clone()),
                            dispatch_task: Some(true),
                            reply_to_message_id: None,
                            referenced_channel_ids: Vec::new(),
                            referenced_message_ids: Vec::new(),
                        };
                        let req_res = match thread_id.as_deref() {
                            Some(tid) => validate_segment(tid).and_then(|clean_tid| {
                                let clean_idem = validate_header_value(&idempotency_key)?;
                                let path = routes::route_ui_thread_messages(&clean_tid, None);
                                let mut plan = build_same_origin_fetch_plan(
                                    &origin,
                                    &path,
                                    HttpMethod::Post,
                                    csrf.as_deref(),
                                )?;
                                plan.headers
                                    .insert("Idempotency-Key".to_owned(), clean_idem);
                                let body = serde_json::to_string(&send_req).map_err(|e| {
                                    BrowserAdapterError::InvalidHeaderValue(e.to_string())
                                })?;
                                Ok(WebApiRequest::from_plan(plan, Some(body)))
                            }),
                            None => build_post_message_request(
                                &origin,
                                csrf.as_deref(),
                                &channel_id,
                                &idempotency_key,
                                &send_req,
                            ),
                        };
                        match req_res {
                            Err(err) => {
                                settle_chat_message_idempotency_definitive(
                                    with_ctrl,
                                    &logical_op_id,
                                    err.to_string(),
                                );
                            }
                            Ok(req) => match execute_api_json::<SendMessageResponse>(&req).await {
                                Ok((status, Some(resp))) if (200..300).contains(&status) => {
                                    settle_chat_message_idempotency_succeeded(
                                        with_ctrl,
                                        &logical_op_id,
                                    );
                                    with_ctrl(&mut |c| {
                                        if c.state
                                            .session
                                            .scope
                                            .matches_session_epoch(session_epoch)
                                        {
                                            c.state.chat.remove_message_by_id(&logical_op_id);
                                            c.state
                                                .chat
                                                .upsert_message(dto_to_chat_message(&resp.message));
                                        }
                                    });
                                    patch_ui();
                                    spawn_sse_stream(
                                        origin.clone(),
                                        session_epoch,
                                        channel_id,
                                        with_ctrl,
                                        patch_ui,
                                    );
                                }
                                Ok((status, None)) if (200..300).contains(&status) => {
                                    settle_chat_message_idempotency_unknown(
                                        with_ctrl,
                                        &logical_op_id,
                                        format!("HTTP {status} missing message payload"),
                                    );
                                }
                                Ok((status, _)) => {
                                    settle_chat_message_idempotency_http_error(
                                        with_ctrl,
                                        &logical_op_id,
                                        status,
                                        "post message rejected",
                                    );
                                }
                                Err(err) => {
                                    settle_chat_message_idempotency_unknown(
                                        with_ctrl,
                                        &logical_op_id,
                                        err,
                                    );
                                }
                            },
                        }
                    }
                    Effect::ConnectSseStream {
                        session_epoch,
                        channel_id,
                        ..
                    } => {
                        spawn_sse_stream(
                            origin.clone(),
                            session_epoch,
                            channel_id,
                            with_ctrl,
                            patch_ui,
                        );
                    }
                    Effect::ReloadFullSnapshot { session_epoch, .. } => {
                        restore_unresolved_idempotency_from_storage(with_ctrl);
                        fetch_initial_workspace_data(&origin, session_epoch, with_ctrl, patch_ui)
                            .await;
                    }
                    Effect::PostApprovalDecision {
                        session_epoch,
                        approval_id,
                        decision,
                        request_sha256,
                        record_version,
                        goal_revision,
                        idempotency_key,
                        logical_op_id,
                    } => {
                        let mut csrf = None;
                        with_ctrl(&mut |c| {
                            csrf = c.csrf_token_str().map(str::to_owned);
                            let actor_user_id =
                                c.state.session.scope.account_id.clone().unwrap_or_default();
                            let _ = record_approval_expectation(
                                c,
                                &logical_op_id,
                                client_core::ApprovalDecisionExpectation {
                                    approval_id: approval_id.clone(),
                                    requested_decision: normalize_approval_decision(&decision)
                                        .to_owned(),
                                    expected_record_version: record_version,
                                    request_sha256: request_sha256.clone(),
                                    actor_user_id,
                                },
                            );
                        });
                        let _ = goal_revision;
                        let now_ms = web_sys::window()
                            .and_then(|w| w.performance())
                            .map(|p| p.now() as u64)
                            .unwrap_or(0);
                        // Persist Pending approval lock before network dispatch so in-flight
                        // reload or multi-tab sees the unresolved lock immediately; fail-closed if storage fails.
                        if let Err(reason) =
                            persist_unresolved_idempotency_to_storage(with_ctrl, None)
                        {
                            with_ctrl(&mut |c| {
                                c.last_notice = Some(reason.clone());
                            });
                            patch_ui();
                            continue;
                        }
                        match build_backend_approval_decision_request(
                            &origin,
                            csrf.as_deref(),
                            &approval_id,
                            &decision,
                            &request_sha256,
                            record_version,
                            &idempotency_key,
                        ) {
                            Ok(req) => {
                                match execute_api_json::<ApprovalDecisionResponse>(&req).await {
                                    Ok((status, Some(_))) if (200..300).contains(&status) => {
                                        let res = if decision.eq_ignore_ascii_case("approve")
                                            || decision.eq_ignore_ascii_case("approved")
                                        {
                                            ApprovalSettleResult::ConfirmedApproved
                                        } else {
                                            ApprovalSettleResult::ConfirmedRejected
                                        };
                                        with_ctrl(&mut |c| {
                                            let _ = c.dispatch(Action::ApprovalDecisionSettled {
                                                session_epoch,
                                                approval_id: approval_id.clone(),
                                                logical_op_id: logical_op_id.clone(),
                                                result: res.clone(),
                                                now_ms,
                                            });
                                        });
                                    }
                                    Ok((409 | 410, _)) => {
                                        with_ctrl(&mut |c| {
                                            let _ = c.dispatch(Action::ApprovalDecisionSettled {
                                                session_epoch,
                                                approval_id: approval_id.clone(),
                                                logical_op_id: logical_op_id.clone(),
                                                result: ApprovalSettleResult::Expired,
                                                now_ms,
                                            });
                                        });
                                    }
                                    Ok((status, _)) => {
                                        with_ctrl(&mut |c| {
                                            apply_approval_outcome_unknown(
                                                c,
                                                session_epoch,
                                                &approval_id,
                                                &logical_op_id,
                                                &format!("HTTP {status} outcome unknown"),
                                                now_ms,
                                            );
                                        });
                                    }
                                    Err(err) => {
                                        with_ctrl(&mut |c| {
                                            apply_approval_outcome_unknown(
                                                c,
                                                session_epoch,
                                                &approval_id,
                                                &logical_op_id,
                                                &err,
                                                now_ms,
                                            );
                                        });
                                    }
                                }
                            }
                            Err(err) => {
                                with_ctrl(&mut |c| {
                                    apply_approval_outcome_unknown(
                                        c,
                                        session_epoch,
                                        &approval_id,
                                        &logical_op_id,
                                        &err.to_string(),
                                        now_ms,
                                    );
                                });
                            }
                        }
                        let _ = persist_unresolved_idempotency_to_storage(with_ctrl, None);
                        patch_ui();
                    }
                    Effect::RollbackStudioToLkg {
                        session_epoch,
                        release_id,
                    } => {
                        let mut csrf = None;
                        with_ctrl(&mut |c| {
                            csrf = c.csrf_token_str().map(str::to_owned);
                        });
                        let req_body = StudioRollbackRequest {
                            confirm_reauth: true,
                            target_release_id: release_id,
                        };
                        if let Ok(req) =
                            build_studio_rollback_request(&origin, csrf.as_deref(), &req_body)
                            && let Ok((200, Some(_))) =
                                execute_api_json::<StudioReleaseActionResponse>(&req).await
                        {
                            if let Ok(state_req) = build_studio_state_request(&origin)
                                && let Ok((200, Some(st))) =
                                    execute_api_json::<StudioStateDto>(&state_req).await
                            {
                                with_ctrl(&mut |c| {
                                    let _ = apply_studio_state_response(c, session_epoch, &st);
                                });
                            }
                            if let Ok(rel_req) = build_studio_list_releases_request(&origin)
                                && let Ok((200, Some(rel_dto))) =
                                    execute_api_json::<StudioReleasesListDto>(&rel_req).await
                            {
                                with_ctrl(&mut |c| {
                                    let _ = apply_studio_releases_response(
                                        c,
                                        session_epoch,
                                        &rel_dto.items,
                                    );
                                });
                            }
                            patch_ui();
                        }
                    }
                    Effect::PersistStudioRelease {
                        session_epoch,
                        draft_id,
                        artifact_sha256,
                    } => {
                        let mut csrf = None;
                        with_ctrl(&mut |c| {
                            csrf = c.csrf_token_str().map(str::to_owned);
                        });
                        let lifecycle_req = StudioLifecycleRequest {
                            expected_artifact_sha256: Some(artifact_sha256),
                        };
                        if let Ok(req) = build_studio_release_action_request(
                            &origin,
                            csrf.as_deref(),
                            &draft_id,
                            "activate",
                            &lifecycle_req,
                        ) && let Ok((status, _)) =
                            execute_api_json::<StudioReleaseActionResponse>(&req).await
                            && (200..300).contains(&status)
                            && let Ok(state_req) = build_studio_state_request(&origin)
                            && let Ok((200, Some(st))) =
                                execute_api_json::<StudioStateDto>(&state_req).await
                        {
                            with_ctrl(&mut |c| {
                                let _ = apply_studio_state_response(c, session_epoch, &st);
                            });
                            patch_ui();
                        }
                    }
                    Effect::FetchRemoteDevices { .. }
                    | Effect::FetchRemoteDeviceDetail { .. }
                    | Effect::StartRemoteDevicePairing { .. }
                    | Effect::ApproveRemoteDevicePairing { .. }
                    | Effect::ControlRemoteDevice { .. }
                    | Effect::UpdateRemoteDeviceConsent { .. }
                    | Effect::SubmitRemoteDeviceTask { .. } => {
                        // Server-mediated /v1/devices/* REST management via workspace hub.
                    }
                    Effect::EmitNotice { message } => {
                        with_ctrl(&mut |c| {
                            c.last_notice = Some(message.clone());
                        });
                        patch_ui();
                    }
                }
            }
        });
    }

    /// Real SSE streaming via `fetch("/v1/ui/channels/{id}/stream")` + `ReadableStreamDefaultReader`.
    pub fn spawn_sse_stream(
        origin: String,
        session_epoch: u64,
        channel_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let mut can_spawn = false;
        with_ctrl(&mut |c| {
            can_spawn = should_spawn_sse_for_channel(c, session_epoch, &channel_id);
        });
        if !can_spawn {
            return;
        }

        let prev_channel = ACTIVE_SSE.with(|s| s.borrow().channel_id.clone());
        if prev_channel.as_deref() != Some(channel_id.as_str()) {
            with_ctrl(&mut |c| {
                let rev = c.sse.state.revocation_epoch();
                c.sse = crate::browser_adapter::BrowserSseAdapter::new(c.sse.policy.clone(), rev);
            });
        }
        let generation = ACTIVE_SSE.with(|s| {
            let mut h = s.borrow_mut();
            h.cancel();
            h.channel_id = Some(channel_id.clone());
            h.generation
        });

        spawn_local(async move {
            let mut error_attempts: u32 = 0;
            let mut consecutive_idle_eofs: u32 = 0;
            loop {
                let mut should_continue = false;
                with_ctrl(&mut |c| {
                    should_continue = should_spawn_sse_for_channel(c, session_epoch, &channel_id);
                });
                let still_current = ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                if !still_current || !should_continue || error_attempts >= 60 {
                    return;
                }

                let mut stream_plan = None;
                let mut expected_stream_epoch = 0u64;
                with_ctrl(&mut |c| {
                    expected_stream_epoch = c.state.chat.stream_epoch;
                    stream_plan = c.sse.build_stream_request(&origin, &channel_id).ok();
                });
                let Some(plan) = stream_plan else {
                    return;
                };

                let Ok(resp) = execute_fetch_raw(&plan, None, None).await else {
                    let still_current = ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                    if !still_current {
                        return;
                    }
                    error_attempts = error_attempts.saturating_add(1);
                    let err_delay_ms =
                        (500i32.saturating_mul(1i32 << error_attempts.min(3))).min(4000);
                    let sleep_promise = js_sys::Promise::new(&mut |resolve, _reject| {
                        if let Some(win) = web_sys::window() {
                            let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                                &resolve,
                                err_delay_ms,
                            );
                        } else {
                            let _ = resolve.call0(&JsValue::UNDEFINED);
                        }
                    });
                    let _ = JsFuture::from(sleep_promise).await;
                    continue;
                };

                let still_current = ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                if !still_current {
                    if let Some(body) = resp.body()
                        && let Ok(reader) =
                            body.get_reader().dyn_into::<ReadableStreamDefaultReader>()
                    {
                        let _ = reader.cancel();
                    }
                    return;
                }

                let status = resp.status();
                let mut response_current = false;
                let mut action = BrowserSseAction::Connected;
                with_ctrl(&mut |c| {
                    response_current = is_sse_response_current(
                        c,
                        session_epoch,
                        &channel_id,
                        expected_stream_epoch,
                    );
                    if response_current {
                        c.sse_last_status = Some(status);
                        action = c.sse.on_http_status(status, generation);
                    }
                });
                if !response_current {
                    if let Some(body) = resp.body()
                        && let Ok(reader) =
                            body.get_reader().dyn_into::<ReadableStreamDefaultReader>()
                    {
                        let _ = reader.cancel();
                    }
                    return;
                }

                match action {
                    BrowserSseAction::FullResyncRequired => {
                        // 410 Gone: cursor expired -> full snapshot reload, then resume live stream
                        restore_unresolved_idempotency_from_storage(with_ctrl);
                        with_ctrl(&mut |c| {
                            c.sse_resync_count = c.sse_resync_count.saturating_add(1);
                            c.state.chat.begin_full_snapshot_resync();
                        });
                        fetch_initial_workspace_data(&origin, session_epoch, with_ctrl, patch_ui)
                            .await;
                        let still_current =
                            ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                        let mut still_target = false;
                        with_ctrl(&mut |c| {
                            still_target =
                                should_spawn_sse_for_channel(c, session_epoch, &channel_id);
                        });
                        if !still_current || !still_target {
                            return;
                        }
                        let query = MessagePageQuery {
                            before: None,
                            after: None,
                            limit: Some(50),
                        };
                        if let Ok(req) = build_list_messages_request(&origin, &channel_id, &query)
                            && let Ok((200, Some(page))) =
                                execute_api_json::<MessagePageDto>(&req).await
                        {
                            let still_current =
                                ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                            let mut still_target = false;
                            with_ctrl(&mut |c| {
                                still_target =
                                    should_spawn_sse_for_channel(c, session_epoch, &channel_id);
                            });
                            if !still_current || !still_target {
                                return;
                            }
                            let now = ws_now_ms();
                            let mut applied = false;
                            let mut settled_ops = Vec::new();
                            with_ctrl(&mut |c| {
                                if should_spawn_sse_for_channel(c, session_epoch, &channel_id) {
                                    settled_ops = reconcile_unresolved_from_messages_page(
                                        c,
                                        &page.items,
                                        now,
                                    );
                                    applied = apply_messages_page_response(
                                        c,
                                        session_epoch,
                                        &channel_id,
                                        &page,
                                        false,
                                    );
                                }
                            });
                            for op_id in settled_ops {
                                let _ = persist_unresolved_idempotency_to_storage(
                                    with_ctrl,
                                    Some(&op_id),
                                );
                            }
                            if applied {
                                patch_ui();
                            }
                        }
                        let sleep_promise = js_sys::Promise::new(&mut |resolve, _reject| {
                            if let Some(win) = web_sys::window() {
                                let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                                    &resolve, 250,
                                );
                            } else {
                                let _ = resolve.call0(&JsValue::UNDEFINED);
                            }
                        });
                        let _ = JsFuture::from(sleep_promise).await;
                        continue;
                    }
                    BrowserSseAction::NeedsReauth => {
                        if status == 403 {
                            with_ctrl(&mut |c| {
                                c.last_notice =
                                    Some("Channel stream access forbidden (403)".to_owned());
                            });
                            patch_ui();
                            return;
                        }
                        close_observe_ws();
                        let mut urls_to_revoke = Vec::new();
                        with_ctrl(&mut |c| {
                            let _ = c.dispatch(Action::LogoutAndPurge {
                                reason: Some("Session expired during SSE stream".to_owned()),
                            });
                            urls_to_revoke = c.purge_ephemeral_ui_state();
                            c.login_status_message =
                                "セッションが失効しました。再度ログインしてください。".to_owned();
                        });
                        if let Some(win) = web_sys::window() {
                            set_programmatic_hash(&win, "");
                        }
                        revoke_object_urls(&urls_to_revoke);
                        patch_ui();
                        return;
                    }
                    BrowserSseAction::ScheduleReconnect { delay_ms, .. } => {
                        with_ctrl(&mut |c| {
                            c.sse_reconnect_count = c.sse_reconnect_count.saturating_add(1);
                            c.last_notice =
                                Some(format!("SSE transient HTTP {status}; reconnecting"));
                        });
                        let wait_ms = (delay_ms.clamp(150, 1500)) as i32;
                        let sleep_promise = js_sys::Promise::new(&mut |resolve, _reject| {
                            if let Some(win) = web_sys::window() {
                                let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                                    &resolve, wait_ms,
                                );
                            } else {
                                let _ = resolve.call0(&JsValue::UNDEFINED);
                            }
                        });
                        let _ = JsFuture::from(sleep_promise).await;
                        continue;
                    }
                    BrowserSseAction::Connected => {
                        restore_unresolved_idempotency_from_storage(with_ctrl);
                    }
                    BrowserSseAction::RevokedStop { .. } | BrowserSseAction::Exhausted => {
                        patch_ui();
                        return;
                    }
                }

                let Some(body) = resp.body() else {
                    return;
                };
                let Ok(reader) = body.get_reader().dyn_into::<ReadableStreamDefaultReader>() else {
                    return;
                };
                ACTIVE_SSE.with(|s| {
                    let mut h = s.borrow_mut();
                    if h.generation == generation {
                        h.reader = Some(reader.clone());
                    }
                });

                let mut parser = SseParser::default();
                loop {
                    let still_current = ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                    if !still_current {
                        let _ = reader.cancel();
                        break;
                    }
                    let Ok(chunk_val) = JsFuture::from(reader.read()).await else {
                        break;
                    };
                    let still_current = ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                    let mut response_current = false;
                    with_ctrl(&mut |c| {
                        response_current = is_sse_response_current(
                            c,
                            session_epoch,
                            &channel_id,
                            expected_stream_epoch,
                        );
                    });
                    if !still_current || !response_current {
                        let _ = reader.cancel();
                        break;
                    }
                    let done = Reflect::get(&chunk_val, &JsValue::from_str("done"))
                        .ok()
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    if done {
                        break;
                    }
                    let Ok(value) = Reflect::get(&chunk_val, &JsValue::from_str("value")) else {
                        continue;
                    };
                    if value.is_undefined() || value.is_null() {
                        continue;
                    }
                    let bytes = Uint8Array::new(&value).to_vec();
                    if let Ok(frames) = parser.push_bytes(&bytes) {
                        let mut changed = false;
                        let mut needs_authoritative_snapshot = false;
                        let now_ms = web_sys::window()
                            .and_then(|w| w.performance())
                            .map(|p| p.now() as u64)
                            .unwrap_or(0);
                        for frame in frames {
                            with_ctrl(&mut |c| {
                                if let Ok(evt) = c.sse.on_frame(&frame, now_ms) {
                                    let res = apply_chat_sse_event_with_stream_epoch(
                                        c,
                                        session_epoch,
                                        expected_stream_epoch,
                                        &channel_id,
                                        evt,
                                    );
                                    if res.changed {
                                        changed = true;
                                    }
                                    if res.needs_authoritative_snapshot {
                                        needs_authoritative_snapshot = true;
                                    }
                                }
                            });
                        }
                        if changed {
                            consecutive_idle_eofs = 0;
                            patch_ui();
                        }
                        if needs_authoritative_snapshot {
                            let mut resync_effect: Option<Effect> = None;
                            with_ctrl(&mut |c| {
                                if is_sse_response_current(
                                    c,
                                    session_epoch,
                                    &channel_id,
                                    expected_stream_epoch,
                                ) && !c.state.chat.authoritative_resync_pending
                                {
                                    c.state.chat.authoritative_resync_pending = true;
                                    resync_effect = Some(Effect::FetchChannelMessages {
                                        session_epoch,
                                        channel_id: channel_id.clone(),
                                        thread_id: c.state.chat.thread_id.clone(),
                                        before: None,
                                        after: None,
                                    });
                                }
                            });
                            if let Some(eff) = resync_effect {
                                consecutive_idle_eofs = 0;
                                spawn_execute_effects(vec![eff], with_ctrl, patch_ui);
                            }
                        }
                    }
                }
                let still_current = ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                let mut should_continue = false;
                with_ctrl(&mut |c| {
                    should_continue = should_spawn_sse_for_channel(c, session_epoch, &channel_id);
                });
                if still_current && should_continue {
                    let query = MessagePageQuery {
                        before: None,
                        after: None,
                        limit: Some(50),
                    };
                    if let Ok(req) = build_list_messages_request(&origin, &channel_id, &query)
                        && let Ok((200, Some(page))) =
                            execute_api_json::<MessagePageDto>(&req).await
                    {
                        let still_current =
                            ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                        let mut still_target = false;
                        with_ctrl(&mut |c| {
                            still_target =
                                should_spawn_sse_for_channel(c, session_epoch, &channel_id);
                        });
                        if !still_current || !still_target {
                            return;
                        }
                        let now = ws_now_ms();
                        let mut settled_ops = Vec::new();
                        with_ctrl(&mut |c| {
                            if should_spawn_sse_for_channel(c, session_epoch, &channel_id) {
                                settled_ops =
                                    reconcile_unresolved_from_messages_page(c, &page.items, now);
                                let keep_older = c.state.chat.messages.len() > page.items.len();
                                let _ = apply_messages_page_response(
                                    c,
                                    session_epoch,
                                    &channel_id,
                                    &page,
                                    keep_older,
                                );
                            }
                        });
                        for op_id in settled_ops {
                            let _ =
                                persist_unresolved_idempotency_to_storage(with_ctrl, Some(&op_id));
                        }
                        patch_ui();
                    }
                    let still_current = ACTIVE_SSE.with(|s| s.borrow().generation == generation);
                    let mut still_target = false;
                    with_ctrl(&mut |c| {
                        still_target = should_spawn_sse_for_channel(c, session_epoch, &channel_id);
                    });
                    if !still_current || !still_target {
                        return;
                    }
                    error_attempts = 0;
                    let idle_delay_ms =
                        (500i32.saturating_mul(1i32 << consecutive_idle_eofs.min(3))).min(4000);
                    consecutive_idle_eofs = consecutive_idle_eofs.saturating_add(1);
                    let sleep_promise = js_sys::Promise::new(&mut |resolve, _reject| {
                        if let Some(win) = web_sys::window() {
                            let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                                &resolve,
                                idle_delay_ms,
                            );
                        } else {
                            let _ = resolve.call0(&JsValue::UNDEFINED);
                        }
                    });
                    let _ = JsFuture::from(sleep_promise).await;
                    continue;
                }
                break;
            }
        });
    }

    /// Connects a fail-closed `wss://` (or loopback `ws://`) Browser Live Observation socket.
    /// Always refuses when `production_hard_off` is true.
    pub fn connect_observe_ws(
        ws_url: &str,
        ticket: &str,
        task_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) -> Result<(), BrowserAdapterError> {
        let mut plan_res = Err(BrowserAdapterError::ObserveHardOff);
        with_ctrl(&mut |c| {
            plan_res = BrowserObserveAdapter::build_connect_plan(
                ws_url,
                ticket,
                &c.state.browser_observe,
                &c.state.session.capabilities,
            );
        });
        let plan = plan_res?;

        close_observe_ws();

        let protocols = Array::new();
        for proto in plan.subprotocol.header_value().split(',') {
            let trimmed = proto.trim();
            if !trimmed.is_empty() {
                protocols.push(&JsValue::from_str(trimmed));
            }
        }
        let ws = WebSocket::new_with_str_sequence(&plan.url, &protocols)
            .map_err(|e| BrowserAdapterError::ObserveProtocol(format!("WebSocket::new: {e:?}")))?;
        ws.set_binary_type(BinaryType::Arraybuffer);

        let mut expected_epoch = 0u64;
        with_ctrl(&mut |c| {
            expected_epoch = c.state.session.scope.session_epoch;
        });
        let task_for_msg = task_id.clone();
        let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |ev: MessageEvent| {
            let data = ev.data();
            if let Ok(abuf) = data.clone().dyn_into::<ArrayBuffer>() {
                let bytes = Uint8Array::new(&abuf).to_vec();
                let mut stale_or_revoked = false;
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch != expected_epoch {
                        stale_or_revoked = true;
                        c.state.browser_observe.wipe();
                        return;
                    }
                    let rev = c.state.session.scope.revocation_epoch;
                    let _ = BrowserObserveAdapter::decode_and_ingest_binary_frame(
                        &mut c.state.browser_observe,
                        &task_for_msg,
                        rev,
                        &bytes,
                    );
                });
                if stale_or_revoked {
                    close_observe_ws();
                }
                patch_ui();
            } else if let Some(text) = data.as_string()
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
                && let Some(state_str) = val
                    .get("state")
                    .or_else(|| val.get("status"))
                    .and_then(|v| v.as_str())
            {
                let mut should_close = false;
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch != expected_epoch {
                        should_close = true;
                        c.state.browser_observe.wipe();
                        return;
                    }
                    let wipe_flag = val
                        .get("wipeFrame")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if wipe_flag {
                        c.state.browser_observe.wipe();
                    }
                    let _ = c.handle_observe_status(state_str);
                    if state_str.eq_ignore_ascii_case("REVOKED")
                        || state_str.eq_ignore_ascii_case("PRIVACY_BLOCKED")
                    {
                        c.state.browser_observe.wipe();
                        should_close = true;
                    }
                });
                if should_close {
                    close_observe_ws();
                }
                patch_ui();
            }
        });
        ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

        let on_error = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == expected_epoch {
                    c.state.browser_observe.wipe();
                    let _ = c.handle_observe_status("DISCONNECTED");
                }
            });
            patch_ui();
        });
        ws.set_onerror(Some(on_error.as_ref().unchecked_ref()));

        let on_close = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == expected_epoch {
                    c.state.browser_observe.wipe();
                    let _ = c.handle_observe_status("DISCONNECTED");
                }
            });
            patch_ui();
        });
        ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));

        ACTIVE_OBSERVE_WS.with(|slot| {
            *slot.borrow_mut() = Some(ObserveWsHandle {
                ws,
                _on_message: on_message,
                _on_error: on_error,
                _on_close: on_close,
            });
        });
        Ok(())
    }

    /// 3-Step Attachment Upload (`init` -> `chunks/{i}` -> `complete`).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_upload_attachment(
        pending_local_id: String,
        expected_channel_id: Option<String>,
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
        preview_object_url: Option<String>,
        idempotency_key: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let mark_failed = move |with_ctrl: ControllerAccessor,
                                patch_ui: fn(),
                                epoch: u64,
                                expected_channel: &Option<String>,
                                local_id: &str,
                                fname: &str,
                                preview_url: &Option<String>,
                                reason: String| {
            let mut updated = false;
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch != epoch
                    || &c.state.chat.channel_id != expected_channel
                {
                    return;
                }
                if let Some(d) = c
                    .state
                    .chat
                    .attachments
                    .iter_mut()
                    .find(|d| d.local_id == local_id)
                {
                    d.status = client_core::AttachmentUploadStatus::Failed {
                        reason: reason.clone(),
                    };
                    c.last_notice = Some(format!(
                        "添付「{fname}」のアップロードに失敗しました: {reason}"
                    ));
                    updated = true;
                }
            });
            if updated {
                patch_ui();
            } else if let Some(url) = preview_url {
                revoke_object_urls(std::slice::from_ref(url));
            }
        };
        spawn_local(async move {
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let Ok(origin) = app_origin() else {
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    "アプリのオリジンを取得できませんでした".to_owned(),
                );
                return;
            };
            let idem_handle = if idempotency_key.trim().is_empty() {
                let file_sha = sha256_hex(&bytes);
                let logical_id = build_chat_upload_logical_id(&file_name, &file_sha);
                let Ok(handle) = ws_idem_begin(
                    with_ctrl,
                    &logical_id,
                    client_core::OperationKind::UploadInit,
                    &bytes,
                ) else {
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        "アップロードの初期化に失敗しました".to_owned(),
                    );
                    return;
                };
                Some(handle)
            } else {
                None
            };
            let eff_idem = idem_handle
                .as_ref()
                .map(|h| h.key.as_str())
                .unwrap_or(idempotency_key.as_str());
            let Ok(init_req) = build_attachment_upload_init_request(
                &origin,
                csrf.as_deref(),
                &file_name,
                &media_type,
                &bytes,
                eff_idem,
            ) else {
                if let Some(ref handle) = idem_handle {
                    ws_idem_settle(
                        with_ctrl,
                        handle,
                        WsIdemSettlement::FailedRetryable {
                            http_status: None,
                            reason: "attachment upload init request build failed".to_owned(),
                        },
                    );
                }
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    "アップロード初期化リクエストの生成に失敗しました".to_owned(),
                );
                return;
            };
            let init_resp = match execute_api_json::<AttachmentUploadInitResponse>(&init_req).await
            {
                Ok((status, Some(resp))) if (200..300).contains(&status) => resp,
                Ok((status, None)) if (200..300).contains(&status) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                http_status: status,
                                reason: "attachment upload init missing body".to_owned(),
                            },
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        format!("HTTP {status} (空レスポンス)"),
                    );
                    return;
                }
                Ok((status, _)) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            handle,
                            status,
                            "attachment upload init rejected",
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        format_upload_http_error(status, "アップロード初期化失敗"),
                    );
                    return;
                }
                Err(err) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::Unknown {
                                reason: err.clone(),
                            },
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        err,
                    );
                    return;
                }
            };
            const MAX_CHUNK_ATTEMPTS: u32 = 3;
            let chunk_size = init_resp.effective_chunk_bytes();
            let chunks = split_attachment_chunks(&bytes, Some(chunk_size));
            let mut uploaded_bytes = 0u64;
            for (idx, chunk) in chunks.iter().enumerate() {
                let idx_u32 = idx as u32;
                if init_resp.is_chunk_received(idx_u32, chunk_size) {
                    uploaded_bytes = uploaded_bytes.saturating_add(chunk.len() as u64);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.chat.channel_id == expected_channel_id
                            && let Some(existing) = c
                                .state
                                .chat
                                .attachments
                                .iter_mut()
                                .find(|d| d.local_id == pending_local_id)
                        {
                            existing.upload_id = Some(init_resp.upload_id.clone());
                            existing.progress_bytes = uploaded_bytes;
                        }
                    });
                    continue;
                }
                let Ok(chunk_plan) = build_attachment_upload_chunk_plan(
                    &origin,
                    csrf.as_deref(),
                    &init_resp.upload_id,
                    idx_u32,
                    chunk,
                ) else {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::FailedRetryable {
                                http_status: None,
                                reason: "attachment chunk request build failed".to_owned(),
                            },
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        "チャンク送信リクエストの生成に失敗しました".to_owned(),
                    );
                    return;
                };
                let mut attempt = 0u32;
                loop {
                    attempt += 1;
                    match execute_fetch_raw(&chunk_plan, None, Some(chunk)).await {
                        Ok(resp) if (200..300).contains(&resp.status()) => break,
                        Ok(resp)
                            if attempt < MAX_CHUNK_ATTEMPTS
                                && is_retryable_upload_status(resp.status()) =>
                        {
                            gloo_sleep_ms(300 * attempt as i32).await;
                        }
                        Ok(resp) => {
                            let st = resp.status();
                            if let Some(ref handle) = idem_handle {
                                ws_idem_settle_http_error(
                                    with_ctrl,
                                    handle,
                                    st,
                                    "attachment chunk rejected",
                                );
                            }
                            mark_failed(
                                with_ctrl,
                                patch_ui,
                                epoch,
                                &expected_channel_id,
                                &pending_local_id,
                                &file_name,
                                &preview_object_url,
                                format_upload_http_error(st, "チャンク送信失敗"),
                            );
                            return;
                        }
                        Err(_) if attempt < MAX_CHUNK_ATTEMPTS => {
                            gloo_sleep_ms(300 * attempt as i32).await;
                        }
                        Err(_) => {
                            if let Some(ref handle) = idem_handle {
                                ws_idem_settle(
                                    with_ctrl,
                                    handle,
                                    WsIdemSettlement::Unknown {
                                        reason: "attachment chunk network error".to_owned(),
                                    },
                                );
                            }
                            mark_failed(
                                with_ctrl,
                                patch_ui,
                                epoch,
                                &expected_channel_id,
                                &pending_local_id,
                                &file_name,
                                &preview_object_url,
                                "チャンク送信中にネットワークエラーが発生しました".to_owned(),
                            );
                            return;
                        }
                    }
                }
                uploaded_bytes = uploaded_bytes.saturating_add(chunk.len() as u64);
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.chat.channel_id == expected_channel_id
                        && let Some(existing) = c
                            .state
                            .chat
                            .attachments
                            .iter_mut()
                            .find(|d| d.local_id == pending_local_id)
                    {
                        existing.upload_id = Some(init_resp.upload_id.clone());
                        existing.progress_bytes = uploaded_bytes;
                    }
                });
                patch_ui();
            }
            let Ok(complete_req) = build_attachment_upload_complete_request(
                &origin,
                csrf.as_deref(),
                &init_resp.upload_id,
            ) else {
                if let Some(ref handle) = idem_handle {
                    ws_idem_settle(
                        with_ctrl,
                        handle,
                        WsIdemSettlement::FailedRetryable {
                            http_status: None,
                            reason: "attachment complete request build failed".to_owned(),
                        },
                    );
                }
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    "アップロード完了リクエストの生成に失敗しました".to_owned(),
                );
                return;
            };
            let mut complete_attempt = 0u32;
            let complete_res = loop {
                complete_attempt += 1;
                let res = execute_api_json::<AttachmentUploadCompleteResponse>(&complete_req).await;
                let retryable = match &res {
                    Ok((st, _)) => is_retryable_upload_status(*st),
                    Err(_) => true,
                };
                if retryable && complete_attempt < MAX_CHUNK_ATTEMPTS {
                    gloo_sleep_ms(300 * complete_attempt as i32).await;
                    continue;
                }
                break res;
            };
            match &complete_res {
                Ok((cstatus, Some(_))) if (200..300).contains(cstatus) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(with_ctrl, handle, WsIdemSettlement::Succeeded);
                    }
                }
                Ok((cstatus, None)) if (200..300).contains(cstatus) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                http_status: *cstatus,
                                reason: "attachment upload complete missing body".to_owned(),
                            },
                        );
                    }
                }
                Ok((cstatus, _)) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            handle,
                            *cstatus,
                            "attachment upload complete rejected",
                        );
                    }
                }
                Err(err) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::Unknown {
                                reason: err.clone(),
                            },
                        );
                    }
                }
            }
            if let Ok((cstatus, Some(ref done))) = complete_res
                && (200..300).contains(&cstatus)
            {
                let mut updated_in_place = false;
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch != epoch
                        || c.state.chat.channel_id != expected_channel_id
                    {
                        return;
                    }
                    if let Some(existing) = c
                        .state
                        .chat
                        .attachments
                        .iter_mut()
                        .find(|d| d.local_id == pending_local_id)
                    {
                        existing.local_id = init_resp.upload_id.clone();
                        existing.sha256 = done.sha256.clone();
                        existing.upload_id = Some(init_resp.upload_id.clone());
                        existing.artifact_id = Some(done.artifact_id.clone());
                        existing.progress_bytes = bytes.len() as u64;
                        existing.status = client_core::AttachmentUploadStatus::Completed;
                        c.state.activity.artifacts.insert(
                            done.artifact_id.clone(),
                            ArtifactItem {
                                artifact_id: done.artifact_id.clone(),
                                file_name: file_name.clone(),
                                mime_type: media_type.clone(),
                                byte_length: bytes.len() as u64,
                                preview_state: ArtifactPreviewState::NotLoaded,
                                download_state: ArtifactDownloadState::Idle,
                            },
                        );
                        updated_in_place = true;
                    }
                });
                if updated_in_place {
                    patch_ui();
                } else if let Some(ref url) = preview_object_url {
                    revoke_object_urls(std::slice::from_ref(url));
                }
            } else {
                let reason = match complete_res {
                    Ok((cstatus, None)) if (200..300).contains(&cstatus) => {
                        format!("HTTP {cstatus} (空レスポンス)")
                    }
                    Ok((cstatus, _)) => format_upload_http_error(cstatus, "アップロード完了失敗"),
                    Err(err) => err,
                };
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    reason,
                );
            }
        });
    }

    /// Reads a single `[start, end)` byte slice from a `web_sys::File` without loading
    /// the whole file into WASM linear memory.
    async fn read_file_slice_bytes(
        file: &web_sys::File,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, String> {
        let blob = file
            .slice_with_f64_and_f64(start as f64, end as f64)
            .map_err(|_| "ファイルスライスの作成に失敗しました".to_owned())?;
        let buf_val = JsFuture::from(blob.array_buffer())
            .await
            .map_err(|_| "ファイルスライスの読み込みに失敗しました".to_owned())?;
        Ok(js_sys::Uint8Array::new(&buf_val).to_vec())
    }

    /// Computes SHA-256 hex digest of a `web_sys::File` incrementally in `1 MiB` slices.
    async fn stream_file_sha256_hex(
        file: &web_sys::File,
        byte_length: u64,
    ) -> Result<String, String> {
        let mut hasher = client_transport::StreamingSha256::new();
        let step = MAX_ATTACHMENT_CHUNK_BYTES as u64;
        let mut offset = 0u64;
        while offset < byte_length {
            let end = offset.saturating_add(step).min(byte_length);
            let slice = read_file_slice_bytes(file, offset, end).await?;
            hasher.update(&slice);
            offset = end;
        }
        Ok(hasher.finalize_hex())
    }

    /// Executes 3-step attachment upload directly from a `web_sys::File` using streaming
    /// `File.slice()` reads + incremental `StreamingSha256` hashing, server-advertised chunk
    /// sizing, idempotent chunk resume, exponential-backoff retries, and live progress updates.
    fn is_upload_draft_active(
        with_ctrl: ControllerAccessor,
        epoch: u64,
        expected_ch: &Option<String>,
        local_id: &str,
    ) -> bool {
        let mut active = false;
        with_ctrl(&mut |c| {
            active = c.state.session.scope.session_epoch == epoch
                && &c.state.chat.channel_id == expected_ch
                && c.state
                    .chat
                    .attachments
                    .iter()
                    .any(|d| d.local_id == local_id);
        });
        active
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_upload_attachment_file(
        captured_epoch: u64,
        pending_local_id: String,
        expected_channel_id: Option<String>,
        file_name: String,
        media_type: String,
        file: web_sys::File,
        preview_object_url: Option<String>,
        idempotency_key: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let mark_failed = |with_ctrl: ControllerAccessor,
                           patch_ui: fn(),
                           epoch: u64,
                           expected_ch: &Option<String>,
                           local_id: &str,
                           fname: &str,
                           preview_url: &Option<String>,
                           reason: String| {
            let mut updated = false;
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch != epoch
                    || &c.state.chat.channel_id != expected_ch
                {
                    return;
                }
                if let Some(existing) = c
                    .state
                    .chat
                    .attachments
                    .iter_mut()
                    .find(|d| d.local_id == local_id)
                {
                    existing.status = client_core::AttachmentUploadStatus::Failed {
                        reason: reason.clone(),
                    };
                    c.last_notice = Some(format!(
                        "添付「{fname}」のアップロードに失敗しました ({reason})。"
                    ));
                    updated = true;
                }
            });
            if updated {
                patch_ui();
            } else if let Some(url) = preview_url {
                revoke_object_urls(std::slice::from_ref(url));
            }
        };

        spawn_local(async move {
            const MAX_ATTEMPTS: u32 = 3;
            let epoch = captured_epoch;
            if !is_upload_draft_active(with_ctrl, epoch, &expected_channel_id, &pending_local_id) {
                if let Some(ref url) = preview_object_url {
                    revoke_object_urls(std::slice::from_ref(url));
                }
                return;
            }
            let mut csrf = None;
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == epoch {
                    csrf = c.csrf_token_str().map(str::to_owned);
                }
            });
            let raw_size = file.size();
            let byte_length = if raw_size.is_finite() && raw_size >= 0.0 {
                raw_size as u64
            } else {
                0
            };
            if byte_length == 0 {
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    "空ファイルはアップロードできません".to_owned(),
                );
                return;
            }
            let Ok(origin) = app_origin() else {
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    "アプリのオリジンを取得できませんでした".to_owned(),
                );
                return;
            };

            let file_sha = match stream_file_sha256_hex(&file, byte_length).await {
                Ok(h) => h,
                Err(err) => {
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        err,
                    );
                    return;
                }
            };

            // Verify draft is still alive and in the same session/channel after hashing.
            if !is_upload_draft_active(with_ctrl, epoch, &expected_channel_id, &pending_local_id) {
                if let Some(ref url) = preview_object_url {
                    revoke_object_urls(std::slice::from_ref(url));
                }
                return;
            }

            let idem_handle = if idempotency_key.trim().is_empty() {
                let logical_id = build_chat_upload_logical_id(&file_name, &file_sha);
                let payload_fp = format!("{file_name}:{media_type}:{byte_length}:{file_sha}");
                let Ok(handle) = ws_idem_begin(
                    with_ctrl,
                    &logical_id,
                    client_core::OperationKind::UploadInit,
                    payload_fp.as_bytes(),
                ) else {
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        "アップロードの初期化に失敗しました".to_owned(),
                    );
                    return;
                };
                Some(handle)
            } else {
                None
            };
            let eff_idem = idem_handle
                .as_ref()
                .map(|h| h.key.as_str())
                .unwrap_or(idempotency_key.as_str());

            let Ok(init_req) = build_attachment_upload_init_request_with_meta(
                &origin,
                csrf.as_deref(),
                &file_name,
                &media_type,
                byte_length,
                &file_sha,
                eff_idem,
            ) else {
                if let Some(ref handle) = idem_handle {
                    ws_idem_settle(
                        with_ctrl,
                        handle,
                        WsIdemSettlement::FailedRetryable {
                            http_status: None,
                            reason: "attachment upload init request build failed".to_owned(),
                        },
                    );
                }
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    "アップロード初期化リクエストの生成に失敗しました".to_owned(),
                );
                return;
            };

            let mut init_attempt = 0u32;
            let init_res = loop {
                init_attempt += 1;
                let res = execute_api_json::<AttachmentUploadInitResponse>(&init_req).await;
                let retryable = match &res {
                    Ok((st, _)) => is_retryable_upload_status(*st),
                    Err(_) => true,
                };
                if retryable && init_attempt < MAX_ATTEMPTS {
                    gloo_sleep_ms(300 * init_attempt as i32).await;
                    continue;
                }
                break res;
            };

            let init_resp = match init_res {
                Ok((status, Some(resp))) if (200..300).contains(&status) => resp,
                Ok((status, None)) if (200..300).contains(&status) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                http_status: status,
                                reason: "attachment upload init missing body".to_owned(),
                            },
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        format!("HTTP {status} (空レスポンス)"),
                    );
                    return;
                }
                Ok((status, _)) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            handle,
                            status,
                            "attachment upload init rejected",
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        format_upload_http_error(status, "アップロード初期化失敗"),
                    );
                    return;
                }
                Err(err) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::Unknown {
                                reason: err.clone(),
                            },
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        err,
                    );
                    return;
                }
            };

            let chunk_size = init_resp.effective_chunk_bytes();
            let chunk_size_u64 = chunk_size as u64;
            let total_chunks = byte_length.div_ceil(chunk_size_u64);
            let mut uploaded_bytes = 0u64;

            for idx in 0..total_chunks {
                if !is_upload_draft_active(
                    with_ctrl,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                ) {
                    if let Some(ref url) = preview_object_url {
                        revoke_object_urls(std::slice::from_ref(url));
                    }
                    return;
                }
                let start = idx.saturating_mul(chunk_size_u64);
                let end = start.saturating_add(chunk_size_u64).min(byte_length);
                let slice_len = end.saturating_sub(start);
                let Ok(idx_u32) = u32::try_from(idx) else {
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        "チャンク数が上限を超えました".to_owned(),
                    );
                    return;
                };

                if init_resp.is_chunk_received(idx_u32, chunk_size) {
                    uploaded_bytes = uploaded_bytes.saturating_add(slice_len);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.chat.channel_id == expected_channel_id
                            && let Some(existing) = c
                                .state
                                .chat
                                .attachments
                                .iter_mut()
                                .find(|d| d.local_id == pending_local_id)
                        {
                            existing.upload_id = Some(init_resp.upload_id.clone());
                            existing.progress_bytes = uploaded_bytes;
                        }
                    });
                    continue;
                }

                let chunk_bytes = match read_file_slice_bytes(&file, start, end).await {
                    Ok(b) => b,
                    Err(err) => {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::FailedRetryable {
                                    http_status: None,
                                    reason: err.clone(),
                                },
                            );
                        }
                        mark_failed(
                            with_ctrl,
                            patch_ui,
                            epoch,
                            &expected_channel_id,
                            &pending_local_id,
                            &file_name,
                            &preview_object_url,
                            err,
                        );
                        return;
                    }
                };

                let Ok(chunk_plan) = build_attachment_upload_chunk_plan(
                    &origin,
                    csrf.as_deref(),
                    &init_resp.upload_id,
                    idx_u32,
                    &chunk_bytes,
                ) else {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::FailedRetryable {
                                http_status: None,
                                reason: "attachment chunk request build failed".to_owned(),
                            },
                        );
                    }
                    mark_failed(
                        with_ctrl,
                        patch_ui,
                        epoch,
                        &expected_channel_id,
                        &pending_local_id,
                        &file_name,
                        &preview_object_url,
                        "チャンク送信リクエストの生成に失敗しました".to_owned(),
                    );
                    return;
                };

                let mut attempt = 0u32;
                loop {
                    attempt += 1;
                    match execute_fetch_raw(&chunk_plan, None, Some(&chunk_bytes)).await {
                        Ok(resp) if (200..300).contains(&resp.status()) => break,
                        Ok(resp)
                            if attempt < MAX_ATTEMPTS
                                && is_retryable_upload_status(resp.status()) =>
                        {
                            gloo_sleep_ms(300 * attempt as i32).await;
                            if !is_upload_draft_active(
                                with_ctrl,
                                epoch,
                                &expected_channel_id,
                                &pending_local_id,
                            ) {
                                if let Some(ref url) = preview_object_url {
                                    revoke_object_urls(std::slice::from_ref(url));
                                }
                                return;
                            }
                        }
                        Ok(resp) => {
                            let st = resp.status();
                            if let Some(ref handle) = idem_handle {
                                ws_idem_settle_http_error(
                                    with_ctrl,
                                    handle,
                                    st,
                                    "attachment chunk rejected",
                                );
                            }
                            mark_failed(
                                with_ctrl,
                                patch_ui,
                                epoch,
                                &expected_channel_id,
                                &pending_local_id,
                                &file_name,
                                &preview_object_url,
                                format_upload_http_error(st, "チャンク送信失敗"),
                            );
                            return;
                        }
                        Err(_) if attempt < MAX_ATTEMPTS => {
                            gloo_sleep_ms(300 * attempt as i32).await;
                            if !is_upload_draft_active(
                                with_ctrl,
                                epoch,
                                &expected_channel_id,
                                &pending_local_id,
                            ) {
                                if let Some(ref url) = preview_object_url {
                                    revoke_object_urls(std::slice::from_ref(url));
                                }
                                return;
                            }
                        }
                        Err(_) => {
                            if let Some(ref handle) = idem_handle {
                                ws_idem_settle(
                                    with_ctrl,
                                    handle,
                                    WsIdemSettlement::Unknown {
                                        reason: "attachment chunk network error".to_owned(),
                                    },
                                );
                            }
                            mark_failed(
                                with_ctrl,
                                patch_ui,
                                epoch,
                                &expected_channel_id,
                                &pending_local_id,
                                &file_name,
                                &preview_object_url,
                                "チャンク送信中にネットワークエラーが発生しました".to_owned(),
                            );
                            return;
                        }
                    }
                }

                uploaded_bytes = uploaded_bytes.saturating_add(slice_len);
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.chat.channel_id == expected_channel_id
                        && let Some(existing) = c
                            .state
                            .chat
                            .attachments
                            .iter_mut()
                            .find(|d| d.local_id == pending_local_id)
                    {
                        existing.upload_id = Some(init_resp.upload_id.clone());
                        existing.progress_bytes = uploaded_bytes;
                    }
                });
                patch_ui();
            }

            let Ok(complete_req) = build_attachment_upload_complete_request(
                &origin,
                csrf.as_deref(),
                &init_resp.upload_id,
            ) else {
                if let Some(ref handle) = idem_handle {
                    ws_idem_settle(
                        with_ctrl,
                        handle,
                        WsIdemSettlement::FailedRetryable {
                            http_status: None,
                            reason: "attachment complete request build failed".to_owned(),
                        },
                    );
                }
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    "アップロード完了リクエストの生成に失敗しました".to_owned(),
                );
                return;
            };

            let mut complete_attempt = 0u32;
            let complete_res = loop {
                complete_attempt += 1;
                let res = execute_api_json::<AttachmentUploadCompleteResponse>(&complete_req).await;
                let retryable = match &res {
                    Ok((st, _)) => is_retryable_upload_status(*st),
                    Err(_) => true,
                };
                if retryable && complete_attempt < MAX_ATTEMPTS {
                    gloo_sleep_ms(300 * complete_attempt as i32).await;
                    continue;
                }
                break res;
            };

            match &complete_res {
                Ok((cstatus, Some(_))) if (200..300).contains(cstatus) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(with_ctrl, handle, WsIdemSettlement::Succeeded);
                    }
                }
                Ok((cstatus, None)) if (200..300).contains(cstatus) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                http_status: *cstatus,
                                reason: "attachment upload complete missing body".to_owned(),
                            },
                        );
                    }
                }
                Ok((cstatus, _)) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            handle,
                            *cstatus,
                            "attachment upload complete rejected",
                        );
                    }
                }
                Err(err) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::Unknown {
                                reason: err.clone(),
                            },
                        );
                    }
                }
            }

            if let Ok((cstatus, Some(ref done))) = complete_res
                && (200..300).contains(&cstatus)
            {
                let mut updated_in_place = false;
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch != epoch
                        || c.state.chat.channel_id != expected_channel_id
                    {
                        return;
                    }
                    if let Some(existing) = c
                        .state
                        .chat
                        .attachments
                        .iter_mut()
                        .find(|d| d.local_id == pending_local_id)
                    {
                        existing.local_id = init_resp.upload_id.clone();
                        existing.sha256 = done.sha256.clone().or_else(|| Some(file_sha.clone()));
                        existing.upload_id = Some(init_resp.upload_id.clone());
                        existing.artifact_id = Some(done.artifact_id.clone());
                        existing.progress_bytes = byte_length;
                        existing.status = client_core::AttachmentUploadStatus::Completed;
                        c.state.activity.artifacts.insert(
                            done.artifact_id.clone(),
                            ArtifactItem {
                                artifact_id: done.artifact_id.clone(),
                                file_name: file_name.clone(),
                                mime_type: media_type.clone(),
                                byte_length,
                                preview_state: ArtifactPreviewState::NotLoaded,
                                download_state: ArtifactDownloadState::Idle,
                            },
                        );
                        updated_in_place = true;
                    }
                });
                if updated_in_place {
                    patch_ui();
                } else if let Some(ref url) = preview_object_url {
                    revoke_object_urls(std::slice::from_ref(url));
                }
            } else {
                let reason = match complete_res {
                    Ok((cstatus, None)) if (200..300).contains(&cstatus) => {
                        format!("HTTP {cstatus} (空レスポンス)")
                    }
                    Ok((cstatus, _)) => format_upload_http_error(cstatus, "アップロード完了失敗"),
                    Err(err) => err,
                };
                mark_failed(
                    with_ctrl,
                    patch_ui,
                    epoch,
                    &expected_channel_id,
                    &pending_local_id,
                    &file_name,
                    &preview_object_url,
                    reason,
                );
            }
        });
    }

    /// Safe artifact download refusing raw HTML/SVG/JS/WASM execution via `prepare_safe_download`.
    pub fn spawn_download_artifact_safe(
        artifact_id: String,
        file_name: String,
        declared_mime: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(plan) = build_artifact_download_plan(&origin, &artifact_id) else {
                return;
            };
            let Ok(resp) = execute_fetch_raw(&plan, None, None).await else {
                with_ctrl(&mut |c| {
                    if let Some(art) = c.state.activity.artifacts.get_mut(&artifact_id) {
                        art.download_state = ArtifactDownloadState::Failed {
                            reason: "Network error during download".to_owned(),
                        };
                    }
                    c.last_notice = Some("Artifact download failed: network error".to_owned());
                });
                patch_ui();
                return;
            };
            if !(200..300).contains(&resp.status()) {
                let status = resp.status();
                with_ctrl(&mut |c| {
                    if let Some(art) = c.state.activity.artifacts.get_mut(&artifact_id) {
                        art.download_state = ArtifactDownloadState::Failed {
                            reason: format!("HTTP {status}"),
                        };
                    }
                    c.last_notice = Some(format!("Artifact download failed: HTTP {status}"));
                });
                patch_ui();
                return;
            }
            let Ok(abuf_promise) = resp.array_buffer() else {
                return;
            };
            let Ok(abuf_val) = JsFuture::from(abuf_promise).await else {
                return;
            };
            let bytes = Uint8Array::new(&abuf_val).to_vec();
            let safe_plan = match prepare_safe_download(&file_name, &declared_mime, &bytes) {
                Ok(p) => p,
                Err(err) => {
                    let reason = format!("Blocked active content: {err}");
                    with_ctrl(&mut |c| {
                        if let Some(art) = c.state.activity.artifacts.get_mut(&artifact_id) {
                            art.download_state = ArtifactDownloadState::Failed {
                                reason: reason.clone(),
                            };
                        }
                        c.last_notice = Some(reason.clone());
                    });
                    patch_ui();
                    return;
                }
            };
            let parts = Array::new();
            let u8_arr = Uint8Array::from(bytes.as_slice());
            parts.push(&u8_arr);
            let bag = BlobPropertyBag::new();
            bag.set_type(&safe_plan.safe_mime_type);
            let Ok(blob) = Blob::new_with_u8_array_sequence_and_options(&parts, &bag) else {
                return;
            };
            let Ok(obj_url) = Url::create_object_url_with_blob(&blob) else {
                return;
            };
            with_ctrl(&mut |c| {
                c.object_urls.register(obj_url.clone());
                if let Some(art) = c.state.activity.artifacts.get_mut(&artifact_id) {
                    art.download_state = ArtifactDownloadState::Completed;
                }
                c.last_notice = Some(format!("Downloaded {}", safe_plan.file_name));
                let _ = c.dispatch(Action::RegisterObjectUrl {
                    url: obj_url.clone(),
                });
            });
            if let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Ok(el) = doc.create_element("a")
                && let Ok(anchor) = el.dyn_into::<HtmlAnchorElement>()
            {
                anchor.set_href(&obj_url);
                anchor.set_download(&safe_plan.file_name);
                anchor.click();
            }
            patch_ui();
        });
    }

    /// Cancels a running task (`POST /v1/tasks/{id}/cancel`).
    pub fn spawn_cancel_task(task_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_task_id) = client_transport::routes::validate_segment(&task_id) else {
                return;
            };
            let clean_task_id = clean_task_id.to_owned();
            let mut csrf = None;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
            });
            let logical_id = build_console_task_logical_id(&clean_task_id, "cancel");
            let payload_src = format!("cancel:{clean_task_id}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::TaskControl,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        c.last_notice = Some(reason.clone());
                    });
                    patch_ui();
                    return;
                }
            };
            match build_cancel_task_request(&origin, csrf.as_deref(), &clean_task_id, &idem.key) {
                Ok(req) => match execute_fetch_raw(&req.plan, req.body_json.as_deref(), None).await
                {
                    Ok(resp) if (200..300).contains(&resp.status()) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                    }
                    Ok(resp) => {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            &idem,
                            resp.status(),
                            "cancel task rejected",
                        );
                    }
                    Err(err) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Unknown { reason: err });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
            patch_ui();
        });
    }

    /// Creates a space (`POST /v1/ui/spaces`) and updates state.
    pub fn spawn_create_space(name: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_sha = sha256_hex(name.as_bytes());
            let logical_id = format!("ws:space_create:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("space_create".to_owned()),
                name.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        c.last_notice = Some(reason.clone());
                    });
                    patch_ui();
                    return;
                }
            };
            let req_body = CreateSpaceRequest {
                name,
                ..CreateSpaceRequest::default()
            };
            match build_create_space_request(&origin, csrf.as_deref(), &req_body) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<CreateSpaceResponse>(&req).await {
                        Ok((status, Some(resp))) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            let created_space_id = resp.space.id.clone();
                            fetch_initial_workspace_data(&origin, epoch, with_ctrl, patch_ui).await;
                            let mut eff = Vec::new();
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    eff = c.dispatch(Action::SelectSpace {
                                        space_id: created_space_id.clone(),
                                    });
                                }
                            });
                            patch_ui();
                            spawn_execute_effects(eff, with_ctrl, patch_ui);
                        }
                        Ok((status, None)) if (200..300).contains(&status) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown {
                                    reason: format!("HTTP {status} missing space payload"),
                                },
                            );
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "create space rejected",
                            );
                        }
                        Err(err) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: err },
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    /// Creates a channel (`POST /v1/ui/spaces/{id}/channels`) and refreshes channels.
    pub fn spawn_create_channel(
        space_id: String,
        name: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!("{space_id}:{name}");
            let payload_sha = sha256_hex(payload_src.as_bytes());
            let logical_id = format!("ws:channel_create:{space_id}:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("channel_create".to_owned()),
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        c.last_notice = Some(reason.clone());
                    });
                    patch_ui();
                    return;
                }
            };
            let req_body = CreateChannelRequest {
                name,
                ..CreateChannelRequest::default()
            };
            match build_create_channel_request(&origin, csrf.as_deref(), &space_id, &req_body) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_fetch_raw(&req.plan, req.body_json.as_deref(), None).await {
                        Ok(resp) if (200..300).contains(&resp.status()) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            if let Ok(list_req) = build_list_channels_request(&origin, &space_id)
                                && let Ok((200, Some(env))) =
                                    execute_api_json::<ItemsEnvelope<ChannelDto>>(&list_req).await
                            {
                                with_ctrl(&mut |c| {
                                    let _ =
                                        apply_channels_response(c, epoch, &space_id, &env.items);
                                });
                                patch_ui();
                            }
                        }
                        Ok(resp) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                resp.status(),
                                "create channel rejected",
                            );
                        }
                        Err(err) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: err },
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    /// Studio generate RPC (`POST /v1/ui/studio/generate`).
    pub fn spawn_studio_generate(
        package_kind: String,
        prompt: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!("{package_kind}:{prompt}");
            let payload_sha = sha256_hex(payload_src.as_bytes());
            let logical_id = format!("ws:studio_generate:{package_kind}:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::StudioLifecycle,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        c.last_notice = Some(reason.clone());
                    });
                    patch_ui();
                    return;
                }
            };
            let req_body = StudioGenerateRequest {
                package_kind,
                prompt,
                generation_mode: Some("auto".to_owned()),
                ..StudioGenerateRequest::default()
            };
            match build_studio_generate_request(&origin, csrf.as_deref(), &req_body) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<StudioGenerateResponse>(&req).await {
                        Ok((status, Some(_))) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            if let Ok(st_req) = build_studio_state_request(&origin)
                                && let Ok((200, Some(st))) =
                                    execute_api_json::<StudioStateDto>(&st_req).await
                            {
                                with_ctrl(&mut |c| {
                                    let _ = apply_studio_state_response(c, epoch, &st);
                                });
                            }
                            if let Ok(rel_req) = build_studio_list_releases_request(&origin)
                                && let Ok((200, Some(rel_dto))) =
                                    execute_api_json::<StudioReleasesListDto>(&rel_req).await
                            {
                                with_ctrl(&mut |c| {
                                    let _ =
                                        apply_studio_releases_response(c, epoch, &rel_dto.items);
                                });
                            }
                            patch_ui();
                        }
                        Ok((status, None)) if (200..300).contains(&status) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown {
                                    reason: format!(
                                        "HTTP {status} missing studio generate payload"
                                    ),
                                },
                            );
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "studio generate rejected",
                            );
                        }
                        Err(err) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: err },
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    /// Fetches authoritative `GET /v1/ui/v2/state` and reconciles into `customization_v2` (session_epoch fenced).
    pub async fn fetch_v2_state_inner(
        origin: &str,
        expected_epoch: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        match build_v2_get_request(
            origin,
            client_transport::customization_v2::ROUTE_UI_V2_STATE,
        ) {
            Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                Ok((200, Some(val))) => {
                    let mut should_hydrate = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch != expected_epoch {
                            return;
                        }
                        if c.customization_v2.reconcile_v2_state_json(&val).is_ok() {
                            should_hydrate = !c.customization_v2.candidates.is_empty();
                        }
                    });
                    patch_ui();
                    if should_hydrate {
                        spawn_v2_hydrate_readonly_capabilities(with_ctrl, patch_ui);
                    }
                }
                Ok((status, body)) => {
                    let msg = format!(
                        "Failed to fetch Platform 2.0 state (HTTP {status}): {}",
                        body.map(|v| v.to_string()).unwrap_or_default()
                    );
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == expected_epoch {
                            c.customization_v2.fail_pending(&msg);
                        }
                    });
                    patch_ui();
                }
                Err(err) => {
                    let msg = format!("Platform 2.0 state fetch error: {err}");
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == expected_epoch {
                            c.customization_v2.fail_pending(&msg);
                        }
                    });
                    patch_ui();
                }
            },
            Err(err) => {
                let msg = format!("Failed to build Platform 2.0 state request: {err}");
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == expected_epoch {
                        c.customization_v2.fail_pending(&msg);
                    }
                });
                patch_ui();
            }
        }
    }

    /// Spawns `GET /v1/ui/v2/state` refresh.
    pub fn spawn_v2_fetch_state(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2
                    .begin_pending("Fetching Platform 2.0 state");
            });
            patch_ui();
            fetch_v2_state_inner(&origin, epoch, with_ctrl, patch_ui).await;
        });
    }

    /// Spawns `POST /v1/ui/v2/studio/generate` (R10-02: never marks success before 2xx).
    pub fn spawn_v2_studio_generate(
        prompt: String,
        package_kind: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.studio.prompt = prompt.clone();
                c.customization_v2
                    .begin_pending("Generating Studio 2.0 draft");
            });
            patch_ui();
            let body = serde_json::json!({
                "prompt": prompt,
                "packageKind": package_kind,
            });
            let body_str = body.to_string();
            let idem_key = format!("v2-gen-{}", &sha256_hex(body_str.as_bytes())[..16]);
            match build_v2_post_request(
                &origin,
                client_transport::customization_v2::ROUTE_UI_V2_STUDIO_GENERATE,
                csrf.as_deref(),
                body_str,
                Some(&idem_key),
            ) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch != epoch {
                                return;
                            }
                            if let Err(err) =
                                c.customization_v2.reconcile_v2_generate_json(&val, false)
                            {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                    Ok((status, body_opt)) => {
                        let msg = format!("studio/generate failed (HTTP {status}): {:?}", body_opt);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&msg);
                            }
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                },
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.customization_v2.fail_pending(&err.to_string());
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Spawns `POST /v1/ui/v2/studio/patch` with `baseReleaseId` and `expectedBaseArtifactSha256`.
    pub fn spawn_v2_studio_patch(
        base_release_id: String,
        expected_base_sha256: String,
        prompt: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.begin_pending("Applying CAS patch");
            });
            patch_ui();
            let body = serde_json::json!({
                "baseReleaseId": base_release_id,
                "expectedBaseArtifactSha256": expected_base_sha256,
                "prompt": prompt,
            });
            let body_str = body.to_string();
            let idem_key = format!("v2-patch-{}", &sha256_hex(body_str.as_bytes())[..16]);
            match build_v2_post_request(
                &origin,
                client_transport::customization_v2::ROUTE_UI_V2_STUDIO_PATCH,
                csrf.as_deref(),
                body_str,
                Some(&idem_key),
            ) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch != epoch {
                                return;
                            }
                            if let Err(err) =
                                c.customization_v2.reconcile_v2_generate_json(&val, true)
                            {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                    Ok((status, body_opt)) => {
                        let msg = format!("studio/patch failed (HTTP {status}): {:?}", body_opt);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&msg);
                            }
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                },
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.customization_v2.fail_pending(&err.to_string());
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Spawns `POST /v1/ui/v2/releases/{id}/approve` with `expectedArtifactSha256`.
    pub fn spawn_v2_release_approve(
        release_id: String,
        expected_artifact_sha256: String,
        approved_capabilities: Vec<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.begin_pending("Approving release digest");
            });
            patch_ui();
            let path = client_transport::customization_v2::route_ui_v2_release_approve(&release_id);
            let body = serde_json::json!({
                "expectedArtifactSha256": expected_artifact_sha256,
                "approvedCapabilities": approved_capabilities,
            });
            let body_str = body.to_string();
            let idem_key = format!("v2-approve-{}", &sha256_hex(body_str.as_bytes())[..16]);
            match build_v2_post_request(&origin, &path, csrf.as_deref(), body_str, Some(&idem_key))
            {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch != epoch {
                                return;
                            }
                            if let Err(err) = c.customization_v2.reconcile_v2_approve_json(&val) {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                    Ok((status, body_opt)) => {
                        let msg = format!("approve failed (HTTP {status}): {:?}", body_opt);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&msg);
                            }
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                },
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.customization_v2.fail_pending(&err.to_string());
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Generic helper for Platform 2.0 POST mutations followed by authoritative `GET /v1/ui/v2/state`.
    pub fn spawn_v2_mutation_and_refresh(
        op_label: &'static str,
        path: String,
        body: serde_json::Value,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.begin_pending(op_label);
            });
            patch_ui();
            let body_str = body.to_string();
            let idem_key = format!(
                "v2-mut-{}",
                &sha256_hex(format!("{path}:{body_str}").as_bytes())[..16]
            );
            match build_v2_post_request(&origin, &path, csrf.as_deref(), body_str, Some(&idem_key))
            {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, val_opt)) if (200..300).contains(&status) => {
                        let val = val_opt.unwrap_or(serde_json::Value::Null);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch != epoch {
                                return;
                            }
                            let _ = c
                                .customization_v2
                                .reconcile_v2_mutation_json(op_label, &val);
                        });
                        fetch_v2_state_inner(&origin, epoch, with_ctrl, patch_ui).await;
                    }
                    Ok((status, body_opt)) => {
                        let msg = format!("{op_label} failed (HTTP {status}): {:?}", body_opt);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&msg);
                            }
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                },
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.customization_v2.fail_pending(&err.to_string());
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Spawns `POST /v1/ui/v2/releases/{id}/activate` with `expectedArtifactSha256` & `expectedConfigRevision`.
    pub fn spawn_v2_release_activate(
        release_id: String,
        expected_artifact_sha256: String,
        expected_config_revision: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_release_activate(&release_id);
        let body = serde_json::json!({
            "expectedArtifactSha256": expected_artifact_sha256,
            "expectedConfigRevision": expected_config_revision,
            "platform": "web",
        });
        spawn_v2_mutation_and_refresh("activate", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/extensions/{ext_id}/disable`.
    pub fn spawn_v2_extension_disable(
        ext_id: String,
        expected_config_revision: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_extension_disable(&ext_id);
        let body = serde_json::json!({ "expectedConfigRevision": expected_config_revision });
        spawn_v2_mutation_and_refresh("disable", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/extensions/{ext_id}/quarantine`.
    pub fn spawn_v2_extension_quarantine(
        ext_id: String,
        reason: String,
        expected_config_revision: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_extension_quarantine(&ext_id);
        let body = serde_json::json!({
            "reason": reason,
            "expectedConfigRevision": expected_config_revision,
        });
        spawn_v2_mutation_and_refresh("quarantine", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/releases/{id}/revoke`.
    pub fn spawn_v2_release_revoke(
        release_id: String,
        reason: String,
        expected_config_revision: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_release_revoke(&release_id);
        let body = serde_json::json!({
            "reason": reason,
            "expectedConfigRevision": expected_config_revision,
        });
        spawn_v2_mutation_and_refresh("revoke", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/lkg/promote`.
    pub fn spawn_v2_promote_lkg(
        expected_config_revision: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_PROMOTE_LKG.to_string();
        let body = serde_json::json!({ "expectedConfigRevision": expected_config_revision });
        spawn_v2_mutation_and_refresh("promote-lkg", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/rollback`.
    pub fn spawn_v2_rollback(
        confirm_reauth: bool,
        expected_config_revision: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_ROLLBACK.to_string();
        let body = serde_json::json!({
            "confirmReauth": confirm_reauth,
            "expectedConfigRevision": expected_config_revision,
        });
        spawn_v2_mutation_and_refresh("rollback", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/devices/sync`.
    pub fn spawn_v2_sync_device(
        device_id: String,
        applied_config_revision: u64,
        applied_revocation_epoch: u64,
        safe_mode_active: bool,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_DEVICES_SYNC.to_string();
        let body = serde_json::json!({
            "deviceId": device_id,
            "platform": "web",
            "appliedConfigRevision": applied_config_revision,
            "appliedRevocationEpoch": applied_revocation_epoch,
            "safeModeActive": safe_mode_active,
        });
        spawn_v2_mutation_and_refresh("sync", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/marketplace/packages/{package_id}/install` (Reviewer B P1-1).
    pub fn spawn_v2_marketplace_install(
        package_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_marketplace_install(&package_id);
        let body = serde_json::json!({});
        spawn_v2_mutation_and_refresh("install-pkg", path, body, with_ctrl, patch_ui);
    }

    /// Generic helper for Platform 2.0 GET queries (`marketplace/packages`, `kv`, `export`, `releases`, `reference-extensions`).
    pub fn spawn_v2_get_action(
        op_label: &'static str,
        path: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.begin_pending(op_label);
            });
            patch_ui();
            match build_v2_get_request(&origin, &path) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, val_opt)) if (200..300).contains(&status) => {
                        let val = val_opt.unwrap_or(serde_json::Value::Null);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch != epoch {
                                return;
                            }
                            let _ = c
                                .customization_v2
                                .reconcile_v2_mutation_json(op_label, &val);
                        });
                        patch_ui();
                    }
                    Ok((status, body_opt)) => {
                        let msg = format!("{op_label} failed (HTTP {status}): {:?}", body_opt);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&msg);
                            }
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                        patch_ui();
                    }
                },
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.customization_v2.fail_pending(&err.to_string());
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Spawns `POST /v1/ui/v2/extensions/{ext_id}/uninstall` (C-P0-02).
    pub fn spawn_v2_extension_uninstall(
        ext_id: String,
        purge_storage: bool,
        force: bool,
        expected_config_revision: u64,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_extension_uninstall(&ext_id);
        let body = serde_json::json!({
            "expectedConfigRevision": expected_config_revision,
            "purgeStorage": purge_storage,
            "force": force,
            "reason": "Operator uninstall from Web Extension Manager",
        });
        spawn_v2_mutation_and_refresh("uninstall", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `GET /v1/ui/v2/marketplace/packages` (C-P0-02).
    pub fn spawn_v2_marketplace_list(
        visibility: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_marketplace_packages(
            visibility.as_deref(),
        );
        spawn_v2_get_action("marketplace-list", path, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/marketplace/publish` (C-P0-02).
    pub fn spawn_v2_marketplace_publish(
        release_id: String,
        visibility: String,
        license: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_MARKETPLACE_PUBLISH.to_string();
        let body = serde_json::json!({
            "releaseId": release_id,
            "visibility": visibility,
            "license": license,
        });
        spawn_v2_mutation_and_refresh("marketplace-publish", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `GET /v1/ui/v2/kv/{ext}` (C-P0-02).
    pub fn spawn_v2_kv_list(ext_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        let path = client_transport::customization_v2::route_ui_v2_kv_list(&ext_id);
        spawn_v2_get_action("kv-list", path, with_ctrl, patch_ui);
    }

    /// Spawns `GET /v1/ui/v2/kv/{ext}/{key}` (C-P0-02).
    pub fn spawn_v2_kv_get(
        ext_id: String,
        key: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path =
            client_transport::customization_v2::route_ui_v2_extension_storage_key(&ext_id, &key);
        spawn_v2_get_action("kv-get", path, with_ctrl, patch_ui);
    }

    /// Spawns `PUT /v1/ui/v2/kv/{ext}/{key}` (C-P0-02).
    pub fn spawn_v2_kv_put(
        ext_id: String,
        key: String,
        value: serde_json::Value,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.begin_pending("kv-put");
            });
            patch_ui();
            let path = client_transport::customization_v2::route_ui_v2_extension_storage_key(
                &ext_id, &key,
            );
            let body_str = serde_json::json!({ "value": value }).to_string();
            let idem_key = format!(
                "v2-kvput-{}",
                &sha256_hex(format!("{path}:{body_str}").as_bytes())[..16]
            );
            if let Ok(req) =
                build_v2_put_request(&origin, &path, csrf.as_deref(), body_str, Some(&idem_key))
            {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, val_opt)) if (200..300).contains(&status) => {
                        let val = val_opt.unwrap_or(serde_json::Value::Null);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                let _ = c
                                    .customization_v2
                                    .reconcile_v2_mutation_json("kv-put", &val);
                            }
                        });
                    }
                    Ok((status, body_opt)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&format!(
                                    "kv-put failed (HTTP {status}): {:?}",
                                    body_opt
                                ));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                    }
                }
                patch_ui();
            }
        });
    }

    /// Spawns `DELETE /v1/ui/v2/kv/{ext}/{key}` (C-P0-02).
    pub fn spawn_v2_kv_delete(
        ext_id: String,
        key: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.begin_pending("kv-delete");
            });
            patch_ui();
            let path = client_transport::customization_v2::route_ui_v2_extension_storage_key(
                &ext_id, &key,
            );
            let idem_key = format!("v2-kvdel-{}", &sha256_hex(path.as_bytes())[..16]);
            if let Ok(req) =
                build_v2_delete_request(&origin, &path, csrf.as_deref(), Some(&idem_key))
            {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, val_opt)) if (200..300).contains(&status) => {
                        let val = val_opt.unwrap_or(serde_json::Value::Null);
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                let _ = c
                                    .customization_v2
                                    .reconcile_v2_mutation_json("kv-delete", &val);
                            }
                        });
                    }
                    Ok((status, body_opt)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&format!(
                                    "kv-delete failed (HTTP {status}): {:?}",
                                    body_opt
                                ));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.customization_v2.fail_pending(&err);
                            }
                        });
                    }
                }
                patch_ui();
            }
        });
    }

    /// Spawns `GET /v1/ui/v2/releases/{id}/export` (C-P0-02).
    pub fn spawn_v2_release_export(
        release_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_release_export(&release_id);
        spawn_v2_get_action("release-export", path, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/releases/import` (C-P0-02).
    pub fn spawn_v2_release_import(
        bundle_json: serde_json::Value,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_IMPORT.to_string();
        spawn_v2_mutation_and_refresh("release-import", path, bundle_json, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/compose/preview` (C-P0-02).
    pub fn spawn_v2_compose_preview(
        release_ids: Vec<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_COMPOSE_PREVIEW.to_string();
        let body = serde_json::json!({
            "platform": "web_wasm_dom",
            "viewportWidthPx": 1280,
            "releaseIds": release_ids,
        });
        spawn_v2_mutation_and_refresh("compose-preview", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/capabilities/reconcile` (C-P0-02).
    pub fn spawn_v2_capabilities_reconcile(
        extension_id: String,
        operation_id: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path =
            client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_RECONCILE.to_string();
        let body = serde_json::json!({
            "extensionId": extension_id,
            "operationId": operation_id,
            "markNotExecutedIfAbsent": true,
        });
        spawn_v2_mutation_and_refresh("capabilities-reconcile", path, body, with_ctrl, patch_ui);
    }

    /// Spawns `GET /v1/ui/v2/reference-extensions` (C-P0-02).
    pub fn spawn_v2_reference_extensions(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_REFERENCE_EXTENSIONS.to_string();
        spawn_v2_get_action("reference-extensions", path, with_ctrl, patch_ui);
    }

    /// Spawns `GET /v1/ui/v2/releases` (C-P0-02).
    pub fn spawn_v2_releases_list(
        extension_id: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::route_ui_v2_releases_for_extension(
            extension_id.as_deref(),
        );
        spawn_v2_get_action("releases-list", path, with_ctrl, patch_ui);
    }

    /// Spawns `POST /v1/ui/v2/releases` (C-P0-02).
    pub fn spawn_v2_releases_create(
        payload: serde_json::Value,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let path = client_transport::customization_v2::ROUTE_UI_V2_RELEASES.to_string();
        spawn_v2_mutation_and_refresh("releases-create", path, payload, with_ctrl, patch_ui);
    }

    /// Generates a new logical `CapabilityOperationIdentity` with a stable `operation_id`
    /// distinct from any future `confirmation_token` (R12-03).
    #[must_use]
    pub fn create_v2_operation_identity(
        extension_id: &str,
        capability_id: &str,
        release_sha256: &str,
        payload: &serde_json::Value,
    ) -> client_core::CapabilityOperationIdentity {
        let now_us = (crate::customization_v2_ui::monotonic_now_ms() * 1000.0).max(0.0) as u64;
        let idem_src =
            format!("{extension_id}:{capability_id}:{release_sha256}:{payload}:{now_us}");
        let op_id = format!("v2-op-{}", &sha256_hex(idem_src.as_bytes())[..24]);
        client_core::CapabilityOperationIdentity::new(op_id).unwrap_or_else(|_| {
            client_core::CapabilityOperationIdentity {
                operation_id: format!("v2-op-{now_us}"),
                confirmation_token: None,
            }
        })
    }

    /// Acquires a unified `IdempotencyTracker` lock for a Customization V2 side-effect
    /// capability and persists the unresolved lock to `localStorage` v3 BEFORE HTTP dispatch.
    fn ws_v2_capability_idem_begin(
        with_ctrl: ControllerAccessor,
        extension_id: &str,
        capability_id: &str,
        release_sha256: &str,
        revocation_epoch: u64,
        payload: &serde_json::Value,
    ) -> Result<WsIdemHandle, String> {
        let now = ws_now_ms();
        let existing_raw = match read_unresolved_storage_json() {
            Ok(raw) => raw,
            Err(reason) => {
                with_ctrl(&mut |c| {
                    c.state.idempotency.set_storage_fault(reason.clone());
                });
                return Err(reason);
            }
        };
        let mut result: Result<WsIdemHandle, String> = Err("controller unavailable".to_owned());
        let mut updated_storage: Option<Option<String>> = None;
        with_ctrl(&mut |c| {
            if let Err(reason) =
                sync_unresolved_snapshots_from_storage_json(c, existing_raw.as_deref(), now)
            {
                result = Err(reason);
                return;
            }
            match begin_v2_capability_idempotent_op(
                c,
                extension_id,
                capability_id,
                release_sha256,
                revocation_epoch,
                payload,
                now,
            ) {
                Ok((handle, _expectation)) => {
                    match merge_and_encode_unresolved_snapshots_at(
                        existing_raw.as_deref(),
                        c,
                        None,
                        now,
                    ) {
                        Ok(encoded) => {
                            updated_storage = Some(encoded);
                            result = Ok(handle);
                        }
                        Err(reason) => {
                            c.state.idempotency.set_storage_fault(reason.clone());
                            result = Err(reason);
                        }
                    }
                }
                Err(err) => {
                    result = Err(err.to_string());
                }
            }
        });
        if let Some(encoded) = updated_storage
            && let Err(reason) = write_unresolved_storage_json(encoded.as_deref())
        {
            with_ctrl(&mut |c| {
                c.state.idempotency.set_storage_fault(reason.clone());
            });
            return Err(reason);
        }
        result
    }

    /// Spawns `POST /v1/ui/v2/capabilities/execute` unified with `IdempotencyTracker` + persistence v3
    /// (R12-Final), using ONE stable `operation_id` (`Idempotency-Key`) separated from
    /// `confirmationToken` (R12-03), opening the concurrency-protected human-readable Trusted Shell
    /// confirmation modal on HTTP 409 (R12-01), and reflecting 2xx results into isolated bindings.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_v2_capability_execute(
        extension_id: String,
        release_sha256: String,
        capability_id: String,
        config_revision: Option<i64>,
        revocation_epoch: u64,
        payload: serde_json::Value,
        operation_identity: client_core::CapabilityOperationIdentity,
        message_scope: Option<client_transport::client_ui_model::MessageExtensionScopeKey>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        if let Err(err) = operation_identity.validate_distinct() {
            with_ctrl(&mut |c| {
                c.customization_v2.fail_pending(&err);
            });
            patch_ui();
            return;
        }
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let is_side_effect = !is_readonly_v2_capability(&capability_id);
            let idem_handle = if is_side_effect {
                match ws_v2_capability_idem_begin(
                    with_ctrl,
                    &extension_id,
                    &capability_id,
                    &release_sha256,
                    revocation_epoch,
                    &payload,
                ) {
                    Ok(handle) => Some(handle),
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            c.customization_v2.fail_pending(&err);
                        });
                        patch_ui();
                        return;
                    }
                }
            } else {
                None
            };

            let effective_identity = if let Some(ref handle) = idem_handle {
                let mut id = client_core::CapabilityOperationIdentity {
                    operation_id: handle.key.clone(),
                    confirmation_token: operation_identity.confirmation_token.clone(),
                };
                if let Err(err) = id.validate_distinct() {
                    ws_idem_settle(
                        with_ctrl,
                        handle,
                        WsIdemSettlement::Cancelled {
                            reason: err.clone(),
                        },
                    );
                    with_ctrl(&mut |c| {
                        c.customization_v2.fail_pending(&err);
                    });
                    patch_ui();
                    return;
                }
                id.operation_id = handle.key.clone();
                id
            } else {
                operation_identity
            };

            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.customization_v2.last_operation_identity = Some(effective_identity.clone());
            });

            let stable_op_id = effective_identity.operation_id.clone();

            let req_dto = client_transport::CapabilityExecuteV2Request {
                extension_id: extension_id.clone(),
                release_sha256: release_sha256.clone(),
                capability_id: capability_id.clone(),
                payload: payload.clone(),
                confirmation_token: effective_identity.confirmation_token.clone(),
                artifact_sha256: Some(release_sha256.clone()),
                config_revision,
                revocation_epoch: Some(revocation_epoch as i64),
                idempotency_key: Some(stable_op_id.clone()),
                approval_binding_sha256: None,
            };
            let Ok(body_json) = serde_json::to_string(&req_dto) else {
                if let Some(ref handle) = idem_handle {
                    ws_idem_settle(
                        with_ctrl,
                        handle,
                        WsIdemSettlement::Cancelled {
                            reason: "request serialization failed".to_owned(),
                        },
                    );
                }
                with_ctrl(&mut |c| {
                    c.customization_v2
                        .fail_pending("Failed to serialize capability execute request");
                });
                patch_ui();
                return;
            };
            let path = client_transport::customization_v2::ROUTE_UI_V2_CAPABILITIES_EXECUTE;
            match build_v2_post_request(
                &origin,
                path,
                csrf.as_deref(),
                body_json,
                Some(&stable_op_id),
            ) {
                Ok(req) => match execute_api_text(&req).await {
                    Ok((status, raw_body)) => {
                        let now = ws_now_ms();
                        let mut outcome: Result<Option<String>, &'static str> =
                            Err("stale_session_epoch");
                        with_ctrl(&mut |c| {
                            outcome = apply_v2_capability_execute_response_fenced(
                                c,
                                epoch,
                                idem_handle.as_ref(),
                                &extension_id,
                                &capability_id,
                                &stable_op_id,
                                is_side_effect,
                                &payload,
                                message_scope.as_ref(),
                                status,
                                &raw_body,
                                now,
                            );
                        });
                        let Ok(settled_op_id) = outcome else {
                            return;
                        };
                        if idem_handle.is_some() {
                            let _ = persist_unresolved_idempotency_to_storage(
                                with_ctrl,
                                settled_op_id.as_deref(),
                            );
                        }
                        patch_ui();
                    }
                    Err(err) => {
                        let now = ws_now_ms();
                        let mut still_same_epoch = false;
                        with_ctrl(&mut |c| {
                            if !c.state.session.is_authenticated()
                                || !c.state.session.scope.matches_session_epoch(epoch)
                            {
                                return;
                            }
                            still_same_epoch = true;
                            if let Some(ref handle) = idem_handle {
                                settle_workspace_idempotent_op(
                                    c,
                                    handle,
                                    &WsIdemSettlement::Unknown {
                                        reason: err.clone(),
                                    },
                                    now,
                                );
                            }
                            if is_side_effect {
                                c.state.workspace.safe_start.reconciliation_status =
                                    client_core::ReconciliationUiStatus::UnknownLocked;
                                c.state.workspace.safe_start.reconciliation_detail =
                                    Some(err.clone());
                            }
                            c.customization_v2.fail_pending(&err);
                        });
                        if !still_same_epoch {
                            return;
                        }
                        if idem_handle.is_some() {
                            let _ = persist_unresolved_idempotency_to_storage(with_ctrl, None);
                        }
                        patch_ui();
                    }
                },
                Err(err) => {
                    let msg = err.to_string();
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::Cancelled {
                                reason: msg.clone(),
                            },
                        );
                    }
                    with_ctrl(&mut |c| {
                        c.customization_v2.fail_pending(&msg);
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Spawns `POST /v1/ui/v2/capabilities/confirm` after explicit user click on `[data-v2-confirm-approve]`
    /// in the Trusted Shell modal using `PendingConfirmationState` generation + in-flight locking (R12-01),
    /// then re-executes `POST /v1/ui/v2/capabilities/execute` with the EXACT SAME `operation_id` (`Idempotency-Key`)
    /// and the newly issued single-use `confirmationToken` (R12-03).
    pub fn spawn_v2_capability_confirm_and_execute(
        expected_generation: Option<u64>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut active_gen = 0u64;
            let mut pending_opt = None;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                let target_gen = expected_generation
                    .unwrap_or_else(|| c.customization_v2.active_confirmation_generation());
                if let Ok(p) = c.customization_v2.begin_confirm_pending(target_gen) {
                    active_gen = target_gen;
                    pending_opt = Some(p);
                }
            });
            let Some(pending) = pending_opt else {
                return;
            };
            patch_ui();

            let mut confirm_req =
                client_transport::CapabilityConfirmRequest::from(&pending.challenge);
            confirm_req.operation_id = Some(pending.operation_identity.operation_id.clone());
            let confirm_idem_key = pending.operation_identity.operation_id.clone();
            let http_req = match client_transport::build_confirm_capability_request(
                &confirm_req,
                csrf.as_deref(),
                Some(&confirm_idem_key),
            ) {
                Ok(r) => r,
                Err(err) => {
                    with_ctrl(&mut |c| {
                        let _ = c
                            .customization_v2
                            .fail_pending_confirmation(active_gen, err.clone());
                    });
                    patch_ui();
                    return;
                }
            };

            match build_v2_post_request(
                &origin,
                &http_req.path,
                csrf.as_deref(),
                http_req.body_json,
                Some(&confirm_idem_key),
            ) {
                Ok(req) => {
                    match execute_api_json::<client_transport::CapabilityConfirmResponse>(&req)
                        .await
                    {
                        Ok((status, Some(resp))) if (200..300).contains(&status) => {
                            let rev_epoch = pending
                                .challenge
                                .revocation_epoch
                                .map(|v| v.max(0) as u64)
                                .unwrap_or(1);
                            let cfg_rev = pending.challenge.config_revision;
                            let ext_id = pending.challenge.extension_id.clone();
                            let sha = pending.challenge.artifact_sha256.clone();
                            let cap_id = pending.challenge.capability_id.clone();
                            let payload = pending.payload.clone();
                            let scope = pending.message_scope.clone();
                            let confirmed_identity = match pending
                                .operation_identity
                                .with_confirmation_token(resp.confirmation_token)
                            {
                                Ok(id) => id,
                                Err(err) => {
                                    with_ctrl(&mut |c| {
                                        let _ = c
                                            .customization_v2
                                            .fail_pending_confirmation(active_gen, err.clone());
                                    });
                                    patch_ui();
                                    return;
                                }
                            };
                            let mut approved_same_gen = false;
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.customization_v2
                                        .complete_pending_confirmation(active_gen)
                                        .is_ok()
                                {
                                    approved_same_gen = true;
                                }
                            });
                            patch_ui();
                            if approved_same_gen {
                                spawn_v2_capability_execute(
                                    ext_id,
                                    sha,
                                    cap_id,
                                    cfg_rev,
                                    rev_epoch,
                                    payload,
                                    confirmed_identity,
                                    scope,
                                    with_ctrl,
                                    patch_ui,
                                );
                            }
                        }
                        Ok((status, _)) => {
                            let msg = if status == 409 {
                                "Confirmation rejected: session mismatch or expired challenge (HTTP 409)"
                                    .to_string()
                            } else {
                                format!("Confirmation failed (HTTP {status})")
                            };
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch {
                                    let _ = c
                                        .customization_v2
                                        .fail_pending_confirmation(active_gen, msg.clone());
                                }
                            });
                            patch_ui();
                        }
                        Err(err) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch {
                                    let _ = c
                                        .customization_v2
                                        .fail_pending_confirmation(active_gen, err.clone());
                                }
                            });
                            patch_ui();
                        }
                    }
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            let _ = c
                                .customization_v2
                                .fail_pending_confirmation(active_gen, err.to_string());
                        }
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Queries `GET /v1/idempotency/receipts/{operation_key}?operationName=ui.v2.capability&extensionId={extension_id}`
    /// using `client_transport::build_capability_receipt_request` and reconciles the tracked operation
    /// through `apply_receipt_reconciliation(...)` + `localStorage` v3 persistence (R12-Final).
    pub fn spawn_v2_capability_receipt_lookup(
        logical_op_id: String,
        operation_key: String,
        extension_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let Ok(receipt_req) =
            client_transport::build_capability_receipt_request(&operation_key, &extension_id)
        else {
            with_ctrl(&mut |c| {
                c.state.workspace.safe_start.reconciliation_status =
                    client_core::ReconciliationUiStatus::UnknownLocked;
                c.state.workspace.safe_start.reconciliation_detail =
                    Some("Invalid capability receipt lookup parameters (fail-closed)".to_owned());
            });
            patch_ui();
            return;
        };
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                c.state.workspace.safe_start.reconciliation_status =
                    client_core::ReconciliationUiStatus::Reconciling;
            });
            patch_ui();
            let Ok(req) = build_v2_get_request(&origin, &receipt_req.path) else {
                return;
            };
            let mut settled_op: Option<String> = None;
            if let Ok((status, raw_body)) = execute_api_text(&req).await
                && (200..300).contains(&status)
                && let Ok(dto) = serde_json::from_str::<ReceiptLookupDto>(&raw_body)
            {
                let now = ws_now_ms();
                with_ctrl(&mut |c| {
                    if !c.state.session.is_authenticated()
                        || !c.state.session.scope.matches_session_epoch(epoch)
                    {
                        return;
                    }
                    let _ = apply_receipt_reconciliation(c, &logical_op_id, &dto, now);
                    if c.state
                        .idempotency
                        .get(&logical_op_id)
                        .is_none_or(|o| !o.outcome.is_unresolved())
                    {
                        settled_op = Some(logical_op_id.clone());
                    }
                });
            } else {
                with_ctrl(&mut |c| {
                    if c.state.session.scope.matches_session_epoch(epoch) {
                        c.state.workspace.safe_start.reconciliation_status =
                            client_core::ReconciliationUiStatus::UnknownLocked;
                    }
                });
            }
            if let Some(ref op_id) = settled_op {
                let _ = persist_unresolved_idempotency_to_storage(with_ctrl, Some(op_id));
            }
            patch_ui();
        });
    }

    /// Automatically hydrates live read-only server capabilities (`context.usage.read`,
    /// `usage.summary.read`, `agent.task.read`) for active, non-quarantined extensions using
    /// typed `ActionExecutionContext` payloads populated from `DeclarativeFormStore` (R11-02 / R12-02 / R12-03).
    pub fn spawn_v2_hydrate_readonly_capabilities(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        let mut jobs: Vec<(String, String, String, Option<i64>, u64, serde_json::Value)> =
            Vec::new();
        with_ctrl(&mut |c| {
            let cfg_rev = c
                .customization_v2
                .manager
                .head
                .as_ref()
                .map(|h| h.config_revision as i64);
            let rev_epoch = c
                .customization_v2
                .manager
                .head
                .as_ref()
                .map_or(1, |h| h.revocation_epoch);
            let chat_id =
                c.state
                    .chat
                    .channel_id
                    .clone()
                    .or_else(|| match &c.state.navigation.section {
                        client_core::PrimarySection::PersonalChat { chat_id, .. } => {
                            Some(chat_id.clone())
                        }
                        _ => None,
                    });
            let channel_id = c.state.chat.channel_id.clone();
            let composer_text = if c.state.chat.draft_text.is_empty() {
                None
            } else {
                Some(c.state.chat.draft_text.clone())
            };

            for cand in &c.customization_v2.candidates {
                if !cand.enabled {
                    continue;
                }
                let ext_id = cand.manifest.extension_id.clone();
                if c.customization_v2
                    .watchdog
                    .is_extension_quarantined(&ext_id)
                {
                    continue;
                }
                let Some(sha) = c
                    .customization_v2
                    .resolve_extension_artifact_sha256(&ext_id, Some(&cand.release_id))
                else {
                    continue;
                };
                for cap in &cand.manifest.capabilities {
                    if !matches!(
                        cap.as_str(),
                        "context.usage.read" | "usage.summary.read" | "agent.task.read"
                    ) {
                        continue;
                    }
                    let surface_id = c
                        .customization_v2
                        .find_action_surface_id(&ext_id, cap)
                        .unwrap_or_default();
                    let mut scoped_inputs = c.customization_v2.collect_declarative_form_inputs(
                        &surface_id,
                        &ext_id,
                        Some(cap),
                        None,
                    );
                    if cap == "usage.summary.read" && !scoped_inputs.contains_key("window") {
                        scoped_inputs.insert("window".to_string(), serde_json::json!("day"));
                    }
                    let ctx = client_transport::client_ui_model::ActionExecutionContext {
                        chat_id: chat_id.clone(),
                        channel_id: channel_id.clone(),
                        message_id: None,
                        message_text: None,
                        message_role: None,
                        composer_text: composer_text.clone(),
                        form_inputs: scoped_inputs,
                        extension_local_state: c
                            .customization_v2
                            .extension_data_models
                            .get(&ext_id)
                            .cloned()
                            .unwrap_or_default(),
                    };
                    if let Ok(client_core::CapabilityExecutionTarget::ServerCapability {
                        capability_id,
                        payload,
                        ..
                    }) = c
                        .customization_v2
                        .resolve_action_for_extension(&ext_id, cap, &ctx)
                    {
                        jobs.push((
                            ext_id.clone(),
                            sha.clone(),
                            capability_id,
                            cfg_rev,
                            rev_epoch,
                            payload,
                        ));
                    }
                }
            }
        });

        for (ext_id, sha, cap_id, cfg_rev, rev_epoch, payload) in jobs {
            let op_identity = create_v2_operation_identity(&ext_id, &cap_id, &sha, &payload);
            spawn_v2_capability_execute(
                ext_id,
                sha,
                cap_id,
                cfg_rev,
                rev_epoch,
                payload,
                op_identity,
                None,
                with_ctrl,
                patch_ui,
            );
        }
    }

    /// Studio release lifecycle RPC (`POST /v1/ui/studio/releases/{id}/{action}`).
    pub fn spawn_studio_release_action(
        release_id: String,
        action: String,
        expected_artifact_sha256: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!(
                "{release_id}:{action}:{}",
                expected_artifact_sha256.as_deref().unwrap_or("")
            );
            let payload_sha = sha256_hex(payload_src.as_bytes());
            let logical_id = format!("ws:studio_release:{release_id}:{action}:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::StudioLifecycle,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        c.last_notice = Some(reason.clone());
                    });
                    patch_ui();
                    return;
                }
            };
            let req_body = StudioLifecycleRequest {
                expected_artifact_sha256,
            };
            match build_studio_release_action_request(
                &origin,
                csrf.as_deref(),
                &release_id,
                &action,
                &req_body,
            ) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<StudioReleaseActionResponse>(&req).await {
                        Ok((status, _)) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            if let Ok(st_req) = build_studio_state_request(&origin)
                                && let Ok((200, Some(st))) =
                                    execute_api_json::<StudioStateDto>(&st_req).await
                            {
                                with_ctrl(&mut |c| {
                                    let _ = apply_studio_state_response(c, epoch, &st);
                                });
                            }
                            if let Ok(rel_req) = build_studio_list_releases_request(&origin)
                                && let Ok((200, Some(rel_dto))) =
                                    execute_api_json::<StudioReleasesListDto>(&rel_req).await
                            {
                                with_ctrl(&mut |c| {
                                    let _ =
                                        apply_studio_releases_response(c, epoch, &rel_dto.items);
                                });
                            }
                            patch_ui();
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "studio release action rejected",
                            );
                        }
                        Err(err) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: err },
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    /// Studio space proposal RPC (`POST /v1/ui/studio/space-proposal`).
    pub fn spawn_studio_space_proposal(
        prompt: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_sha = sha256_hex(prompt.as_bytes());
            let logical_id = format!("ws:studio_space_proposal:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::StudioLifecycle,
                prompt.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        c.last_notice = Some(reason.clone());
                    });
                    patch_ui();
                    return;
                }
            };
            match build_studio_space_proposal_request(&origin, csrf.as_deref(), &prompt) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<StudioSpaceProposalResponseDto>(&req).await {
                        Ok((status, Some(dto))) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            let summary = dto
                                .summary
                                .or(dto.title)
                                .unwrap_or_else(|| "Space proposal ready".to_owned());
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.studio_last_proposal = Some(summary.clone());
                                }
                            });
                            patch_ui();
                        }
                        Ok((status, None)) if (200..300).contains(&status) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown {
                                    reason: format!(
                                        "HTTP {status} missing studio space proposal payload"
                                    ),
                                },
                            );
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "studio space proposal rejected",
                            );
                        }
                        Err(err) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: err },
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    // --- F2-02: Thread Management live browser execution ---
    pub fn spawn_list_threads(channel_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                c.thread_loading = true;
            });
            patch_ui();
            match build_list_threads_request(&origin, &channel_id) {
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.thread_loading = false;
                            c.thread_error = Some(e.to_string());
                        }
                    });
                    patch_ui();
                }
                Ok(req) => {
                    match execute_api_json::<ThreadListEnvelopeDto>(&req).await {
                        Ok((status, Some(dto))) if (200..300).contains(&status) => {
                            with_ctrl(&mut |c| {
                                let _ = apply_threads_response(c, epoch, &channel_id, &dto.items);
                            });
                        }
                        Ok((status, _)) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.thread_loading = false;
                                    c.thread_error =
                                        Some(format!("Failed to load threads (HTTP {status})"));
                                }
                            });
                        }
                        Err(e) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.thread_loading = false;
                                    c.thread_error = Some(e.clone());
                                }
                            });
                        }
                    }
                    patch_ui();
                }
            }
        });
    }

    pub fn spawn_create_thread(
        channel_id: String,
        title: String,
        root_message_id: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!(
                "{channel_id}:{title}:{}",
                root_message_id.as_deref().unwrap_or("")
            );
            let payload_sha = sha256_hex(payload_src.as_bytes());
            let logical_id = format!("ws:thread_create:{channel_id}:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("thread_create".to_owned()),
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.thread_error = Some(reason.clone());
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            let payload = CreateThreadRequest {
                title,
                root_message_id,
            };
            match build_create_thread_request(&origin, csrf.as_deref(), &channel_id, &payload) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<client_transport::ThreadEnvelope>(&req).await {
                        Ok((status, Some(env))) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            let new_tid = env.thread.id.clone();
                            with_ctrl(&mut |c| {
                                let _ = apply_thread_created_response(
                                    c,
                                    epoch,
                                    &channel_id,
                                    &env.thread,
                                );
                            });
                            patch_ui();
                            spawn_list_thread_messages(new_tid, with_ctrl, patch_ui);
                            return;
                        }
                        Ok((status, None)) if (200..300).contains(&status) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown {
                                    reason: format!("HTTP {status} missing thread payload"),
                                },
                            );
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "create thread failed",
                            );
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.thread_error =
                                        Some(format!("Failed to create thread (HTTP {status})"));
                                }
                            });
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.thread_error = Some(e.clone());
                                }
                            });
                        }
                    }
                    patch_ui();
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_list_thread_messages(
        thread_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                c.thread_loading = true;
            });
            patch_ui();
            let query = MessagePageQuery {
                before: None,
                after: None,
                limit: Some(50),
            };
            match build_list_thread_messages_request(&origin, &thread_id, &query) {
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.thread_loading = false;
                            c.thread_error = Some(e.to_string());
                        }
                    });
                    patch_ui();
                }
                Ok(req) => {
                    match execute_api_json::<MessagePageDto>(&req).await {
                        Ok((status, Some(page))) if (200..300).contains(&status) => {
                            with_ctrl(&mut |c| {
                                let _ = apply_thread_messages_response(c, epoch, &thread_id, &page);
                            });
                        }
                        Ok((status, _)) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.thread_loading = false;
                                    c.thread_error = Some(format!(
                                        "Failed to load thread history (HTTP {status})"
                                    ));
                                }
                            });
                        }
                        Err(e) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.thread_loading = false;
                                    c.thread_error = Some(e.clone());
                                }
                            });
                        }
                    }
                    patch_ui();
                }
            }
        });
    }

    pub fn spawn_post_thread_reply(
        thread_id: String,
        content: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_thread_id) = client_transport::routes::validate_segment(&thread_id) else {
                return;
            };
            let clean_thread_id = clean_thread_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0;
            let mut selected_model = None;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                selected_model = c.state.chat.selected_model.clone();
            });
            let content_sha = sha256_hex(content.as_bytes());
            let logical_id = format!("ws:thread_reply:{clean_thread_id}:{content_sha}");
            let payload_src = format!("{clean_thread_id}:{content}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::SendMessage,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.thread_error = Some(reason.clone());
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            let payload = SendMessageRequest {
                content,
                model: selected_model,
                artifact_ids: Vec::new(),
                idempotency_key: Some(idem.key.clone()),
                dispatch_task: Some(true),
                reply_to_message_id: None,
                referenced_channel_ids: Vec::new(),
                referenced_message_ids: Vec::new(),
            };
            match build_post_thread_message_request(
                &origin,
                csrf.as_deref(),
                &clean_thread_id,
                &payload,
            ) {
                Ok(req) => match execute_api_json::<SendMessageResponse>(&req).await {
                    Ok((status, Some(resp))) if (200..300).contains(&status) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                        with_ctrl(&mut |c| {
                            let _ = apply_thread_reply_sent(c, epoch, &clean_thread_id, &resp);
                        });
                    }
                    Ok((status, _)) => {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            &idem,
                            status,
                            "thread reply rejected",
                        );
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.matches_session_epoch(epoch) {
                                c.thread_error =
                                    Some(format!("Failed to post thread reply (HTTP {status})"));
                            }
                        });
                    }
                    Err(e) => {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::Unknown { reason: e.clone() },
                        );
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.matches_session_epoch(epoch) {
                                c.thread_error = Some(e.clone());
                            }
                        });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
            patch_ui();
        });
    }

    // --- F2-03: Note Management live browser execution ---
    pub fn spawn_list_notes(
        scope_kind: String,
        scope_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_list_notes_request(&origin, &scope_kind, &scope_id) {
                match execute_api_json::<NoteListEnvelopeDto>(&req).await {
                    Ok((status, Some(dto))) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            let _ =
                                apply_notes_response(c, epoch, &scope_kind, &scope_id, &dto.items);
                        });
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            let _ = apply_note_http_error(c, epoch, status, "list notes failed");
                        });
                    }
                    Err(e) => {
                        with_ctrl(&mut |c| {
                            let _ = apply_note_http_error(c, epoch, 0, &e);
                        });
                    }
                }
                patch_ui();
            }
        });
    }

    pub fn spawn_create_note(
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!("{scope_kind}:{scope_id}:{title}:{body}");
            let payload_sha = sha256_hex(payload_src.as_bytes());
            let logical_id = format!("ws:note_create:{scope_kind}:{scope_id}:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("note_create".to_owned()),
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_note_http_error(c, epoch, 0, &reason);
                    });
                    patch_ui();
                    return;
                }
            };
            let payload = CreateNoteRequest {
                scope_kind,
                scope_id,
                title,
                body,
            };
            match build_create_note_request(&origin, csrf.as_deref(), &payload) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<client_transport::NoteEnvelope>(&req).await {
                        Ok((status, Some(env))) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            with_ctrl(&mut |c| {
                                let _ = apply_note_upserted_response(c, epoch, &env.note);
                            });
                        }
                        Ok((status, None)) if (200..300).contains(&status) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown {
                                    reason: format!("HTTP {status} missing note payload"),
                                },
                            );
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "create note failed",
                            );
                            with_ctrl(&mut |c| {
                                let _ =
                                    apply_note_http_error(c, epoch, status, "create note failed");
                            });
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            with_ctrl(&mut |c| {
                                let _ = apply_note_http_error(c, epoch, 0, &e);
                            });
                        }
                    }
                    patch_ui();
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_update_note(
        note_id: String,
        title: Option<String>,
        body: Option<String>,
        expected_revision: Option<i64>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!(
                "{note_id}:{}:{}:{expected_revision:?}",
                title.as_deref().unwrap_or(""),
                body.as_deref().unwrap_or("")
            );
            let payload_sha = sha256_hex(payload_src.as_bytes());
            let logical_id = format!("ws:note_update:{note_id}:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("note_update".to_owned()),
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_note_http_error(c, epoch, 0, &reason);
                    });
                    patch_ui();
                    return;
                }
            };
            let payload = UpdateNoteRequest {
                title,
                body,
                expected_revision,
            };
            match build_update_note_request(&origin, csrf.as_deref(), &note_id, &payload) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<client_transport::NoteEnvelope>(&req).await {
                        Ok((status, Some(env))) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            with_ctrl(&mut |c| {
                                let _ = apply_note_upserted_response(c, epoch, &env.note);
                            });
                        }
                        Ok((status, None)) if (200..300).contains(&status) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown {
                                    reason: format!("HTTP {status} missing note payload"),
                                },
                            );
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "update note failed",
                            );
                            with_ctrl(&mut |c| {
                                let _ =
                                    apply_note_http_error(c, epoch, status, "update note failed");
                            });
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            with_ctrl(&mut |c| {
                                let _ = apply_note_http_error(c, epoch, 0, &e);
                            });
                        }
                    }
                    patch_ui();
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_delete_note(note_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!("delete_note:{note_id}");
            let logical_id = format!("ws:note_delete:{note_id}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("note_delete".to_owned()),
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_note_http_error(c, epoch, 0, &reason);
                    });
                    patch_ui();
                    return;
                }
            };
            match build_delete_note_request(&origin, csrf.as_deref(), &note_id) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<serde_json::Value>(&req).await {
                        Ok((status, _)) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            with_ctrl(&mut |c| {
                                let _ = apply_note_deleted_response(c, epoch, &note_id);
                            });
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "delete note failed",
                            );
                            with_ctrl(&mut |c| {
                                let _ =
                                    apply_note_http_error(c, epoch, status, "delete note failed");
                            });
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            with_ctrl(&mut |c| {
                                let _ = apply_note_http_error(c, epoch, 0, &e);
                            });
                        }
                    }
                    patch_ui();
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    // --- F2-04: Watch Management live browser execution ---
    pub fn spawn_list_watches(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_list_watches_request(&origin) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        let watches = parse_watches_list_value(&val);
                        with_ctrl(&mut |c| {
                            let _ = apply_watches_response(c, epoch, watches.clone());
                        });
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            let _ = apply_watch_http_error(c, epoch, status, "list watches failed");
                        });
                    }
                    Err(e) => {
                        with_ctrl(&mut |c| {
                            let _ = apply_watch_http_error(c, epoch, 0, &e);
                        });
                    }
                }
                patch_ui();
            }
        });
    }

    pub fn spawn_create_watch(
        title: String,
        prompt: String,
        interval_seconds: Option<u64>,
        channel_id: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!(
                "{title}:{prompt}:{interval_seconds:?}:{}",
                channel_id.as_deref().unwrap_or("")
            );
            let payload_sha = sha256_hex(payload_src.as_bytes());
            let logical_id = format!("ws:watch_create:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::EventControl,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_watch_http_error(c, epoch, 0, &reason);
                    });
                    patch_ui();
                    return;
                }
            };
            let payload = CreateWatchRequest {
                title,
                prompt,
                interval_seconds,
                channel_id,
            };
            match build_create_watch_request(&origin, csrf.as_deref(), &payload) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<serde_json::Value>(&req).await {
                        Ok((status, _)) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            spawn_list_watches(with_ctrl, patch_ui);
                            spawn_refresh_activity(with_ctrl, patch_ui);
                            return;
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "create watch failed",
                            );
                            with_ctrl(&mut |c| {
                                let _ =
                                    apply_watch_http_error(c, epoch, status, "create watch failed");
                            });
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            with_ctrl(&mut |c| {
                                let _ = apply_watch_http_error(c, epoch, 0, &e);
                            });
                        }
                    }
                    patch_ui();
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_control_watch(
        watch_id: String,
        action: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_watch_id) = client_transport::routes::validate_segment(&watch_id) else {
                return;
            };
            let clean_watch_id = clean_watch_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let logical_id = format!("ws:watch_control:{clean_watch_id}:{action}");
            let payload_src = format!("watch:{clean_watch_id}:{action}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::EventControl,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_watch_http_error(c, epoch, 0, &reason);
                    });
                    patch_ui();
                    return;
                }
            };
            with_ctrl(&mut |c| {
                c.watch_busy_ids.insert(clean_watch_id.clone());
            });
            patch_ui();
            match build_control_watch_request(
                &origin,
                csrf.as_deref(),
                &clean_watch_id,
                &action,
                Some(&idem.key),
            ) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                        spawn_list_watches(with_ctrl, patch_ui);
                        spawn_refresh_activity(with_ctrl, patch_ui);
                        return;
                    }
                    Ok((status, _)) => {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            &idem,
                            status,
                            &format!("watch {action} failed"),
                        );
                        with_ctrl(&mut |c| {
                            let _ = apply_watch_http_error(
                                c,
                                epoch,
                                status,
                                &format!("watch {action} failed"),
                            );
                        });
                    }
                    Err(e) => {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::Unknown { reason: e.clone() },
                        );
                        with_ctrl(&mut |c| {
                            let _ = apply_watch_http_error(c, epoch, 0, &e);
                        });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_delete_watch(watch_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload_src = format!("delete_watch:{watch_id}");
            let logical_id = format!("ws:watch_delete:{watch_id}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::EventControl,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_watch_http_error(c, epoch, 0, &reason);
                    });
                    patch_ui();
                    return;
                }
            };
            with_ctrl(&mut |c| {
                c.watch_busy_ids.insert(watch_id.clone());
            });
            patch_ui();
            match build_delete_watch_request(&origin, csrf.as_deref(), &watch_id) {
                Ok(mut req) => {
                    req.plan
                        .headers
                        .insert("Idempotency-Key".to_owned(), idem.key.clone());
                    match execute_api_json::<serde_json::Value>(&req).await {
                        Ok((status, _)) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            spawn_list_watches(with_ctrl, patch_ui);
                            spawn_refresh_activity(with_ctrl, patch_ui);
                            return;
                        }
                        Ok((status, _)) => {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                &idem,
                                status,
                                "delete watch failed",
                            );
                            with_ctrl(&mut |c| {
                                let _ =
                                    apply_watch_http_error(c, epoch, status, "delete watch failed");
                            });
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            with_ctrl(&mut |c| {
                                let _ = apply_watch_http_error(c, epoch, 0, &e);
                            });
                        }
                    }
                    patch_ui();
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    fn build_workspace_api_request(
        origin: &str,
        method: HttpMethod,
        path: &str,
        csrf: Option<&str>,
        idempotency_key: Option<&str>,
        body_json: Option<String>,
    ) -> Result<WebApiRequest, String> {
        let mut plan = build_same_origin_fetch_plan(origin, path, method, csrf)
            .map_err(|e| format!("fetch plan error: {e:?}"))?;
        if let Some(key) = idempotency_key {
            plan.headers
                .insert("idempotency-key".to_owned(), key.to_owned());
        }
        if body_json.is_some() {
            plan.headers
                .insert("content-type".to_owned(), "application/json".to_owned());
        }
        Ok(WebApiRequest::from_plan(plan, body_json))
    }

    pub fn spawn_refresh_workspace_settings(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_SYSTEM_STATUS,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let schema_obj = val.get("schema");
                let schema_version = schema_obj
                    .and_then(|s| s.get("schemaVersion"))
                    .and_then(|v| v.as_i64())
                    .or_else(|| val.get("schema_version").and_then(|v| v.as_i64()));
                let db_connected = schema_obj
                    .and_then(|s| s.get("dbReachable"))
                    .and_then(|v| v.as_bool())
                    .or_else(|| val.get("db_connected").and_then(|v| v.as_bool()))
                    .unwrap_or(false);
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.system_status.schema_version = schema_version;
                        c.state.workspace.system_status.db_connected = db_connected;
                    }
                });
            }
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_STEP4_CAPABILITIES,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let caps = crate::workspace_hub::parse_capabilities_json(&val.to_string());
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.capabilities = caps.clone();
                    }
                });
            }
            let mut is_admin = false;
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_ACCOUNT_ME,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                is_admin = val
                    .get("isAdmin")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        apply_account_me_value(&mut c.state.workspace, &val);
                    }
                });
            }
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_ACCOUNT_SESSIONS,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        apply_account_sessions_value(&mut c.state.workspace.account, &val);
                    }
                });
            }
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_EMBEDDING_MODELS,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let mut active_dl_ids: Vec<String> = Vec::new();
                let mut poll_gen: u64 = 0;
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        apply_local_embedding_models_value(
                            &mut c.state.workspace.local_embedding_models,
                            &val,
                        );
                        active_dl_ids = c
                            .state
                            .workspace
                            .local_embedding_models
                            .models
                            .iter()
                            .filter(|m| {
                                m.download_state == "downloading" || m.download_state == "verifying"
                            })
                            .map(|m| m.model_id.clone())
                            .collect();
                        if !active_dl_ids.is_empty() {
                            c.state.workspace.local_embedding_models.poll_generation = c
                                .state
                                .workspace
                                .local_embedding_models
                                .poll_generation
                                .saturating_add(1);
                            poll_gen = c.state.workspace.local_embedding_models.poll_generation;
                        }
                    }
                });
                if !active_dl_ids.is_empty() {
                    spawn_poll_local_embedding_downloads(
                        origin.clone(),
                        epoch,
                        poll_gen,
                        active_dl_ids,
                        with_ctrl,
                        patch_ui,
                    );
                }
            }
            if is_admin {
                if let Ok(req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Get,
                    client_transport::routes::ROUTE_SYSTEM_UPDATE_STATUS,
                    None,
                    None,
                    None,
                ) && let Ok((status, Some(val))) =
                    execute_api_json::<serde_json::Value>(&req).await
                    && (200..300).contains(&status)
                {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            apply_system_update_value(&mut c.state.workspace.system_update, &val);
                        }
                    });
                }
                if let Ok(req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Get,
                    client_transport::routes::ROUTE_ADMIN_USERS,
                    None,
                    None,
                    None,
                ) && let Ok((status, Some(val))) =
                    execute_api_json::<serde_json::Value>(&req).await
                    && (200..300).contains(&status)
                {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            apply_admin_users_value(&mut c.state.workspace.admin_users, &val);
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    fn extract_api_error_detail(status: u16, raw_body: &str) -> String {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_body) {
            if let Some(detail) = val.get("detail") {
                if let Some(s) = detail.as_str() {
                    return s.to_owned();
                }
                if let Some(msg) = detail.get("message").and_then(|v| v.as_str()) {
                    return msg.to_owned();
                }
                if let Some(code) = detail.get("error").and_then(|v| v.as_str()) {
                    return code.to_owned();
                }
            }
            if let Some(code) = val.get("error").and_then(|v| v.as_str()) {
                return code.to_owned();
            }
        }
        format!("HTTP {status}")
    }

    fn apply_account_me_value(
        ws: &mut client_core::ProductWorkspaceState,
        val: &serde_json::Value,
    ) {
        let acc = &mut ws.account;
        acc.loaded = true;
        acc.user_id = val
            .get("userId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        acc.username = val
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        acc.display_name = val
            .get("displayName")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        acc.role_code = val
            .get("roleCode")
            .and_then(|v| v.as_str())
            .unwrap_or("member")
            .to_owned();
        acc.is_admin = val
            .get("isAdmin")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        acc.has_password = val
            .get("hasPassword")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        acc.must_change_password = val
            .get("mustChangePassword")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        ws.privacy_admin = acc.is_admin;
        if !acc.is_admin && ws.active_settings_section == client_core::SettingsSectionId::Users {
            ws.active_settings_section = client_core::SettingsSectionId::General;
        }
    }

    fn apply_account_sessions_value(
        acc: &mut client_core::AccountProfileState,
        val: &serde_json::Value,
    ) {
        let mut out = Vec::new();
        if let Some(arr) = val.get("sessions").and_then(|v| v.as_array()) {
            for item in arr {
                out.push(client_core::AccountSessionSummary {
                    session_id: item
                        .get("sessionId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    created_at: item
                        .get("createdAt")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    expires_at: item
                        .get("expiresAt")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    current: item
                        .get("current")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
        }
        acc.sessions = out;
    }

    fn apply_admin_users_value(au: &mut client_core::AdminUsersState, val: &serde_json::Value) {
        au.loaded = true;
        let mut out = Vec::new();
        if let Some(arr) = val.get("users").and_then(|v| v.as_array()) {
            for item in arr {
                out.push(client_core::AdminUserEntry {
                    user_id: item
                        .get("userId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    workspace_id: item
                        .get("workspaceId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    role_code: item
                        .get("roleCode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("member")
                        .to_owned(),
                    username: item
                        .get("username")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    display_name: item
                        .get("displayName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    has_password: item
                        .get("hasPassword")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    must_change_password: item
                        .get("mustChangePassword")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    disabled: item
                        .get("disabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    is_self: item
                        .get("isSelf")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    created_at: item
                        .get("createdAt")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                });
            }
        }
        au.users = out;
    }

    fn apply_system_update_value(su: &mut client_core::SystemUpdateState, val: &serde_json::Value) {
        su.loaded = true;
        su.host_ready = val
            .get("hostReady")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        su.state = val
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("idle")
            .to_owned();
        su.step = val
            .get("step")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        su.target_tag = val
            .get("targetTag")
            .and_then(|v| v.as_str())
            .unwrap_or("latest")
            .to_owned();
        su.current_image_id = val
            .get("currentImageId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        su.latest_digest = val
            .get("latestDigest")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        su.update_available = val.get("updateAvailable").and_then(|v| v.as_bool());
        su.message = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        su.backup_file = val
            .get("backupFile")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        su.setup_command = val
            .get("setupCommand")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        su.updated_at = val
            .get("updatedAt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
    }

    fn apply_local_embedding_models_value(
        st: &mut client_core::LocalEmbeddingModelsState,
        val: &serde_json::Value,
    ) {
        st.loaded = true;
        if let Some(v) = val.get("canManage").and_then(|x| x.as_bool()) {
            st.can_manage = v;
        }
        if let Some(v) = val.get("offlineMode").and_then(|x| x.as_bool()) {
            st.offline_mode = v;
        }
        if let Some(v) = val.get("configuredProvider").and_then(|x| x.as_str()) {
            st.configured_provider = v.to_owned();
        }
        if let Some(v) = val.get("configuredModel").and_then(|x| x.as_str()) {
            st.configured_model = v.to_owned();
        }
        if let Some(v) = val.get("cacheDir").and_then(|x| x.as_str()) {
            st.cache_dir = v.to_owned();
        }
        st.active_model_id = val
            .get("activeModelId")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        st.explicit_model_dir_configured = val
            .get("explicitModelDirConfigured")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        st.explicit_model_env_pinned = val
            .get("explicitModelEnvPinned")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        if let Some(arr) = val.get("models").and_then(|x| x.as_array()) {
            st.models = arr
                .iter()
                .filter_map(|item| {
                    let mid = item.get("modelId")?.as_str()?.to_owned();
                    Some(client_core::LocalEmbeddingModelEntry {
                        model_id: mid,
                        display_name: item
                            .get("displayName")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        description: item
                            .get("description")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        precision: item
                            .get("precision")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        dimensions: item.get("dimensions").and_then(|v| v.as_u64()).unwrap_or(0)
                            as u32,
                        license: item
                            .get("license")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        recommended_for: item
                            .get("recommendedFor")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        installed: item
                            .get("installed")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        is_active: item
                            .get("isActive")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        is_configured: item
                            .get("isConfigured")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        total_size_bytes: item
                            .get("totalSizeBytes")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        installed_size_bytes: item
                            .get("installedSizeBytes")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        download_state: item
                            .get("downloadState")
                            .and_then(|v| v.as_str())
                            .unwrap_or("not_installed")
                            .to_owned(),
                        downloaded_bytes: item
                            .get("downloadedBytes")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0),
                        download_percent: item
                            .get("downloadPercent")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0)
                            .min(100) as u8,
                        current_file: item
                            .get("currentFile")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                        error: item
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned(),
                    })
                })
                .collect();
        }
    }

    fn spawn_poll_local_embedding_downloads(
        origin: String,
        epoch: u64,
        my_gen: u64,
        tracked_ids: Vec<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            // Poll download progress every 2 seconds (up to 10 minutes = 300 polls).
            let mut consecutive_failures: u32 = 0;
            for _ in 0..300u32 {
                gloo_sleep_ms(2000).await;
                let mut still_active = false;
                with_ctrl(&mut |c| {
                    still_active = c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.local_embedding_models.poll_generation == my_gen;
                });
                if !still_active {
                    return;
                }
                let Ok(poll_req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Get,
                    client_transport::routes::ROUTE_EMBEDDING_MODELS,
                    None,
                    None,
                    None,
                ) else {
                    return;
                };
                match execute_api_json::<serde_json::Value>(&poll_req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        consecutive_failures = 0;
                        let mut done = false;
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch != epoch
                                || c.state.workspace.local_embedding_models.poll_generation
                                    != my_gen
                            {
                                done = true;
                                return;
                            }
                            apply_local_embedding_models_value(
                                &mut c.state.workspace.local_embedding_models,
                                &val,
                            );
                            let any_dl = c
                                .state
                                .workspace
                                .local_embedding_models
                                .models
                                .iter()
                                .any(|m| {
                                    m.download_state == "downloading"
                                        || m.download_state == "verifying"
                                });
                            if !any_dl {
                                done = true;
                                let mut failed_msgs: Vec<String> = Vec::new();
                                let mut installed_ids: Vec<String> = Vec::new();
                                for tid in &tracked_ids {
                                    if let Some(target) = c
                                        .state
                                        .workspace
                                        .local_embedding_models
                                        .models
                                        .iter()
                                        .find(|m| &m.model_id == tid)
                                    {
                                        if !target.error.is_empty() {
                                            failed_msgs.push(format!("{tid}: {}", target.error));
                                        } else if target.installed {
                                            installed_ids.push(tid.clone());
                                        }
                                    }
                                }
                                if !failed_msgs.is_empty() {
                                    c.state.workspace.local_embedding_models.feedback = Some(
                                        format!("ダウンロード失敗: {}", failed_msgs.join(" / ")),
                                    );
                                    c.state.workspace.local_embedding_models.feedback_is_error =
                                        true;
                                } else if !installed_ids.is_empty() {
                                    c.state.workspace.local_embedding_models.feedback =
                                        Some(format!(
                                            "{} の導入が完了しました。",
                                            installed_ids.join(", ")
                                        ));
                                    c.state.workspace.local_embedding_models.feedback_is_error =
                                        false;
                                }
                            }
                        });
                        patch_ui();
                        if done {
                            return;
                        }
                    }
                    Ok((status, _)) if status == 401 || status == 403 => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch
                                && c.state.workspace.local_embedding_models.poll_generation
                                    == my_gen
                            {
                                c.state.workspace.local_embedding_models.feedback =
                                    Some("認証エラーのため進捗確認を停止しました。再ログインしてください。".to_string());
                                c.state.workspace.local_embedding_models.feedback_is_error = true;
                            }
                        });
                        patch_ui();
                        return;
                    }
                    _ => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        if consecutive_failures >= 5 {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.state.workspace.local_embedding_models.poll_generation
                                        == my_gen
                                {
                                    c.state.workspace.local_embedding_models.feedback =
                                        Some("進捗の取得に連続して失敗したため監視を停止しました。「再読み込み」で状態を確認してください。".to_string());
                                    c.state.workspace.local_embedding_models.feedback_is_error =
                                        true;
                                }
                            });
                            patch_ui();
                            return;
                        }
                    }
                }
            }
        });
    }

    pub fn spawn_local_embedding_model_action(
        action: String,
        model_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            let mut my_gen: u64 = 0;
            let mut already_busy = false;
            with_ctrl(&mut |c| {
                if action != "refresh" && c.state.workspace.local_embedding_models.busy {
                    already_busy = true;
                    return;
                }
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.local_embedding_models.poll_generation = c
                    .state
                    .workspace
                    .local_embedding_models
                    .poll_generation
                    .saturating_add(1);
                my_gen = c.state.workspace.local_embedding_models.poll_generation;
                c.state.workspace.local_embedding_models.busy = true;
                c.state.workspace.local_embedding_models.feedback = None;
                c.state.workspace.local_embedding_models.feedback_is_error = false;
            });
            if already_busy {
                return;
            }
            patch_ui();

            let (method, route, body_opt) = match action.as_str() {
                "download" => (
                    HttpMethod::Post,
                    client_transport::routes::embedding_model_download(&model_id),
                    Some("{}".to_owned()),
                ),
                "activate" => (
                    HttpMethod::Post,
                    client_transport::routes::embedding_model_activate(&model_id),
                    Some("{}".to_owned()),
                ),
                "delete" => (
                    HttpMethod::Delete,
                    client_transport::routes::embedding_model_item(&model_id),
                    None,
                ),
                _ => (
                    HttpMethod::Get,
                    client_transport::routes::ROUTE_EMBEDDING_MODELS.to_owned(),
                    None,
                ),
            };
            let csrf_opt = if matches!(method, HttpMethod::Get) {
                None
            } else {
                csrf.as_deref()
            };
            let req = match build_workspace_api_request(
                &origin, method, &route, csrf_opt, None, body_opt,
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.local_embedding_models.feedback =
                                Some(format!("リクエスト構築エラー: {e}"));
                            c.state.workspace.local_embedding_models.feedback_is_error = true;
                            c.state.workspace.local_embedding_models.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };

            let mut tracked_ids: Vec<String> = Vec::new();
            let mut should_poll = false;
            match execute_api_text(&req).await {
                Ok((status, body)) if (200..300).contains(&status) => {
                    match serde_json::from_str::<serde_json::Value>(&body) {
                        Ok(val) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch {
                                    apply_local_embedding_models_value(
                                        &mut c.state.workspace.local_embedding_models,
                                        &val,
                                    );
                                    tracked_ids = c
                                        .state
                                        .workspace
                                        .local_embedding_models
                                        .models
                                        .iter()
                                        .filter(|m| {
                                            m.download_state == "downloading"
                                                || m.download_state == "verifying"
                                        })
                                        .map(|m| m.model_id.clone())
                                        .collect();
                                    if action == "download"
                                        && status == 202
                                        && !model_id.is_empty()
                                        && !tracked_ids.iter().any(|id| id == &model_id)
                                    {
                                        tracked_ids.push(model_id.clone());
                                    }
                                    should_poll = !tracked_ids.is_empty() || status == 202;
                                    c.state.workspace.local_embedding_models.busy = false;
                                    c.state.workspace.local_embedding_models.feedback = match action
                                        .as_str()
                                    {
                                        "download" if should_poll => Some(format!(
                                            "{model_id} のダウンロードを開始しました…"
                                        )),
                                        "download" => Some(format!("{model_id} は導入済みです。")),
                                        "activate" => {
                                            Some(format!("{model_id} を有効モデルに設定しました。"))
                                        }
                                        "delete" => Some(format!(
                                            "{model_id} をキャッシュから削除しました。"
                                        )),
                                        _ => None,
                                    };
                                    c.state.workspace.local_embedding_models.feedback_is_error =
                                        false;
                                }
                            });
                        }
                        Err(e) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch {
                                    c.state.workspace.local_embedding_models.feedback =
                                        Some(format!("レスポンス解析エラー: {e}"));
                                    c.state.workspace.local_embedding_models.feedback_is_error =
                                        true;
                                    c.state.workspace.local_embedding_models.busy = false;
                                }
                            });
                        }
                    }
                    patch_ui();
                }
                Ok((status, body)) => {
                    let detail = extract_api_error_detail(status, &body);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.local_embedding_models.feedback =
                                Some(format!("操作に失敗しました: {detail}"));
                            c.state.workspace.local_embedding_models.feedback_is_error = true;
                            c.state.workspace.local_embedding_models.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.local_embedding_models.feedback =
                                Some(format!("通信エラー: {e}"));
                            c.state.workspace.local_embedding_models.feedback_is_error = true;
                            c.state.workspace.local_embedding_models.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            }

            if should_poll {
                spawn_poll_local_embedding_downloads(
                    origin,
                    epoch,
                    my_gen,
                    tracked_ids,
                    with_ctrl,
                    patch_ui,
                );
            }
        });
    }

    pub fn spawn_system_update_action(
        action: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            let mut my_gen: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.system_update.poll_generation = c
                    .state
                    .workspace
                    .system_update
                    .poll_generation
                    .saturating_add(1);
                my_gen = c.state.workspace.system_update.poll_generation;
                c.state.workspace.system_update.busy = true;
            });
            patch_ui();

            let route = if action == "apply" {
                client_transport::routes::ROUTE_SYSTEM_UPDATE_APPLY
            } else {
                client_transport::routes::ROUTE_SYSTEM_UPDATE_CHECK
            };
            let req = match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                route,
                csrf.as_deref(),
                None,
                Some("{}".to_owned()),
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.system_update.message =
                                format!("リクエスト構築エラー: {e}");
                            c.state.workspace.system_update.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };

            let ok_trigger = match execute_api_text(&req).await {
                Ok((status, body)) if (200..300).contains(&status) => {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                apply_system_update_value(
                                    &mut c.state.workspace.system_update,
                                    &val,
                                );
                            }
                        });
                    }
                    patch_ui();
                    true
                }
                Ok((status, body)) => {
                    let detail = extract_api_error_detail(status, &body);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.system_update.message =
                                format!("更新リクエスト失敗: {detail}");
                            c.state.workspace.system_update.busy = false;
                        }
                    });
                    patch_ui();
                    false
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.system_update.message = format!("通信エラー: {e}");
                            c.state.workspace.system_update.busy = false;
                        }
                    });
                    patch_ui();
                    false
                }
            };

            if !ok_trigger {
                return;
            }

            let max_polls: u32 = if action == "apply" { 45 } else { 15 };
            let sleep_ms: i32 = if action == "apply" { 3000 } else { 2000 };
            for _ in 0..max_polls {
                gloo_sleep_ms(sleep_ms).await;
                let mut still_active = false;
                with_ctrl(&mut |c| {
                    still_active = c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.system_update.poll_generation == my_gen;
                });
                if !still_active {
                    return;
                }
                if let Ok(req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Get,
                    client_transport::routes::ROUTE_SYSTEM_UPDATE_STATUS,
                    None,
                    None,
                    None,
                ) {
                    match execute_api_text(&req).await {
                        Ok((status, body)) if (200..300).contains(&status) => {
                            let mut finished = false;
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
                                with_ctrl(&mut |c| {
                                    if c.state.session.scope.session_epoch != epoch
                                        || c.state.workspace.system_update.poll_generation != my_gen
                                    {
                                        finished = true;
                                        return;
                                    }
                                    apply_system_update_value(
                                        &mut c.state.workspace.system_update,
                                        &val,
                                    );
                                    let st = c.state.workspace.system_update.state.as_str();
                                    if st != "checking" && st != "updating" {
                                        c.state.workspace.system_update.busy = false;
                                        finished = true;
                                    }
                                });
                            }
                            patch_ui();
                            if finished {
                                return;
                            }
                        }
                        Ok((401 | 403, _)) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.state.workspace.system_update.poll_generation == my_gen
                                {
                                    c.state.workspace.system_update.busy = false;
                                    c.state.workspace.system_update.state = "idle".to_owned();
                                    c.state.workspace.system_update.message =
                                        "セッションまたは権限が変更されたため確認を中断しました。"
                                            .to_owned();
                                }
                            });
                            patch_ui();
                            return;
                        }
                        Ok((502..=504, _)) | Err(_) if action == "apply" => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.state.workspace.system_update.poll_generation == my_gen
                                {
                                    c.state.workspace.system_update.state = "updating".to_owned();
                                    c.state.workspace.system_update.message =
                                        "サーバー再起動中です。復帰を待機しています...".to_owned();
                                }
                            });
                            patch_ui();
                        }
                        _ => {}
                    }
                }
            }
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == epoch
                    && c.state.workspace.system_update.poll_generation == my_gen
                {
                    c.state.workspace.system_update.busy = false;
                    if c.state.workspace.system_update.state == "updating"
                        || c.state.workspace.system_update.state == "checking"
                    {
                        c.state.workspace.system_update.state = "idle".to_owned();
                        c.state.workspace.system_update.message =
                            "応答がタイムアウトしました。「再読込」で最新状態を確認してください。"
                                .to_owned();
                    }
                }
            });
            patch_ui();
        });
    }

    pub fn spawn_account_save_profile(
        display_name: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.account.busy = true;
            });
            patch_ui();
            let body = serde_json::json!({ "displayName": display_name }).to_string();
            let req = match build_workspace_api_request(
                &origin,
                HttpMethod::Patch,
                client_transport::routes::ROUTE_ACCOUNT_PROFILE,
                csrf.as_deref(),
                None,
                Some(body),
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback =
                                Some(format!("リクエスト構築エラー: {e}"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match execute_api_text(&req).await {
                Ok((status, raw)) if (200..300).contains(&status) => {
                    let saved = serde_json::from_str::<serde_json::Value>(&raw)
                        .ok()
                        .and_then(|v| {
                            v.get("displayName")
                                .and_then(|s| s.as_str())
                                .map(str::to_owned)
                        })
                        .unwrap_or_default();
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.display_name = saved.clone();
                            c.state.workspace.account.feedback =
                                Some("表示名を保存しました。".to_owned());
                            c.state.workspace.account.feedback_is_error = false;
                            c.state.workspace.account.busy = false;
                        }
                    });
                }
                Ok((status, raw)) => {
                    let detail = extract_api_error_detail(status, &raw);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback =
                                Some(format!("表示名の保存に失敗しました ({detail})"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback = Some(format!("通信エラー: {e}"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_account_change_password(
        current_pw: String,
        new_pw: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.account.busy = true;
            });
            patch_ui();
            let body = serde_json::json!({
                "currentPassword": current_pw,
                "newPassword": new_pw,
            })
            .to_string();
            let req = match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                client_transport::routes::ROUTE_ACCOUNT_PASSWORD,
                csrf.as_deref(),
                None,
                Some(body),
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback =
                                Some(format!("リクエスト構築エラー: {e}"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match execute_api_text(&req).await {
                Ok((status, _)) if (200..300).contains(&status) => {
                    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                        for id in [
                            "v8-account-current-pw",
                            "v8-account-new-pw",
                            "v8-account-confirm-pw",
                        ] {
                            if let Some(inp) = doc
                                .get_element_by_id(id)
                                .and_then(|e| e.dyn_into::<web_sys::HtmlInputElement>().ok())
                            {
                                inp.set_value("");
                            }
                        }
                    }
                    let mut same_epoch = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            same_epoch = true;
                            c.state.workspace.account.must_change_password = false;
                            c.state.workspace.account.feedback = Some(
                                "パスワードを変更しました（他端末のセッションはログアウト済み）。"
                                    .to_owned(),
                            );
                            c.state.workspace.account.feedback_is_error = false;
                            c.state.workspace.account.busy = false;
                        }
                    });
                    if same_epoch {
                        spawn_refresh_workspace_settings(with_ctrl, patch_ui);
                    }
                }
                Ok((status, raw)) => {
                    let detail = extract_api_error_detail(status, &raw);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback =
                                Some(format!("パスワード変更に失敗しました ({detail})"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback = Some(format!("通信エラー: {e}"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_account_revoke_session(
        session_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.account.busy = true;
            });
            patch_ui();
            let route = client_transport::routes::account_session_item(&session_id);
            let req = match build_workspace_api_request(
                &origin,
                HttpMethod::Delete,
                &route,
                csrf.as_deref(),
                None,
                None,
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback =
                                Some(format!("リクエスト構築エラー: {e}"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match execute_api_text(&req).await {
                Ok((status, _)) if (200..300).contains(&status) => {
                    let mut same_epoch = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            same_epoch = true;
                            c.state.workspace.account.feedback =
                                Some("セッションをログアウトしました。".to_owned());
                            c.state.workspace.account.feedback_is_error = false;
                            c.state.workspace.account.busy = false;
                        }
                    });
                    if same_epoch {
                        spawn_refresh_workspace_settings(with_ctrl, patch_ui);
                    }
                }
                Ok((status, raw)) => {
                    let detail = extract_api_error_detail(status, &raw);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback =
                                Some(format!("セッション失効に失敗しました ({detail})"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.account.feedback = Some(format!("通信エラー: {e}"));
                            c.state.workspace.account.feedback_is_error = true;
                            c.state.workspace.account.busy = false;
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_admin_create_user(
        username: String,
        display_name: String,
        role_code: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.admin_users.last_temp_username = None;
                c.state.workspace.admin_users.last_temp_password = None;
                c.state.workspace.admin_users.busy = true;
            });
            patch_ui();
            let body = serde_json::json!({
                "username": username.trim(),
                "displayName": if display_name.trim().is_empty() { serde_json::Value::Null } else { serde_json::Value::String(display_name.trim().to_owned()) },
                "roleCode": role_code,
                "mustChangePassword": true,
            })
            .to_string();
            let req = match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                client_transport::routes::ROUTE_ADMIN_USERS,
                csrf.as_deref(),
                None,
                Some(body),
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("リクエスト構築エラー: {e}"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match execute_api_text(&req).await {
                Ok((status, raw)) if (200..300).contains(&status) => {
                    let val = serde_json::from_str::<serde_json::Value>(&raw).unwrap_or_default();
                    let created_u = val
                        .get("username")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned();
                    let temp_pw = val
                        .get("temporaryPassword")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned();
                    let mut same_epoch = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            same_epoch = true;
                            c.state.workspace.admin_users.last_temp_username =
                                Some(created_u.clone());
                            c.state.workspace.admin_users.last_temp_password =
                                Some(temp_pw.clone());
                            c.state.workspace.admin_users.feedback =
                                Some("新規ユーザーを作成しました。".to_owned());
                            c.state.workspace.admin_users.feedback_is_error = false;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                    if same_epoch {
                        spawn_refresh_workspace_settings(with_ctrl, patch_ui);
                    }
                }
                Ok((status, raw)) => {
                    let detail = extract_api_error_detail(status, &raw);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("ユーザー作成に失敗しました ({detail})"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("通信エラー: {e}"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_admin_update_user(
        user_id: String,
        role_code: Option<String>,
        disabled: Option<bool>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.admin_users.last_temp_username = None;
                c.state.workspace.admin_users.last_temp_password = None;
                c.state.workspace.admin_users.busy = true;
            });
            patch_ui();
            let mut obj = serde_json::Map::new();
            if let Some(r) = role_code {
                obj.insert("roleCode".to_owned(), serde_json::Value::String(r));
            }
            if let Some(d) = disabled {
                obj.insert("disabled".to_owned(), serde_json::Value::Bool(d));
            }
            let route = client_transport::routes::admin_user_item(&user_id);
            let req = match build_workspace_api_request(
                &origin,
                HttpMethod::Patch,
                &route,
                csrf.as_deref(),
                None,
                Some(serde_json::Value::Object(obj).to_string()),
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("リクエスト構築エラー: {e}"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match execute_api_text(&req).await {
                Ok((status, _)) if (200..300).contains(&status) => {
                    let mut same_epoch = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            same_epoch = true;
                            c.state.workspace.admin_users.feedback =
                                Some("ユーザー設定を更新しました。".to_owned());
                            c.state.workspace.admin_users.feedback_is_error = false;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                    if same_epoch {
                        spawn_refresh_workspace_settings(with_ctrl, patch_ui);
                    }
                }
                Ok((status, raw)) => {
                    let detail = extract_api_error_detail(status, &raw);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("更新に失敗しました ({detail})"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("通信エラー: {e}"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_admin_reset_password(
        user_id: String,
        username: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut epoch: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                c.state.workspace.admin_users.busy = true;
            });
            patch_ui();
            let route = client_transport::routes::admin_user_reset_password(&user_id);
            let req = match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &route,
                csrf.as_deref(),
                None,
                Some("{}".to_owned()),
            ) {
                Ok(r) => r,
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("リクエスト構築エラー: {e}"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match execute_api_text(&req).await {
                Ok((status, raw)) if (200..300).contains(&status) => {
                    let temp_pw = serde_json::from_str::<serde_json::Value>(&raw)
                        .ok()
                        .and_then(|v| {
                            v.get("temporaryPassword")
                                .and_then(|s| s.as_str())
                                .map(str::to_owned)
                        })
                        .unwrap_or_default();
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.last_temp_username =
                                Some(username.clone());
                            c.state.workspace.admin_users.last_temp_password =
                                Some(temp_pw.clone());
                            c.state.workspace.admin_users.feedback =
                                Some("仮パスワードを再発行しました。".to_owned());
                            c.state.workspace.admin_users.feedback_is_error = false;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                }
                Ok((status, raw)) => {
                    let detail = extract_api_error_detail(status, &raw);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("パスワードリセットに失敗しました ({detail})"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.admin_users.feedback =
                                Some(format!("通信エラー: {e}"));
                            c.state.workspace.admin_users.feedback_is_error = true;
                            c.state.workspace.admin_users.busy = false;
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_create_ai_local_allowlist_rule(
        scheme: String,
        host: String,
        port: u16,
        path_prefix: String,
        allow_unauthenticated_http: bool,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            with_ctrl(&mut |c| {
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
            });
            let body = serde_json::json!({
                "scheme": scheme,
                "host": host,
                "port": port,
                "pathPrefix": if path_prefix.trim().is_empty() { "/" } else { path_prefix.trim() },
                "allowUnauthenticatedHttp": allow_unauthenticated_http,
            })
            .to_string();
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                client_transport::routes::ROUTE_AI_LOCAL_ALLOWLIST,
                csrf.as_deref(),
                None,
                Some(body),
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            c.state.workspace.ai_connections.status_message =
                                Some("ローカル AI 許可ルールを追加しました。".to_owned());
                        });
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                    }
                    Ok((status, val)) => {
                        let msg = extract_api_error_message(
                            val.as_ref(),
                            format!("許可ルールの追加に失敗しました (HTTP {status})"),
                        );
                        with_ctrl(&mut |c| {
                            c.state.workspace.ai_connections.status_message = Some(msg.clone());
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            c.state.workspace.ai_connections.status_message =
                                Some(format!("通信エラー: {err}"));
                        });
                        patch_ui();
                    }
                }
            }
        });
    }

    fn extract_api_error_message(val: Option<&serde_json::Value>, fallback: String) -> String {
        val.and_then(|v| {
            v.get("detail")
                .and_then(|d| {
                    d.get("message")
                        .or_else(|| d.get("error"))
                        .and_then(|m| m.as_str())
                        .or_else(|| d.as_str())
                })
                .or_else(|| v.get("message").and_then(|m| m.as_str()))
                .or_else(|| v.get("error").and_then(|m| m.as_str()))
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        })
        .unwrap_or(fallback)
    }

    fn is_safe_path_segment(raw: &str) -> bool {
        !raw.is_empty()
            && !raw.contains('/')
            && !raw.contains('\\')
            && !raw.contains("..")
            && !raw.chars().any(char::is_whitespace)
    }

    pub fn spawn_delete_ai_local_allowlist_rule(
        rule_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let trimmed = rule_id.trim();
            if !is_safe_path_segment(trimmed) {
                with_ctrl(&mut |c| {
                    c.state.workspace.ai_connections.status_message =
                        Some("無効なルールIDのため削除できませんでした。".to_owned());
                });
                patch_ui();
                return;
            }
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            with_ctrl(&mut |c| {
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
            });
            let path = format!(
                "{}/{}",
                client_transport::routes::ROUTE_AI_LOCAL_ALLOWLIST,
                trimmed
            );
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Delete,
                &path,
                csrf.as_deref(),
                None,
                None,
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            c.state.workspace.ai_connections.status_message =
                                Some("ローカル AI 許可ルールを削除しました。".to_owned());
                        });
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                    }
                    Ok((status, val)) => {
                        let msg = extract_api_error_message(
                            val.as_ref(),
                            format!("許可ルールの削除に失敗しました (HTTP {status})"),
                        );
                        with_ctrl(&mut |c| {
                            c.state.workspace.ai_connections.status_message = Some(msg.clone());
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            c.state.workspace.ai_connections.status_message =
                                Some(format!("通信エラー: {err}"));
                        });
                        patch_ui();
                    }
                }
            }
        });
    }

    pub fn spawn_refresh_schedules(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_SCHEDULES,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let items = val
                    .get("schedules")
                    .or_else(|| val.get("items"))
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let parsed: Vec<client_view_model::autonomy::ScheduleControlVm> = items
                    .into_iter()
                    .filter_map(|v| {
                        let schedule_id = v
                            .get("schedule_id")
                            .or_else(|| v.get("scheduleId"))
                            .or_else(|| v.get("id"))
                            .and_then(|s| s.as_str())?
                            .to_owned();
                        Some(client_view_model::autonomy::ScheduleControlVm {
                            schedule_id,
                            goal: v
                                .get("goal")
                                .and_then(|s| s.as_str())
                                .unwrap_or("")
                                .to_owned(),
                            kind: v
                                .get("kind")
                                .and_then(|s| s.as_str())
                                .unwrap_or("cron")
                                .to_owned(),
                            cron_expr: v
                                .get("cron_expr")
                                .or_else(|| v.get("cronExpr"))
                                .and_then(|s| s.as_str())
                                .map(str::to_owned),
                            timezone_id: v
                                .get("timezone_id")
                                .or_else(|| v.get("timezoneId"))
                                .and_then(|s| s.as_str())
                                .unwrap_or("Asia/Tokyo")
                                .to_owned(),
                            catchup_policy: v
                                .get("catchup_policy")
                                .and_then(|s| s.as_str())
                                .unwrap_or("skip")
                                .to_owned(),
                            next_fire_at: v
                                .get("next_fire_at")
                                .or_else(|| v.get("nextFireAt"))
                                .and_then(|s| s.as_str())
                                .map(str::to_owned),
                            enabled: v.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true),
                            record_version: v
                                .get("record_version")
                                .or_else(|| v.get("recordVersion"))
                                .and_then(|n| n.as_u64())
                                .unwrap_or(1),
                            definition_revision: v
                                .get("definition_revision")
                                .and_then(|n| n.as_u64())
                                .unwrap_or(1),
                        })
                    })
                    .collect();
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.autonomy_panel.schedules = parsed.clone();
                    }
                });
                patch_ui();
            }
        });
    }

    pub fn spawn_create_schedule(
        goal: String,
        cron_expr: String,
        timezone_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            with_ctrl(&mut |c| {
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
            });
            let body = serde_json::json!({
                "goal": goal,
                "cron_expr": cron_expr,
                "timezone_id": if timezone_id.trim().is_empty() { "Asia/Tokyo" } else { timezone_id.trim() },
            })
            .to_string();
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                client_transport::routes::ROUTE_SCHEDULES,
                csrf.as_deref(),
                None,
                Some(body),
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                            for field_id in ["v8-schedule-goal", "v8-schedule-cron"] {
                                if let Some(el) = doc
                                    .get_element_by_id(field_id)
                                    .and_then(|e| e.dyn_into::<web_sys::HtmlInputElement>().ok())
                                {
                                    el.set_value("");
                                }
                            }
                        }
                        with_ctrl(&mut |c| {
                            c.schedule_status_message =
                                Some("定期スケジュールを追加しました。".to_owned());
                        });
                        spawn_refresh_schedules(with_ctrl, patch_ui);
                    }
                    Ok((status, val)) => {
                        let msg = extract_api_error_message(
                            val.as_ref(),
                            format!("定期スケジュールの追加に失敗しました (HTTP {status})"),
                        );
                        with_ctrl(&mut |c| {
                            c.schedule_status_message = Some(msg.clone());
                        });
                        patch_ui();
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            c.schedule_status_message = Some(format!("通信エラー: {err}"));
                        });
                        patch_ui();
                    }
                }
            }
        });
    }

    pub fn spawn_schedule_action(
        schedule_id: String,
        action: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf: Option<String> = None;
            let mut record_version: Option<u64> = None;
            with_ctrl(&mut |c| {
                csrf = c
                    .state
                    .session
                    .csrf_token
                    .as_ref()
                    .map(|s| s.expose().to_owned());
                record_version = c
                    .autonomy_panel
                    .schedules
                    .iter()
                    .find(|s| s.schedule_id == schedule_id)
                    .map(|s| s.record_version);
            });
            let (action_verb, success_msg) = match action.as_str() {
                "pause" => ("pause", "スケジュールを一時停止しました。"),
                "resume" => ("resume", "スケジュールを再開しました。"),
                "disable" | "delete" => ("disable", "スケジュールを無効化しました。"),
                _ => return,
            };
            let Ok(path) =
                client_transport::routes::route_schedule_action(&schedule_id, action_verb)
            else {
                with_ctrl(&mut |c| {
                    c.schedule_status_message = Some("無効なスケジュールIDです。".to_owned());
                });
                patch_ui();
                return;
            };
            let Ok(mut plan) =
                build_same_origin_fetch_plan(&origin, &path, HttpMethod::Post, csrf.as_deref())
            else {
                return;
            };
            if let Some(ver) = record_version {
                plan.headers
                    .insert("if-match".to_owned(), format!("\"{ver}\""));
            }
            let req = WebApiRequest::from_plan(plan, None);
            match execute_api_json::<serde_json::Value>(&req).await {
                Ok((status, _)) if (200..300).contains(&status) => {
                    with_ctrl(&mut |c| {
                        c.schedule_status_message = Some(success_msg.to_owned());
                    });
                    spawn_refresh_schedules(with_ctrl, patch_ui);
                }
                Ok((status, val)) => {
                    let msg = extract_api_error_message(
                        val.as_ref(),
                        format!("スケジュール操作に失敗しました (HTTP {status})"),
                    );
                    with_ctrl(&mut |c| {
                        c.schedule_status_message = Some(msg.clone());
                    });
                    patch_ui();
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        c.schedule_status_message = Some(format!("通信エラー: {err}"));
                    });
                    patch_ui();
                }
            }
        });
    }

    pub fn spawn_refresh_ai_connections(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_AI_PROVIDERS,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
                && let Some(parsed) = crate::workspace::parse_ai_providers_json(&val.to_string())
            {
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state
                            .workspace
                            .ai_connections
                            .apply_providers_schema(parsed.clone());
                    }
                });
            }
            let mut loaded_conns: Vec<client_transport::AiConnectionDto> = Vec::new();
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_AI_CONNECTIONS,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let conns = crate::workspace::parse_ai_connections_json(&val.to_string());
                loaded_conns = conns.clone();
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.ai_connections.connections = conns.clone();
                    }
                });
            }
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_CLI_CONNECTIONS,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let clis = crate::workspace::parse_cli_connections_json(&val.to_string());
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.ai_connections.cli_connections = clis.clone();
                    }
                });
            }
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_AI_LOCAL_ALLOWLIST,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let rules = crate::workspace::parse_ai_local_allowlist_json(&val.to_string());
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.ai_connections.local_allowlist = rules.clone();
                    }
                });
            }
            let active_conns: Vec<&client_transport::AiConnectionDto> = loaded_conns
                .iter()
                .filter(|conn| {
                    !matches!(
                        conn.status.trim().to_ascii_lowercase().as_str(),
                        "deleted" | "disabled" | "revoked"
                    )
                })
                .collect();
            let mut per_conn_ok = false;
            if !active_conns.is_empty() {
                let mut aggregated_models = Vec::new();
                let mut latest_sync_at: Option<String> = None;
                let mut aggregated_sync_status = "idle".to_owned();
                for conn in active_conns {
                    let Ok(models_path) =
                        client_transport::routes::route_ai_connection_models(&conn.id)
                    else {
                        continue;
                    };
                    if let Ok(req) = build_workspace_api_request(
                        &origin,
                        HttpMethod::Get,
                        &models_path,
                        None,
                        None,
                        None,
                    ) && let Ok((status, Some(val))) =
                        execute_api_json::<serde_json::Value>(&req).await
                        && (200..300).contains(&status)
                    {
                        per_conn_ok = true;
                        let (mut conn_models, last_sync, sync_status) =
                            crate::workspace::parse_ai_models_json(&val.to_string());
                        for m in &mut conn_models {
                            m.connection_id = Some(conn.id.clone());
                            if m.provider_id.is_empty() {
                                m.provider_id = conn.provider_id.clone();
                            }
                        }
                        aggregated_models.extend(conn_models);
                        if let Some(ts) = last_sync
                            && latest_sync_at.as_ref().is_none_or(|prev| ts > *prev)
                        {
                            latest_sync_at = Some(ts);
                        }
                        if sync_status == "error"
                            || (sync_status == "syncing" && aggregated_sync_status != "error")
                            || aggregated_sync_status == "idle"
                        {
                            aggregated_sync_status = sync_status;
                        }
                    }
                }
                if per_conn_ok {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.ai_connections.models = aggregated_models.clone();
                            if latest_sync_at.is_some() {
                                c.state.workspace.ai_connections.last_sync_at =
                                    latest_sync_at.clone();
                            }
                            c.state.workspace.ai_connections.sync_status =
                                aggregated_sync_status.clone();
                        }
                    });
                }
            }
            if !per_conn_ok
                && let Ok(req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Get,
                    client_transport::routes::ROUTE_MODELS,
                    None,
                    None,
                    None,
                )
                && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let (models, last_sync, sync_status) =
                    crate::workspace::parse_ai_models_json(&val.to_string());
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.ai_connections.models = models.clone();
                        if last_sync.is_some() {
                            c.state.workspace.ai_connections.last_sync_at = last_sync.clone();
                        }
                        c.state.workspace.ai_connections.sync_status = sync_status.clone();
                    }
                });
            }
            patch_ui();
        });
    }

    fn tauri_codex_bridge_obj() -> Option<JsValue> {
        let win = web_sys::window()?;
        let val = Reflect::get(&win, &JsValue::from_str("__AIAGENT_TAURI_CODEX__")).ok()?;
        if val.is_undefined() || val.is_null() {
            None
        } else {
            Some(val)
        }
    }

    async fn call_tauri_codex_method(
        method_name: &str,
        arg: Option<JsValue>,
    ) -> Result<serde_json::Value, String> {
        let bridge = tauri_codex_bridge_obj()
            .ok_or_else(|| "Windows デスクトップの Codex ブリッジが利用できません。".to_owned())?;
        let func_val = Reflect::get(&bridge, &JsValue::from_str(method_name))
            .map_err(|_| format!("Codex ブリッジメソッド '{method_name}' が見つかりません。"))?;
        let func = func_val.dyn_into::<js_sys::Function>().map_err(|_| {
            format!("Codex ブリッジ '{method_name}' は呼び出し可能ではありません。")
        })?;
        let call_res = match arg {
            Some(a) => func.call1(&bridge, &a),
            None => func.call0(&bridge),
        }
        .map_err(|_| format!("Codex ブリッジ '{method_name}' の呼び出しに失敗しました。"))?;
        let promise = call_res
            .dyn_into::<js_sys::Promise>()
            .map_err(|_| "Codex ブリッジが Promise を返しませんでした。".to_owned())?;
        let resolved = JsFuture::from(promise)
            .await
            .map_err(|_| format!("Codex ブリッジ '{method_name}' の実行に失敗しました。"))?;
        let json_str = js_sys::JSON::stringify(&resolved)
            .ok()
            .and_then(|s| s.as_string())
            .unwrap_or_else(|| "{}".to_owned());
        serde_json::from_str::<serde_json::Value>(&json_str)
            .map_err(|_| "Codex ブリッジ応答の解析に失敗しました。".to_owned())
    }

    /// Probes `window.__AIAGENT_TAURI_CODEX__.getCapabilities()` and updates
    /// `Action::AiSetCodexBridgeCapabilities`.
    pub fn spawn_probe_codex_bridge(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            let supported = match call_tauri_codex_method("getCapabilities", None).await {
                Ok(val) => val
                    .get("codexImportSupported")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                Err(_) => false,
            };
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == epoch {
                    let _ =
                        c.dispatch(client_core::Action::AiSetCodexBridgeCapabilities { supported });
                }
            });
            patch_ui();
        });
    }

    /// Calls `window.__AIAGENT_TAURI_CODEX__.inspectCodex()` first; only opens the Section 3.3
    /// consent dialog when `status == "ready"`, otherwise displays inspect error/guidance.
    pub fn spawn_inspect_codex_for_import(
        will_replace: bool,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let origin = app_origin().unwrap_or_default();
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                c.state.workspace.ai_connections.codex_consent_pending = false;
                c.state.workspace.ai_connections.status_message =
                    Some("ローカルの Codex 認証状態を確認しています...".to_owned());
            });
            patch_ui();

            match call_tauri_codex_method("inspectCodex", None).await {
                Ok(val) => {
                    let status = val
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let guidance = val
                        .get("guidance")
                        .or_else(|| val.get("reason"))
                        .or_else(|| val.get("message"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    let account_hint = val
                        .get("account_hint")
                        .or_else(|| val.get("accountHint"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    let path_display = val
                        .get("path_display")
                        .or_else(|| val.get("pathDisplay"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);

                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch != epoch {
                            return;
                        }
                        c.state.workspace.ai_connections.codex_inspect_status =
                            Some(status.clone());
                        if status == "ready" {
                            c.state.workspace.ai_connections.codex_inspect_detail =
                                path_display.clone();
                            c.state.workspace.ai_connections.status_message = None;
                            let _ = c.dispatch(client_core::Action::AiSetCodexConsentPending {
                                pending: true,
                                target_server: if origin.is_empty() {
                                    None
                                } else {
                                    Some(origin.clone())
                                },
                                target_user: account_hint.clone(),
                                will_replace,
                            });
                        } else {
                            let detail = guidance.clone().unwrap_or_else(|| {
                                format!("Codex 認証ファイルを読み込めませんでした ({status})。")
                            });
                            c.state.workspace.ai_connections.codex_inspect_detail =
                                Some(detail.clone());
                            c.state.workspace.ai_connections.status_message = Some(detail);
                            let _ = c.dispatch(client_core::Action::AiSetCodexConsentPending {
                                pending: false,
                                target_server: None,
                                target_user: None,
                                will_replace: false,
                            });
                        }
                    });
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.ai_connections.codex_inspect_status =
                                Some("error".to_owned());
                            c.state.workspace.ai_connections.codex_inspect_detail =
                                Some(err.clone());
                            c.state.workspace.ai_connections.status_message = Some(err.clone());
                            c.state.workspace.ai_connections.codex_consent_pending = false;
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    /// Requests a one-time import ticket from `POST /v1/cli-connections/imports` and invokes
    /// `window.__AIAGENT_TAURI_CODEX__.transferCodex({ ticketId, deviceId, serverId, targetGeneration, csrfToken })`,
    /// refreshing CLI connections on completion.
    pub fn spawn_confirm_codex_import(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            let mut existing_codex_id: Option<String> = None;
            let mut existing_generation: u64 = 0;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
                let ai = &c.state.workspace.ai_connections;
                if let Some(ref sel_id) = ai.codex_reconnect_connection_id {
                    existing_codex_id = Some(sel_id.clone());
                    existing_generation = ai
                        .codex_reconnect_generation
                        .or_else(|| {
                            ai.cli_connections
                                .iter()
                                .find(|cli| cli.id == *sel_id)
                                .map(|cli| cli.secret_generation)
                        })
                        .unwrap_or(0);
                } else if let Some(cli) = ai.cli_connections.iter().find(|cli| {
                    let k = cli.cli_kind.to_ascii_lowercase();
                    k == "codex_cli" || k == "codex"
                }) {
                    existing_codex_id = Some(cli.id.clone());
                    existing_generation = cli.secret_generation;
                }
                c.state.workspace.ai_connections.status_message =
                    Some("Codex 接続チケットを発行しています...".to_owned());
            });
            patch_ui();

            let device_id_default = "tauri-windows-desktop";
            let purpose = if existing_codex_id.is_some() {
                "reconnect"
            } else {
                "initial_import"
            };
            let mut req_body = serde_json::json!({
                "reauthenticated": true,
                "cliKind": "codex_cli",
                "deviceId": device_id_default,
                "serverId": origin,
                "serverLabel": origin,
                "purpose": purpose,
            });
            if purpose == "reconnect"
                && let Some(target_id) = existing_codex_id
                && let Some(obj) = req_body.as_object_mut()
            {
                obj.insert(
                    "targetConnectionId".to_owned(),
                    serde_json::Value::String(target_id),
                );
                obj.insert(
                    "targetGeneration".to_owned(),
                    serde_json::Value::Number(existing_generation.max(1).into()),
                );
            }

            let ticket_resp = match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                client_transport::routes::ROUTE_CLI_CONNECTION_IMPORTS,
                csrf.as_deref(),
                None,
                Some(req_body.to_string()),
            ) {
                Ok(req) => execute_api_json::<serde_json::Value>(&req).await,
                Err(e) => Err(e),
            };

            let (ticket_id, device_id, server_id, target_gen) = match ticket_resp {
                Ok((status, Some(val))) if (200..300).contains(&status) => {
                    let tid = val
                        .get("ticketId")
                        .or_else(|| val.get("ticket_id"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let did = val
                        .get("deviceId")
                        .or_else(|| val.get("device_id"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(device_id_default)
                        .to_owned();
                    let sid = val
                        .get("serverId")
                        .or_else(|| val.get("server_id"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(&origin)
                        .to_owned();
                    let tgen = val
                        .get("targetGeneration")
                        .or_else(|| val.get("target_generation"))
                        .and_then(serde_json::Value::as_u64);
                    (tid, did, sid, tgen)
                }
                Ok((status, _)) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.ai_connections.codex_consent_pending = false;
                            c.state.workspace.ai_connections.status_message = Some(format!(
                                "インポートチケットの発行に失敗しました (HTTP {status})。"
                            ));
                        }
                    });
                    patch_ui();
                    return;
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.ai_connections.codex_consent_pending = false;
                            c.state.workspace.ai_connections.status_message =
                                Some(format!("インポートチケットの発行エラー: {err}"));
                        }
                    });
                    patch_ui();
                    return;
                }
            };

            if ticket_id.is_empty() {
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.ai_connections.codex_consent_pending = false;
                        c.state.workspace.ai_connections.status_message =
                            Some("サーバーから有効な ticketId が返されませんでした。".to_owned());
                    }
                });
                patch_ui();
                return;
            }

            let arg_obj = Object::new();
            let _ = Reflect::set(
                &arg_obj,
                &JsValue::from_str("ticketId"),
                &JsValue::from_str(&ticket_id),
            );
            let _ = Reflect::set(
                &arg_obj,
                &JsValue::from_str("deviceId"),
                &JsValue::from_str(&device_id),
            );
            let _ = Reflect::set(
                &arg_obj,
                &JsValue::from_str("serverId"),
                &JsValue::from_str(&server_id),
            );
            if let Some(generation) = target_gen {
                let _ = Reflect::set(
                    &arg_obj,
                    &JsValue::from_str("targetGeneration"),
                    &JsValue::from_f64(generation as f64),
                );
            }
            if let Some(ref token) = csrf
                && !token.is_empty()
            {
                let _ = Reflect::set(
                    &arg_obj,
                    &JsValue::from_str("csrfToken"),
                    &JsValue::from_str(token),
                );
            }

            match call_tauri_codex_method("transferCodex", Some(arg_obj.into())).await {
                Ok(res) => {
                    let ok = res
                        .get("transferred")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let msg = if ok {
                        "Codex の接続を完了しました。".to_owned()
                    } else {
                        res.get("message")
                            .or_else(|| res.get("reason"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| "Codex の転送に失敗しました。".to_owned())
                    };
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.ai_connections.codex_consent_pending = false;
                            c.state
                                .workspace
                                .ai_connections
                                .codex_reconnect_connection_id = None;
                            c.state.workspace.ai_connections.codex_reconnect_generation = None;
                            c.state.workspace.ai_connections.status_message = Some(msg.clone());
                        }
                    });
                    patch_ui();
                    if ok {
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                    }
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.ai_connections.codex_consent_pending = false;
                            c.state.workspace.ai_connections.status_message = Some(err.clone());
                        }
                    });
                    patch_ui();
                }
            }
        });
    }

    /// Submits a create (`POST /v1/ai-connections`) or edit (`PATCH /v1/ai-connections/{id}`)
    /// AI connection payload.
    pub fn spawn_submit_ai_connection(
        provider_id: String,
        storage_target: String,
        schema_revision: u32,
        editing_conn_id: Option<String>,
        fields_payload: std::collections::BTreeMap<String, serde_json::Value>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            let mut secret_field_ids = std::collections::BTreeSet::new();
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
                if let Some(schema) = &c.state.workspace.ai_connections.providers_schema
                    && let Some(defn) = schema
                        .providers
                        .iter()
                        .find(|p| p.provider_id == provider_id)
                {
                    for f in &defn.fields {
                        if f.is_secret() {
                            secret_field_ids.insert(f.id.clone());
                        }
                    }
                }
            });

            let (method, route_res, body_val) = if let Some(ref conn_id) = editing_conn_id {
                let mut patch_map = serde_json::Map::new();
                for (k, v) in fields_payload {
                    if !secret_field_ids.contains(&k) {
                        patch_map.insert(k, v);
                    }
                }
                patch_map.insert(
                    "storageTarget".to_owned(),
                    serde_json::Value::String(storage_target),
                );
                patch_map.insert(
                    "schemaRevision".to_owned(),
                    serde_json::Value::Number(schema_revision.into()),
                );
                (
                    HttpMethod::Patch,
                    client_transport::routes::route_ai_connection(conn_id),
                    serde_json::Value::Object(patch_map),
                )
            } else {
                (
                    HttpMethod::Post,
                    Ok(client_transport::routes::ROUTE_AI_CONNECTIONS.to_owned()),
                    serde_json::json!({
                        "providerId": provider_id,
                        "storageTarget": storage_target,
                        "schemaRevision": schema_revision,
                        "fields": fields_payload,
                    }),
                )
            };

            let Ok(path) = route_res else {
                return;
            };
            match build_workspace_api_request(
                &origin,
                method,
                &path,
                csrf.as_deref(),
                None,
                Some(body_val.to_string()),
            ) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        let ok_msg = if editing_conn_id.is_some() {
                            "AI 接続を更新しました。".to_owned()
                        } else {
                            "AI 接続を保存しました。".to_owned()
                        };
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.clear_form();
                                c.state.workspace.ai_connections.status_message =
                                    Some(ok_msg.clone());
                            }
                        });
                        patch_ui();
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                        return;
                    }
                    Ok((status, Some(val))) => {
                        if status == 409
                            && let Some(latest) = val.get("latestSchema")
                            && let Some(parsed) =
                                crate::workspace::parse_ai_providers_json(&latest.to_string())
                        {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch {
                                    c.state
                                        .workspace
                                        .ai_connections
                                        .apply_providers_schema(parsed.clone());
                                    c.state.workspace.ai_connections.status_message = Some(
                                        "プロバイダ定義が更新されました。入力内容を確認して再度保存してください。"
                                            .to_owned(),
                                    );
                                }
                            });
                        } else {
                            let err_code = val
                                .get("detail")
                                .and_then(|d| d.get("error").or(Some(d)))
                                .or_else(|| val.get("error"))
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("request_failed");
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch {
                                    c.state.workspace.ai_connections.status_message = Some(
                                        format!(
                                            "AI 接続の保存に失敗しました (HTTP {status}: {err_code})。"
                                        ),
                                    );
                                }
                            });
                        }
                    }
                    Ok((status, None)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some(format!("AI 接続の保存に失敗しました (HTTP {status})。"));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some(format!("AI 接続の保存エラー: {err}"));
                            }
                        });
                    }
                },
                Err(err) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.workspace.ai_connections.status_message = Some(err.clone());
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    /// Calls `POST /v1/ai-connections/{id}/verify` and refreshes connections.
    pub fn spawn_verify_ai_connection(
        conn_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) = client_transport::routes::route_ai_connection_action(&conn_id, "verify")
            else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                None,
                Some("{}".to_owned()),
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some("接続確認が完了しました。".to_owned());
                            }
                        });
                        patch_ui();
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                        return;
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some(format!("接続確認に失敗しました (HTTP {status})。"));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message = Some(err.clone());
                            }
                        });
                    }
                }
            }
            patch_ui();
        });
    }

    /// Calls `PUT /v1/ai-connections/{id}/secret` to rotate a connection's secret.
    pub fn spawn_rotate_ai_connection_secret(
        conn_id: String,
        expected_generation: u32,
        new_secret: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) = client_transport::routes::route_ai_connection_action(&conn_id, "secret")
            else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
            });
            let body = serde_json::json!({
                "expectedGeneration": expected_generation,
                "secret": new_secret,
                "verify": true,
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Put,
                &path,
                csrf.as_deref(),
                None,
                Some(body.to_string()),
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.clear_form();
                                c.state.workspace.ai_connections.status_message =
                                    Some("秘密キーを交換しました。".to_owned());
                            }
                        });
                        patch_ui();
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                        return;
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some(format!("秘密キーの交換に失敗しました (HTTP {status})。"));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message = Some(err.clone());
                            }
                        });
                    }
                }
            }
            patch_ui();
        });
    }

    /// Calls `DELETE /v1/ai-connections/{id}` and refreshes connections.
    pub fn spawn_delete_ai_connection(
        conn_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) = client_transport::routes::route_ai_connection(&conn_id) else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Delete,
                &path,
                csrf.as_deref(),
                None,
                None,
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                if c.state
                                    .workspace
                                    .ai_connections
                                    .editing_connection_id
                                    .as_deref()
                                    == Some(conn_id.as_str())
                                {
                                    c.state.workspace.ai_connections.clear_form();
                                }
                                c.state.workspace.ai_connections.status_message =
                                    Some("AI 接続を削除しました。".to_owned());
                            }
                        });
                        patch_ui();
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                        return;
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some(format!("AI 接続の削除に失敗しました (HTTP {status})。"));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message = Some(err.clone());
                            }
                        });
                    }
                }
            }
            patch_ui();
        });
    }

    /// Calls `DELETE /v1/cli-connections/{id}` and refreshes CLI connections.
    pub fn spawn_disconnect_cli_connection(
        cli_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) = client_transport::routes::route_cli_connection(&cli_id) else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Delete,
                &path,
                csrf.as_deref(),
                None,
                None,
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some("CLI 接続を解除しました。".to_owned());
                            }
                        });
                        patch_ui();
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                        return;
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some(format!("CLI 接続の解除に失敗しました (HTTP {status})。"));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message = Some(err.clone());
                            }
                        });
                    }
                }
            }
            patch_ui();
        });
    }

    /// Calls `POST /v1/ai-connections/{id}/models/sync` for the target connection (or all registered connections).
    pub fn spawn_sync_ai_models(
        target_conn_id: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            let mut conn_ids: Vec<String> = Vec::new();
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
                if let Some(ref cid) = target_conn_id {
                    conn_ids.push(cid.clone());
                } else {
                    conn_ids = c
                        .state
                        .workspace
                        .ai_connections
                        .connections
                        .iter()
                        .map(|conn| conn.id.clone())
                        .collect();
                }
                c.state.workspace.ai_connections.sync_status = "syncing".to_owned();
            });
            patch_ui();

            if conn_ids.is_empty() {
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.ai_connections.sync_status = "idle".to_owned();
                        c.state.workspace.ai_connections.status_message =
                            Some("同期対象の AI 接続が登録されていません。".to_owned());
                    }
                });
                patch_ui();
                return;
            }

            let mut any_ok = false;
            let mut last_err: Option<String> = None;
            for cid in conn_ids {
                let Ok(base) = client_transport::routes::route_ai_connection_models(&cid) else {
                    continue;
                };
                let sync_path = format!("{base}/sync");
                if let Ok(req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Post,
                    &sync_path,
                    csrf.as_deref(),
                    None,
                    Some("{}".to_owned()),
                ) {
                    match execute_api_json::<serde_json::Value>(&req).await {
                        Ok((status, _)) if (200..300).contains(&status) => {
                            any_ok = true;
                        }
                        Ok((status, _)) => {
                            last_err = Some(format!("モデル同期に失敗しました (HTTP {status})。"));
                        }
                        Err(err) => {
                            last_err = Some(err);
                        }
                    }
                }
            }

            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == epoch {
                    if any_ok {
                        c.state.workspace.ai_connections.sync_status = "ok".to_owned();
                        c.state.workspace.ai_connections.status_message =
                            Some("モデル一覧を同期しました。".to_owned());
                    } else if let Some(ref err) = last_err {
                        c.state.workspace.ai_connections.sync_status = "error".to_owned();
                        c.state.workspace.ai_connections.status_message = Some(err.clone());
                    }
                }
            });
            patch_ui();
            if any_ok {
                spawn_refresh_ai_connections(with_ctrl, patch_ui);
            }
        });
    }

    /// Calls `DELETE /v1/ai-connections/{conn_id}/models/{model_id}/override` and refreshes models.
    pub fn spawn_reset_ai_model_override(
        conn_id: String,
        model_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) =
                client_transport::routes::route_ai_connection_model_override(&conn_id, &model_id)
            else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Delete,
                &path,
                csrf.as_deref(),
                None,
                None,
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message =
                                    Some("モデルの上書き設定を自動値に戻しました。".to_owned());
                            }
                        });
                        patch_ui();
                        spawn_refresh_ai_connections(with_ctrl, patch_ui);
                        return;
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message = Some(format!(
                                    "上書きのリセットに失敗しました (HTTP {status})。"
                                ));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.ai_connections.status_message = Some(err.clone());
                            }
                        });
                    }
                }
            }
            patch_ui();
        });
    }

    /// Dispatches a dedicated Codex CLI task to `POST /v1/cli-connections/{conn_id}/tasks`
    /// with `{ "prompt": ..., "allowedScope": "workspace" }`.
    pub fn spawn_delegate_codex_task(
        conn_id: String,
        prompt: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) = client_transport::routes::route_cli_connection_action(&conn_id, "tasks")
            else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf = None;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
                c.state.workspace.feedback_banner =
                    Some("Codex CLI タスクを依頼しています...".to_owned());
                c.state.workspace.error_banner = None;
            });
            patch_ui();

            let body = serde_json::json!({
                "prompt": prompt,
                "allowedScope": "workspace",
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                None,
                Some(body.to_string()),
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        let task_status = val
                            .get("status")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("completed");
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.feedback_banner = Some(format!(
                                    "Codex CLI タスクを実行しました ({task_status})。"
                                ));
                            }
                        });
                    }
                    Ok((status, _)) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.error_banner = Some(format!(
                                    "Codex CLI タスクの実行に失敗しました (HTTP {status})。"
                                ));
                            }
                        });
                    }
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.state.workspace.error_banner =
                                    Some(format!("Codex CLI タスクの実行エラー: {err}"));
                            }
                        });
                    }
                }
            }
            patch_ui();
        });
    }

    static OAUTH_CALLBACK_LISTENER_INSTALLED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    thread_local! {
        static PENDING_CONNECTOR_OAUTH_FLOW: std::cell::RefCell<Option<(u64, String, String)>> =
            const { std::cell::RefCell::new(None) };
    }

    fn record_pending_connector_oauth_flow(session_epoch: u64, provider_id: String, state: String) {
        PENDING_CONNECTOR_OAUTH_FLOW.with(|slot| {
            *slot.borrow_mut() = Some((session_epoch, provider_id, state));
        });
    }

    fn install_connector_oauth_callback_listener(
        expected_origin: String,
        csrf_hint: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        if OAUTH_CALLBACK_LISTENER_INSTALLED
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            return;
        }
        let Some(win) = web_sys::window() else {
            return;
        };
        let on_msg =
            Closure::<dyn FnMut(web_sys::MessageEvent)>::new(move |ev: web_sys::MessageEvent| {
                let ev_origin = ev.origin();
                if ev_origin != expected_origin {
                    return;
                }
                let Ok(raw_json) = js_sys::JSON::stringify(&ev.data()) else {
                    return;
                };
                let Some(raw_str) = raw_json.as_string() else {
                    return;
                };
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_str) else {
                    return;
                };
                let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let Some(payload) = val.get("payload") else {
                    return;
                };
                let provider_id = payload
                    .get("providerId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let code = payload.get("code").and_then(|v| v.as_str()).unwrap_or("");
                let state = payload.get("state").and_then(|v| v.as_str()).unwrap_or("");
                let oauth_error = payload
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let redirect_uri = payload
                    .get("redirectUri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ev_origin == expected_origin
                    && msg_type == "aiagent:oauth_callback"
                    && !oauth_error.is_empty()
                {
                    PENDING_CONNECTOR_OAUTH_FLOW.with(|slot| {
                        *slot.borrow_mut() = None;
                    });
                    let sanitized_err: String = oauth_error
                        .chars()
                        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
                        .take(64)
                        .collect();
                    let banner = if sanitized_err.is_empty() {
                        "OAuth authorization rejected by provider.".to_owned()
                    } else {
                        format!("OAuth authorization rejected: {sanitized_err}")
                    };
                    with_ctrl(&mut |c| {
                        c.state.workspace.feedback_banner = Some(banner.clone());
                    });
                    patch_ui();
                    return;
                }
                let Ok((pid, cb_body)) =
                    crate::workspace_contracts::validate_oauth_callback_post_message(
                        &ev_origin,
                        &expected_origin,
                        msg_type,
                        provider_id,
                        code,
                        state,
                        redirect_uri,
                    )
                else {
                    return;
                };
                let mut current_epoch = 0u64;
                with_ctrl(&mut |c| {
                    current_epoch = c.state.session.scope.session_epoch;
                });
                let matched = PENDING_CONNECTOR_OAUTH_FLOW.with(|slot| {
                    let mut guard = slot.borrow_mut();
                    match guard.as_ref() {
                        Some((start_epoch, exp_pid, exp_state)) => {
                            if *start_epoch != current_epoch {
                                *guard = None;
                                Err("OAuth callback rejected: active session changed.")
                            } else if exp_pid != &pid || exp_state != state {
                                Err("OAuth callback rejected: state or provider mismatch.")
                            } else {
                                *guard = None;
                                Ok(())
                            }
                        }
                        None => Err(
                            "OAuth callback rejected: no active OAuth flow or callback replayed.",
                        ),
                    }
                });
                if let Err(reason) = matched {
                    with_ctrl(&mut |c| {
                        c.state.workspace.feedback_banner = Some(reason.to_owned());
                    });
                    patch_ui();
                    return;
                }
                let req_origin = expected_origin.clone();
                let req_csrf = csrf_hint.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    let mut active_csrf = req_csrf;
                    let mut epoch_now = current_epoch;
                    with_ctrl(&mut |c| {
                        epoch_now = c.state.session.scope.session_epoch;
                        if let Some(ref tok) = c.state.session.csrf_token {
                            active_csrf = Some(tok.expose().to_owned());
                        }
                    });
                    if epoch_now != current_epoch {
                        return;
                    }
                    let path = format!(
                        "{}/{pid}/oauth/callback",
                        client_transport::routes::ROUTE_CONNECTORS
                    );
                    if let Ok(req) = build_workspace_api_request(
                        &req_origin,
                        HttpMethod::Post,
                        &path,
                        active_csrf.as_deref(),
                        None,
                        Some(cb_body.to_string()),
                    ) && let Ok((status, _)) = execute_api_json::<serde_json::Value>(&req).await
                    {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == current_epoch {
                                c.state.workspace.feedback_banner =
                                    Some(if (200..300).contains(&status) {
                                        format!("OAuth connection completed for {pid}.")
                                    } else {
                                        format!("OAuth callback failed for {pid} (HTTP {status}).")
                                    });
                            }
                        });
                        spawn_refresh_console_subtab(with_ctrl, patch_ui);
                    }
                });
            });
        let _ = win.add_event_listener_with_callback("message", on_msg.as_ref().unchecked_ref());
        on_msg.forget();
    }

    pub fn spawn_refresh_console_subtab(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut sub = client_core::ConsoleSubTab::Tasks;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                sub = c.state.workspace.active_console_sub_tab;
                epoch = c.state.session.scope.session_epoch;
            });
            let mut req_gen = 0u64;
            let mut task_q = String::new();
            let mut task_st = String::new();
            with_ctrl(&mut |c| {
                req_gen = c.state.workspace.active_request_generation;
                task_q = c.state.workspace.console_tasks_query.clone();
                task_st = c.state.workspace.console_tasks_status_filter.clone();
            });
            let base_route = crate::workspace_hub::console_subtab_route(sub);
            let route = if sub == client_core::ConsoleSubTab::Tasks
                && (!task_q.is_empty() || !task_st.is_empty())
            {
                let mut qs = Vec::new();
                if !task_q.is_empty() {
                    qs.push(format!("q={}", js_sys::encode_uri_component(&task_q)));
                }
                if !task_st.is_empty() {
                    qs.push(format!("state={}", js_sys::encode_uri_component(&task_st)));
                }
                format!("{base_route}?{}", qs.join("&"))
            } else {
                base_route.to_owned()
            };
            if let Ok(req) =
                build_workspace_api_request(&origin, HttpMethod::Get, &route, None, None, None)
                && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let raw = val.to_string();
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.active_request_generation == req_gen
                    {
                        crate::workspace_hub::apply_console_subtab_payload(
                            &mut c.state.workspace,
                            sub,
                            &raw,
                        );
                    }
                });
            }
            // Secondary fetches for composite console subtabs
            let extra_routes: &[&str] = match sub {
                client_core::ConsoleSubTab::Automation => &[
                    client_transport::routes::ROUTE_NOTIFICATIONS_BINDINGS,
                    "/v1/notifications",
                ],
                client_core::ConsoleSubTab::Development => {
                    &[client_transport::routes::ROUTE_DEVELOPMENT_CYCLES]
                }
                client_core::ConsoleSubTab::Connectors => {
                    &[client_transport::routes::ROUTE_X_CONNECTOR_STATUS]
                }
                _ => &[],
            };
            for extra in extra_routes {
                if let Ok(req) =
                    build_workspace_api_request(&origin, HttpMethod::Get, extra, None, None, None)
                    && let Ok((status, Some(val))) =
                        execute_api_json::<serde_json::Value>(&req).await
                    && (200..300).contains(&status)
                {
                    let raw = if *extra == client_transport::routes::ROUTE_DEVELOPMENT_CYCLES {
                        let arr = val
                            .get("cycles")
                            .or_else(|| val.get("items"))
                            .cloned()
                            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
                        serde_json::json!({ "cycles": arr }).to_string()
                    } else if *extra == client_transport::routes::ROUTE_NOTIFICATIONS_BINDINGS {
                        let arr = val
                            .get("bindings")
                            .or_else(|| val.get("items"))
                            .cloned()
                            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
                        serde_json::json!({ "bindings": arr }).to_string()
                    } else if *extra == "/v1/notifications" {
                        let arr = val
                            .get("notifications")
                            .or_else(|| val.get("items"))
                            .cloned()
                            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
                        serde_json::json!({ "notifications": arr }).to_string()
                    } else {
                        val.to_string()
                    };
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.workspace.active_request_generation == req_gen
                        {
                            crate::workspace_hub::apply_console_subtab_payload(
                                &mut c.state.workspace,
                                sub,
                                &raw,
                            );
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    pub fn spawn_create_console_task(goal: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let body = serde_json::json!({ "schemaVersion": "1.0", "goal": goal }).to_string();
            let body_sha = sha256_hex(body.as_bytes());
            let Ok(idem) = ws_idem_begin(
                with_ctrl,
                &build_create_task_logical_id(&body_sha),
                client_core::OperationKind::TaskCreate,
                body.as_bytes(),
            ) else {
                return;
            };
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                client_transport::routes::ROUTE_TASKS,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some(body),
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((st, _)) if (200..300).contains(&st) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                    }
                    Ok((st, _)) => {
                        ws_idem_settle_http_error(with_ctrl, &idem, st, "create_task rejected");
                    }
                    Err(err) => {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::Unknown {
                                reason: err.to_string(),
                            },
                        );
                    }
                }
            } else {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::FailedRetryable {
                        http_status: None,
                        reason: "request build failed".to_owned(),
                    },
                );
            }
            let mut still_same_epoch = false;
            with_ctrl(&mut |c| {
                still_same_epoch = c.state.session.scope.session_epoch == epoch;
            });
            if still_same_epoch {
                spawn_refresh_console_subtab(with_ctrl, patch_ui);
            }
        });
    }

    pub fn spawn_console_task_action(
        task_id: String,
        action: String,
        idempotency_key: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            if validate_segment(&task_id).is_err() {
                return;
            }
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let suffix = match action.as_str() {
                "pause" => "pause",
                "resume" => "resume",
                _ => "cancel",
            };
            let path = format!(
                "{}/{suffix}",
                client_transport::routes::route_task(&task_id)
            );
            let idem_handle = if idempotency_key.trim().is_empty() {
                let Ok(handle) = ws_idem_begin(
                    with_ctrl,
                    &build_console_task_logical_id(&task_id, suffix),
                    client_core::OperationKind::TaskControl,
                    b"{}",
                ) else {
                    return;
                };
                Some(handle)
            } else {
                None
            };
            let eff_idem = idem_handle
                .as_ref()
                .map(|h| h.key.as_str())
                .unwrap_or(idempotency_key.as_str());
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                Some(eff_idem),
                Some("{}".to_owned()),
            ) {
                match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((st, _)) if (200..300).contains(&st) => {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(with_ctrl, handle, WsIdemSettlement::Succeeded);
                        }
                    }
                    Ok((st, _)) => {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle_http_error(
                                with_ctrl,
                                handle,
                                st,
                                "console_task rejected",
                            );
                        }
                    }
                    Err(err) => {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::Unknown {
                                    reason: err.to_string(),
                                },
                            );
                        }
                    }
                }
            } else if let Some(ref handle) = idem_handle {
                ws_idem_settle(
                    with_ctrl,
                    handle,
                    WsIdemSettlement::FailedRetryable {
                        http_status: None,
                        reason: "request build failed".to_owned(),
                    },
                );
            }
            let mut still_same_epoch = false;
            with_ctrl(&mut |c| {
                still_same_epoch = c.state.session.scope.session_epoch == epoch;
            });
            if still_same_epoch {
                spawn_refresh_console_subtab(with_ctrl, patch_ui);
            }
        });
    }

    /// Explicitly reconciles unresolved operations for the active authenticated scope
    /// against `GET /v1/idempotency/receipts/{operation_key}?operationName=...` with strict
    /// `session_epoch` fencing across every `.await`. Triggered ONLY by explicit user action
    /// (`#v8-reconcile-unresolved-btn`) so restored locks remain conservatively locked on reload.
    pub fn spawn_reconcile_unresolved_operations(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut auth_epoch: Option<u64> = None;
            let mut snapshots: Vec<client_core::UnresolvedOperationSnapshot> = Vec::new();
            with_ctrl(&mut |c| {
                if !c.state.session.is_authenticated() {
                    return;
                }
                let scope_fp = workspace_logical_scope(c).fingerprint();
                auth_epoch = Some(c.state.session.scope.session_epoch);
                snapshots = c
                    .state
                    .idempotency
                    .unresolved_snapshots()
                    .into_iter()
                    .filter(|s| s.scope_fingerprint == scope_fp)
                    .collect();
                if snapshots.is_empty() {
                    c.state.workspace.safe_start.reconciliation_status =
                        client_core::ReconciliationUiStatus::Idle;
                    c.state.workspace.safe_start.reconciliation_detail =
                        Some("未解決の操作はありません".to_owned());
                } else {
                    c.state.workspace.safe_start.reconciliation_status =
                        client_core::ReconciliationUiStatus::Reconciling;
                    c.state.workspace.safe_start.reconciliation_detail =
                        Some(format!("{} 件の未解決操作を照合中...", snapshots.len()));
                }
            });
            let Some(epoch) = auth_epoch else {
                return;
            };
            patch_ui();
            if snapshots.is_empty() {
                return;
            }

            let mut final_status = client_core::ReconciliationUiStatus::ConfirmedCommitted;
            let mut confirmed_count = 0usize;
            let mut remaining_locked = 0usize;

            for snap in snapshots {
                let mut same_epoch = false;
                with_ctrl(&mut |c| {
                    same_epoch = c.state.session.is_authenticated()
                        && c.state.session.scope.matches_session_epoch(epoch);
                });
                if !same_epoch {
                    return;
                }
                match build_receipt_lookup_request(&origin, &snap) {
                    Ok(None) => {
                        remaining_locked += 1;
                        final_status = client_core::ReconciliationUiStatus::Unreconcilable;
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.matches_session_epoch(epoch) {
                                c.state.workspace.safe_start.reconciliation_status =
                                    client_core::ReconciliationUiStatus::Unreconcilable;
                                c.state.workspace.safe_start.reconciliation_detail = Some(format!(
                                    "操作 '{}' はサーバーレシート照合対象外のためロックを維持します",
                                    snap.logical_op_id
                                ));
                            }
                        });
                    }
                    Ok(Some(req)) => {
                        let resp = execute_api_json::<ReceiptLookupDto>(&req).await;
                        let now = ws_now_ms();
                        let mut settled_op: Option<String> = None;
                        let mut epoch_ok = false;
                        with_ctrl(&mut |c| {
                            if !c.state.session.is_authenticated()
                                || !c.state.session.scope.matches_session_epoch(epoch)
                            {
                                return;
                            }
                            epoch_ok = true;
                            match &resp {
                                Ok((status, Some(dto))) if (200..300).contains(status) => {
                                    let st = apply_receipt_reconciliation(
                                        c,
                                        &snap.logical_op_id,
                                        dto,
                                        now,
                                    );
                                    if st == client_core::ReconciliationUiStatus::ConfirmedCommitted
                                    {
                                        confirmed_count += 1;
                                        settled_op = Some(snap.logical_op_id.clone());
                                    } else {
                                        remaining_locked += 1;
                                        final_status = st;
                                        // Only prune from localStorage if the operation is actually
                                        // settled (NOT Pending or Unknown/ProtocolError unresolved).
                                        if c.state
                                            .idempotency
                                            .get(&snap.logical_op_id)
                                            .is_none_or(|o| !o.outcome.is_unresolved())
                                        {
                                            settled_op = Some(snap.logical_op_id.clone());
                                        }
                                    }
                                }
                                _ => {
                                    remaining_locked += 1;
                                    final_status =
                                        client_core::ReconciliationUiStatus::UnknownLocked;
                                }
                            }
                        });
                        if !epoch_ok {
                            return;
                        }
                        if let Some(op_id) = settled_op {
                            let _ =
                                persist_unresolved_idempotency_to_storage(with_ctrl, Some(&op_id));
                        }
                    }
                    Err(_) => {
                        remaining_locked += 1;
                        final_status = client_core::ReconciliationUiStatus::UnknownLocked;
                    }
                }
            }

            with_ctrl(&mut |c| {
                if !c.state.session.is_authenticated()
                    || !c.state.session.scope.matches_session_epoch(epoch)
                {
                    return;
                }
                if remaining_locked == 0 {
                    c.state.workspace.safe_start.reconciliation_status =
                        client_core::ReconciliationUiStatus::ConfirmedCommitted;
                    c.state.workspace.safe_start.reconciliation_detail =
                        Some(format!("{confirmed_count} 件の操作確定を確認しました"));
                } else {
                    c.state.workspace.safe_start.reconciliation_status = final_status;
                    c.state.workspace.safe_start.reconciliation_detail = Some(format!(
                        "確定: {confirmed_count} 件 / ロック継続: {remaining_locked} 件"
                    ));
                }
            });
            patch_ui();
        });
    }

    pub fn spawn_device_emergency_stop(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut prepared: Result<(u64, Option<String>), String> =
                Err("controller unavailable".to_owned());
            with_ctrl(&mut |c| {
                prepared = prepare_device_emergency_stop(c);
            });
            let Ok((epoch, csrf)) = prepared else {
                return;
            };
            patch_ui();

            let list_req = match build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_DEVICES,
                None,
                None,
                None,
            ) {
                Ok(req) => req,
                Err(err) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_device_emergency_stop_results(
                            c,
                            epoch,
                            DeviceEmergencyStopOutcome::Failed {
                                confirmed_count: 0,
                                failed_count: 1,
                                reason: err.clone(),
                            },
                        );
                    });
                    patch_ui();
                    return;
                }
            };

            let list_resp = execute_api_json::<serde_json::Value>(&list_req).await;
            let mut still_same_epoch = false;
            with_ctrl(&mut |c| {
                still_same_epoch = c.state.session.scope.matches_session_epoch(epoch);
            });
            if !still_same_epoch {
                return;
            }

            let val = match list_resp {
                Ok((status, Some(val))) if (200..300).contains(&status) => val,
                Ok((status, None)) if (200..300).contains(&status) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_device_emergency_stop_results(
                            c,
                            epoch,
                            DeviceEmergencyStopOutcome::Unknown {
                                confirmed_count: 0,
                                unknown_count: 1,
                                reason: format!(
                                    "GET /v1/devices HTTP {status} returned empty body"
                                ),
                            },
                        );
                    });
                    patch_ui();
                    return;
                }
                Ok((status, _)) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_device_emergency_stop_results(
                            c,
                            epoch,
                            DeviceEmergencyStopOutcome::Failed {
                                confirmed_count: 0,
                                failed_count: 1,
                                reason: format!("GET /v1/devices HTTP {status}"),
                            },
                        );
                    });
                    patch_ui();
                    return;
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        let _ = apply_device_emergency_stop_results(
                            c,
                            epoch,
                            DeviceEmergencyStopOutcome::Unknown {
                                confirmed_count: 0,
                                unknown_count: 1,
                                reason: format!("GET /v1/devices transport error: {err}"),
                            },
                        );
                    });
                    patch_ui();
                    return;
                }
            };

            let devices = val
                .get("devices")
                .or_else(|| val.get("items"))
                .and_then(|v| v.as_array())
                .or_else(|| val.as_array());

            let mut confirmed_count = 0usize;
            let mut failed_count = 0usize;
            let mut unknown_count = 0usize;
            let mut first_failure_reason: Option<String> = None;
            let mut first_unknown_reason: Option<String> = None;

            if let Some(arr) = devices {
                for dev in arr {
                    let Some(dev_id) = dev
                        .get("deviceId")
                        .or_else(|| dev.get("device_id"))
                        .or_else(|| dev.get("id"))
                        .and_then(|v| v.as_str())
                    else {
                        continue;
                    };
                    let mut epoch_ok = false;
                    with_ctrl(&mut |c| {
                        epoch_ok = c.state.session.scope.matches_session_epoch(epoch);
                    });
                    if !epoch_ok {
                        return;
                    }
                    let req =
                        match build_device_emergency_stop_request(&origin, dev_id, csrf.as_deref())
                        {
                            Ok(r) => r,
                            Err(err) => {
                                failed_count += 1;
                                if first_failure_reason.is_none() {
                                    first_failure_reason = Some(err);
                                }
                                continue;
                            }
                        };
                    let resp = execute_api_json::<serde_json::Value>(&req).await;
                    let mut epoch_after = false;
                    with_ctrl(&mut |c| {
                        epoch_after = c.state.session.scope.matches_session_epoch(epoch);
                    });
                    if !epoch_after {
                        return;
                    }
                    match resp {
                        Ok((st, Some(body))) if (200..300).contains(&st) => {
                            if parse_device_emergency_stop_confirmed(&body) {
                                confirmed_count += 1;
                            } else {
                                unknown_count += 1;
                                if first_unknown_reason.is_none() {
                                    first_unknown_reason = Some(format!(
                                        "device {dev_id}: HTTP {st} without emergencyStopped=true"
                                    ));
                                }
                            }
                        }
                        Ok((st, None)) if (200..300).contains(&st) => {
                            unknown_count += 1;
                            if first_unknown_reason.is_none() {
                                first_unknown_reason =
                                    Some(format!("device {dev_id}: HTTP {st} empty response body"));
                            }
                        }
                        Ok((st, _)) => {
                            failed_count += 1;
                            if first_failure_reason.is_none() {
                                first_failure_reason = Some(format!("device {dev_id}: HTTP {st}"));
                            }
                        }
                        Err(err) => {
                            unknown_count += 1;
                            if first_unknown_reason.is_none() {
                                first_unknown_reason =
                                    Some(format!("device {dev_id}: transport error: {err}"));
                            }
                        }
                    }
                }
            }

            let outcome = if unknown_count > 0 {
                DeviceEmergencyStopOutcome::Unknown {
                    confirmed_count,
                    unknown_count,
                    reason: first_unknown_reason
                        .unwrap_or_else(|| "unknown emergency stop response".to_owned()),
                }
            } else if failed_count > 0 {
                DeviceEmergencyStopOutcome::Failed {
                    confirmed_count,
                    failed_count,
                    reason: first_failure_reason
                        .unwrap_or_else(|| "device emergency stop rejected".to_owned()),
                }
            } else if confirmed_count > 0 {
                DeviceEmergencyStopOutcome::Confirmed { confirmed_count }
            } else {
                DeviceEmergencyStopOutcome::NoDevicesConfirmed
            };

            with_ctrl(&mut |c| {
                let _ = apply_device_emergency_stop_results(c, epoch, outcome.clone());
            });
            patch_ui();
        });
    }

    pub fn spawn_refresh_marketplace(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        let mut epoch = 0u64;
        let mut req_gen = 0u64;
        with_ctrl(&mut |c| {
            epoch = c.state.session.scope.session_epoch;
            req_gen = c.state.workspace.active_request_generation;
        });
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut still_current = true;
            for (route, kind) in [
                (
                    client_transport::routes::ROUTE_MARKETPLACE_CATALOG,
                    "catalog",
                ),
                (client_transport::routes::ROUTE_EXTENSIONS_SKILLS, "skills"),
                (client_transport::routes::ROUTE_MCP_PROVIDERS, "mcp"),
            ] {
                if let Ok(req) =
                    build_workspace_api_request(&origin, HttpMethod::Get, route, None, None, None)
                    && let Ok((status, Some(val))) =
                        execute_api_json::<serde_json::Value>(&req).await
                    && (200..300).contains(&status)
                {
                    let raw = val.to_string();
                    match kind {
                        "catalog" => {
                            let items = crate::workspace_hub::parse_marketplace_catalog_json(&raw);
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.state.workspace.active_request_generation == req_gen
                                {
                                    c.state.workspace.marketplace_items = items.clone();
                                } else {
                                    still_current = false;
                                }
                            });
                        }
                        "skills" => {
                            match crate::workspace_contracts::parse_skill_installations_response(
                                &raw,
                            ) {
                                Ok(skills) => {
                                    with_ctrl(&mut |c| {
                                        if c.state.session.scope.session_epoch == epoch
                                            && c.state.workspace.active_request_generation
                                                == req_gen
                                        {
                                            c.state.workspace.installed_skills = skills.clone();
                                        } else {
                                            still_current = false;
                                        }
                                    });
                                }
                                Err(err) => {
                                    with_ctrl(&mut |c| {
                                        if c.state.session.scope.session_epoch == epoch
                                            && c.state.workspace.active_request_generation
                                                == req_gen
                                        {
                                            c.state.workspace.error_banner = Some(err.to_string());
                                        } else {
                                            still_current = false;
                                        }
                                    });
                                }
                            }
                        }
                        "mcp" => {
                            match crate::workspace_contracts::parse_mcp_providers_response(&raw) {
                                Ok(providers) => {
                                    with_ctrl(&mut |c| {
                                        if c.state.session.scope.session_epoch == epoch
                                            && c.state.workspace.active_request_generation
                                                == req_gen
                                        {
                                            c.state.workspace.mcp_providers = providers.clone();
                                        } else {
                                            still_current = false;
                                        }
                                    });
                                }
                                Err(err) => {
                                    with_ctrl(&mut |c| {
                                        if c.state.session.scope.session_epoch == epoch
                                            && c.state.workspace.active_request_generation
                                                == req_gen
                                        {
                                            c.state.workspace.error_banner = Some(err.to_string());
                                        } else {
                                            still_current = false;
                                        }
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                    if !still_current {
                        return;
                    }
                }
            }
            let mut should_patch = false;
            with_ctrl(&mut |c| {
                should_patch = c.state.session.scope.session_epoch == epoch
                    && c.state.workspace.active_request_generation == req_gen;
            });
            if should_patch {
                patch_ui();
            }
        });
    }

    pub fn spawn_refresh_multimodal(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Get,
                client_transport::routes::ROUTE_MULTIMODAL_CAPABILITIES,
                None,
                None,
                None,
            ) && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let isolation = val
                    .get("parserIsolation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let formats_cnt = val
                    .get("supportedFormats")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                let ext_vision = val
                    .get("externalVision")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let local_ocr = val
                    .get("localOcr")
                    .and_then(|v| {
                        v.as_str().map(ToOwned::to_owned).or_else(|| {
                            v.as_bool().map(|b| {
                                if b {
                                    "available".to_owned()
                                } else {
                                    "unavailable".to_owned()
                                }
                            })
                        })
                    })
                    .unwrap_or_else(|| "unavailable".to_owned());
                let bounded = format!(
                    "Multimodal Ingestion: {isolation} (formats: {formats_cnt}, ocr: {local_ocr}, externalVision: {ext_vision})"
                );
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        c.state.workspace.multimodal_status_summary = Some(bounded.clone());
                    }
                });
            }
            patch_ui();
        });
    }

    type WsIdemHandle = WorkspaceIdempotencyHandle;
    type WsIdemSettlement = WorkspaceIdempotencySettlement;

    fn ws_now_ms() -> u64 {
        js_sys::Date::now() as u64
    }

    fn browser_idempotency_storage() -> Result<web_sys::Storage, String> {
        let win = web_sys::window().ok_or_else(|| "browser window unavailable".to_owned())?;
        if let Ok(Some(ls)) = win.local_storage() {
            return Ok(ls);
        }
        win.session_storage()
            .map_err(|_| "browser storage access denied".to_owned())?
            .ok_or_else(|| "browser storage unavailable".to_owned())
    }

    fn read_unresolved_storage_json() -> Result<Option<String>, String> {
        let storage = browser_idempotency_storage()?;
        storage
            .get_item(UNRESOLVED_IDEMPOTENCY_STORAGE_KEY)
            .map_err(|_| "failed to read idempotency storage".to_owned())
    }

    fn write_unresolved_storage_json(json: Option<&str>) -> Result<(), String> {
        let storage = browser_idempotency_storage()?;
        match json {
            Some(payload) if !payload.is_empty() => storage
                .set_item(UNRESOLVED_IDEMPOTENCY_STORAGE_KEY, payload)
                .map_err(|_| "failed to write idempotency storage".to_owned()),
            _ => storage
                .remove_item(UNRESOLVED_IDEMPOTENCY_STORAGE_KEY)
                .map_err(|_| "failed to clear idempotency storage".to_owned()),
        }
    }

    /// Restores secret-free unresolved operation snapshots and `completed_gen` counters from
    /// browser storage into `AppState::idempotency` on startup, reconnect, or cross-tab
    /// `storage` events. Never clears in-memory unresolved locks when storage entries are absent;
    /// records fail-closed `storage_fault` on storage read errors or corrupt JSON.
    pub fn restore_unresolved_idempotency_from_storage(with_ctrl: ControllerAccessor) -> usize {
        let now = ws_now_ms();
        let mut changed = 0usize;
        let mut needs_v2_migration_flush = false;
        match read_unresolved_storage_json() {
            Ok(raw) => {
                if let Some(ref text) = raw
                    && let Ok(decoded) = decode_persisted_idempotency_state_json(text)
                    && decoded.version < 3
                    && !decoded.completed_gen.is_empty()
                {
                    needs_v2_migration_flush = true;
                }
                let mut is_authed = false;
                with_ctrl(&mut |c| {
                    is_authed = c.state.session.is_authenticated();
                    if let Ok(n) =
                        sync_unresolved_snapshots_from_storage_json(c, raw.as_deref(), now)
                    {
                        changed = n;
                    }
                });
                if needs_v2_migration_flush && is_authed {
                    let _ = persist_unresolved_idempotency_to_storage(with_ctrl, None);
                }
            }
            Err(reason) => {
                with_ctrl(&mut |c| {
                    c.state.idempotency.set_storage_fault(reason.clone());
                });
            }
        }
        changed
    }

    fn persist_unresolved_idempotency_to_storage(
        with_ctrl: ControllerAccessor,
        settled_logical_op_id: Option<&str>,
    ) -> Result<(), String> {
        let existing_raw = match read_unresolved_storage_json() {
            Ok(raw) => raw,
            Err(reason) => {
                with_ctrl(&mut |c| {
                    c.state.idempotency.set_storage_fault(reason.clone());
                });
                return Err(reason);
            }
        };
        let mut encoded_res: Result<Option<String>, String> =
            Err("controller unavailable".to_owned());
        let now = ws_now_ms();
        with_ctrl(&mut |c| {
            encoded_res = merge_and_encode_unresolved_snapshots_at(
                existing_raw.as_deref(),
                c,
                settled_logical_op_id,
                now,
            );
            if let Err(ref reason) = encoded_res {
                c.state.idempotency.set_storage_fault(reason.clone());
            }
        });
        let encoded = encoded_res?;
        if let Err(reason) = write_unresolved_storage_json(encoded.as_deref()) {
            with_ctrl(&mut |c| {
                c.state.idempotency.set_storage_fault(reason.clone());
            });
            return Err(reason);
        }
        Ok(())
    }

    fn fence_alive(with_ctrl: ControllerAccessor, epoch: u64, req_gen: u64) -> bool {
        let mut alive = false;
        with_ctrl(&mut |c| {
            alive = c.state.session.scope.session_epoch == epoch
                && c.state.workspace.active_request_generation == req_gen;
        });
        alive
    }

    fn ws_operation_kind(action_or_label: &str) -> client_core::OperationKind {
        workspace_operation_kind(action_or_label)
    }

    fn ws_idem_begin(
        with_ctrl: ControllerAccessor,
        base_logical_id: &str,
        kind: client_core::OperationKind,
        payload_bytes: &[u8],
    ) -> Result<WsIdemHandle, String> {
        let now = ws_now_ms();
        // Fail-closed: if reading shared storage fails, block mutation before any network dispatch.
        let existing_raw = match read_unresolved_storage_json() {
            Ok(raw) => raw,
            Err(reason) => {
                with_ctrl(&mut |c| {
                    c.state.idempotency.set_storage_fault(reason.clone());
                });
                return Err(reason);
            }
        };
        let mut result: Result<WsIdemHandle, String> = Err("controller unavailable".to_owned());
        let mut updated_storage: Option<Option<String>> = None;
        with_ctrl(&mut |c| {
            if let Err(reason) =
                sync_unresolved_snapshots_from_storage_json(c, existing_raw.as_deref(), now)
            {
                result = Err(reason);
                return;
            }
            match begin_workspace_idempotent_op(
                c,
                base_logical_id,
                kind.clone(),
                payload_bytes,
                now,
            ) {
                Ok(handle) => {
                    match merge_and_encode_unresolved_snapshots_at(
                        existing_raw.as_deref(),
                        c,
                        None,
                        now,
                    ) {
                        Ok(encoded) => {
                            updated_storage = Some(encoded);
                            result = Ok(handle);
                        }
                        Err(reason) => {
                            c.state.idempotency.set_storage_fault(reason.clone());
                            result = Err(reason);
                        }
                    }
                }
                Err(err) => {
                    result = Err(err.to_string());
                }
            }
        });
        if let Some(encoded) = updated_storage
            && let Err(reason) = write_unresolved_storage_json(encoded.as_deref())
        {
            with_ctrl(&mut |c| {
                c.state.idempotency.set_storage_fault(reason.clone());
            });
            return Err(reason);
        }
        result
    }

    fn ws_idem_settle(
        with_ctrl: ControllerAccessor,
        handle: &WsIdemHandle,
        settlement: WsIdemSettlement,
    ) {
        let now = ws_now_ms();
        let settled_id = match settlement {
            WsIdemSettlement::Unknown { .. }
            | WsIdemSettlement::ProtocolErrorAfterPossibleCommit { .. } => None,
            _ => Some(handle.scoped_op.as_str()),
        };
        with_ctrl(&mut |c| {
            settle_workspace_idempotent_op(c, handle, &settlement, now);
        });
        let _ = persist_unresolved_idempotency_to_storage(with_ctrl, settled_id);
    }

    fn ws_idem_settle_http_error(
        with_ctrl: ControllerAccessor,
        handle: &WsIdemHandle,
        status: u16,
        detail: &str,
    ) {
        let now = ws_now_ms();
        with_ctrl(&mut |c| {
            settle_workspace_idempotent_http_error(c, handle, status, detail, now);
        });
        let _ =
            persist_unresolved_idempotency_to_storage(with_ctrl, Some(handle.scoped_op.as_str()));
    }

    fn settle_chat_message_idempotency_succeeded(
        with_ctrl: ControllerAccessor,
        logical_op_id: &str,
    ) {
        let now = ws_now_ms();
        with_ctrl(&mut |c| {
            let _ = settle_chat_message_succeeded_in_controller(c, logical_op_id, now);
        });
        let _ = persist_unresolved_idempotency_to_storage(with_ctrl, Some(logical_op_id));
    }

    fn settle_chat_message_idempotency_http_error(
        with_ctrl: ControllerAccessor,
        logical_op_id: &str,
        status: u16,
        detail: &str,
    ) {
        let now = ws_now_ms();
        with_ctrl(&mut |c| match status {
            408 | 429 | 500..=599 => {
                let _ = c.state.idempotency.mark_failed_retryable_with_status(
                    logical_op_id,
                    Some(status),
                    detail.to_owned(),
                    now,
                );
            }
            _ => {
                let _ = c.state.idempotency.mark_failed_definitive(
                    logical_op_id,
                    Some(status),
                    None,
                    detail.to_owned(),
                    now,
                );
            }
        });
        let _ = persist_unresolved_idempotency_to_storage(with_ctrl, Some(logical_op_id));
    }

    fn settle_chat_message_idempotency_definitive(
        with_ctrl: ControllerAccessor,
        logical_op_id: &str,
        reason: String,
    ) {
        let now = ws_now_ms();
        with_ctrl(&mut |c| {
            let _ = c.state.idempotency.mark_failed_definitive(
                logical_op_id,
                None,
                None,
                reason.clone(),
                now,
            );
        });
        let _ = persist_unresolved_idempotency_to_storage(with_ctrl, Some(logical_op_id));
    }

    fn settle_chat_message_idempotency_unknown(
        with_ctrl: ControllerAccessor,
        logical_op_id: &str,
        reason: String,
    ) {
        let now = ws_now_ms();
        with_ctrl(&mut |c| {
            let _ = c
                .state
                .idempotency
                .mark_unknown(logical_op_id, reason.clone(), now);
        });
        let _ = persist_unresolved_idempotency_to_storage(with_ctrl, None);
    }

    fn set_workspace_error(
        with_ctrl: ControllerAccessor,
        epoch: u64,
        req_gen: u64,
        msg: String,
        patch_ui: fn(),
    ) {
        with_ctrl(&mut |c| {
            if c.state.session.scope.session_epoch == epoch
                && c.state.workspace.active_request_generation == req_gen
            {
                c.state.workspace.error_banner = Some(msg.clone());
            }
        });
        patch_ui();
    }

    pub fn spawn_multimodal_ask(
        artifact_id: String,
        question: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
                c.state.workspace.error_banner = None;
            });
            if validate_segment(&artifact_id).is_err() {
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    "Invalid artifact ID".to_owned(),
                    patch_ui,
                );
                return;
            }
            let body_val =
                match crate::workspace_contracts::build_multimodal_answer_request(&question) {
                    Ok(v) => v,
                    Err(err) => {
                        set_workspace_error(with_ctrl, epoch, req_gen, err.to_string(), patch_ui);
                        return;
                    }
                };
            let path = client_transport::routes::route_multimodal_artifact_ask(&artifact_id);
            let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                None,
                Some(body_val.to_string()),
            ) else {
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    "Failed to build multimodal Q&A request".to_owned(),
                    patch_ui,
                );
                return;
            };
            match execute_api_json::<serde_json::Value>(&req).await {
                Ok((status, Some(val))) if (200..300).contains(&status) => {
                    match crate::workspace_contracts::parse_multimodal_answer_response(
                        &val.to_string(),
                    ) {
                        Ok(parsed) => {
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.state.workspace.active_request_generation == req_gen
                                {
                                    if let Some(ref mut art) = c.state.workspace.multimodal_artifact
                                    {
                                        art.last_answer = Some(parsed.answer.clone());
                                        art.citations = parsed.citations.clone();
                                        if parsed.anchored_count > 0 {
                                            art.anchored_count = parsed.anchored_count;
                                        }
                                    }
                                    c.state.workspace.feedback_banner =
                                        Some(format!("Grounded Q&A completed ({status})"));
                                }
                            });
                            patch_ui();
                        }
                        Err(err) => {
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                err.to_string(),
                                patch_ui,
                            );
                        }
                    }
                }
                Ok((status, val_opt)) => {
                    let detail = val_opt
                        .as_ref()
                        .and_then(|v| v.get("detail").and_then(|d| d.as_str()))
                        .unwrap_or("request rejected");
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("mm_ask failed (HTTP {status}): {detail}"),
                        patch_ui,
                    );
                }
                Err(err) => {
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("mm_ask error: {err}"),
                        patch_ui,
                    );
                }
            }
        });
    }

    /// Executes an epoch- and generation-fenced R11-Final workspace mutation/read action against
    /// canonical Backend REST APIs using strict contract builders/parsers and logical idempotency.
    pub fn spawn_workspace_action(
        action: String,
        target_id: String,
        extra: Option<String>,
        payload_json: Option<String>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            let mut active_ingest: Option<client_core::product_workspace::SkillIngestJobSnapshot> =
                None;
            let mut installed_skill: Option<client_core::product_workspace::InstalledSkillItem> =
                None;
            let mut skill_history: Vec<client_core::product_workspace::SkillVersionEntry> =
                Vec::new();
            let mut staged_releases: std::collections::BTreeMap<
                String,
                client_core::product_workspace::SkillReleaseSnapshot,
            > = std::collections::BTreeMap::new();
            let mut mcp_provider: Option<client_core::product_workspace::McpProviderItem> = None;
            let mut mcp_provider_discovery: Option<
                client_core::product_workspace::McpDiscoverySnapshot,
            > = None;
            let mut mkt_item: Option<client_core::product_workspace::MarketplaceCatalogItem> = None;

            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
                c.state.workspace.error_banner = None;
                active_ingest = c.state.workspace.active_ingest_job.clone();
                installed_skill = c
                    .state
                    .workspace
                    .installed_skills
                    .iter()
                    .find(|s| s.id == target_id)
                    .cloned();
                skill_history = c
                    .state
                    .workspace
                    .skill_history_by_installation
                    .get(&target_id)
                    .cloned()
                    .unwrap_or_default();
                staged_releases = c.state.workspace.staged_releases_by_id.clone();
                mcp_provider = c
                    .state
                    .workspace
                    .mcp_providers
                    .iter()
                    .find(|p| p.provider_id == target_id || p.id == target_id)
                    .cloned();
                if let Some(ref p) = mcp_provider {
                    let slug = if p.provider_id.is_empty() {
                        p.id.as_str()
                    } else {
                        p.provider_id.as_str()
                    };
                    mcp_provider_discovery = c
                        .state
                        .workspace
                        .mcp_discovery_by_provider
                        .get(slug)
                        .cloned();
                }
                mkt_item = c
                    .state
                    .workspace
                    .marketplace_items
                    .iter()
                    .find(|m| m.id == target_id || m.slug == target_id)
                    .cloned();
            });

            let check_seg = |s: &str| -> Result<(), &'static str> {
                client_transport::routes::validate_segment(s).map(|_| ())
            };

            // Special path: SKL-08 raw text/plain file preview
            if action == "skill_preview_file" {
                let fpath = extra.as_deref().unwrap_or("");
                let segs_ok = !fpath.is_empty()
                    && !fpath.starts_with('/')
                    && fpath.split('/').all(|seg| check_seg(seg).is_ok());
                if check_seg(&target_id).is_err() || !segs_ok {
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        "Invalid release ID or file path".to_owned(),
                        patch_ui,
                    );
                    return;
                }
                let path = format!("/v1/extensions/skills/releases/{target_id}/files/{fpath}");
                let Ok(plan) =
                    build_same_origin_fetch_plan(&origin, &path, HttpMethod::Get, csrf.as_deref())
                else {
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        "Failed to build file preview request".to_owned(),
                        patch_ui,
                    );
                    return;
                };
                match execute_fetch_raw(&plan, None, None).await {
                    Ok(resp) => {
                        let status = resp.status();
                        let text = if let Ok(p) = resp.text() {
                            JsFuture::from(p)
                                .await
                                .ok()
                                .and_then(|v| v.as_string())
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        if (200..300).contains(&status) {
                            let content: String = text.chars().take(8192).collect();
                            let truncated = text.chars().count() > 8192;
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.state.workspace.active_request_generation == req_gen
                                {
                                    c.state.workspace.selected_file_preview =
                                        Some(client_core::product_workspace::StagedFilePreview {
                                            path: fpath.to_owned(),
                                            content: content.clone(),
                                            truncated,
                                        });
                                    c.state.workspace.feedback_banner =
                                        Some(format!("Loaded file preview ({status})"));
                                }
                            });
                            patch_ui();
                        } else {
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                format!("skill_preview_file failed (HTTP {status})"),
                                patch_ui,
                            );
                        }
                    }
                    Err(err) => {
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!("skill_preview_file error: {err}"),
                            patch_ui,
                        );
                    }
                }
                return;
            }

            // Logical operation idempotency key for mutations (routed via AppState::idempotency)
            let is_mutation = !matches!(
                action.as_str(),
                "mkt_detail"
                    | "mkt_next_page"
                    | "skill_poll_job"
                    | "skill_list_files"
                    | "skill_history"
                    | "task_inspect"
                    | "memory_revisions"
                    | "artifact_preview"
                    | "artifact_detail"
                    | "artifact_compare"
                    | "artifact_versions"
                    | "mm_load_context"
            );
            let (logical_id, payload_fingerprint_src) = build_workspace_action_logical_id(
                &action,
                &target_id,
                extra.as_deref(),
                payload_json.as_deref(),
            );
            let idem_handle = if is_mutation {
                match ws_idem_begin(
                    with_ctrl,
                    &logical_id,
                    ws_operation_kind(&action),
                    payload_fingerprint_src.as_bytes(),
                ) {
                    Ok(handle) => Some(handle),
                    Err(err) => {
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!("{action}: {err}"),
                            patch_ui,
                        );
                        return;
                    }
                }
            } else {
                None
            };
            let idem_key = idem_handle.as_ref().map(|h| h.key.clone());

            // Helper to acquire a short-lived Skill Approval token for enable/update/rollback
            let mut acquired_approval_id: Option<String> = None;
            let mut resolved_target_release_id: Option<String> = None;
            let mut resolved_target_digest: Option<String> = None;

            if matches!(
                action.as_str(),
                "skill_enable" | "skill_update" | "skill_rollback"
            ) {
                let Some(ref sk) = installed_skill else {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::FailedDefinitive {
                                http_status: None,
                                reason: format!("installed skill '{target_id}' not loaded"),
                            },
                        );
                    }
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!(
                            "Protocol error ({action}): installed skill '{target_id}' not loaded"
                        ),
                        patch_ui,
                    );
                    return;
                };
                let (sub_action, rel_id, digest, target_rel) = if action == "skill_enable" {
                    (
                        "enable",
                        sk.release_id.clone(),
                        sk.content_digest.clone(),
                        None,
                    )
                } else {
                    let sub_act = if action == "skill_update" {
                        "update"
                    } else {
                        "rollback"
                    };
                    let payload_ver = payload_json
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok())
                        .and_then(|v| {
                            v.get("targetReleaseId")
                                .or_else(|| v.get("version"))
                                .and_then(|x| x.as_str())
                                .map(str::to_owned)
                        })
                        .filter(|s| !s.trim().is_empty());
                    let Some(chosen_rel) = extra
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .or(payload_ver)
                    else {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::FailedDefinitive {
                                    http_status: None,
                                    reason: "missing explicit targetReleaseId".to_owned(),
                                },
                            );
                        }
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!(
                                "Protocol error ({action}): explicit targetReleaseId is required"
                            ),
                            patch_ui,
                        );
                        return;
                    };
                    let target_meta: Option<(String, String, bool)> = skill_history
                        .iter()
                        .find(|v| v.release_id == chosen_rel)
                        .map(|v| {
                            (
                                v.skill_name.clone(),
                                v.content_digest.clone(),
                                v.scan_blocking,
                            )
                        })
                        .or_else(|| {
                            staged_releases.get(&chosen_rel).map(|s| {
                                (
                                    s.skill_name.clone(),
                                    s.content_digest.clone(),
                                    s.scan_blocking,
                                )
                            })
                        });
                    let Some((candidate_name, chosen_digest, scan_blocking)) = target_meta else {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::FailedDefinitive {
                                    http_status: None,
                                    reason: format!(
                                        "target release '{chosen_rel}' not found for installation"
                                    ),
                                },
                            );
                        }
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!(
                                "Protocol error ({action}): target release '{chosen_rel}' not found in installation history or staged releases"
                            ),
                            patch_ui,
                        );
                        return;
                    };
                    if scan_blocking {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::FailedDefinitive {
                                    http_status: None,
                                    reason: "target release blocked by security scan".to_owned(),
                                },
                            );
                        }
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!(
                                "Blocked ({action}): target release '{chosen_rel}' failed security scan"
                            ),
                            patch_ui,
                        );
                        return;
                    }
                    if candidate_name.trim().is_empty() {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::FailedDefinitive {
                                    http_status: None,
                                    reason: format!(
                                        "target release '{chosen_rel}' is missing required skill name"
                                    ),
                                },
                            );
                        }
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!(
                                "Protocol error ({action}): target release '{chosen_rel}' is missing required skill name"
                            ),
                            patch_ui,
                        );
                        return;
                    }
                    if let Err(err) =
                        crate::workspace_contracts::verify_skill_target_belongs_to_installation(
                            sk,
                            &candidate_name,
                            &chosen_rel,
                            &chosen_digest,
                        )
                    {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::FailedDefinitive {
                                    http_status: None,
                                    reason: err.to_string(),
                                },
                            );
                        }
                        set_workspace_error(with_ctrl, epoch, req_gen, err.to_string(), patch_ui);
                        return;
                    }
                    (sub_act, chosen_rel.clone(), chosen_digest, Some(chosen_rel))
                };
                resolved_target_release_id = target_rel.clone();
                resolved_target_digest = Some(digest.clone());

                let apr_body = match crate::workspace_contracts::build_skill_approval_request(
                    sub_action,
                    &rel_id,
                    &digest,
                    Some(sk.record_version),
                    Some(&sk.id),
                    target_rel.as_deref(),
                ) {
                    Ok(v) => v.to_string(),
                    Err(err) => {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::FailedDefinitive {
                                    http_status: None,
                                    reason: err.to_string(),
                                },
                            );
                        }
                        set_workspace_error(with_ctrl, epoch, req_gen, err.to_string(), patch_ui);
                        return;
                    }
                };
                let apr_idem = idem_key.as_deref().map(|k| format!("{k}-apr"));
                let Ok(apr_req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Post,
                    "/v1/extensions/skills/approvals",
                    csrf.as_deref(),
                    apr_idem.as_deref(),
                    Some(apr_body),
                ) else {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::FailedRetryable {
                                http_status: None,
                                reason: "Failed to build approval request".to_owned(),
                            },
                        );
                    }
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        "Failed to build approval request".to_owned(),
                        patch_ui,
                    );
                    return;
                };
                match execute_api_json::<serde_json::Value>(&apr_req).await {
                    Ok((st, Some(v))) if (200..300).contains(&st) => {
                        if !fence_alive(with_ctrl, epoch, req_gen) {
                            if let Some(ref handle) = idem_handle {
                                ws_idem_settle(
                                    with_ctrl,
                                    handle,
                                    WsIdemSettlement::Cancelled {
                                        reason: "session epoch or workspace generation changed before follow-up".to_owned(),
                                    },
                                );
                            }
                            return;
                        }
                        match crate::workspace_contracts::parse_skill_approval_response(
                            &v.to_string(),
                        ) {
                            Ok(parsed) => acquired_approval_id = Some(parsed.approval_id),
                            Err(err) => {
                                if let Some(ref handle) = idem_handle {
                                    ws_idem_settle(
                                        with_ctrl,
                                        handle,
                                        WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                            http_status: st,
                                            reason: err.to_string(),
                                        },
                                    );
                                }
                                set_workspace_error(
                                    with_ctrl,
                                    epoch,
                                    req_gen,
                                    err.to_string(),
                                    patch_ui,
                                );
                                return;
                            }
                        }
                    }
                    Ok((st, v_opt)) => {
                        let detail = v_opt
                            .as_ref()
                            .and_then(|v| v.get("detail").and_then(|d| d.as_str()))
                            .unwrap_or("approval rejected");
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle_http_error(with_ctrl, handle, st, detail);
                        }
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!("{action} approval failed (HTTP {st}): {detail}"),
                            patch_ui,
                        );
                        return;
                    }
                    Err(err) => {
                        if let Some(ref handle) = idem_handle {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::Unknown {
                                    reason: err.to_string(),
                                },
                            );
                        }
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!("{action} approval error: {err}"),
                            patch_ui,
                        );
                        return;
                    }
                }
            }

            let built: Result<(HttpMethod, String, Option<String>, &'static str), String> =
                match action.as_str() {
                    // Marketplace & Skill Ingestion
                    "mkt_detail" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            format!("{}/{target_id}", client_transport::routes::ROUTE_MARKETPLACE_CATALOG),
                            None,
                            "mkt_detail",
                        ))
                        .map_err(|e| e.to_owned()),
                    "mkt_next_page" => Ok((
                        HttpMethod::Get,
                        format!(
                            "{}?cursor={}",
                            client_transport::routes::ROUTE_MARKETPLACE_CATALOG,
                            js_sys::encode_uri_component(&target_id)
                        ),
                        None,
                        "mkt_catalog",
                    )),
                    "mkt_stage_item" => {
                        let owner = mkt_item
                            .as_ref()
                            .map(|m| m.owner_handle.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .or_else(|| extra.as_deref().filter(|s| !s.trim().is_empty()));
                        let slug = mkt_item
                            .as_ref()
                            .map(|m| m.slug.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(target_id.as_str());
                        match owner {
                            Some(owner_handle) => Ok((
                                HttpMethod::Post,
                                "/v1/marketplace/skills/stage".to_owned(),
                                Some(
                                    serde_json::json!({
                                        "sourceKind": "clawhub",
                                        "ownerHandle": owner_handle,
                                        "slug": slug,
                                    })
                                    .to_string(),
                                ),
                                "skill_job",
                            )),
                            None => Err(format!(
                                "Protocol error (mkt_stage_item): missing ownerHandle for catalog item '{target_id}'"
                            )),
                        }
                    }
                    "skill_poll_job" => check_seg(&target_id)
                        .map(|()| (HttpMethod::Get, format!("/v1/marketplace/jobs/{target_id}"), None, "skill_job"))
                        .map_err(|e| e.to_owned()),
                    "skill_cancel_job" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Post,
                            format!("/v1/marketplace/jobs/{target_id}/cancel"),
                            Some("{}".to_owned()),
                            "skill_job",
                        ))
                        .map_err(|e| e.to_owned()),
                    "skill_list_files" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            format!("/v1/extensions/skills/releases/{target_id}/files"),
                            None,
                            "skill_files",
                        ))
                        .map_err(|e| e.to_owned()),
                    "skill_approve" => {
                        let digest = active_ingest
                            .as_ref()
                            .and_then(|j| j.content_digest.as_deref())
                            .unwrap_or("");
                        crate::workspace_contracts::build_skill_approval_request(
                            "install",
                            &target_id,
                            digest,
                            None,
                            None,
                            None,
                        )
                        .map(|v| (
                            HttpMethod::Post,
                            "/v1/extensions/skills/approvals".to_owned(),
                            Some(v.to_string()),
                            "skill_approved",
                        ))
                        .map_err(|e| e.to_string())
                    }
                    "skill_install_release" => {
                        if let Err(e) = check_seg(&target_id) {
                            Err(e.to_owned())
                        } else {
                            let digest = active_ingest
                                .as_ref()
                                .and_then(|j| j.content_digest.as_deref())
                                .unwrap_or("");
                            let aid = extra
                                .as_deref()
                                .filter(|s| !s.trim().is_empty())
                                .or_else(|| active_ingest.as_ref().and_then(|j| j.approval_id.as_deref()))
                                .unwrap_or("");
                            crate::workspace_contracts::build_skill_install_request(digest, aid)
                                .map(|v| (
                                    HttpMethod::Post,
                                    format!("/v1/extensions/skills/releases/{target_id}/install"),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                ))
                                .map_err(|e| e.to_string())
                        }
                    }
                    "skill_enable" => {
                        let rev = installed_skill.as_ref().map(|s| s.record_version).unwrap_or(0);
                        let digest = resolved_target_digest.as_deref().unwrap_or("");
                        let aid = acquired_approval_id.as_deref().unwrap_or("");
                        crate::workspace_contracts::build_skill_enable_request(rev, digest, aid)
                            .map(|v| (
                                HttpMethod::Post,
                                format!("/v1/extensions/skills/installations/{target_id}/enable"),
                                Some(v.to_string()),
                                "refresh_mkt",
                            ))
                            .map_err(|e| e.to_string())
                    }
                    "skill_disable" | "skill_remove" => {
                        if let Err(e) = check_seg(&target_id) {
                            Err(e.to_owned())
                        } else {
                            let sub_act = action.trim_start_matches("skill_");
                            let rev = installed_skill.as_ref().map(|s| s.record_version).unwrap_or(0);
                            crate::workspace_contracts::build_skill_revision_request(rev)
                                .map(|v| (
                                    HttpMethod::Post,
                                    format!("/v1/extensions/skills/installations/{target_id}/{sub_act}"),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                ))
                                .map_err(|e| e.to_string())
                        }
                    }
                    "skill_revoke" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Post,
                            format!("/v1/extensions/skills/installations/{target_id}/revoke"),
                            Some("{}".to_owned()),
                            "refresh_mkt",
                        ))
                        .map_err(|e| e.to_owned()),
                    "skill_update" | "skill_rollback" => {
                        let sub_act = action.trim_start_matches("skill_");
                        let rev = installed_skill.as_ref().map(|s| s.record_version).unwrap_or(0);
                        let target_rel = resolved_target_release_id.as_deref().unwrap_or("");
                        let digest = resolved_target_digest.as_deref().unwrap_or("");
                        let aid = acquired_approval_id.as_deref().unwrap_or("");
                        crate::workspace_contracts::build_skill_update_or_rollback_request(
                            target_rel,
                            rev,
                            digest,
                            aid,
                        )
                        .map(|v| (
                            HttpMethod::Post,
                            format!("/v1/extensions/skills/installations/{target_id}/{sub_act}"),
                            Some(v.to_string()),
                            "refresh_mkt",
                        ))
                        .map_err(|e| e.to_string())
                    }
                    "skill_history" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            format!("/v1/extensions/skills/installations/{target_id}/history"),
                            None,
                            "skill_history",
                        ))
                        .map_err(|e| e.to_owned()),
                    // MCP Providers — always use providerId slug + CAS/digest contracts
                    "mcp_approve" | "mcp_enable" => {
                        if let Some(ref p) = mcp_provider {
                            let slug = if p.provider_id.is_empty() { &p.id } else { &p.provider_id };
                            let sub_act = action.trim_start_matches("mcp_");
                            crate::workspace_contracts::build_mcp_approve_or_enable_request(
                                p.record_version,
                                &p.manifest_digest,
                                &p.schema_digest,
                            )
                            .map(|v| (
                                HttpMethod::Post,
                                client_transport::routes::route_mcp_provider_action(slug, sub_act),
                                Some(v.to_string()),
                                "refresh_mkt",
                            ))
                            .map_err(|e| e.to_string())
                        } else {
                            Err(format!("Protocol error ({action}): MCP provider '{target_id}' not loaded"))
                        }
                    }
                    "mcp_verify" => {
                        if let Some(ref p) = mcp_provider {
                            let slug = if p.provider_id.is_empty() { &p.id } else { &p.provider_id };
                            check_seg(slug)
                                .map(|()| (
                                    HttpMethod::Post,
                                    client_transport::routes::route_mcp_provider_action(slug, "discover"),
                                    Some("{}".to_owned()),
                                    "mcp_verify",
                                ))
                                .map_err(|e| e.to_owned())
                        } else {
                            Err(format!("Protocol error (mcp_verify): MCP provider '{target_id}' not loaded"))
                        }
                    }
                    "mcp_pin" => {
                        if let Some(ref p) = mcp_provider {
                            let slug = if p.provider_id.is_empty() { &p.id } else { &p.provider_id };
                            let (tools_json, schema_digest) = if let Some(ref disc) = mcp_provider_discovery
                                && !disc.tools_json.is_empty()
                                && disc.tools_json != "[]"
                            {
                                let digest = if !disc.schema_digest.is_empty() {
                                    disc.schema_digest.as_str()
                                } else {
                                    p.schema_digest.as_str()
                                };
                                (disc.tools_json.as_str(), digest)
                            } else {
                                (p.pinned_tools_json.as_str(), p.schema_digest.as_str())
                            };
                            crate::workspace_contracts::build_mcp_pin_request(
                                p.record_version,
                                schema_digest,
                                tools_json,
                            )
                            .map(|v| (
                                HttpMethod::Post,
                                client_transport::routes::route_mcp_provider_action(slug, "pin"),
                                Some(v.to_string()),
                                "refresh_mkt",
                            ))
                            .map_err(|e| e.to_string())
                        } else {
                            Err(format!("Protocol error (mcp_pin): MCP provider '{target_id}' not loaded"))
                        }
                    }
                    "mcp_disable" => {
                        if let Some(ref p) = mcp_provider {
                            let slug = if p.provider_id.is_empty() { &p.id } else { &p.provider_id };
                            crate::workspace_contracts::build_mcp_disable_request(p.record_version)
                                .map(|v| (
                                    HttpMethod::Post,
                                    client_transport::routes::route_mcp_provider_action(slug, "disable"),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                ))
                                .map_err(|e| e.to_string())
                        } else {
                            Err(format!("Protocol error (mcp_disable): MCP provider '{target_id}' not loaded"))
                        }
                    }
                    "mcp_upgrade" => {
                        if let Some(ref p) = mcp_provider {
                            let slug = if p.provider_id.is_empty() { &p.id } else { &p.provider_id };
                            let tools_opt = if let Some(ref disc) = mcp_provider_discovery
                                && !disc.tools_json.is_empty()
                                && disc.tools_json != "[]"
                            {
                                Some(disc.tools_json.as_str())
                            } else if !p.pinned_tools_json.is_empty() {
                                Some(p.pinned_tools_json.as_str())
                            } else {
                                None
                            };
                            crate::workspace_contracts::build_mcp_upgrade_request(
                                p.record_version,
                                &p.endpoint,
                                &p.pinned_version,
                                tools_opt,
                            )
                            .map(|v| (
                                HttpMethod::Post,
                                client_transport::routes::route_mcp_provider_action(slug, "upgrade"),
                                Some(v.to_string()),
                                "refresh_mkt",
                            ))
                            .map_err(|e| e.to_string())
                        } else {
                            Err(format!("Protocol error (mcp_upgrade): MCP provider '{target_id}' not loaded"))
                        }
                    }
                    "mcp_revoke" => {
                        let slug = mcp_provider
                            .as_ref()
                            .map(|p| if p.provider_id.is_empty() { p.id.clone() } else { p.provider_id.clone() })
                            .unwrap_or_else(|| target_id.clone());
                        check_seg(&slug)
                            .map(|()| (
                                HttpMethod::Post,
                                client_transport::routes::route_mcp_provider_action(&slug, "revoke"),
                                Some("{}".to_owned()),
                                "refresh_mkt",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    // Console: Tasks & Approvals
                    "task_inspect" => check_seg(&target_id)
                        .map(|()| (HttpMethod::Get, client_transport::routes::route_task(&target_id), None, "task_detail"))
                        .map_err(|e| e.to_owned()),
                    "task_approval_decide" => {
                        check_seg(&target_id).map_err(|e| e.to_owned()).and_then(|()| {
                            let body = payload_json.ok_or_else(|| {
                                "Protocol error (task_approval_decide): missing ApprovalDecisionCommandV1 payload".to_owned()
                            })?;
                            Ok((
                                HttpMethod::Post,
                                client_transport::routes::route_approval_decision(&target_id),
                                Some(body),
                                "refresh_console",
                            ))
                        })
                    }
                    // Console: Memory & Policy
                    "memory_reindex" => Ok((
                        HttpMethod::Post,
                        client_transport::routes::ROUTE_MEMORY_SEMANTIC_REINDEX.to_owned(),
                        Some("{}".to_owned()),
                        "refresh_console",
                    )),
                    "memory_consent_revoke" | "memory_delete" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Delete,
                            format!("{}/{target_id}", client_transport::routes::ROUTE_MEMORY_CONSENTS),
                            None,
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    "memory_revisions" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            format!("{}/{target_id}/revisions", client_transport::routes::ROUTE_MEMORY_CONSENTS),
                            None,
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    // Console: Browser Takeover & Login Handoff (R9/R10)
                    "browser_takeover_status" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            client_transport::routes::route_browser_takeover(&target_id, "status"),
                            None,
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    "browser_takeover_ticket" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Post,
                            client_transport::routes::route_browser_takeover(&target_id, "ticket"),
                            Some(payload_json.unwrap_or_else(|| r#"{"reason":"NEEDS_LOGIN"}"#.to_owned())),
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    "browser_takeover_handback" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Post,
                            client_transport::routes::route_browser_takeover(&target_id, "handback"),
                            Some(payload_json.unwrap_or_else(|| r#"{"storageStateAttached":false}"#.to_owned())),
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    "browser_takeover_redeem"
                    | "browser_takeover_authenticate"
                    | "browser_takeover_input" => {
                        let sub_act = action.trim_start_matches("browser_takeover_");
                        check_seg(&target_id).map_err(|e| e.to_owned()).and_then(|()| {
                            let body = payload_json.ok_or_else(|| {
                                format!("Protocol error ({action}): missing JSON payload for takeover/{sub_act}")
                            })?;
                            Ok((
                                HttpMethod::Post,
                                client_transport::routes::route_browser_takeover(&target_id, sub_act),
                                Some(body),
                                "refresh_console",
                            ))
                        })
                    }
                    "browser_takeover_start"
                    | "browser_takeover_complete"
                    | "browser_takeover_abort" => {
                        let sub_act = action.trim_start_matches("browser_takeover_");
                        check_seg(&target_id)
                            .map(|()| (
                                HttpMethod::Post,
                                client_transport::routes::route_browser_takeover(&target_id, sub_act),
                                Some(payload_json.unwrap_or_else(|| "{}".to_owned())),
                                "refresh_console",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    // Console: Automation & Notifications
                    "campaign_pause" | "campaign_resume" | "campaign_stop" | "campaign_cancel" => {
                        let sub_act = match action.as_str() {
                            "campaign_cancel" | "campaign_stop" => "stop",
                            other => other.trim_start_matches("campaign_"),
                        };
                        check_seg(&target_id).map_err(|e| e.to_owned()).and_then(|()| {
                            crate::workspace_contracts::build_campaign_control_request(1)
                                .map(|v| (
                                    HttpMethod::Post,
                                    client_transport::routes::route_campaign_action(&target_id, sub_act),
                                    Some(v.to_string()),
                                    "refresh_console",
                                ))
                                .map_err(|e| e.to_string())
                        })
                    }
                    "notify_consent" | "notify_optout" => {
                        let is_consent = action == "notify_consent";
                        let suffix = if is_consent { "consent" } else { "opt-out" };
                        let body = if is_consent {
                            crate::workspace_contracts::build_notify_consent_request(true).to_string()
                        } else {
                            "{}".to_owned()
                        };
                        check_seg(&target_id)
                            .map(|()| (
                                HttpMethod::Post,
                                format!("{}/{target_id}/{suffix}", client_transport::routes::ROUTE_NOTIFICATIONS_BINDINGS),
                                Some(body),
                                "refresh_console",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    "notify_delete_binding" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Delete,
                            format!("{}/{target_id}", client_transport::routes::ROUTE_NOTIFICATIONS_BINDINGS),
                            None,
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    "notify_dispatch" => Ok((
                        HttpMethod::Post,
                        "/v1/notifications/dispatch".to_owned(),
                        Some("{}".to_owned()),
                        "refresh_console",
                    )),
                    // Console: Device Control
                    "device_consent" | "device_pause" | "device_resume" | "device_revoke" => {
                        let suffix = if action == "device_consent" {
                            "consents"
                        } else {
                            action.trim_start_matches("device_")
                        };
                        let body_res: Result<String, String> = if action == "device_consent" {
                            crate::workspace_contracts::build_device_consent_request(
                                "desktop_input",
                                true,
                                serde_json::json!({ "scope": "control" }),
                            )
                            .map(|v| v.to_string())
                            .map_err(|e| e.to_string())
                        } else {
                            Ok("{}".to_owned())
                        };
                        body_res.and_then(|body| {
                            check_seg(&target_id)
                                .map(|()| (
                                    HttpMethod::Post,
                                    client_transport::routes::route_device_action(&target_id, suffix),
                                    Some(body),
                                    "refresh_console",
                                ))
                                .map_err(|e| e.to_owned())
                        })
                    }
                    // Console: Extraction
                    "extraction_run" | "extraction_revoke" => {
                        let suffix = if action == "extraction_run" { "extract" } else { "revoke" };
                        check_seg(&target_id)
                            .map(|()| (
                                HttpMethod::Post,
                                format!("{}/{target_id}/{suffix}", client_transport::routes::ROUTE_WEB_EXTRACTION_ARTIFACTS),
                                Some("{}".to_owned()),
                                "refresh_console",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    // Console: Artifacts (R12 / SPEC-GAP-0067)
                    "artifact_preview" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            client_transport::routes::route_artifact_preview(&target_id),
                            None,
                            "artifact_preview",
                        ))
                        .map_err(|e| e.to_owned()),
                    "artifact_detail" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            format!("{}/{target_id}", client_transport::routes::ROUTE_ARTIFACTS_GENERATED),
                            None,
                            "artifact_detail",
                        ))
                        .map_err(|e| e.to_owned()),
                    "artifact_compare" => {
                        let other_id = extra.clone().unwrap_or_default();
                        check_seg(&target_id)
                            .and_then(|()| check_seg(&other_id))
                            .map(|()| (
                                HttpMethod::Get,
                                format!(
                                    "{}/{target_id}/compare?other_id={other_id}",
                                    client_transport::routes::ROUTE_ARTIFACTS_GENERATED
                                ),
                                None,
                                "artifact_compare",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    "artifact_rollback" => {
                        let target_ver_id = extra.clone().unwrap_or_default();
                        check_seg(&target_id)
                            .map_err(|e| e.to_owned())
                            .and_then(|()| {
                                check_seg(&target_ver_id).map_err(|e| e.to_owned())?;
                                crate::workspace_contracts::build_artifact_rollback_request(
                                    Some(&target_ver_id),
                                    None,
                                )
                                .map(|v| (
                                    HttpMethod::Post,
                                    format!(
                                        "{}/{target_id}/rollback",
                                        client_transport::routes::ROUTE_ARTIFACTS_GENERATED
                                    ),
                                    Some(v.to_string()),
                                    "artifact_rollback",
                                ))
                                .map_err(|e| e.to_string())
                            })
                    }
                    "artifact_delete" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Delete,
                            format!("{}/{target_id}", client_transport::routes::ROUTE_ARTIFACTS_GENERATED),
                            None,
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    // Console: Connectors
                    "connector_review" | "connector_activate" | "connector_publish"
                    | "connector_enable" | "connector_disable" | "connector_test"
                    | "connector_oauth_start" | "connector_revoke" => {
                        let is_oauth = action == "connector_oauth_start";
                        let suffix = if is_oauth {
                            "oauth/start"
                        } else {
                            action.trim_start_matches("connector_")
                        };
                        let body_res: Result<String, String> = if is_oauth {
                            let cb = format!("{origin}/v1/connectors/providers/{target_id}/oauth/callback");
                            crate::workspace_contracts::build_connector_oauth_start_request(&cb)
                                .map(|v| v.to_string())
                                .map_err(|e| e.to_string())
                        } else {
                            Ok("{}".to_owned())
                        };
                        body_res.and_then(|body| {
                            check_seg(&target_id)
                                .map(|()| (
                                    HttpMethod::Post,
                                    format!("{}/{target_id}/{suffix}", client_transport::routes::ROUTE_CONNECTORS),
                                    Some(body),
                                    if is_oauth { "connector_oauth_started" } else { "refresh_console" },
                                ))
                                .map_err(|e| e.to_owned())
                        })
                    }
                    // Console: X Connector 2.0
                    "x_provider_enable" | "x_provider_disable" => {
                        let enabled = action == "x_provider_enable";
                        let body = crate::workspace_contracts::build_x_provider_toggle_request(enabled)
                            .to_string();
                        check_seg(&target_id)
                            .map(|()| (
                                HttpMethod::Post,
                                client_transport::routes::route_x_provider_toggle(&target_id),
                                Some(body),
                                "refresh_console",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    "x_handoff_start" => crate::workspace_contracts::build_x_handoff_start_request(
                        &target_id,
                        true,
                        "chat",
                        true,
                        false,
                    )
                    .map(|v| (
                        HttpMethod::Post,
                        client_transport::routes::ROUTE_X_CONNECTOR_HANDOFF_START.to_owned(),
                        Some(v.to_string()),
                        "x_handoff_started",
                    ))
                    .map_err(|e| e.to_string()),
                    "x_handoff_complete" => {
                        let mut active_handoff: Option<client_core::product_workspace::XHandoffActiveState> = None;
                        with_ctrl(&mut |c| {
                            active_handoff = c.state.workspace.x_active_handoff.clone();
                        });
                        let (hid, bsid, pid) = if let Some(h) = active_handoff {
                            (h.handoff_id, h.browser_session_id, h.provider_id)
                        } else {
                            (target_id.clone(), None, "twifork".to_owned())
                        };
                        crate::workspace_contracts::build_x_handoff_complete_request(
                            &hid,
                            bsid.as_deref(),
                            &pid,
                            false,
                        )
                        .map(|v| (
                            HttpMethod::Post,
                            client_transport::routes::ROUTE_X_CONNECTOR_HANDOFF_COMPLETE.to_owned(),
                            Some(v.to_string()),
                            "x_handoff_finished",
                        ))
                        .map_err(|e| e.to_string())
                    }
                    "x_handoff_open_takeover" => {
                        let mut bound_bsid: Option<String> = None;
                        with_ctrl(&mut |c| {
                            if let Some(ref h) = c.state.workspace.x_active_handoff {
                                bound_bsid = h.browser_session_id.clone();
                            }
                            let eff = bound_bsid.clone().unwrap_or_else(|| target_id.clone());
                            if !eff.trim().is_empty() {
                                c.state.workspace.selected_browser_session_id = Some(eff);
                            }
                        });
                        let eff_bsid = bound_bsid.unwrap_or_else(|| target_id.clone());
                        check_seg(&eff_bsid)
                            .map(|()| (
                                HttpMethod::Post,
                                client_transport::routes::route_browser_takeover(&eff_bsid, "start"),
                                Some("{}".to_owned()),
                                "x_handoff_takeover_opened",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    "x_handoff_abort" => {
                        let mut active_handoff: Option<client_core::product_workspace::XHandoffActiveState> = None;
                        with_ctrl(&mut |c| {
                            active_handoff = c.state.workspace.x_active_handoff.clone();
                        });
                        let (hid, bsid, pid) = if let Some(h) = active_handoff {
                            (h.handoff_id, h.browser_session_id, h.provider_id)
                        } else {
                            (target_id.clone(), None, "twifork".to_owned())
                        };
                        crate::workspace_contracts::build_x_handoff_abort_request(
                            &hid,
                            &pid,
                            bsid.as_deref(),
                        )
                        .map(|v| (
                            HttpMethod::Post,
                            client_transport::routes::ROUTE_X_CONNECTOR_HANDOFF_ABORT.to_owned(),
                            Some(v.to_string()),
                            "x_handoff_finished",
                        ))
                        .map_err(|e| e.to_string())
                    }
                    "x_disconnect" => crate::workspace_contracts::build_x_disconnect_request(
                        if target_id.trim().is_empty() { None } else { Some(&target_id) },
                    )
                    .map(|v| (
                        HttpMethod::Post,
                        client_transport::routes::ROUTE_X_CONNECTOR_DISCONNECT.to_owned(),
                        Some(v.to_string()),
                        "x_handoff_finished",
                    ))
                    .map_err(|e| e.to_string()),
                    "x_monitor_pause" | "x_monitor_resume" | "x_monitor_stop" => {
                        let suffix = action.trim_start_matches("x_monitor_");
                        check_seg(&target_id)
                            .map(|()| (
                                HttpMethod::Post,
                                client_transport::routes::route_x_monitor_action(&target_id, suffix),
                                Some("{}".to_owned()),
                                "refresh_console",
                            ))
                            .map_err(|e| e.to_owned())
                    }
                    // Console: Intelligence
                    "intelligence_override" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Post,
                            format!("/v1/intelligence/mappings/{target_id}/override"),
                            Some(serde_json::json!({ "expectedRevision": 1, "action": "override", "reason": "operator_override" }).to_string()),
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    // Console: Events & Webhooks
                    "event_dry_run" | "event_pause" | "event_resume" | "event_rotate_secret" => {
                        let is_dry_run = action == "event_dry_run";
                        let suffix = match action.as_str() {
                            "event_dry_run" => "dry-run",
                            "event_rotate_secret" => "rotate-secret",
                            "event_pause" => "pause",
                            _ => "resume",
                        };
                        let body_res: Result<String, String> = if is_dry_run {
                            crate::workspace_contracts::build_event_dry_run_request(
                                serde_json::json!({ "source": "console", "event": "dry_run" }),
                            )
                            .map(|v| v.to_string())
                            .map_err(|e| e.to_string())
                        } else {
                            Ok("{}".to_owned())
                        };
                        body_res.and_then(|body| {
                            check_seg(&target_id)
                                .map(|()| (
                                    HttpMethod::Post,
                                    client_transport::routes::route_event_subscription_action(&target_id, suffix),
                                    Some(body),
                                    "refresh_console",
                                ))
                                .map_err(|e| e.to_owned())
                        })
                    }
                    "event_delete" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Delete,
                            format!("{}/{target_id}", client_transport::routes::ROUTE_EVENTS_SUBSCRIPTIONS),
                            None,
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    // Console: Development / ntlint
                    "dev_start_cycle" => Ok((
                        HttpMethod::Post,
                        client_transport::routes::ROUTE_DEVELOPMENT_CYCLES.to_owned(),
                        Some(serde_json::json!({ "projectId": target_id, "goal": "Run development cycle" }).to_string()),
                        "refresh_console",
                    )),
                    "dev_stop_cycle" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Post,
                            format!("{}/{target_id}/stop", client_transport::routes::ROUTE_DEVELOPMENT_CYCLES),
                            Some("{}".to_owned()),
                            "refresh_console",
                        ))
                        .map_err(|e| e.to_owned()),
                    // Multimodal actions (strict contract builders & parsers)
                    "mm_create_job" => {
                        if let Err(e) = check_seg(&target_id) {
                            Err(e.to_owned())
                        } else {
                            let body_idem = idem_key.as_deref().unwrap_or("");
                            crate::workspace_contracts::build_multimodal_create_job_request(
                                &["summary".to_owned()],
                                false,
                                body_idem,
                            )
                            .map(|v| (
                                HttpMethod::Post,
                                client_transport::routes::route_multimodal_artifact_jobs(&target_id),
                                Some(v.to_string()),
                                "mm_job",
                            ))
                            .map_err(|e| e.to_string())
                        }
                    }
                    "mm_run_job" | "mm_cancel_job" => check_seg(&target_id)
                        .map(|()| {
                            let path = if action == "mm_run_job" {
                                client_transport::routes::route_multimodal_job_run(&target_id)
                            } else {
                                format!("/v1/multimodal/jobs/{target_id}/cancel")
                            };
                            (HttpMethod::Post, path, Some("{}".to_owned()), "mm_job")
                        })
                        .map_err(|e| e.to_owned()),
                    "mm_load_context" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Get,
                            client_transport::routes::route_multimodal_artifact_context(&target_id),
                            None,
                            "mm_context",
                        ))
                        .map_err(|e| e.to_owned()),
                    "mm_handoff_task" => crate::workspace_contracts::build_multimodal_handoff_task_request(
                        &format!("Analyze multimodal artifact {target_id}"),
                        None,
                        None,
                    )
                    .map(|v| (
                        HttpMethod::Post,
                        client_transport::routes::ROUTE_TASKS.to_owned(),
                        Some(v.to_string()),
                        "refresh_console",
                    ))
                    .map_err(|e| e.to_string()),
                    "mm_revoke_artifact" => check_seg(&target_id)
                        .map(|()| (
                            HttpMethod::Delete,
                            format!("/v1/multimodal/artifacts/{target_id}"),
                            None,
                            "mm_revoked",
                        ))
                        .map_err(|e| e.to_owned()),
                    _ => Err(format!("Unknown workspace action '{action}'")),
                };

            let (method, path, body_opt, post_kind) = match built {
                Ok(v) => v,
                Err(err) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::FailedDefinitive {
                                http_status: None,
                                reason: err.clone(),
                            },
                        );
                    }
                    set_workspace_error(with_ctrl, epoch, req_gen, err, patch_ui);
                    return;
                }
            };

            let Ok(req) = build_workspace_api_request(
                &origin,
                method,
                &path,
                csrf.as_deref(),
                idem_key.as_deref(),
                body_opt,
            ) else {
                if let Some(ref handle) = idem_handle {
                    ws_idem_settle(
                        with_ctrl,
                        handle,
                        WsIdemSettlement::FailedRetryable {
                            http_status: None,
                            reason: format!("Failed to build request for {action}"),
                        },
                    );
                }
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    format!("Failed to build request for {action}"),
                    patch_ui,
                );
                return;
            };

            match execute_api_json::<serde_json::Value>(&req).await {
                Ok((status, val_opt)) if (200..300).contains(&status) => {
                    let raw = val_opt
                        .as_ref()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".to_owned());
                    let mut should_refresh_mkt = false;
                    let mut should_refresh_console = false;
                    let mut protocol_err: Option<String> = None;

                    // Parse and validate 2xx contract bodies BEFORE entering the req_gen-fenced
                    // UI mutation closure so `ProtocolErrorAfterPossibleCommit` is recorded even
                    // if the user switched tabs while the request was in flight (HF-04).
                    let mut parsed_skill_job: Option<(
                        client_core::product_workspace::SkillIngestJobSnapshot,
                        Option<client_core::product_workspace::SkillReleaseSnapshot>,
                    )> = None;
                    let mut parsed_skill_files: Option<
                        Vec<client_core::product_workspace::StagedSkillFileEntry>,
                    > = None;
                    let mut parsed_skill_approval: Option<
                        crate::workspace_contracts::ParsedSkillApproval,
                    > = None;
                    let mut parsed_skill_history: Option<
                        Vec<client_core::product_workspace::SkillVersionEntry>,
                    > = None;
                    let mut parsed_mcp_verify: Option<(
                        String,
                        client_core::product_workspace::McpDiscoverySnapshot,
                    )> = None;
                    let mut parsed_mm_job: Option<crate::workspace_contracts::ParsedMultimodalJob> =
                        None;
                    let mut parsed_mm_context: Option<
                        crate::workspace_contracts::ParsedMultimodalContext,
                    > = None;

                    match post_kind {
                        "skill_job" => {
                            match crate::workspace_contracts::parse_skill_ingest_response(
                                &raw,
                                "marketplace",
                            ) {
                                Ok(snap) => {
                                    let rel_snap =
                                        crate::workspace_contracts::parse_skill_release_snapshot(
                                            &raw,
                                        )
                                        .ok();
                                    parsed_skill_job = Some((snap, rel_snap));
                                }
                                Err(err) => protocol_err = Some(err.to_string()),
                            }
                        }
                        "skill_files" => {
                            match crate::workspace_contracts::parse_skill_files_response(&raw) {
                                Ok(files) => parsed_skill_files = Some(files),
                                Err(err) => protocol_err = Some(err.to_string()),
                            }
                        }
                        "skill_approved" => {
                            match crate::workspace_contracts::parse_skill_approval_response(&raw) {
                                Ok(parsed) => parsed_skill_approval = Some(parsed),
                                Err(err) => protocol_err = Some(err.to_string()),
                            }
                        }
                        "skill_history" => {
                            match crate::workspace_contracts::parse_skill_history_response(&raw) {
                                Ok(vers) => parsed_skill_history = Some(vers),
                                Err(err) => protocol_err = Some(err.to_string()),
                            }
                        }
                        "mcp_verify" => {
                            let (slug, endpoint) = mcp_provider
                                .as_ref()
                                .map(|p| {
                                    let s = if p.provider_id.is_empty() {
                                        p.id.clone()
                                    } else {
                                        p.provider_id.clone()
                                    };
                                    (s, p.endpoint.clone())
                                })
                                .unwrap_or_else(|| (target_id.clone(), String::new()));
                            match crate::workspace_contracts::parse_mcp_discovery_snapshot(
                                Some(&slug),
                                &endpoint,
                                &raw,
                            ) {
                                Ok(snap) => parsed_mcp_verify = Some((slug, snap)),
                                Err(err) => protocol_err = Some(err.to_string()),
                            }
                        }
                        "mm_job" => {
                            match crate::workspace_contracts::parse_multimodal_job_response(&raw) {
                                Ok(parsed) => parsed_mm_job = Some(parsed),
                                Err(err) => protocol_err = Some(err.to_string()),
                            }
                        }
                        "mm_context" => {
                            match crate::workspace_contracts::parse_multimodal_context_response(
                                &raw,
                            ) {
                                Ok(parsed) => parsed_mm_context = Some(parsed),
                                Err(err) => protocol_err = Some(err.to_string()),
                            }
                        }
                        _ => {}
                    }

                    let reconcile_now_ms = ws_now_ms();
                    let mut task_detail_settled_ops = Vec::new();
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch != epoch
                            || c.state.workspace.active_request_generation != req_gen
                        {
                            return;
                        }
                        if let Some(ref err_msg) = protocol_err {
                            c.state.workspace.feedback_banner = None;
                            c.state.workspace.error_banner = Some(err_msg.clone());
                            if post_kind == "skill_history" {
                                c.state.workspace.selected_skill_id = Some(target_id.clone());
                            }
                            return;
                        }
                        c.state.workspace.feedback_banner =
                            Some(format!("{action} completed ({status})"));
                        c.state.workspace.error_banner = None;
                        match post_kind {
                            "mkt_detail" => {
                                c.state.workspace.selected_marketplace_detail =
                                    crate::workspace_hub::parse_marketplace_detail_json(&raw);
                            }
                            "mkt_catalog" => {
                                c.state.workspace.marketplace_items =
                                    crate::workspace_hub::parse_marketplace_catalog_json(&raw);
                            }
                            "skill_job" => {
                                if let Some((snap, rel_snap_opt)) = parsed_skill_job.take() {
                                    c.state.workspace.active_ingest_job = Some(snap);
                                    if let Some(rel_snap) = rel_snap_opt {
                                        c.state
                                            .workspace
                                            .staged_releases_by_id
                                            .insert(rel_snap.release_id.clone(), rel_snap);
                                    }
                                }
                            }
                            "skill_files" => {
                                if let Some(files) = parsed_skill_files.take() {
                                    c.state.workspace.staged_files = files;
                                }
                            }
                            "skill_approved" => {
                                if let Some(parsed) = parsed_skill_approval.take()
                                    && let Some(ref mut job) = c.state.workspace.active_ingest_job
                                {
                                    job.approval_id = Some(parsed.approval_id);
                                    job.expires_at = parsed.expires_at;
                                    job.policy_revision = parsed.policy_revision;
                                    job.status = "APPROVED".to_owned();
                                }
                            }
                            "skill_history" => {
                                c.state.workspace.selected_skill_id = Some(target_id.clone());
                                if let Some(vers) = parsed_skill_history.take() {
                                    c.state
                                        .workspace
                                        .skill_history_by_installation
                                        .insert(target_id.clone(), vers.clone());
                                    c.state.workspace.skill_versions = vers;
                                }
                            }
                            "mcp_verify" => {
                                if let Some((slug, snap)) = parsed_mcp_verify.take() {
                                    c.state.workspace.mcp_discovery_generation = c
                                        .state
                                        .workspace
                                        .mcp_discovery_generation
                                        .saturating_add(1);
                                    c.state
                                        .workspace
                                        .mcp_discovery_by_provider
                                        .insert(slug, snap);
                                }
                            }
                            "task_detail" => {
                                c.state.workspace.selected_task_id = Some(target_id.clone());
                                c.state.workspace.selected_task_detail =
                                    crate::workspace_hub::parse_task_detail_json(&raw);
                                if let Ok(dto) = serde_json::from_str::<TaskDetailDto>(&raw) {
                                    task_detail_settled_ops =
                                        reconcile_unresolved_from_task_approvals(
                                            c,
                                            &dto.approvals,
                                            reconcile_now_ms,
                                        );
                                    let _ =
                                        apply_task_approvals_response(c, epoch, &target_id, &dto);
                                }
                            }
                            "artifact_preview" => {
                                let art_obj = val_opt
                                    .as_ref()
                                    .and_then(|v| v.get("artifact"))
                                    .or(val_opt.as_ref());
                                let prev_obj = val_opt.as_ref().and_then(|v| v.get("preview"));
                                let preview_kind = prev_obj
                                    .and_then(|p| p.get("kind").and_then(|s| s.as_str()))
                                    .unwrap_or("structured_summary")
                                    .to_owned();
                                let download_url = prev_obj
                                    .and_then(|p| p.get("downloadUrl").and_then(|s| s.as_str()))
                                    .or_else(|| {
                                        art_obj.and_then(|a| {
                                            a.get("downloadUrl").and_then(|s| s.as_str())
                                        })
                                    })
                                    .map(ToOwned::to_owned);
                                let content = prev_obj
                                    .and_then(|p| {
                                        p.get("html")
                                            .and_then(|s| s.as_str())
                                            .map(ToOwned::to_owned)
                                            .or_else(|| {
                                                p.get("structured").and_then(|st| {
                                                    serde_json::to_string_pretty(st).ok()
                                                })
                                            })
                                            .or_else(|| {
                                                p.get("downloadUrl")
                                                    .and_then(|s| s.as_str())
                                                    .map(ToOwned::to_owned)
                                            })
                                            .or_else(|| {
                                                p.get("reason")
                                                    .and_then(|s| s.as_str())
                                                    .map(ToOwned::to_owned)
                                            })
                                    })
                                    .or_else(|| {
                                        val_opt.as_ref().and_then(|v| {
                                            v.get("content")
                                                .or_else(|| v.get("preview"))
                                                .and_then(|s| s.as_str())
                                                .map(ToOwned::to_owned)
                                        })
                                    })
                                    .unwrap_or_else(|| raw.clone())
                                    .chars()
                                    .take(65536)
                                    .collect();
                                c.state.workspace.selected_artifact_id = Some(target_id.clone());
                                c.state.workspace.selected_artifact_preview =
                                    Some(client_core::product_workspace::ArtifactPreviewSnapshot {
                                        artifact_id: target_id.clone(),
                                        title: art_obj
                                            .and_then(|a| {
                                                a.get("fileName")
                                                    .or_else(|| a.get("title"))
                                                    .and_then(|s| s.as_str())
                                            })
                                            .unwrap_or(&target_id)
                                            .to_owned(),
                                        format: art_obj
                                            .and_then(|a| {
                                                a.get("format")
                                                    .or_else(|| a.get("kind"))
                                                    .and_then(|s| s.as_str())
                                            })
                                            .unwrap_or("")
                                            .to_owned(),
                                        mime_type: art_obj
                                            .and_then(|a| {
                                                a.get("mimeType")
                                                    .or_else(|| a.get("mime_type"))
                                                    .and_then(|s| s.as_str())
                                            })
                                            .unwrap_or("text/plain")
                                            .to_owned(),
                                        preview_kind,
                                        content,
                                        download_url,
                                        version: art_obj
                                            .and_then(|a| a.get("version").and_then(|n| n.as_i64()))
                                            .unwrap_or(1),
                                        sha256: art_obj
                                            .and_then(|a| a.get("sha256").and_then(|s| s.as_str()))
                                            .unwrap_or("")
                                            .to_owned(),
                                    });
                                if let Some(ref v) = val_opt
                                    && let Some(rs) =
                                        crate::workspace_contracts::parse_artifact_repair_state(v)
                                {
                                    c.state.workspace.selected_artifact_repair_state = Some(rs);
                                }
                            }
                            "artifact_detail" => {
                                if let Ok((versions, repair_state)) =
                                    crate::workspace_contracts::parse_artifact_detail_response(&raw)
                                {
                                    c.state.workspace.selected_artifact_id =
                                        Some(target_id.clone());
                                    c.state.workspace.artifact_versions = versions;
                                    if repair_state.is_some() {
                                        c.state.workspace.selected_artifact_repair_state =
                                            repair_state;
                                    }
                                }
                            }
                            "artifact_compare" => {
                                if let Ok(cmp) =
                                    crate::workspace_contracts::parse_artifact_compare_response(
                                        &raw,
                                    )
                                {
                                    c.state.workspace.artifact_compare_other_id = extra.clone();
                                    c.state.workspace.selected_artifact_comparison = Some(cmp);
                                }
                            }
                            "artifact_rollback" => {
                                c.state.workspace.artifact_job_progress = None;
                                c.state.workspace.artifact_error_detail = None;
                                if let Some(ref v) = val_opt {
                                    if let Some(new_id) = v
                                        .get("artifact")
                                        .and_then(|a| a.get("artifactId"))
                                        .and_then(|s| s.as_str())
                                    {
                                        c.state.workspace.selected_artifact_id =
                                            Some(new_id.to_owned());
                                    }
                                    if let Some(rs) =
                                        crate::workspace_contracts::parse_artifact_repair_state(v)
                                    {
                                        c.state.workspace.selected_artifact_repair_state = Some(rs);
                                    }
                                    c.state.workspace.feedback_banner = Some(
                                        "ロールバック版を作成しました (Rollback complete)."
                                            .to_owned(),
                                    );
                                }
                                should_refresh_console = true;
                            }
                            "mm_job" => {
                                if let Some(parsed) = parsed_mm_job.take() {
                                    let jid = parsed.job_id.clone();
                                    let art_id = parsed
                                        .artifact_id
                                        .clone()
                                        .or_else(|| {
                                            c.state
                                                .workspace
                                                .multimodal_artifact
                                                .as_ref()
                                                .map(|a| a.artifact_id.clone())
                                        })
                                        .unwrap_or_else(|| target_id.clone());
                                    if let Some(ref mut art) = c.state.workspace.multimodal_artifact
                                    {
                                        art.active_job_id = Some(jid.clone());
                                        art.parse_status = parsed.status.clone();
                                    }
                                    c.state
                                        .workspace
                                        .multimodal_jobs
                                        .retain(|j| j.job_id != jid);
                                    c.state.workspace.multimodal_jobs.push(
                                        client_core::product_workspace::MultimodalJobItem {
                                            job_id: jid,
                                            artifact_id: art_id,
                                            status: parsed.status,
                                            summary: if parsed.summary.is_empty() {
                                                "Parse job updated".to_owned()
                                            } else {
                                                parsed.summary
                                            },
                                        },
                                    );
                                }
                            }
                            "mm_context" => {
                                if let Some(parsed) = parsed_mm_context.take()
                                    && let Some(ref mut art) = c.state.workspace.multimodal_artifact
                                {
                                    art.preview_chunks = parsed.chunks;
                                    art.anchored_count = parsed.anchored_count;
                                    art.unverified_count = parsed.unverified_count;
                                    art.parse_status = "PARSED".to_owned();
                                    if parsed.job_id.is_some() {
                                        art.active_job_id = parsed.job_id;
                                    }
                                }
                            }
                            "mm_revoked" => {
                                c.state.workspace.multimodal_artifact = None;
                                c.state.workspace.multimodal_jobs.clear();
                            }
                            "refresh_mkt" => should_refresh_mkt = true,
                            "x_handoff_started" => {
                                if let Ok(h) =
                                    crate::workspace_contracts::parse_x_handoff_start_response(&raw)
                                {
                                    if let Some(ref bsid) = h.browser_session_id {
                                        c.state.workspace.selected_browser_session_id =
                                            Some(bsid.clone());
                                    }
                                    c.state.workspace.x_active_handoff = Some(h);
                                }
                                should_refresh_console = true;
                            }
                            "x_handoff_takeover_opened" => {
                                c.state.workspace.active_console_sub_tab =
                                    client_core::product_workspace::ConsoleSubTab::Browser;
                                should_refresh_console = true;
                            }
                            "x_handoff_finished" => {
                                c.state.workspace.x_active_handoff = None;
                                should_refresh_console = true;
                            }
                            "connector_oauth_started" => {
                                if let Ok(started) =
                                    crate::workspace_contracts::parse_connector_oauth_start_response(
                                        &raw, &target_id,
                                    )
                                {
                                    c.state.workspace.feedback_banner = Some(format!(
                                        "OAuth authorization window opened for {}.",
                                        started.provider_id
                                    ));
                                }
                                should_refresh_console = true;
                            }
                            "refresh_console" => should_refresh_console = true,
                            "refresh_dev_cycle" => {
                                c.state.workspace.dev_demo_decision = Some("APPROVED".to_owned());
                                should_refresh_console = true;
                            }
                            _ => {}
                        }
                    });
                    for op_id in task_detail_settled_ops {
                        let _ = persist_unresolved_idempotency_to_storage(with_ctrl, Some(&op_id));
                    }
                    if let Some(ref handle) = idem_handle {
                        if let Some(reason) = protocol_err {
                            ws_idem_settle(
                                with_ctrl,
                                handle,
                                WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                    http_status: status,
                                    reason,
                                },
                            );
                        } else {
                            ws_idem_settle(with_ctrl, handle, WsIdemSettlement::Succeeded);
                        }
                    }
                    if action == "task_inspect" {
                        set_task_url_param(&target_id);
                        spawn_task_sse_stream(target_id.clone(), with_ctrl, patch_ui);
                    } else if action == "browser_takeover_start"
                        || action == "x_handoff_open_takeover"
                    {
                        let mut obs_sid = target_id.clone();
                        if action == "x_handoff_open_takeover" {
                            with_ctrl(&mut |c| {
                                if let Some(ref sid) = c.state.workspace.selected_browser_session_id
                                {
                                    obs_sid = sid.clone();
                                }
                            });
                        }
                        spawn_browser_observe(obs_sid, with_ctrl, patch_ui);
                    }
                    if action == "artifact_rollback"
                        && let Some(new_aid) = val_opt
                            .as_ref()
                            .and_then(|v| v.get("artifact"))
                            .and_then(|a| a.get("artifactId"))
                            .and_then(|s| s.as_str())
                            .map(ToOwned::to_owned)
                    {
                        spawn_workspace_action(
                            "artifact_preview".to_owned(),
                            new_aid.clone(),
                            None,
                            None,
                            with_ctrl,
                            patch_ui,
                        );
                        spawn_workspace_action(
                            "artifact_detail".to_owned(),
                            new_aid,
                            None,
                            None,
                            with_ctrl,
                            patch_ui,
                        );
                    }
                    if post_kind == "connector_oauth_started"
                        && let Ok(started) =
                            crate::workspace_contracts::parse_connector_oauth_start_response(
                                &raw, &target_id,
                            )
                    {
                        record_pending_connector_oauth_flow(
                            epoch,
                            started.provider_id.clone(),
                            started.state.clone(),
                        );
                        install_connector_oauth_callback_listener(
                            origin.clone(),
                            csrf.clone(),
                            with_ctrl,
                            patch_ui,
                        );
                        let popup_opened = web_sys::window()
                            .and_then(|win| {
                                win.open_with_url_and_target_and_features(
                                    &started.authorization_url,
                                    "aiagent_connector_oauth",
                                    "width=560,height=680",
                                )
                                .ok()
                                .flatten()
                            })
                            .is_some();
                        if !popup_opened {
                            with_ctrl(&mut |c| {
                                c.state.workspace.feedback_banner = Some(format!(
                                    "OAuth popup blocked for {}. Allow popups and retry.",
                                    started.provider_id
                                ));
                            });
                            patch_ui();
                        }
                    }
                    if should_refresh_mkt {
                        spawn_refresh_marketplace(with_ctrl, patch_ui);
                    } else if should_refresh_console {
                        spawn_refresh_console_subtab(with_ctrl, patch_ui);
                    } else {
                        patch_ui();
                    }
                }
                Ok((status, val_opt)) => {
                    let parsed_err = crate::workspace_contracts::parse_artifact_error_detail(
                        status,
                        val_opt.as_ref(),
                    );
                    let detail_text = format!("{}: {}", parsed_err.code, parsed_err.message);
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle_http_error(with_ctrl, handle, status, &detail_text);
                    }
                    if action.starts_with("artifact_") {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch
                                && c.state.workspace.active_request_generation == req_gen
                            {
                                c.state.workspace.artifact_job_progress = None;
                                c.state.workspace.artifact_error_detail = Some(parsed_err.clone());
                            }
                        });
                    }
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{action} failed (HTTP {status}): {detail_text}"),
                        patch_ui,
                    );
                }
                Err(err) => {
                    if let Some(ref handle) = idem_handle {
                        ws_idem_settle(
                            with_ctrl,
                            handle,
                            WsIdemSettlement::Unknown {
                                reason: err.to_string(),
                            },
                        );
                    }
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{action} error: {err}"),
                        patch_ui,
                    );
                }
            }
        });
    }

    /// Executes an immutable, SHA-256-verified [`PendingWorkspaceConfirmation`] intent (HF-03).
    ///
    /// Verifies `session_epoch`, `active_request_generation`, and recomputed intent SHA-256
    /// fail-closed before dispatch, and executes ONLY the fixed fields inside `conf.intent`
    /// without ever re-reading mutable `workspace` state after confirmation.
    pub fn spawn_confirmed_workspace_intent(
        conf: client_core::product_workspace::PendingWorkspaceConfirmation,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let Some(intent) = conf.intent.clone() else {
            with_ctrl(&mut |c| {
                c.state.workspace.error_banner =
                    Some("confirmation integrity failed: missing typed intent".to_owned());
            });
            patch_ui();
            return;
        };
        let Ok(serialized_intent) = serde_json::to_string(&intent) else {
            with_ctrl(&mut |c| {
                c.state.workspace.error_banner =
                    Some("confirmation integrity failed: unable to serialize intent".to_owned());
            });
            patch_ui();
            return;
        };
        let computed_sha = sha256_hex(serialized_intent.as_bytes());
        let mut csrf = None;
        let mut cur_epoch = 0u64;
        let mut cur_gen = 0u64;
        let mut integrity_err: Option<&'static str> = None;
        with_ctrl(&mut |c| {
            cur_epoch = c.state.session.scope.session_epoch;
            cur_gen = c.state.workspace.active_request_generation;
            csrf = c.csrf_token_str().map(str::to_owned);
            if let Err(err) = conf.verify_integrity(cur_epoch, cur_gen, &computed_sha) {
                integrity_err = Some(err);
                c.state.workspace.error_banner = Some(err.to_owned());
            } else {
                c.state.workspace.error_banner = None;
            }
        });
        if integrity_err.is_some() {
            patch_ui();
            return;
        }

        let epoch = cur_epoch;
        let req_gen = cur_gen;
        let action_label = conf.action_kind.clone();
        let intent_id = conf.intent_id.clone();

        spawn_local(async move {
            use client_core::product_workspace::WorkspaceOperationIntent;
            let Ok(origin) = app_origin() else {
                return;
            };
            let check_seg = |s: &str| -> Result<(), &'static str> {
                client_transport::routes::validate_segment(s).map(|_| ())
            };

            let logical_id = build_confirmed_intent_logical_id(&intent_id, &computed_sha);
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                ws_operation_kind(&action_label),
                serialized_intent.as_bytes(),
            ) {
                Ok(h) => h,
                Err(err) => {
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{action_label}: {err}"),
                        patch_ui,
                    );
                    return;
                }
            };

            // Step 1 for 2-step skill lifecycle operations (enable / update / rollback):
            // acquire approval token, then re-verify fence_alive BEFORE dispatching step 2.
            let mut acquired_approval_id: Option<String> = None;
            struct SkillApprovalSpec {
                sub_action: &'static str,
                rel_id: String,
                digest: String,
                rec_ver: i64,
                inst_id: String,
                target_rel: Option<String>,
            }
            let approval_spec = match &intent {
                WorkspaceOperationIntent::SkillEnable {
                    installation_id,
                    release_id,
                    record_version,
                    content_digest,
                    ..
                } => Some(SkillApprovalSpec {
                    sub_action: "enable",
                    rel_id: release_id.clone(),
                    digest: content_digest.clone(),
                    rec_ver: *record_version,
                    inst_id: installation_id.clone(),
                    target_rel: None,
                }),
                WorkspaceOperationIntent::SkillUpdate {
                    installation_id,
                    target_release_id,
                    record_version,
                    content_digest,
                    ..
                } => Some(SkillApprovalSpec {
                    sub_action: "update",
                    rel_id: target_release_id.clone(),
                    digest: content_digest.clone(),
                    rec_ver: *record_version,
                    inst_id: installation_id.clone(),
                    target_rel: Some(target_release_id.clone()),
                }),
                WorkspaceOperationIntent::SkillRollback {
                    installation_id,
                    target_release_id,
                    record_version,
                    content_digest,
                    ..
                } => Some(SkillApprovalSpec {
                    sub_action: "rollback",
                    rel_id: target_release_id.clone(),
                    digest: content_digest.clone(),
                    rec_ver: *record_version,
                    inst_id: installation_id.clone(),
                    target_rel: Some(target_release_id.clone()),
                }),
                _ => None,
            };

            if let Some(SkillApprovalSpec {
                sub_action,
                rel_id,
                digest,
                rec_ver,
                inst_id,
                target_rel,
            }) = approval_spec
            {
                let apr_body = match crate::workspace_contracts::build_skill_approval_request(
                    sub_action,
                    &rel_id,
                    &digest,
                    Some(rec_ver),
                    Some(&inst_id),
                    target_rel.as_deref(),
                ) {
                    Ok(v) => v.to_string(),
                    Err(err) => {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::FailedDefinitive {
                                http_status: None,
                                reason: err.to_string(),
                            },
                        );
                        set_workspace_error(with_ctrl, epoch, req_gen, err.to_string(), patch_ui);
                        return;
                    }
                };
                let apr_idem = format!("{}-apr", idem.key);
                let Ok(apr_req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Post,
                    "/v1/extensions/skills/approvals",
                    csrf.as_deref(),
                    Some(apr_idem.as_str()),
                    Some(apr_body),
                ) else {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedRetryable {
                            http_status: None,
                            reason: "Failed to build approval request".to_owned(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        "Failed to build approval request".to_owned(),
                        patch_ui,
                    );
                    return;
                };
                match execute_api_json::<serde_json::Value>(&apr_req).await {
                    Ok((st, Some(v))) if (200..300).contains(&st) => {
                        if !fence_alive(with_ctrl, epoch, req_gen) {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Cancelled {
                                    reason: "session epoch or workspace generation changed before follow-up".to_owned(),
                                },
                            );
                            return;
                        }
                        match crate::workspace_contracts::parse_skill_approval_response(
                            &v.to_string(),
                        ) {
                            Ok(parsed) => acquired_approval_id = Some(parsed.approval_id),
                            Err(err) => {
                                ws_idem_settle(
                                    with_ctrl,
                                    &idem,
                                    WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                        http_status: st,
                                        reason: err.to_string(),
                                    },
                                );
                                set_workspace_error(
                                    with_ctrl,
                                    epoch,
                                    req_gen,
                                    err.to_string(),
                                    patch_ui,
                                );
                                return;
                            }
                        }
                    }
                    Ok((st, v_opt)) => {
                        let detail = v_opt
                            .as_ref()
                            .and_then(|v| v.get("detail").and_then(|d| d.as_str()))
                            .unwrap_or("approval rejected");
                        ws_idem_settle_http_error(with_ctrl, &idem, st, detail);
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!("{action_label} approval failed (HTTP {st}): {detail}"),
                            patch_ui,
                        );
                        return;
                    }
                    Err(err) => {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::Unknown {
                                reason: err.to_string(),
                            },
                        );
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!("{action_label} approval error: {err}"),
                            patch_ui,
                        );
                        return;
                    }
                }
            }

            let mut clear_update_picker = false;
            let mut clear_mcp_upgrade_draft = false;

            let built: Result<(HttpMethod, String, Option<String>, &'static str), String> =
                match &intent {
                    WorkspaceOperationIntent::SkillApproveRelease {
                        stage_id,
                        content_digest,
                        ..
                    } => crate::workspace_contracts::build_skill_approval_request(
                        "install",
                        stage_id,
                        content_digest,
                        None,
                        None,
                        None,
                    )
                    .map(|v| {
                        (
                            HttpMethod::Post,
                            "/v1/extensions/skills/approvals".to_owned(),
                            Some(v.to_string()),
                            "skill_approved",
                        )
                    })
                    .map_err(|e| e.to_string()),
                    WorkspaceOperationIntent::SkillEnable {
                        installation_id,
                        record_version,
                        content_digest,
                        ..
                    } => check_seg(installation_id)
                        .map_err(|e| e.to_owned())
                        .and_then(|()| {
                            let aid = acquired_approval_id.as_deref().unwrap_or("");
                            crate::workspace_contracts::build_skill_enable_request(
                                *record_version,
                                content_digest,
                                aid,
                            )
                            .map(|v| {
                                (
                                    HttpMethod::Post,
                                    format!("/v1/extensions/skills/installations/{installation_id}/enable"),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                )
                            })
                            .map_err(|e| e.to_string())
                        }),
                    WorkspaceOperationIntent::SkillUpdate {
                        installation_id,
                        target_release_id,
                        record_version,
                        content_digest,
                        ..
                    } => {
                        clear_update_picker = true;
                        check_seg(installation_id)
                            .map_err(|e| e.to_owned())
                            .and_then(|()| {
                                let aid = acquired_approval_id.as_deref().unwrap_or("");
                                crate::workspace_contracts::build_skill_update_or_rollback_request(
                                    target_release_id,
                                    *record_version,
                                    content_digest,
                                    aid,
                                )
                                .map(|v| {
                                    (
                                        HttpMethod::Post,
                                        format!("/v1/extensions/skills/installations/{installation_id}/update"),
                                        Some(v.to_string()),
                                        "refresh_mkt",
                                    )
                                })
                                .map_err(|e| e.to_string())
                            })
                    }
                    WorkspaceOperationIntent::SkillRollback {
                        installation_id,
                        target_release_id,
                        record_version,
                        content_digest,
                        ..
                    } => check_seg(installation_id)
                        .map_err(|e| e.to_owned())
                        .and_then(|()| {
                            let aid = acquired_approval_id.as_deref().unwrap_or("");
                            crate::workspace_contracts::build_skill_update_or_rollback_request(
                                target_release_id,
                                *record_version,
                                content_digest,
                                aid,
                            )
                            .map(|v| {
                                (
                                    HttpMethod::Post,
                                    format!("/v1/extensions/skills/installations/{installation_id}/rollback"),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                )
                            })
                            .map_err(|e| e.to_string())
                        }),
                    WorkspaceOperationIntent::SkillRemove {
                        installation_id,
                        record_version,
                    } => check_seg(installation_id)
                        .map_err(|e| e.to_owned())
                        .and_then(|()| {
                            crate::workspace_contracts::build_skill_revision_request(*record_version)
                                .map(|v| {
                                    (
                                        HttpMethod::Post,
                                        format!("/v1/extensions/skills/installations/{installation_id}/remove"),
                                        Some(v.to_string()),
                                        "refresh_mkt",
                                    )
                                })
                                .map_err(|e| e.to_string())
                        }),
                    WorkspaceOperationIntent::SkillRevoke {
                        installation_id,
                        reason,
                        ..
                    } => check_seg(installation_id)
                        .map(|()| {
                            let body = match reason {
                                Some(r) if !r.trim().is_empty() => {
                                    serde_json::json!({ "reason": r }).to_string()
                                }
                                _ => "{}".to_owned(),
                            };
                            (
                                HttpMethod::Post,
                                format!("/v1/extensions/skills/installations/{installation_id}/revoke"),
                                Some(body),
                                "refresh_mkt",
                            )
                        })
                        .map_err(|e| e.to_owned()),
                    WorkspaceOperationIntent::McpApprove {
                        provider_id,
                        record_version,
                        manifest_digest,
                        schema_digest,
                    } => check_seg(provider_id)
                        .map_err(|e| e.to_owned())
                        .and_then(|()| {
                            crate::workspace_contracts::build_mcp_approve_or_enable_request(
                                *record_version,
                                manifest_digest,
                                schema_digest,
                            )
                            .map(|v| {
                                (
                                    HttpMethod::Post,
                                    client_transport::routes::route_mcp_provider_action(
                                        provider_id,
                                        "approve",
                                    ),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                )
                            })
                            .map_err(|e| e.to_string())
                        }),
                    WorkspaceOperationIntent::McpPin {
                        provider_id,
                        record_version,
                        schema_digest,
                        tools_json,
                        ..
                    } => check_seg(provider_id)
                        .map_err(|e| e.to_owned())
                        .and_then(|()| {
                            crate::workspace_contracts::build_mcp_pin_request(
                                *record_version,
                                schema_digest,
                                tools_json,
                            )
                            .map(|v| {
                                (
                                    HttpMethod::Post,
                                    client_transport::routes::route_mcp_provider_action(
                                        provider_id,
                                        "pin",
                                    ),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                )
                            })
                            .map_err(|e| e.to_string())
                        }),
                    WorkspaceOperationIntent::McpEnable {
                        provider_id,
                        record_version,
                        manifest_digest,
                        schema_digest,
                    } => check_seg(provider_id)
                        .map_err(|e| e.to_owned())
                        .and_then(|()| {
                            crate::workspace_contracts::build_mcp_approve_or_enable_request(
                                *record_version,
                                manifest_digest,
                                schema_digest,
                            )
                            .map(|v| {
                                (
                                    HttpMethod::Post,
                                    client_transport::routes::route_mcp_provider_action(
                                        provider_id,
                                        "enable",
                                    ),
                                    Some(v.to_string()),
                                    "refresh_mkt",
                                )
                            })
                            .map_err(|e| e.to_string())
                        }),
                    WorkspaceOperationIntent::McpUpgrade {
                        provider_id,
                        record_version,
                        target_version,
                        endpoint_url,
                        tools_json,
                        ..
                    } => {
                        clear_mcp_upgrade_draft = true;
                        check_seg(provider_id)
                            .map_err(|e| e.to_owned())
                            .and_then(|()| {
                                let tools_opt = if tools_json.trim().is_empty() {
                                    None
                                } else {
                                    Some(tools_json.as_str())
                                };
                                crate::workspace_contracts::build_mcp_upgrade_request(
                                    *record_version,
                                    endpoint_url,
                                    target_version,
                                    tools_opt,
                                )
                                .map(|v| {
                                    (
                                        HttpMethod::Post,
                                        client_transport::routes::route_mcp_provider_action(
                                            provider_id,
                                            "upgrade",
                                        ),
                                        Some(v.to_string()),
                                        "refresh_mkt",
                                    )
                                })
                                .map_err(|e| e.to_string())
                            })
                    }
                    WorkspaceOperationIntent::McpRevoke {
                        provider_id,
                        reason,
                        ..
                    } => check_seg(provider_id)
                        .map(|()| {
                            let body = match reason {
                                Some(r) if !r.trim().is_empty() => {
                                    serde_json::json!({ "reason": r }).to_string()
                                }
                                _ => "{}".to_owned(),
                            };
                            (
                                HttpMethod::Post,
                                client_transport::routes::route_mcp_provider_action(
                                    provider_id,
                                    "revoke",
                                ),
                                Some(body),
                                "refresh_mkt",
                            )
                        })
                        .map_err(|e| e.to_owned()),
                    WorkspaceOperationIntent::TaskApprovalDecide {
                        approval_id,
                        decision,
                        request_sha256,
                        record_version,
                        ..
                    } => check_seg(approval_id)
                        .map_err(|e| e.to_owned())
                        .and_then(|()| {
                            let sha_opt = if request_sha256.trim().is_empty() {
                                None
                            } else {
                                Some(request_sha256.as_str())
                            };
                            crate::workspace_contracts::build_approval_decision_request(
                                decision,
                                *record_version,
                                sha_opt,
                            )
                            .map(|v| {
                                (
                                    HttpMethod::Post,
                                    client_transport::routes::route_approval_decision(approval_id),
                                    Some(v.to_string()),
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_string())
                        }),
                    WorkspaceOperationIntent::MemoryDelete { memory_id, .. } => {
                        check_seg(memory_id)
                            .map(|()| {
                                (
                                    HttpMethod::Delete,
                                    format!(
                                        "{}/{memory_id}",
                                        client_transport::routes::ROUTE_MEMORY_CONSENTS
                                    ),
                                    None,
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::MemoryConsentRevoke { consent_id, .. } => {
                        check_seg(consent_id)
                            .map(|()| {
                                (
                                    HttpMethod::Delete,
                                    format!(
                                        "{}/{consent_id}",
                                        client_transport::routes::ROUTE_MEMORY_CONSENTS
                                    ),
                                    None,
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::NotifyDeleteBinding { binding_id } => {
                        check_seg(binding_id)
                            .map(|()| {
                                (
                                    HttpMethod::Delete,
                                    format!(
                                        "{}/{binding_id}",
                                        client_transport::routes::ROUTE_NOTIFICATIONS_BINDINGS
                                    ),
                                    None,
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::NotifyOptOut { binding_id, .. } => {
                        check_seg(binding_id)
                            .map(|()| {
                                (
                                    HttpMethod::Post,
                                    format!(
                                        "{}/{binding_id}/opt-out",
                                        client_transport::routes::ROUTE_NOTIFICATIONS_BINDINGS
                                    ),
                                    Some("{}".to_owned()),
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::ArtifactDelete { artifact_id, .. } => {
                        check_seg(artifact_id)
                            .map(|()| {
                                (
                                    HttpMethod::Delete,
                                    format!(
                                        "{}/{artifact_id}",
                                        client_transport::routes::ROUTE_ARTIFACTS_GENERATED
                                    ),
                                    None,
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::MultimodalRevokeArtifact { artifact_id } => {
                        check_seg(artifact_id)
                            .map(|()| {
                                (
                                    HttpMethod::Delete,
                                    format!("/v1/multimodal/artifacts/{artifact_id}"),
                                    None,
                                    "mm_revoked",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::DeviceRevoke { session_id } => {
                        check_seg(session_id)
                            .map(|()| {
                                (
                                    HttpMethod::Post,
                                    client_transport::routes::route_device_action(
                                        session_id, "revoke",
                                    ),
                                    Some("{}".to_owned()),
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::ExtractionRevoke { extraction_id } => {
                        check_seg(extraction_id)
                            .map(|()| {
                                (
                                    HttpMethod::Post,
                                    format!(
                                        "{}/{extraction_id}/revoke",
                                        client_transport::routes::ROUTE_WEB_EXTRACTION_ARTIFACTS
                                    ),
                                    Some("{}".to_owned()),
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::ConnectorRevoke { connector_id } => {
                        check_seg(connector_id)
                            .map(|()| {
                                (
                                    HttpMethod::Post,
                                    format!(
                                        "{}/{connector_id}/revoke",
                                        client_transport::routes::ROUTE_CONNECTORS
                                    ),
                                    Some("{}".to_owned()),
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::EventRotateSecret { subscription_id } => {
                        check_seg(subscription_id)
                            .map(|()| {
                                (
                                    HttpMethod::Post,
                                    client_transport::routes::route_event_subscription_action(
                                        subscription_id,
                                        "rotate-secret",
                                    ),
                                    Some("{}".to_owned()),
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::EventDelete { subscription_id } => {
                        check_seg(subscription_id)
                            .map(|()| {
                                (
                                    HttpMethod::Delete,
                                    format!(
                                        "{}/{subscription_id}",
                                        client_transport::routes::ROUTE_EVENTS_SUBSCRIPTIONS
                                    ),
                                    None,
                                    "refresh_console",
                                )
                            })
                            .map_err(|e| e.to_owned())
                    }
                    WorkspaceOperationIntent::NotifySendLive {
                        binding_id,
                        title,
                        summary_text,
                    } => Ok((
                        HttpMethod::Post,
                        "/v1/notifications".to_owned(),
                        Some(
                            serde_json::json!({
                                "bindingId": binding_id,
                                "title": title,
                                "summaryText": summary_text,
                                "dispatch": true,
                                "dryRun": false,
                            })
                            .to_string(),
                        ),
                        "refresh_console",
                    )),
                    WorkspaceOperationIntent::NotifyDispatchPending { intent_ids } => Ok((
                        HttpMethod::Post,
                        "/v1/notifications/dispatch".to_owned(),
                        Some(
                            serde_json::json!({
                                "dryRun": false,
                                "intentIds": intent_ids,
                            })
                            .to_string(),
                        ),
                        "refresh_console",
                    )),
                    WorkspaceOperationIntent::DevDemoApprove {
                        cycle_id,
                        design_revision,
                        demo_snapshot_digest,
                    } => check_seg(cycle_id)
                        .map(|()| {
                            (
                                HttpMethod::Post,
                                format!("/v1/development/cycles/{cycle_id}/demo-decision"),
                                Some(
                                    serde_json::json!({
                                        "designRevision": design_revision,
                                        "decision": "APPROVED",
                                        "demoSnapshotDigest": demo_snapshot_digest,
                                    })
                                    .to_string(),
                                ),
                                "refresh_dev_cycle",
                            )
                        })
                        .map_err(|e| e.to_owned()),
                    WorkspaceOperationIntent::LegacyRaw {
                        action_kind,
                        target_id,
                        payload_json,
                    } => {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::FailedRetryable {
                                http_status: None,
                                reason: "delegated to spawn_workspace_action".to_owned(),
                            },
                        );
                        spawn_workspace_action(
                            action_kind.clone(),
                            target_id.clone(),
                            None,
                            payload_json.clone(),
                            with_ctrl,
                            patch_ui,
                        );
                        return;
                    }
                };

            let (method, path, body_opt, post_kind) = match built {
                Ok(v) => v,
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.clone(),
                        },
                    );
                    set_workspace_error(with_ctrl, epoch, req_gen, err, patch_ui);
                    return;
                }
            };

            let Ok(req) = build_workspace_api_request(
                &origin,
                method,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                body_opt,
            ) else {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::FailedRetryable {
                        http_status: None,
                        reason: format!("Failed to build request for {action_label}"),
                    },
                );
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    format!("Failed to build request for {action_label}"),
                    patch_ui,
                );
                return;
            };

            match execute_api_json::<serde_json::Value>(&req).await {
                Ok((status, val_opt)) if (200..300).contains(&status) => {
                    let raw = val_opt
                        .as_ref()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".to_owned());
                    let mut should_refresh_mkt = false;
                    let mut should_refresh_console = false;
                    let mut protocol_err: Option<String> = None;

                    // Parse and validate 2xx contract bodies BEFORE entering the req_gen-fenced
                    // UI mutation closure (HF-04).
                    let mut parsed_skill_approval: Option<
                        crate::workspace_contracts::ParsedSkillApproval,
                    > = None;
                    if post_kind == "skill_approved" {
                        match crate::workspace_contracts::parse_skill_approval_response(&raw) {
                            Ok(parsed) => parsed_skill_approval = Some(parsed),
                            Err(err) => protocol_err = Some(err.to_string()),
                        }
                    }

                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch != epoch
                            || c.state.workspace.active_request_generation != req_gen
                        {
                            return;
                        }
                        if let Some(ref err_msg) = protocol_err {
                            c.state.workspace.feedback_banner = None;
                            c.state.workspace.error_banner = Some(err_msg.clone());
                            return;
                        }
                        c.state.workspace.feedback_banner =
                            Some(format!("{action_label} completed ({status})"));
                        c.state.workspace.error_banner = None;
                        if clear_update_picker {
                            c.state.workspace.skill_update_picker_installation_id = None;
                        }
                        if clear_mcp_upgrade_draft {
                            c.state.workspace.mcp_upgrade_draft = None;
                        }
                        match post_kind {
                            "skill_approved" => {
                                if let Some(parsed) = parsed_skill_approval.take()
                                    && let Some(ref mut job) = c.state.workspace.active_ingest_job
                                {
                                    job.approval_id = Some(parsed.approval_id);
                                    job.expires_at = parsed.expires_at;
                                    job.policy_revision = parsed.policy_revision;
                                    job.status = "APPROVED".to_owned();
                                }
                            }
                            "mm_revoked" => {
                                c.state.workspace.multimodal_artifact = None;
                                c.state.workspace.multimodal_jobs.clear();
                            }
                            "refresh_mkt" => should_refresh_mkt = true,
                            "refresh_console" => should_refresh_console = true,
                            "refresh_dev_cycle" => {
                                c.state.workspace.dev_demo_decision = Some("APPROVED".to_owned());
                                should_refresh_console = true;
                            }
                            _ => {}
                        }
                    });
                    if let Some(reason) = protocol_err {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                http_status: status,
                                reason,
                            },
                        );
                    } else {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                    }
                    if should_refresh_mkt {
                        spawn_refresh_marketplace(with_ctrl, patch_ui);
                    } else if should_refresh_console {
                        spawn_refresh_console_subtab(with_ctrl, patch_ui);
                    } else {
                        patch_ui();
                    }
                }
                Ok((status, val_opt)) => {
                    let detail = val_opt
                        .as_ref()
                        .and_then(|v| v.get("detail").and_then(|d| d.as_str()))
                        .unwrap_or("request rejected");
                    ws_idem_settle_http_error(with_ctrl, &idem, status, detail);
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{action_label} failed (HTTP {status}): {detail}"),
                        patch_ui,
                    );
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::Unknown {
                            reason: err.to_string(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{action_label} error: {err}"),
                        patch_ui,
                    );
                }
            }
        });
    }

    /// Executes an epoch- and generation-fenced R11-Final form POST submission against Backend APIs.
    pub fn spawn_workspace_json_post(
        label: String,
        route: String,
        body_json: String,
        refresh_target: &'static str,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
                c.state.workspace.error_banner = None;
            });
            let body_sha = sha256_hex(body_json.as_bytes());
            let logical_id = build_form_submit_logical_id(&label, &route, &body_sha);
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                ws_operation_kind(&label),
                body_json.as_bytes(),
            ) {
                Ok(h) => h,
                Err(err) => {
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{label}: {err}"),
                        patch_ui,
                    );
                    return;
                }
            };
            let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &route,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some(body_json),
            ) else {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::FailedRetryable {
                        http_status: None,
                        reason: format!("Failed to build request for {label}"),
                    },
                );
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    format!("Failed to build request for {label}"),
                    patch_ui,
                );
                return;
            };
            match execute_api_json::<serde_json::Value>(&req).await {
                Ok((status, val_opt)) if (200..300).contains(&status) => {
                    let raw = val_opt
                        .as_ref()
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "{}".to_owned());
                    let mut same_epoch = false;
                    let mut protocol_err: Option<String> = None;

                    // Parse and validate 2xx contract bodies BEFORE entering the req_gen-fenced
                    // UI mutation closure (HF-04).
                    let mut parsed_skill_job: Option<(
                        client_core::product_workspace::SkillIngestJobSnapshot,
                        Option<client_core::product_workspace::SkillReleaseSnapshot>,
                    )> = None;
                    let mut parsed_mcp_discover: Option<(
                        crate::workspace_contracts::ParsedMcpDiscovery,
                        Option<client_core::product_workspace::McpDiscoverySnapshot>,
                    )> = None;
                    let mut parsed_mcp_upgrade_discover: Option<
                        client_core::product_workspace::McpDiscoverySnapshot,
                    > = None;

                    if refresh_target == "skill_job" {
                        match crate::workspace_contracts::parse_skill_ingest_response(&raw, &label)
                        {
                            Ok(snap) => {
                                let rel_snap =
                                    crate::workspace_contracts::parse_skill_release_snapshot(&raw)
                                        .ok();
                                parsed_skill_job = Some((snap, rel_snap));
                            }
                            Err(err) => protocol_err = Some(err.to_string()),
                        }
                    } else if refresh_target == "mcp_discover" {
                        match crate::workspace_contracts::parse_mcp_discover_response(&raw) {
                            Ok(disc) => {
                                let adhoc_snap =
                                    crate::workspace_contracts::parse_mcp_discovery_snapshot(
                                        None, "", &raw,
                                    )
                                    .ok();
                                parsed_mcp_discover = Some((disc, adhoc_snap));
                            }
                            Err(err) => protocol_err = Some(err.to_string()),
                        }
                    } else if refresh_target == "mcp_upgrade_discover" {
                        let mut draft_meta: (Option<String>, String) = (None, String::new());
                        with_ctrl(&mut |c| {
                            if let Some(d) = c.state.workspace.mcp_upgrade_draft.as_ref() {
                                draft_meta = (Some(d.provider_id.clone()), d.endpoint_url.clone());
                            }
                        });
                        match crate::workspace_contracts::parse_mcp_discovery_snapshot(
                            draft_meta.0.as_deref(),
                            &draft_meta.1,
                            &raw,
                        ) {
                            Ok(snap) => parsed_mcp_upgrade_discover = Some(snap),
                            Err(err) => protocol_err = Some(err.to_string()),
                        }
                    }

                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.workspace.active_request_generation == req_gen
                        {
                            same_epoch = true;
                            if let Some(ref err_msg) = protocol_err {
                                c.state.workspace.feedback_banner = None;
                                c.state.workspace.error_banner = Some(err_msg.clone());
                                return;
                            }
                            c.state.workspace.feedback_banner =
                                Some(format!("{label} succeeded ({status})"));
                            c.state.workspace.error_banner = None;
                            if refresh_target == "skill_job" {
                                if let Some((snap, rel_snap_opt)) = parsed_skill_job.take() {
                                    c.state.workspace.active_ingest_job = Some(snap);
                                    if let Some(rel_snap) = rel_snap_opt {
                                        c.state
                                            .workspace
                                            .staged_releases_by_id
                                            .insert(rel_snap.release_id.clone(), rel_snap);
                                    }
                                }
                            } else if refresh_target == "mcp_discover" {
                                if let Some((disc, adhoc_snap_opt)) = parsed_mcp_discover.take() {
                                    c.state.workspace.mcp_discovered_tools = disc.tool_names;
                                    c.state.workspace.mcp_discovered_tools_json = disc.tools_json;
                                    c.state.workspace.mcp_discovered_schema_digest =
                                        if disc.schema_digest.is_empty() {
                                            None
                                        } else {
                                            Some(disc.schema_digest)
                                        };
                                    c.state.workspace.mcp_discovered_provider_id =
                                        if disc.provider_id.is_empty() {
                                            None
                                        } else {
                                            Some(disc.provider_id)
                                        };
                                    c.state.workspace.mcp_discovered_endpoint_url =
                                        if disc.endpoint_url.is_empty() {
                                            None
                                        } else {
                                            Some(disc.endpoint_url)
                                        };
                                    if let Some(snap) = adhoc_snap_opt {
                                        c.state.workspace.mcp_discovery_generation = c
                                            .state
                                            .workspace
                                            .mcp_discovery_generation
                                            .saturating_add(1);
                                        c.state.workspace.mcp_adhoc_discovery = Some(snap);
                                    }
                                }
                            } else if refresh_target == "mcp_upgrade_discover"
                                && let Some(snap) = parsed_mcp_upgrade_discover.take()
                            {
                                c.state.workspace.mcp_discovery_generation =
                                    c.state.workspace.mcp_discovery_generation.saturating_add(1);
                                if let Some(ref mut draft) = c.state.workspace.mcp_upgrade_draft {
                                    draft.discovered = Some(snap);
                                }
                            } else if refresh_target == "artifact_mutation" {
                                c.state.workspace.artifact_job_progress = None;
                                c.state.workspace.artifact_error_detail = None;
                                if let Some(ref v) = val_opt {
                                    if let Some(new_id) = v
                                        .get("artifact")
                                        .and_then(|a| a.get("artifactId"))
                                        .and_then(|s| s.as_str())
                                    {
                                        c.state.workspace.selected_artifact_id =
                                            Some(new_id.to_owned());
                                    }
                                    if let Some(rs) =
                                        crate::workspace_contracts::parse_artifact_repair_state(v)
                                    {
                                        c.state.workspace.selected_artifact_repair_state = Some(rs);
                                    }
                                    if let Some(scopes) = v
                                        .get("revisionPlan")
                                        .and_then(|rp| rp.get("targetScope"))
                                        .and_then(|s| s.as_array())
                                    {
                                        let list: Vec<&str> =
                                            scopes.iter().filter_map(|x| x.as_str()).collect();
                                        if !list.is_empty() {
                                            c.state.workspace.last_revision_plan_summary =
                                                Some(list.join(", "));
                                        }
                                    }
                                }
                            }
                        }
                    });
                    if let Some(reason) = protocol_err {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                http_status: status,
                                reason,
                            },
                        );
                    } else {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                    }
                    if same_epoch {
                        let new_artifact_id = val_opt
                            .as_ref()
                            .and_then(|v| v.get("artifact"))
                            .and_then(|a| a.get("artifactId"))
                            .and_then(|s| s.as_str())
                            .map(ToOwned::to_owned);
                        match refresh_target {
                            "marketplace" => spawn_refresh_marketplace(with_ctrl, patch_ui),
                            "console" => spawn_refresh_console_subtab(with_ctrl, patch_ui),
                            "artifact_mutation" => {
                                spawn_refresh_console_subtab(with_ctrl, patch_ui);
                                if let Some(new_aid) = new_artifact_id {
                                    spawn_workspace_action(
                                        "artifact_preview".to_owned(),
                                        new_aid.clone(),
                                        None,
                                        None,
                                        with_ctrl,
                                        patch_ui,
                                    );
                                    spawn_workspace_action(
                                        "artifact_detail".to_owned(),
                                        new_aid,
                                        None,
                                        None,
                                        with_ctrl,
                                        patch_ui,
                                    );
                                }
                            }
                            _ => patch_ui(),
                        }
                    }
                }
                Ok((status, val_opt)) => {
                    let parsed_err = crate::workspace_contracts::parse_artifact_error_detail(
                        status,
                        val_opt.as_ref(),
                    );
                    let detail_text = format!("{}: {}", parsed_err.code, parsed_err.message);
                    ws_idem_settle_http_error(with_ctrl, &idem, status, &detail_text);
                    if refresh_target == "artifact_mutation" {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch
                                && c.state.workspace.active_request_generation == req_gen
                            {
                                c.state.workspace.artifact_job_progress = None;
                                c.state.workspace.artifact_error_detail = Some(parsed_err.clone());
                            }
                        });
                    }
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{label} failed (HTTP {status}): {detail_text}"),
                        patch_ui,
                    );
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::Unknown {
                            reason: err.to_string(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("{label} error: {err}"),
                        patch_ui,
                    );
                }
            }
        });
    }

    /// Real 3-step Multimodal workspace upload (`POST /v1/multimodal/uploads` -> chunks -> complete)
    /// that populates `workspace.multimodal_artifact` with fail-closed `artifactId` parsing.
    pub fn spawn_multimodal_workspace_upload(
        file_name: String,
        media_type: String,
        bytes: Vec<u8>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
                c.state.workspace.error_banner = None;
            });
            let file_sha = sha256_hex(&bytes);
            let logical_id = build_multimodal_upload_logical_id(&file_name, &file_sha);
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::UploadInit,
                &bytes,
            ) {
                Ok(h) => h,
                Err(err) => {
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("Multimodal upload: {err}"),
                        patch_ui,
                    );
                    return;
                }
            };
            let Ok(init_req) = build_attachment_upload_init_request(
                &origin,
                csrf.as_deref(),
                &file_name,
                &media_type,
                &bytes,
                &idem.key,
            ) else {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::FailedRetryable {
                        http_status: None,
                        reason: "Failed to build multimodal upload init request".to_owned(),
                    },
                );
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    "Failed to build multimodal upload init request".to_owned(),
                    patch_ui,
                );
                return;
            };
            let init_resp = match execute_api_json::<AttachmentUploadInitResponse>(&init_req).await
            {
                Ok((status, Some(resp))) if (200..300).contains(&status) => resp,
                Ok((status, None)) if (200..300).contains(&status) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                            http_status: status,
                            reason: "multimodal upload init missing body".to_owned(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        "multimodal upload init protocol error".to_owned(),
                        patch_ui,
                    );
                    return;
                }
                Ok((status, _)) => {
                    ws_idem_settle_http_error(
                        with_ctrl,
                        &idem,
                        status,
                        "multimodal upload init rejected",
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("multimodal upload init rejected (HTTP {status})"),
                        patch_ui,
                    );
                    return;
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::Unknown {
                            reason: err.to_string(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("multimodal upload init error: {err}"),
                        patch_ui,
                    );
                    return;
                }
            };
            if !fence_alive(with_ctrl, epoch, req_gen) {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::Cancelled {
                        reason: "session epoch or workspace generation changed".to_owned(),
                    },
                );
                return;
            }
            let chunks = split_attachment_chunks(&bytes, init_resp.max_chunk_bytes);
            for (idx, chunk) in chunks.iter().enumerate() {
                if !fence_alive(with_ctrl, epoch, req_gen) {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::Cancelled {
                            reason: "session epoch or workspace generation changed".to_owned(),
                        },
                    );
                    return;
                }
                let Ok(chunk_plan) = build_attachment_upload_chunk_plan(
                    &origin,
                    csrf.as_deref(),
                    &init_resp.upload_id,
                    idx as u32,
                    chunk,
                ) else {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedRetryable {
                            http_status: None,
                            reason: "Failed to build chunk upload request".to_owned(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        "Failed to build chunk upload request".to_owned(),
                        patch_ui,
                    );
                    return;
                };
                let Ok(resp) = execute_fetch_raw(&chunk_plan, None, Some(chunk)).await else {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::Unknown {
                            reason: "Chunk upload network error".to_owned(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        "Chunk upload network error".to_owned(),
                        patch_ui,
                    );
                    return;
                };
                if !(200..300).contains(&resp.status()) {
                    ws_idem_settle_http_error(
                        with_ctrl,
                        &idem,
                        resp.status(),
                        "Chunk upload rejected",
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("Chunk upload rejected (HTTP {})", resp.status()),
                        patch_ui,
                    );
                    return;
                }
            }
            if !fence_alive(with_ctrl, epoch, req_gen) {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::Cancelled {
                        reason: "session epoch or workspace generation changed".to_owned(),
                    },
                );
                return;
            }
            let Ok(complete_req) = build_attachment_upload_complete_request(
                &origin,
                csrf.as_deref(),
                &init_resp.upload_id,
            ) else {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::FailedRetryable {
                        http_status: None,
                        reason: "Failed to build upload complete request".to_owned(),
                    },
                );
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    "Failed to build upload complete request".to_owned(),
                    patch_ui,
                );
                return;
            };
            match execute_api_json::<serde_json::Value>(&complete_req).await {
                Ok((c_status, Some(val))) if (200..300).contains(&c_status) => {
                    let Some(artifact_id) = val
                        .get("artifactId")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                    else {
                        ws_idem_settle(
                            with_ctrl,
                            &idem,
                            WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                http_status: c_status,
                                reason: "missing required field 'artifactId'".to_owned(),
                            },
                        );
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            "Protocol error (multimodal_upload_complete): missing required field 'artifactId'".to_owned(),
                            patch_ui,
                        );
                        return;
                    };
                    ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.workspace.active_request_generation == req_gen
                        {
                            c.state.workspace.multimodal_artifact =
                                Some(client_core::MultimodalArtifactSummary {
                                    artifact_id: artifact_id.clone(),
                                    filename: file_name.clone(),
                                    mime_type: media_type.clone(),
                                    size_bytes: bytes.len() as u64,
                                    parse_status: "uploaded".to_owned(),
                                    anchored_count: 0,
                                    unverified_count: 0,
                                    preview_chunks: Vec::new(),
                                    last_answer: None,
                                    ..Default::default()
                                });
                            c.state.workspace.feedback_banner =
                                Some("Multimodal file uploaded and registered".to_owned());
                        }
                    });
                    patch_ui();
                }
                Ok((c_status, _)) => {
                    ws_idem_settle_http_error(
                        with_ctrl,
                        &idem,
                        c_status,
                        "Multimodal upload complete rejected",
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("Multimodal upload complete rejected (HTTP {c_status})"),
                        patch_ui,
                    );
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::Unknown {
                            reason: err.to_string(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("Multimodal upload complete error: {err}"),
                        patch_ui,
                    );
                }
            }
        });
    }

    /// Real binary `application/zip` upload for Skill ZIP ingestion (`POST /v1/extensions/skills/ingest`)
    /// with mandatory `Idempotency-Key` header and strict `receipt.result.release` parsing.
    pub fn spawn_skill_zip_upload(
        file_name: String,
        bytes: Vec<u8>,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
                c.state.workspace.error_banner = None;
            });
            let zip_sha = sha256_hex(&bytes);
            let logical_id = build_skill_zip_upload_logical_id(&file_name, &zip_sha);
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::SkillLifecycle,
                &bytes,
            ) {
                Ok(h) => h,
                Err(err) => {
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("Skill ZIP upload: {err}"),
                        patch_ui,
                    );
                    return;
                }
            };
            let Ok(mut plan) = build_same_origin_fetch_plan(
                &origin,
                "/v1/extensions/skills/ingest",
                HttpMethod::Post,
                csrf.as_deref(),
            ) else {
                ws_idem_settle(
                    with_ctrl,
                    &idem,
                    WsIdemSettlement::FailedRetryable {
                        http_status: None,
                        reason: "Failed to build skill ZIP upload request".to_owned(),
                    },
                );
                set_workspace_error(
                    with_ctrl,
                    epoch,
                    req_gen,
                    "Failed to build skill ZIP upload request".to_owned(),
                    patch_ui,
                );
                return;
            };
            plan.headers
                .insert("Content-Type".to_owned(), "application/zip".to_owned());
            plan.headers
                .insert("Idempotency-Key".to_owned(), idem.key.clone());
            match execute_fetch_raw(&plan, None, Some(&bytes)).await {
                Ok(resp) => {
                    let status = resp.status();
                    let text = if let Ok(p) = resp.text() {
                        JsFuture::from(p)
                            .await
                            .ok()
                            .and_then(|v| v.as_string())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    if (200..300).contains(&status) {
                        match crate::workspace_contracts::parse_skill_ingest_response(
                            &text, &file_name,
                        ) {
                            Ok(snap) => {
                                ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                                let rel_snap_opt =
                                    crate::workspace_contracts::parse_skill_release_snapshot(&text)
                                        .ok();
                                with_ctrl(&mut |c| {
                                    if c.state.session.scope.session_epoch == epoch
                                        && c.state.workspace.active_request_generation == req_gen
                                    {
                                        c.state.workspace.active_ingest_job = Some(snap.clone());
                                        if let Some(ref rel_snap) = rel_snap_opt {
                                            c.state.workspace.staged_releases_by_id.insert(
                                                rel_snap.release_id.clone(),
                                                rel_snap.clone(),
                                            );
                                        }
                                        c.state.workspace.feedback_banner =
                                            Some(format!("Skill ZIP staged ({status})"));
                                    }
                                });
                                patch_ui();
                            }
                            Err(err) => {
                                ws_idem_settle(
                                    with_ctrl,
                                    &idem,
                                    WsIdemSettlement::ProtocolErrorAfterPossibleCommit {
                                        http_status: status,
                                        reason: err.to_string(),
                                    },
                                );
                                set_workspace_error(
                                    with_ctrl,
                                    epoch,
                                    req_gen,
                                    err.to_string(),
                                    patch_ui,
                                );
                            }
                        }
                    } else {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            &idem,
                            status,
                            "Skill ZIP upload failed",
                        );
                        set_workspace_error(
                            with_ctrl,
                            epoch,
                            req_gen,
                            format!("Skill ZIP upload failed (HTTP {status})"),
                            patch_ui,
                        );
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::Unknown {
                            reason: err.to_string(),
                        },
                    );
                    set_workspace_error(
                        with_ctrl,
                        epoch,
                        req_gen,
                        format!("Skill ZIP upload error: {err}"),
                        patch_ui,
                    );
                }
            }
        });
    }

    pub fn spawn_marketplace_search(
        query: String,
        source: String,
        kind: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        let mut epoch = 0u64;
        let mut req_gen = 0u64;
        with_ctrl(&mut |c| {
            epoch = c.state.session.scope.session_epoch;
            req_gen = c.state.workspace.bump_request_generation();
            c.state.workspace.marketplace_query = query.clone();
            c.state.workspace.marketplace_source_filter = source.clone();
            c.state.workspace.marketplace_kind_filter = kind.clone();
        });
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut qs = Vec::new();
            if !query.is_empty() {
                qs.push(format!("q={}", js_sys::encode_uri_component(&query)));
            }
            if !source.is_empty() {
                qs.push(format!("source={}", js_sys::encode_uri_component(&source)));
            }
            if !kind.is_empty() {
                qs.push(format!("kind={}", js_sys::encode_uri_component(&kind)));
            }
            let route = if qs.is_empty() {
                client_transport::routes::ROUTE_MARKETPLACE_CATALOG.to_owned()
            } else {
                format!(
                    "{}?{}",
                    client_transport::routes::ROUTE_MARKETPLACE_CATALOG,
                    qs.join("&")
                )
            };
            if let Ok(req) =
                build_workspace_api_request(&origin, HttpMethod::Get, &route, None, None, None)
                && let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
                && (200..300).contains(&status)
            {
                let raw = val.to_string();
                let items = crate::workspace_hub::parse_marketplace_catalog_json(&raw);
                let next_cursor = val
                    .get("next_cursor")
                    .or_else(|| val.get("nextCursor"))
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let total = val
                    .get("total")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(items.len());
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.active_request_generation == req_gen
                    {
                        c.state.workspace.marketplace_items = items.clone();
                        c.state.workspace.marketplace_next_cursor = next_cursor.clone();
                        c.state.workspace.marketplace_total = total;
                    }
                });
            }
            let mut should_patch = false;
            with_ctrl(&mut |c| {
                should_patch = c.state.session.scope.session_epoch == epoch
                    && c.state.workspace.active_request_generation == req_gen;
            });
            if should_patch {
                patch_ui();
            }
        });
    }

    // =========================================================================
    // Isolated R11 Legacy Regression Recovery Helpers (Agent B)
    // =========================================================================

    thread_local! {
        static ACTIVE_TASK_SSE: RefCell<ActiveSseHandle> = RefCell::new(ActiveSseHandle::default());
        static ACTIVE_CAMPAIGN_SSE: RefCell<ActiveSseHandle> = RefCell::new(ActiveSseHandle::default());
    }

    async fn execute_fetch_status_text(
        plan: &FetchRequestPlan,
        body_text: Option<&str>,
    ) -> Result<(u16, String), String> {
        let resp = execute_fetch_raw(plan, body_text, None).await?;
        let status = resp.status();
        let text = match resp.text() {
            Ok(p) => JsFuture::from(p)
                .await
                .ok()
                .and_then(|v| v.as_string())
                .unwrap_or_default(),
            Err(_) => String::new(),
        };
        Ok((status, text))
    }

    fn js_history_replace_url(win: &web_sys::Window, url: &str) {
        if let Ok(hist) = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("history"))
            && let Ok(func_val) = js_sys::Reflect::get(&hist, &JsValue::from_str("replaceState"))
            && let Ok(func) = func_val.dyn_into::<js_sys::Function>()
        {
            let _ = func.call3(
                &hist,
                &JsValue::NULL,
                &JsValue::from_str(""),
                &JsValue::from_str(url),
            );
        }
    }

    pub fn close_task_sse_stream() {
        ACTIVE_TASK_SSE.with(|slot| slot.borrow_mut().cancel());
    }

    pub fn close_campaign_sse_stream() {
        ACTIVE_CAMPAIGN_SSE.with(|slot| slot.borrow_mut().cancel());
    }

    pub fn scrub_url_query_params(win: &web_sys::Window) {
        js_history_replace_url(win, "/");
    }

    pub fn set_task_url_param(task_id: &str) {
        if let Some(win) = web_sys::window() {
            let url = format!(
                "/?tab=console&sub=tasks&task={}",
                js_sys::encode_uri_component(task_id)
            );
            js_history_replace_url(&win, &url);
        }
    }

    pub fn spawn_create_console_task_resilient(
        goal: String,
        profile: String,
        deadline: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                c.state.workspace.console_task_goal_draft = goal.clone();
                c.state.workspace.console_task_profile_draft = profile.clone();
                c.state.workspace.console_task_deadline_draft = deadline.clone();
                c.state.workspace.feedback_banner = None;
                c.state.workspace.error_banner = None;
            });
            let mut obj = serde_json::Map::new();
            obj.insert(
                "schemaVersion".to_owned(),
                serde_json::Value::String("1.0".to_owned()),
            );
            obj.insert("goal".to_owned(), serde_json::Value::String(goal.clone()));
            if !profile.is_empty() {
                obj.insert(
                    "profile".to_owned(),
                    serde_json::Value::String(profile.clone()),
                );
            }
            if !deadline.is_empty() {
                obj.insert(
                    "deadlineAt".to_owned(),
                    serde_json::Value::String(deadline.clone()),
                );
            }
            let body = serde_json::Value::Object(obj).to_string();
            let body_sha = sha256_hex(body.as_bytes());
            let logical_id = build_create_task_logical_id(&body_sha);
            let idem_handle = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::TaskCreate,
                body.as_bytes(),
            ) {
                Ok(handle) => handle,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        c.state.workspace.feedback_banner = None;
                        c.state.workspace.error_banner =
                            Some(format!("タスク送信ロック中: {reason}"));
                    });
                    patch_ui();
                    return;
                }
            };
            // Always send idem_handle.key; never override with a stale retry_key or timestamp.
            let idem_key = idem_handle.key.clone();
            let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                client_transport::routes::ROUTE_TASKS,
                csrf.as_deref(),
                Some(idem_key.as_str()),
                Some(body),
            ) else {
                ws_idem_settle(
                    with_ctrl,
                    &idem_handle,
                    WsIdemSettlement::FailedDefinitive {
                        http_status: None,
                        reason: "invalid_request".to_owned(),
                    },
                );
                return;
            };
            let mut same_epoch = false;
            match execute_fetch_status_text(&req.plan, req.body_json.as_deref()).await {
                Ok((status, text)) if (200..300).contains(&status) => {
                    let created_id = serde_json::from_str::<serde_json::Value>(&text)
                        .ok()
                        .and_then(|v| {
                            v.get("taskId")
                                .or_else(|| v.get("id"))
                                .and_then(|s| s.as_str())
                                .map(ToOwned::to_owned)
                        });
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            same_epoch = true;
                            c.state.workspace.console_task_goal_draft.clear();
                            c.state.workspace.console_task_profile_draft.clear();
                            c.state.workspace.console_task_deadline_draft.clear();
                            c.state.workspace.last_failed_task_idempotency_key = None;
                            c.state.workspace.error_banner = None;
                            c.state.workspace.feedback_banner =
                                Some("タスクを投入しました。".to_owned());
                            if let Some(ref tid) = created_id {
                                c.state.workspace.selected_task_id = Some(tid.clone());
                            }
                        }
                    });
                    if same_epoch {
                        ws_idem_settle(with_ctrl, &idem_handle, WsIdemSettlement::Succeeded);
                        if let Some(doc) = web_sys::window().and_then(|w| w.document())
                            && let Some(el) = doc.get_element_by_id("v8-console-task-goal")
                            && let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>()
                        {
                            if doc
                                .active_element()
                                .is_some_and(|ae| ae.id() == "v8-console-task-goal")
                            {
                                let _ = input.blur();
                            }
                            input.set_value("");
                        }
                        if let Some(ref tid) = created_id {
                            set_task_url_param(tid);
                            // task_inspect spawns spawn_task_sse_stream on success; do not double-spawn here.
                            spawn_workspace_action(
                                "task_inspect".to_owned(),
                                tid.clone(),
                                None,
                                None,
                                with_ctrl,
                                patch_ui,
                            );
                        }
                        spawn_refresh_console_subtab(with_ctrl, patch_ui);
                    }
                }
                Ok((status, text)) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            same_epoch = true;
                            c.state.workspace.feedback_banner = None;
                            c.state.workspace.error_banner = Some(format!(
                                "タスク送信エラー (HTTP {status}): {}",
                                text.chars().take(180).collect::<String>()
                            ));
                            if status == 503 || status == 429 || status >= 500 {
                                c.state.workspace.last_failed_task_idempotency_key =
                                    Some(idem_key.clone());
                            } else {
                                c.state.workspace.last_failed_task_idempotency_key = None;
                            }
                        }
                    });
                    if same_epoch {
                        ws_idem_settle_http_error(with_ctrl, &idem_handle, status, &text);
                    }
                }
                Err(e) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            same_epoch = true;
                            c.state.workspace.feedback_banner = None;
                            c.state.workspace.last_failed_task_idempotency_key = None;
                            c.state.workspace.error_banner =
                                Some(format!("タスク送信結果不明 (再同期待ちロック中): {e}"));
                        }
                    });
                    if same_epoch {
                        ws_idem_settle(
                            with_ctrl,
                            &idem_handle,
                            WsIdemSettlement::Unknown { reason: e.clone() },
                        );
                    }
                }
            }
            if same_epoch {
                patch_ui();
            }
        });
    }

    pub fn spawn_task_sse_stream(task_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        close_task_sse_stream();
        let Ok(origin) = app_origin() else {
            return;
        };
        let Ok(clean_task_id) = client_transport::routes::validate_segment(&task_id) else {
            return;
        };
        let task_id = clean_task_id.to_owned();
        let sse_gen = ACTIVE_TASK_SSE.with(|slot| slot.borrow().generation);
        let mut epoch = 0u64;
        with_ctrl(&mut |c| {
            epoch = c.state.session.scope.session_epoch;
            c.state.workspace.task_sse_events.clear();
            c.state.workspace.task_sse_truncated_count = 0;
        });
        spawn_local(async move {
            let mut last_id: Option<String> = None;
            let mut follow = false;
            for _attempt in 0..8u32 {
                let mut still_active = false;
                with_ctrl(&mut |c| {
                    still_active = c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.selected_task_id.as_deref() == Some(task_id.as_str());
                });
                if !still_active {
                    return;
                }
                let path = if follow {
                    format!("/v1/tasks/{task_id}/events/stream?follow=true")
                } else {
                    format!("/v1/tasks/{task_id}/events/stream?follow=true&after_offset=0")
                };
                let Ok(mut req) =
                    build_workspace_api_request(&origin, HttpMethod::Get, &path, None, None, None)
                else {
                    return;
                };
                if let Some(ref lid) = last_id {
                    req.plan
                        .headers
                        .insert("Last-Event-ID".to_owned(), lid.clone());
                }
                if ACTIVE_TASK_SSE.with(|slot| slot.borrow().generation != sse_gen) {
                    return;
                }
                let Ok(resp) = execute_fetch_raw(&req.plan, None, None).await else {
                    gloo_sleep_ms(200).await;
                    follow = true;
                    continue;
                };
                let status = resp.status();
                if status == 410 {
                    last_id = None;
                    follow = true;
                    gloo_sleep_ms(120).await;
                    continue;
                }
                if status >= 500 || status == 429 {
                    follow = true;
                    gloo_sleep_ms(150).await;
                    continue;
                }
                if !(200..300).contains(&status) {
                    return;
                }
                let Some(body) = resp.body() else {
                    follow = true;
                    gloo_sleep_ms(150).await;
                    continue;
                };
                let reader_js = body.get_reader();
                let Ok(reader) = reader_js.dyn_into::<web_sys::ReadableStreamDefaultReader>()
                else {
                    return;
                };
                let stored = ACTIVE_TASK_SSE.with(|slot| {
                    let mut h = slot.borrow_mut();
                    if h.generation == sse_gen {
                        h.reader = Some(reader.clone());
                        true
                    } else {
                        false
                    }
                });
                if !stored {
                    let _ = reader.cancel();
                    return;
                }
                let mut buf = String::new();
                let mut saw_terminal = false;
                loop {
                    if ACTIVE_TASK_SSE.with(|slot| slot.borrow().generation != sse_gen) {
                        let _ = reader.cancel();
                        return;
                    }
                    let Ok(chunk) = wasm_bindgen_futures::JsFuture::from(reader.read()).await
                    else {
                        break;
                    };
                    if ACTIVE_TASK_SSE.with(|slot| slot.borrow().generation != sse_gen) {
                        let _ = reader.cancel();
                        return;
                    }
                    let done =
                        js_sys::Reflect::get(&chunk, &wasm_bindgen::JsValue::from_str("done"))
                            .ok()
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true);
                    if done {
                        break;
                    }
                    if let Ok(val) =
                        js_sys::Reflect::get(&chunk, &wasm_bindgen::JsValue::from_str("value"))
                        && let Ok(arr) = val.dyn_into::<js_sys::Uint8Array>()
                    {
                        let mut bytes = vec![0u8; arr.length() as usize];
                        arr.copy_to(&mut bytes);
                        let chunk_text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
                        buf.push_str(&chunk_text);
                        while let Some(pos) = buf.find("\n\n") {
                            let block = buf[..pos].to_owned();
                            buf.drain(..pos + 2);
                            let mut data_lines = Vec::new();
                            let mut ev_name = String::new();
                            for line in block.lines() {
                                if let Some(id_val) = line.strip_prefix("id:") {
                                    let trimmed = id_val.trim();
                                    if !trimmed.is_empty() {
                                        last_id = Some(trimmed.to_owned());
                                    }
                                } else if let Some(ev) = line.strip_prefix("event:") {
                                    ev_name = ev.trim().to_owned();
                                } else if let Some(d) = line.strip_prefix("data:") {
                                    data_lines.push(d.trim().to_owned());
                                }
                            }
                            let data_str = data_lines.join("\n");
                            if data_str.is_empty() {
                                continue;
                            }
                            let mut new_state: Option<String> = None;
                            let mut display = data_str.clone();
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data_str) {
                                let kind = v
                                    .get("kind")
                                    .or_else(|| v.get("type"))
                                    .and_then(|s| s.as_str())
                                    .unwrap_or(if ev_name.is_empty() {
                                        "event"
                                    } else {
                                        ev_name.as_str()
                                    });
                                if let Some(to_st) = v
                                    .pointer("/payload/toState")
                                    .or_else(|| v.pointer("/payload/state"))
                                    .or_else(|| v.get("toState"))
                                    .or_else(|| v.get("state"))
                                    .and_then(|s| s.as_str())
                                {
                                    new_state = Some(to_st.to_owned());
                                }
                                let detail = v
                                    .pointer("/payload/reason")
                                    .or_else(|| v.get("reason"))
                                    .or_else(|| v.get("note"))
                                    .or_else(|| v.get("summary"))
                                    .or_else(|| v.get("step"))
                                    .or_else(|| v.get("message"))
                                    .and_then(|s| s.as_str())
                                    .unwrap_or("");
                                display = match (&new_state, detail.is_empty()) {
                                    (Some(st), false) => format!("{kind} -> {st} ({detail})"),
                                    (Some(st), true) => format!("{kind} -> {st}"),
                                    (None, false) => format!("{kind} ({detail})"),
                                    (None, true) => format!(
                                        "{kind}: {}",
                                        v.get("id").and_then(|s| s.as_str()).unwrap_or(&data_str)
                                    ),
                                };
                            }
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch != epoch
                                    || c.state.workspace.selected_task_id.as_deref()
                                        != Some(task_id.as_str())
                                {
                                    return;
                                }
                                c.state.workspace.task_sse_events.push(display.clone());
                                if c.state.workspace.task_sse_events.len() > 200 {
                                    let excess = c.state.workspace.task_sse_events.len() - 200;
                                    c.state.workspace.task_sse_events.drain(..excess);
                                    c.state.workspace.task_sse_truncated_count = c
                                        .state
                                        .workspace
                                        .task_sse_truncated_count
                                        .saturating_add(excess);
                                }
                                if let Some(ref st) = new_state {
                                    if let Some(ref mut det) =
                                        c.state.workspace.selected_task_detail
                                        && det.id == task_id
                                    {
                                        det.state = st.clone();
                                    }
                                    for row in &mut c.state.workspace.console_tasks {
                                        if row.id == task_id {
                                            row.state = st.clone();
                                        }
                                    }
                                    if matches!(st.as_str(), "SUCCEEDED" | "FAILED" | "CANCELLED") {
                                        saw_terminal = true;
                                    }
                                }
                            });
                            patch_ui();
                        }
                    }
                }
                if let Ok(dreq) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Get,
                    &format!("/v1/tasks/{task_id}"),
                    None,
                    None,
                    None,
                ) && let Ok((200, Some(val))) =
                    execute_api_json::<serde_json::Value>(&dreq).await
                    && let Some(det) =
                        crate::workspace_hub::parse_task_detail_json(&val.to_string())
                {
                    let st_copy = det.state.clone();
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.workspace.selected_task_id.as_deref()
                                == Some(task_id.as_str())
                        {
                            c.state.workspace.selected_task_detail = Some(det.clone());
                            for row in &mut c.state.workspace.console_tasks {
                                if row.id == task_id {
                                    row.state = st_copy.clone();
                                }
                            }
                        }
                    });
                    patch_ui();
                    if matches!(st_copy.as_str(), "SUCCEEDED" | "FAILED" | "CANCELLED") {
                        return;
                    }
                }
                if saw_terminal {
                    return;
                }
                follow = true;
                gloo_sleep_ms(120).await;
            }
        });
    }

    async fn gloo_sleep_ms(ms: i32) {
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            if let Some(win) = web_sys::window() {
                let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
            }
        });
        let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    }

    pub fn spawn_browser_observe(
        session_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            let mut obs_gen = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                c.state.workspace.browser_obs_request_gen =
                    c.state.workspace.browser_obs_request_gen.saturating_add(1);
                obs_gen = c.state.workspace.browser_obs_request_gen;
                c.state.workspace.selected_browser_session_id = Some(session_id.clone());
            });
            let Ok(clean_session_id) = client_transport::routes::validate_segment(&session_id)
            else {
                return;
            };
            // 1. Check server-authoritative live-observation capability before lifting production_hard_off
            if let Ok(live_status_path) =
                client_transport::routes::route_browser_live_observation(clean_session_id)
                && let Ok(status_req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Get,
                    &live_status_path,
                    None,
                    None,
                    None,
                )
                && let Ok((200, Some(status_dto))) = execute_api_json::<
                    client_transport::observe_ws::LiveObservationStatusDto,
                >(&status_req)
                .await
            {
                let mut should_subscribe = false;
                let mut task_id_for_sub = clean_session_id.to_owned();
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.browser_obs_request_gen == obs_gen
                    {
                        if status_dto.observation_available {
                            c.state.browser_observe.production_hard_off = false;
                            task_id_for_sub = status_dto
                                .task_id
                                .clone()
                                .unwrap_or_else(|| clean_session_id.to_owned());
                            should_subscribe = true;
                        } else {
                            c.state.browser_observe.production_hard_off = true;
                            c.state.browser_observe.wipe();
                        }
                    }
                });
                if should_subscribe
                    && let Ok(create_path) =
                        client_transport::routes::route_browser_observations(clean_session_id)
                {
                    let create_body = serde_json::json!({
                        "tabId": status_dto.active_tab_id,
                        "format": "jpeg"
                    })
                    .to_string();
                    if let Ok(sub_req) = build_workspace_api_request(
                        &origin,
                        HttpMethod::Post,
                        &create_path,
                        Some(&create_body),
                        None,
                        None,
                    ) && let Ok((200 | 201, Some(created))) = execute_api_json::<
                        client_transport::observe_ws::CreateObservationResponseDto,
                    >(&sub_req)
                    .await
                    {
                        let ws_scheme = if origin.starts_with("https://") {
                            "wss://"
                        } else {
                            "ws://"
                        };
                        let host_part = origin
                            .split_once("://")
                            .map(|(_, h)| h.trim_end_matches('/'))
                            .unwrap_or("");
                        let ws_url = format!("{ws_scheme}{host_part}{}", created.ws_path);
                        let mut epoch_ok = false;
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch
                                && c.state.workspace.browser_obs_request_gen == obs_gen
                            {
                                let rev = c.state.session.scope.revocation_epoch;
                                c.state.browser_observe.bind_scope(
                                    task_id_for_sub.clone(),
                                    created.session_id.clone(),
                                    created.subscription_id.clone(),
                                    rev,
                                );
                                epoch_ok = true;
                            }
                        });
                        if epoch_ok {
                            let _ = connect_observe_ws(
                                &ws_url,
                                &created.ticket,
                                task_id_for_sub,
                                with_ctrl,
                                patch_ui,
                            );
                        }
                    }
                }
            }

            // 2. Also refresh read-only observation snapshot metadata
            let Ok(path) =
                client_transport::routes::route_browser_observation_snapshot(clean_session_id)
            else {
                return;
            };
            if let Ok(req) =
                build_workspace_api_request(&origin, HttpMethod::Get, &path, None, None, None)
                && let Ok((200, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
            {
                let snap = client_core::product_workspace::BrowserObservationSnapshot {
                    session_id: session_id.clone(),
                    mode: val
                        .get("mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("AGENT")
                        .to_owned(),
                    state: val
                        .get("state")
                        .and_then(|v| v.as_str())
                        .unwrap_or("ACTIVE")
                        .to_owned(),
                    current_url: val
                        .get("currentUrl")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                    observation_text: val
                        .get("lastObservationText")
                        .or_else(|| val.get("observationText"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned(),
                };
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.browser_obs_request_gen == obs_gen
                    {
                        c.state.workspace.selected_browser_observation = Some(snap.clone());
                    }
                });
                patch_ui();
            }
        });
    }

    pub fn spawn_browser_observe_switch_tab(
        session_id: String,
        subscription_id: String,
        tab_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            let Ok(path) = client_transport::routes::route_browser_observation_tab(
                &session_id,
                &subscription_id,
            ) else {
                return;
            };
            let body = serde_json::json!({ "tabId": tab_id }).to_string();
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                Some(&body),
                None,
                None,
            ) && let Ok((200, Some(_))) = execute_api_json::<
                client_transport::observe_ws::SwitchObservationTabResponseDto,
            >(&req)
            .await
            {
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch {
                        let _ = c.handle_observe_status("LIVE");
                    }
                });
                patch_ui();
            }
        });
    }

    pub fn spawn_browser_observe_close(
        session_id: String,
        subscription_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        close_observe_ws();
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) = client_transport::routes::route_browser_observation_close(
                &session_id,
                &subscription_id,
            ) else {
                return;
            };
            if let Ok(req) =
                build_workspace_api_request(&origin, HttpMethod::Post, &path, None, None, None)
            {
                let _ =
                    execute_api_json::<client_transport::observe_ws::CloseObservationResponseDto>(
                        &req,
                    )
                    .await;
            }
            with_ctrl(&mut |c| {
                c.state.browser_observe.wipe();
                let _ = c.handle_observe_status("DISCONNECTED");
            });
            patch_ui();
        });
    }

    pub fn spawn_browser_takeover_handoff(
        session_id: String,
        reason: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        close_observe_ws();
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            let Ok(ticket_path) =
                client_transport::routes::route_browser_takeover_ticket(&session_id)
            else {
                return;
            };
            let ticket_body = serde_json::json!({ "reason": reason }).to_string();
            if let Ok(t_req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &ticket_path,
                Some(&ticket_body),
                None,
                None,
            ) && let Ok((200 | 201, Some(ticket_dto))) = execute_api_json::<
                client_transport::observe_ws::IssueTakeoverTicketResponseDto,
            >(&t_req)
            .await
            {
                let Ok(redeem_path) =
                    client_transport::routes::route_browser_takeover_redeem(&session_id)
                else {
                    return;
                };
                let redeem_body = serde_json::json!({ "ticket": ticket_dto.ticket }).to_string();
                if let Ok(r_req) = build_workspace_api_request(
                    &origin,
                    HttpMethod::Post,
                    &redeem_path,
                    Some(&redeem_body),
                    None,
                    None,
                ) && let Ok((200, Some(_lease))) = execute_api_json::<
                    client_transport::observe_ws::RedeemTakeoverTicketResponseDto,
                >(&r_req)
                .await
                {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.state.browser_observe.wipe();
                            let _ = c.handle_observe_status("PAUSED");
                        }
                    });
                    patch_ui();
                }
            }
        });
    }

    pub fn spawn_browser_takeover_handback(
        session_id: String,
        lease_id: Option<String>,
        _with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(path) = client_transport::routes::route_browser_takeover_handback(&session_id)
            else {
                return;
            };
            let body = serde_json::json!({ "leaseId": lease_id, "storageStateAttached": false })
                .to_string();
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                Some(&body),
                None,
                None,
            ) {
                let _ =
                    execute_api_json::<client_transport::observe_ws::TakeoverHandbackResponseDto>(
                        &req,
                    )
                    .await;
            }
            patch_ui();
        });
    }

    pub fn spawn_campaign_sse_stream(
        campaign_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        close_campaign_sse_stream();
        let Ok(origin) = app_origin() else {
            return;
        };
        let Ok(clean_campaign_id) = client_transport::routes::validate_segment(&campaign_id) else {
            return;
        };
        let campaign_id = clean_campaign_id.to_owned();
        let sse_gen = ACTIVE_CAMPAIGN_SSE.with(|slot| slot.borrow().generation);

        let mut epoch = 0u64;
        let mut stream_gen = 0u64;
        with_ctrl(&mut |c| {
            epoch = c.state.session.scope.session_epoch;
            c.state.workspace.campaign_stream_gen =
                c.state.workspace.campaign_stream_gen.saturating_add(1);
            stream_gen = c.state.workspace.campaign_stream_gen;
            c.state.workspace.selected_campaign_id = Some(campaign_id.clone());
            c.state.workspace.campaign_sse_events.clear();
        });
        patch_ui();
        spawn_local(async move {
            let path = format!("/v1/campaigns/{campaign_id}/events/stream");
            let Ok(req) =
                build_workspace_api_request(&origin, HttpMethod::Get, &path, None, None, None)
            else {
                return;
            };
            if ACTIVE_CAMPAIGN_SSE.with(|slot| slot.borrow().generation != sse_gen) {
                return;
            }
            let Ok(resp) = execute_fetch_raw(&req.plan, None, None).await else {
                return;
            };
            if ACTIVE_CAMPAIGN_SSE.with(|slot| slot.borrow().generation != sse_gen) {
                return;
            }
            if !(200..300).contains(&resp.status()) {
                return;
            }
            let Some(body) = resp.body() else {
                return;
            };
            let Ok(reader) = body
                .get_reader()
                .dyn_into::<web_sys::ReadableStreamDefaultReader>()
            else {
                return;
            };
            let stored = ACTIVE_CAMPAIGN_SSE.with(|slot| {
                let mut h = slot.borrow_mut();
                if h.generation == sse_gen {
                    h.reader = Some(reader.clone());
                    true
                } else {
                    false
                }
            });
            if !stored {
                let _ = reader.cancel();
                return;
            }
            let mut buf = String::new();
            loop {
                if ACTIVE_CAMPAIGN_SSE.with(|slot| slot.borrow().generation != sse_gen) {
                    let _ = reader.cancel();
                    return;
                }
                let Ok(chunk) = wasm_bindgen_futures::JsFuture::from(reader.read()).await else {
                    break;
                };
                if ACTIVE_CAMPAIGN_SSE.with(|slot| slot.borrow().generation != sse_gen) {
                    let _ = reader.cancel();
                    return;
                }
                let done = js_sys::Reflect::get(&chunk, &wasm_bindgen::JsValue::from_str("done"))
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if done {
                    break;
                }
                if let Ok(val) =
                    js_sys::Reflect::get(&chunk, &wasm_bindgen::JsValue::from_str("value"))
                    && let Ok(arr) = val.dyn_into::<js_sys::Uint8Array>()
                {
                    let mut bytes = vec![0u8; arr.length() as usize];
                    arr.copy_to(&mut bytes);
                    let chunk_text = String::from_utf8_lossy(&bytes).replace("\r\n", "\n");
                    buf.push_str(&chunk_text);
                    let mut parsed = Vec::new();
                    while let Some(pos) = buf.find('\n') {
                        let line = buf[..pos].to_owned();
                        buf.drain(..=pos);
                        if let Some(d) = line.strip_prefix("data:") {
                            let trimmed = d.trim();
                            if !trimmed.is_empty() {
                                parsed.push(trimmed.to_owned());
                            }
                        }
                    }
                    if !parsed.is_empty() {
                        let mut updated = false;
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch
                                && c.state.workspace.campaign_stream_gen == stream_gen
                            {
                                c.state.workspace.campaign_sse_events.extend(parsed.clone());
                                if c.state.workspace.campaign_sse_events.len() > 200 {
                                    let excess = c.state.workspace.campaign_sse_events.len() - 200;
                                    c.state.workspace.campaign_sse_events.drain(..excess);
                                }
                                updated = true;
                            }
                        });
                        if updated {
                            patch_ui();
                        } else {
                            let _ = reader.cancel();
                            return;
                        }
                    }
                }
            }
            if !buf.trim().is_empty()
                && let Some(d) = buf.trim().strip_prefix("data:")
            {
                let trimmed = d.trim().to_owned();
                if !trimmed.is_empty() {
                    let mut updated = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.workspace.campaign_stream_gen == stream_gen
                        {
                            c.state.workspace.campaign_sse_events.push(trimmed.clone());
                            updated = true;
                        }
                    });
                    if updated {
                        patch_ui();
                    }
                }
            }
        });
    }

    pub fn spawn_update_context_policy(
        task_id: String,
        recipient: String,
        mode: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_task_id) = client_transport::routes::validate_segment(&task_id) else {
                return;
            };
            let clean_task_id = clean_task_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
            });
            let path = format!("/v1/tasks/{clean_task_id}/context-policy");
            let body = serde_json::json!({
                "recipient": recipient,
                "model": "default",
                "enabled": true,
                "semanticVerifierMode": mode,
            })
            .to_string();
            let body_sha = sha256_hex(body.as_bytes());
            let logical_id = format!("ws:context_policy:{clean_task_id}:{body_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::TaskControl,
                body.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    set_workspace_error(with_ctrl, epoch, req_gen, reason, patch_ui);
                    return;
                }
            };
            match build_workspace_api_request(
                &origin,
                HttpMethod::Put,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some(body),
            ) {
                Ok(req) => {
                    match execute_fetch_status_text(&req.plan, req.body_json.as_deref()).await {
                        Ok((status, _text)) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            if !fence_alive(with_ctrl, epoch, req_gen) {
                                return;
                            }
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.session_epoch == epoch
                                    && c.state.workspace.active_request_generation == req_gen
                                {
                                    c.state.workspace.context_policy_summary = Some(format!(
                                        "task={clean_task_id} recipient={recipient} mode={mode}"
                                    ));
                                    c.state.workspace.error_banner = None;
                                    c.state.workspace.feedback_banner =
                                        Some("Context Policy を更新しました。".to_owned());
                                }
                            });
                            patch_ui();
                        }
                        Ok((status, text)) => {
                            ws_idem_settle_http_error(with_ctrl, &idem, status, &text);
                            if !fence_alive(with_ctrl, epoch, req_gen) {
                                return;
                            }
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                format!(
                                    "Context Policy 更新エラー (HTTP {status}): {}",
                                    text.chars().take(120).collect::<String>()
                                ),
                                patch_ui,
                            );
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            if !fence_alive(with_ctrl, epoch, req_gen) {
                                return;
                            }
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                format!("Context Policy 更新通信エラー: {e}"),
                                patch_ui,
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_notify_manual_dryrun(
        binding_id: String,
        title: String,
        summary_text: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
            });
            let body = serde_json::json!({
                "bindingId": binding_id,
                "title": title,
                "summaryText": summary_text,
                "dryRun": true,
                "dispatch": false,
            })
            .to_string();
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                "/v1/notifications",
                csrf.as_deref(),
                None,
                Some(body),
            ) && let Ok((status, text)) =
                execute_fetch_status_text(&req.plan, req.body_json.as_deref()).await
            {
                if !fence_alive(with_ctrl, epoch, req_gen) {
                    return;
                }
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.active_request_generation == req_gen
                    {
                        if (200..300).contains(&status) {
                            c.state.workspace.notify_dry_run_preview = Some(text.clone());
                            c.state.workspace.error_banner = None;
                        } else {
                            c.state.workspace.error_banner =
                                Some(format!("Dry-Run エラー (HTTP {status})"));
                        }
                    }
                });
                patch_ui();
            }
        });
    }

    pub fn spawn_notify_dispatch_preview(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
            });
            let body = r#"{"dryRun":true}"#;
            if let Ok(req) = build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                "/v1/notifications/dispatch",
                csrf.as_deref(),
                None,
                Some(body.to_owned()),
            ) && let Ok((200, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
            {
                if !fence_alive(with_ctrl, epoch, req_gen) {
                    return;
                }
                let items = val
                    .pointer("/preview/items")
                    .or_else(|| val.get("preview").filter(|p| p.is_array()))
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut ids = Vec::new();
                let mut titles = Vec::new();
                for it in &items {
                    if let Some(id) = it
                        .get("intentId")
                        .or_else(|| it.get("id"))
                        .or_else(|| it.get("notificationId"))
                        .and_then(|v| v.as_str())
                    {
                        ids.push(id.to_owned());
                    }
                    if let Some(t) = it
                        .get("title")
                        .or_else(|| it.get("summaryText"))
                        .and_then(|v| v.as_str())
                    {
                        titles.push(t.to_owned());
                    }
                }
                let count = ids.len();
                let summary_rows = vec![
                    ("対象件数".to_owned(), format!("{count} 件")),
                    ("対象通知".to_owned(), titles.join(", ")),
                ];
                let intent =
                    client_core::product_workspace::WorkspaceOperationIntent::NotifyDispatchPending {
                        intent_ids: ids,
                    };
                if let Ok(conf) = crate::workspace_contracts::build_pending_confirmation(
                    intent,
                    epoch,
                    req_gen,
                    "保留 Outbox 配送確認".to_owned(),
                    format!("スナップショット済みの {count} 件をライブ配送します。"),
                    summary_rows,
                ) {
                    let mut conf_opt = Some(conf);
                    let mut applied = false;
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch
                            && c.state.workspace.active_request_generation == req_gen
                        {
                            c.state.workspace.pending_confirmation = conf_opt.take();
                            c.state.workspace.error_banner = None;
                            applied = true;
                        }
                    });
                    if applied {
                        patch_ui();
                    }
                }
            }
        });
    }

    pub fn spawn_notify_mark_read(
        notification_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_notification_id) =
                client_transport::routes::validate_segment(&notification_id)
            else {
                return;
            };
            let clean_notification_id = clean_notification_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
            });
            let path = format!("/v1/notifications/{clean_notification_id}/read");
            let logical_id = format!("ws:notify_mark_read:{clean_notification_id}");
            let payload_src = format!("notify_mark_read:{clean_notification_id}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::NotificationControl,
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    set_workspace_error(with_ctrl, epoch, req_gen, reason, patch_ui);
                    return;
                }
            };
            match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some("{}".to_owned()),
            ) {
                Ok(req) => {
                    match execute_fetch_status_text(&req.plan, req.body_json.as_deref()).await {
                        Ok((status, _)) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            if fence_alive(with_ctrl, epoch, req_gen) {
                                spawn_refresh_console_subtab(with_ctrl, patch_ui);
                            }
                        }
                        Ok((status, text)) => {
                            ws_idem_settle_http_error(with_ctrl, &idem, status, &text);
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                format!("既読更新エラー (HTTP {status})"),
                                patch_ui,
                            );
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                format!("既読更新通信エラー: {e}"),
                                patch_ui,
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_dev_load_cycle(cycle_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_cycle_id) = client_transport::routes::validate_segment(&cycle_id) else {
                return;
            };
            let clean_cycle_id = clean_cycle_id.to_owned();
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
            });
            let path = format!("/v1/development/cycles/{clean_cycle_id}");
            if let Ok(req) =
                build_workspace_api_request(&origin, HttpMethod::Get, &path, None, None, None)
                && let Ok((200, Some(val))) = execute_api_json::<serde_json::Value>(&req).await
            {
                if !fence_alive(with_ctrl, epoch, req_gen) {
                    return;
                }
                let latest_design = val
                    .get("designDecisions")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.last())
                    .cloned();
                let mut rev = None;
                let mut cands = Vec::new();
                let mut demo_dec = None;
                let mut demo_digest = None;
                if let Some(d) = latest_design {
                    rev = d
                        .get("designRevision")
                        .or_else(|| d.get("design_revision"))
                        .and_then(|v| v.as_i64());
                    let sel_id = d
                        .get("selectedCandidateId")
                        .or_else(|| d.get("selected_candidate_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    demo_dec = d
                        .get("demoDecision")
                        .or_else(|| d.get("demo_decision"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned);
                    demo_digest = d
                        .get("demoSnapshotDigest")
                        .or_else(|| d.get("demo_snapshot_digest"))
                        .or_else(|| d.get("demoArtifactSha256"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned);
                    if let Some(arr) = d.get("candidates").and_then(|v| v.as_array()) {
                        for c in arr {
                            let cid = c
                                .get("candidateId")
                                .or_else(|| c.get("id"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_owned();
                            cands.push(client_core::product_workspace::DevDesignCandidateItem {
                                selected: !sel_id.is_empty() && cid == sel_id,
                                candidate_id: cid,
                                label: c
                                    .get("label")
                                    .or_else(|| c.get("title"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_owned(),
                                summary: c
                                    .get("summary")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_owned(),
                                fixture_ref: c
                                    .get("fixtureRef")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_owned(),
                            });
                        }
                    }
                }
                let mut applied = false;
                with_ctrl(&mut |c| {
                    if c.state.session.scope.session_epoch == epoch
                        && c.state.workspace.active_request_generation == req_gen
                    {
                        c.state.workspace.selected_dev_cycle_id = Some(clean_cycle_id.clone());
                        c.state.workspace.dev_design_revision = rev;
                        c.state.workspace.dev_design_candidates = cands.clone();
                        c.state.workspace.dev_demo_decision = demo_dec.clone();
                        c.state.workspace.dev_demo_snapshot_digest = demo_digest.clone();
                        applied = true;
                    }
                });
                if applied {
                    patch_ui();
                }
            }
        });
    }

    pub fn spawn_dev_select_design(
        cycle_id: String,
        design_revision: i64,
        candidate_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_cycle_id) = client_transport::routes::validate_segment(&cycle_id) else {
                return;
            };
            let clean_cycle_id = clean_cycle_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut req_gen = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                req_gen = c.state.workspace.active_request_generation;
            });
            let path = format!("/v1/development/cycles/{clean_cycle_id}/design-decision");
            let body = serde_json::json!({
                "designRevision": design_revision,
                "selectedCandidateId": candidate_id,
            })
            .to_string();
            let body_sha = sha256_hex(body.as_bytes());
            let logical_id = format!("ws:dev_select_design:{clean_cycle_id}:{body_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::DevelopmentControl,
                body.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    set_workspace_error(with_ctrl, epoch, req_gen, reason, patch_ui);
                    return;
                }
            };
            match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some(body),
            ) {
                Ok(req) => {
                    match execute_fetch_status_text(&req.plan, req.body_json.as_deref()).await {
                        Ok((status, _)) if (200..300).contains(&status) => {
                            ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                            if fence_alive(with_ctrl, epoch, req_gen) {
                                spawn_dev_load_cycle(clean_cycle_id, with_ctrl, patch_ui);
                            }
                        }
                        Ok((status, text)) => {
                            ws_idem_settle_http_error(with_ctrl, &idem, status, &text);
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                format!("Design 選択エラー (HTTP {status})"),
                                patch_ui,
                            );
                        }
                        Err(e) => {
                            ws_idem_settle(
                                with_ctrl,
                                &idem,
                                WsIdemSettlement::Unknown { reason: e.clone() },
                            );
                            set_workspace_error(
                                with_ctrl,
                                epoch,
                                req_gen,
                                format!("Design 選択通信エラー: {e}"),
                                patch_ui,
                            );
                        }
                    }
                }
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_patch_chat(
        chat_id: String,
        body_json: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_chat_id) = client_transport::routes::validate_segment(&chat_id) else {
                return;
            };
            let clean_chat_id = clean_chat_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let body_sha = sha256_hex(body_json.as_bytes());
            let logical_id = format!("ws:patch_chat:{clean_chat_id}:{body_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("patch_chat".to_owned()),
                body_json.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.last_notice = Some(reason.clone());
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            let path = format!("/v1/ui/chats/{clean_chat_id}");
            match build_workspace_api_request(
                &origin,
                HttpMethod::Patch,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some(body_json),
            ) {
                Ok(req) => match execute_fetch_status_text(&req.plan, req.body_json.as_deref())
                    .await
                {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                        if let Ok(lreq) = build_workspace_api_request(
                            &origin,
                            HttpMethod::Get,
                            "/v1/ui/chats?includeArchived=true",
                            None,
                            None,
                            None,
                        ) && let Ok((200, Some(env))) =
                            execute_api_json::<ItemsEnvelope<PersonalChatDto>>(&lreq).await
                        {
                            with_ctrl(&mut |c| {
                                let _ = apply_chats_response(c, epoch, &env.items);
                            });
                            patch_ui();
                        }
                    }
                    Ok((status, text)) => {
                        ws_idem_settle_http_error(with_ctrl, &idem, status, &text);
                    }
                    Err(e) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Unknown { reason: e });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_delete_chat(chat_id: String, with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_chat_id) = client_transport::routes::validate_segment(&chat_id) else {
                return;
            };
            let clean_chat_id = clean_chat_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let logical_id = format!("ws:delete_chat:{clean_chat_id}");
            let payload_src = format!("delete_chat:{clean_chat_id}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("delete_chat".to_owned()),
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.last_notice = Some(reason.clone());
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            let path = format!("/v1/ui/chats/{clean_chat_id}");
            match build_workspace_api_request(
                &origin,
                HttpMethod::Delete,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                None,
            ) {
                Ok(req) => match execute_fetch_status_text(&req.plan, req.body_json.as_deref())
                    .await
                {
                    Ok((status, _)) if (200..300).contains(&status) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                        if let Ok(lreq) = build_workspace_api_request(
                            &origin,
                            HttpMethod::Get,
                            "/v1/ui/chats?includeArchived=true",
                            None,
                            None,
                            None,
                        ) && let Ok((200, Some(env))) =
                            execute_api_json::<ItemsEnvelope<PersonalChatDto>>(&lreq).await
                        {
                            with_ctrl(&mut |c| {
                                let _ = apply_chats_response(c, epoch, &env.items);
                            });
                            patch_ui();
                        }
                    }
                    Ok((status, text)) => {
                        ws_idem_settle_http_error(with_ctrl, &idem, status, &text);
                    }
                    Err(e) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Unknown { reason: e });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_create_note_with_scope(
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
        share_scope: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let payload = serde_json::json!({
                "scopeKind": scope_kind,
                "scopeId": scope_id,
                "title": title,
                "body": body,
                "shareScope": share_scope,
            })
            .to_string();
            let payload_sha = sha256_hex(payload.as_bytes());
            let logical_id = format!("ws:create_note:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("create_note".to_owned()),
                payload.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.note_error = Some(reason.clone());
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                "/v1/ui/notes",
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some(payload),
            ) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                        let note_val = val.get("note").unwrap_or(&val);
                        if let Ok(dto) = serde_json::from_value::<NoteDto>(note_val.clone()) {
                            let nid = dto.id.clone();
                            let mut applied = false;
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    let _ = apply_note_upserted_response(c, epoch, &dto);
                                    c.note_share_scopes.insert(nid.clone(), share_scope.clone());
                                    applied = true;
                                }
                            });
                            if applied {
                                patch_ui();
                            }
                        }
                    }
                    Ok((status, _)) => {
                        ws_idem_settle_http_error(with_ctrl, &idem, status, "create note rejected");
                    }
                    Err(e) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Unknown { reason: e });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_create_space_proposal(
        channel_id: String,
        message_id: String,
        title: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_channel_id) = client_transport::routes::validate_segment(&channel_id)
            else {
                return;
            };
            let clean_channel_id = clean_channel_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
            });
            let path = format!("/v1/ui/channels/{clean_channel_id}/proposals");
            let payload = serde_json::json!({
                "sourceMessageId": message_id,
                "title": title,
            })
            .to_string();
            let payload_sha = sha256_hex(payload.as_bytes());
            let logical_id = format!("ws:space_proposal:{clean_channel_id}:{payload_sha}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("create_space_proposal".to_owned()),
                payload.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.last_notice = Some(reason.clone());
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some(payload),
            ) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                        let prop = val.get("proposal").unwrap_or(&val);
                        if let Some(pid) = prop.get("id").and_then(|v| v.as_str()) {
                            let ptitle = prop
                                .get("title")
                                .and_then(|v| v.as_str())
                                .unwrap_or(&title)
                                .to_owned();
                            let mut applied = false;
                            with_ctrl(&mut |c| {
                                if c.state.session.scope.matches_session_epoch(epoch) {
                                    c.pending_space_proposals
                                        .push((pid.to_owned(), ptitle.clone()));
                                    applied = true;
                                }
                            });
                            if applied {
                                patch_ui();
                            }
                        }
                    }
                    Ok((status, _)) => {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            &idem,
                            status,
                            "create space proposal rejected",
                        );
                    }
                    Err(e) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Unknown { reason: e });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    pub fn spawn_accept_space_proposal(
        proposal_id: String,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let Ok(clean_proposal_id) = client_transport::routes::validate_segment(&proposal_id)
            else {
                return;
            };
            let clean_proposal_id = clean_proposal_id.to_owned();
            let mut csrf = None;
            let mut epoch = 0u64;
            let mut initial_section = PrimarySection::Home;
            with_ctrl(&mut |c| {
                csrf = c.csrf_token_str().map(str::to_owned);
                epoch = c.state.session.scope.session_epoch;
                initial_section = c.state.navigation.section.clone();
            });
            let logical_id = format!("ws:accept_space_proposal:{clean_proposal_id}");
            let payload_src = format!("accept_space_proposal:{clean_proposal_id}");
            let idem = match ws_idem_begin(
                with_ctrl,
                &logical_id,
                client_core::OperationKind::Custom("accept_space_proposal".to_owned()),
                payload_src.as_bytes(),
            ) {
                Ok(h) => h,
                Err(reason) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.matches_session_epoch(epoch) {
                            c.last_notice = Some(reason.clone());
                        }
                    });
                    patch_ui();
                    return;
                }
            };
            let path = format!("/v1/ui/proposals/{clean_proposal_id}/accept");
            match build_workspace_api_request(
                &origin,
                HttpMethod::Post,
                &path,
                csrf.as_deref(),
                Some(idem.key.as_str()),
                Some("{}".to_owned()),
            ) {
                Ok(req) => match execute_api_json::<serde_json::Value>(&req).await {
                    Ok((status, Some(val))) if (200..300).contains(&status) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Succeeded);
                        let created_space_id = val
                            .pointer("/space/id")
                            .or_else(|| val.get("spaceId"))
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned);
                        let mut still_same_epoch = false;
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.matches_session_epoch(epoch) {
                                c.pending_space_proposals
                                    .retain(|(id, _)| id != &clean_proposal_id);
                                still_same_epoch = true;
                            }
                        });
                        if !still_same_epoch {
                            return;
                        }
                        fetch_initial_workspace_data(&origin, epoch, with_ctrl, patch_ui).await;
                        let mut still_same_epoch_after = false;
                        with_ctrl(&mut |c| {
                            still_same_epoch_after =
                                c.state.session.scope.matches_session_epoch(epoch);
                        });
                        if !still_same_epoch_after {
                            return;
                        }
                        if let Some(sid) = created_space_id {
                            let eff = {
                                let mut out = Vec::new();
                                with_ctrl(&mut |c| {
                                    if c.state.session.scope.matches_session_epoch(epoch)
                                        && c.state.navigation.section == initial_section
                                    {
                                        out = c.dispatch(Action::SelectSpace {
                                            space_id: sid.clone(),
                                        });
                                    }
                                });
                                out
                            };
                            patch_ui();
                            if !eff.is_empty() {
                                spawn_execute_effects(eff, with_ctrl, patch_ui);
                            }
                        } else {
                            patch_ui();
                        }
                    }
                    Ok((status, _)) => {
                        ws_idem_settle_http_error(
                            with_ctrl,
                            &idem,
                            status,
                            "accept space proposal rejected",
                        );
                    }
                    Err(e) => {
                        ws_idem_settle(with_ctrl, &idem, WsIdemSettlement::Unknown { reason: e });
                    }
                },
                Err(err) => {
                    ws_idem_settle(
                        with_ctrl,
                        &idem,
                        WsIdemSettlement::FailedDefinitive {
                            http_status: None,
                            reason: err.to_string(),
                        },
                    );
                }
            }
        });
    }

    /// Refreshes API-backed Workspace Hub domain state (`/v1/goals`, `/v1/feedback-learning`,
    /// `/v1/channels/telegram/status`) for the active session epoch.
    pub fn spawn_refresh_workspace_hub_domains(with_ctrl: ControllerAccessor, patch_ui: fn()) {
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
            });
            let Ok(reqs) = build_workspace_hub_domain_get_requests(&origin) else {
                return;
            };
            for (path, req) in reqs {
                if let Ok((status, Some(val))) = execute_api_json::<serde_json::Value>(&req).await {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            crate::workspace_hub::apply_workspace_hub_domain_json(
                                &mut c.workspace_hub_domains,
                                path,
                                status,
                                &val,
                            );
                        }
                    });
                }
            }
            patch_ui();
        });
    }

    /// Dispatches a [`client_view_model::WorkspaceHubAction`] over real same-origin `fetch`
    /// using `canonical_public_route(WorkspacePlatform::Web)` and reflects the server outcome.
    pub fn spawn_workspace_hub_action(
        action: client_view_model::WorkspaceHubAction,
        with_ctrl: ControllerAccessor,
        patch_ui: fn(),
    ) {
        if let client_view_model::WorkspaceHubAction::SelectDevice { ref device_id } = action {
            with_ctrl(&mut |c| {
                c.workspace_hub_domains.selected_device_id = Some(device_id.clone());
                c.workspace_hub_domains.action_state =
                    client_view_model::WorkspaceActionState::Confirmed {
                        summary: format!("Selected remote device {device_id}"),
                    };
            });
            patch_ui();
            return;
        }
        spawn_local(async move {
            let Ok(origin) = app_origin() else {
                return;
            };
            let mut epoch = 0u64;
            let mut csrf: Option<String> = None;
            with_ctrl(&mut |c| {
                epoch = c.state.session.scope.session_epoch;
                csrf = c.csrf_token_str().map(str::to_owned);
            });
            let (req, route_path) =
                match build_workspace_hub_action_request(&origin, csrf.as_deref(), &action) {
                    Ok(r) => r,
                    Err(err) => {
                        with_ctrl(&mut |c| {
                            if c.state.session.scope.session_epoch == epoch {
                                c.workspace_hub_domains.action_state =
                                    client_view_model::WorkspaceActionState::Failed {
                                        detail: err.clone(),
                                    };
                            }
                        });
                        patch_ui();
                        return;
                    }
                };
            with_ctrl(&mut |c| {
                if c.state.session.scope.session_epoch == epoch {
                    c.workspace_hub_domains.action_state =
                        client_view_model::WorkspaceActionState::PendingServerConfirmation {
                            action_kind: format!("{action:?}"),
                            request_path: route_path.clone(),
                        };
                }
            });
            patch_ui();
            match execute_api_json::<serde_json::Value>(&req).await {
                Ok((status, body_opt)) => {
                    let body = body_opt.unwrap_or_else(|| serde_json::json!({}));
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            if (200..300).contains(&status) {
                                crate::workspace_hub::apply_workspace_hub_domain_json(
                                    &mut c.workspace_hub_domains,
                                    &route_path,
                                    status,
                                    &body,
                                );
                                c.workspace_hub_domains.action_state =
                                    client_view_model::WorkspaceActionState::Confirmed {
                                        summary: format!("HTTP {status} {route_path}"),
                                    };
                            } else {
                                let detail = body
                                    .get("detail")
                                    .or_else(|| body.get("message"))
                                    .and_then(|v| v.as_str())
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| format!("HTTP {status} {route_path}"));
                                c.workspace_hub_domains.action_state =
                                    client_view_model::WorkspaceActionState::Failed { detail };
                            }
                        }
                    });
                    patch_ui();
                    if (200..300).contains(&status) {
                        spawn_refresh_workspace_hub_domains(with_ctrl, patch_ui);
                    }
                }
                Err(err) => {
                    with_ctrl(&mut |c| {
                        if c.state.session.scope.session_epoch == epoch {
                            c.workspace_hub_domains.action_state =
                                client_view_model::WorkspaceActionState::OutcomeUnknown {
                                    detail: format!("network error: {err}"),
                                };
                        }
                    });
                    patch_ui();
                }
            }
        });
    }
}

#[cfg(test)]
mod r11_remediation_tests {
    use super::*;
    use client_core::{
        Action, ApprovalItem, ApprovalStatus, AuthMode, AuthenticatedSessionInput, Capabilities,
    };
    use client_transport::{ChatSseEvent, SseFrame};

    fn encode_b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            let b0 = bytes[i];
            let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < bytes.len() {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            }
            if i + 2 < bytes.len() {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
            i += 3;
        }
        out
    }

    fn make_cursor(iso_ts: &str, attempt_id: &str, seq: u64) -> String {
        let json = format!(r#"["{iso_ts}","{attempt_id}",{seq}]"#);
        encode_b64url(json.as_bytes())
    }

    fn auth_controller(ctrl: &mut WebAppController) {
        ctrl.state
            .session
            .apply_authenticated_session(AuthenticatedSessionInput {
                auth_mode: AuthMode::SessionCookie,
                principal_label: Some("tester".to_owned()),
                account_id: "a1".to_owned(),
                tenant_id: Some("t1".to_owned()),
                workspace_id: "w1".to_owned(),
                revocation_epoch: 1,
                capabilities: Capabilities {
                    can_approve: true,
                    ..Capabilities::default()
                },
                csrf_token: None,
                expires_at_ms: None,
            });
    }

    #[test]
    fn cursor_bearing_run_state_admitted_after_more_than_256_finalized_runs() {
        let mut ctrl = WebAppController::new();
        let epoch = ctrl.state.chat.stream_epoch;

        // Finalize >256 runs with monotonically increasing cursors to trigger Layer-2 eviction.
        for i in 1..=270u64 {
            let mins = (i / 60) % 60;
            let secs = i % 60;
            let cur = make_cursor(
                &format!("2026-12-09T00:{mins:02}:{secs:02}.000000+00:00"),
                &format!("att-{i:04}"),
                i,
            );
            let frame = SseFrame {
                event: Some("run.state".to_owned()),
                id: Some(cur),
                data: format!(r#"{{"runId":"old-run-{i}","state":"COMPLETED"}}"#),
                retry_ms: None,
            };
            let ev = ChatSseEvent::from_frame(&frame).expect("parse terminal run.state");
            assert!(apply_chat_sse_event(&mut ctrl, epoch, "ch-1", ev));
        }
        assert!(ctrl.state.chat.has_evicted_finalized_runs);

        // Cursor-less non-terminal run.state for an unknown run is rejected fail-closed.
        let cursorless_frame = SseFrame {
            event: Some("run.state".to_owned()),
            id: None,
            data: r#"{"runId":"old-run-1","state":"RUNNING"}"#.to_owned(),
            retry_ms: None,
        };
        let ev_cursorless = ChatSseEvent::from_frame(&cursorless_frame).unwrap();
        apply_chat_sse_event(&mut ctrl, epoch, "ch-1", ev_cursorless);
        assert!(!ctrl.state.chat.active_streams.contains_key("old-run-1"));

        // Cursor-bearing run.state for a fresh run strictly newer than evicted floor is admitted!
        let fresh_cur = make_cursor("2026-12-09T01:00:00.000000+00:00", "att-9999", 9999);
        let fresh_frame = SseFrame {
            event: Some("run.state".to_owned()),
            id: None,
            data: format!(
                r#"{{"runId":"fresh-run-300","taskId":"task-300","state":"RUNNING","cursor":"{fresh_cur}"}}"#
            ),
            retry_ms: None,
        };
        let ev_fresh = ChatSseEvent::from_frame(&fresh_frame).unwrap();
        apply_chat_sse_event(&mut ctrl, epoch, "ch-1", ev_fresh);
        assert!(
            ctrl.state.chat.active_streams.contains_key("fresh-run-300"),
            "cursor-bearing RunState above evicted floor must be admitted"
        );
    }

    #[test]
    fn approval_decision_lock_survives_reload_across_session_epochs() {
        let mut ctrl1 = WebAppController::new();
        auth_controller(&mut ctrl1);
        let appr = ApprovalItem {
            approval_id: "appr-42".to_owned(),
            task_id: "task-42".to_owned(),
            summary: "Deploy prod".to_owned(),
            request_sha256: "a".repeat(64),
            record_version: 1,
            goal_revision: 1,
            expires_at_ms: Some(9_999_999),
            status: ApprovalStatus::Pending,
            idempotency_key: None,
            last_error: None,
        };
        ctrl1
            .state
            .activity
            .approvals
            .insert(appr.approval_id.clone(), appr.clone());

        let effects = ctrl1.dispatch(Action::SubmitApprovalDecision {
            approval_id: "appr-42".to_owned(),
            logical_op_id: "appr-appr-42".to_owned(),
            approved: true,
            now_ms: 1000,
        });
        assert_eq!(effects.len(), 1);
        let persisted = merge_and_encode_unresolved_snapshots(None, &ctrl1, None)
            .expect("merge must succeed")
            .expect("Pending approval must be persisted");

        // Simulate reload in a new controller with a different session_epoch!
        let mut ctrl2 = WebAppController::new();
        auth_controller(&mut ctrl2);
        ctrl2.state.session.scope.session_epoch += 5;
        ctrl2
            .state
            .activity
            .approvals
            .insert(appr.approval_id.clone(), appr);

        let restored =
            sync_unresolved_snapshots_from_storage_json(&mut ctrl2, Some(&persisted), 2000)
                .expect("sync must succeed");
        assert_eq!(restored, 1);

        // Resubmitting the same approval after reload must be blocked by the restored lock!
        let effects2 = ctrl2.dispatch(Action::SubmitApprovalDecision {
            approval_id: "appr-42".to_owned(),
            logical_op_id: "appr-appr-42".to_owned(),
            approved: true,
            now_ms: 2001,
        });
        assert_eq!(effects2.len(), 1);
        assert!(
            matches!(effects2[0], client_core::Effect::EmitNotice { .. }),
            "expected EmitNotice lock block, got {:?}",
            effects2[0]
        );
    }

    #[test]
    fn hf01_should_spawn_sse_rejects_stale_channel_after_channel_switch() {
        let mut ctrl = WebAppController::new();
        auth_controller(&mut ctrl);
        let session_epoch = ctrl.state.session.scope.session_epoch;

        // No channel selected yet -> must not spawn SSE.
        assert!(!should_spawn_sse_for_channel(
            &ctrl,
            session_epoch,
            "ch-first"
        ));

        // User opens Space (first_ch active), then switches to r8-live before first_ch's
        // FetchChannelMessages resolves.
        ctrl.state.chat.channel_id = Some("ch-first".to_owned());
        assert!(should_spawn_sse_for_channel(
            &ctrl,
            session_epoch,
            "ch-first"
        ));

        ctrl.state.chat.channel_id = Some("ch-r8-live".to_owned());
        assert!(!should_spawn_sse_for_channel(
            &ctrl,
            session_epoch,
            "ch-first"
        ));
        assert!(should_spawn_sse_for_channel(
            &ctrl,
            session_epoch,
            "ch-r8-live"
        ));
    }

    #[test]
    fn hf01_is_sse_response_current_fences_stream_epoch_bump() {
        let mut ctrl = WebAppController::new();
        auth_controller(&mut ctrl);
        let session_epoch = ctrl.state.session.scope.session_epoch;
        ctrl.state.chat.channel_id = Some("ch-r8-live".to_owned());
        let initial_stream_epoch = ctrl.state.chat.stream_epoch;

        assert!(is_sse_response_current(
            &ctrl,
            session_epoch,
            "ch-r8-live",
            initial_stream_epoch
        ));

        // 410 Gone full snapshot resync increments stream_epoch:
        // - pre-resync responses become stale (`is_sse_response_current == false`)
        // - channel remains active for post-resync fetches (`should_spawn_sse_for_channel == true`)
        ctrl.state.chat.begin_full_snapshot_resync();
        let bumped_stream_epoch = ctrl.state.chat.stream_epoch;
        assert_ne!(bumped_stream_epoch, initial_stream_epoch);

        assert!(!is_sse_response_current(
            &ctrl,
            session_epoch,
            "ch-r8-live",
            initial_stream_epoch
        ));
        assert!(should_spawn_sse_for_channel(
            &ctrl,
            session_epoch,
            "ch-r8-live"
        ));
        assert!(is_sse_response_current(
            &ctrl,
            session_epoch,
            "ch-r8-live",
            bumped_stream_epoch
        ));
    }

    #[test]
    fn hf01_sse_fencing_rejects_session_epoch_mismatch_and_logout() {
        let mut ctrl = WebAppController::new();
        auth_controller(&mut ctrl);
        let session_epoch = ctrl.state.session.scope.session_epoch;
        ctrl.state.chat.channel_id = Some("ch-r8-live".to_owned());
        let stream_epoch = ctrl.state.chat.stream_epoch;

        // Wrong session_epoch -> both helpers return false.
        assert!(!should_spawn_sse_for_channel(
            &ctrl,
            session_epoch + 1,
            "ch-r8-live"
        ));
        assert!(!is_sse_response_current(
            &ctrl,
            session_epoch + 1,
            "ch-r8-live",
            stream_epoch
        ));

        // LogoutAndPurge clears auth status, increments session_epoch, and clears channel_id.
        let _ = ctrl.dispatch(Action::LogoutAndPurge {
            reason: Some("test logout".to_owned()),
        });
        assert!(!should_spawn_sse_for_channel(
            &ctrl,
            session_epoch,
            "ch-r8-live"
        ));
        assert!(!is_sse_response_current(
            &ctrl,
            session_epoch,
            "ch-r8-live",
            stream_epoch
        ));

        // Even if channel_id were somehow set while Unauthenticated, both helpers must return false.
        let post_logout_epoch = ctrl.state.session.scope.session_epoch;
        ctrl.state.chat.channel_id = Some("ch-r8-live".to_owned());
        let post_logout_stream_epoch = ctrl.state.chat.stream_epoch;
        assert!(!should_spawn_sse_for_channel(
            &ctrl,
            post_logout_epoch,
            "ch-r8-live"
        ));
        assert!(!is_sse_response_current(
            &ctrl,
            post_logout_epoch,
            "ch-r8-live",
            post_logout_stream_epoch
        ));
    }

    #[test]
    fn resilient_upload_helpers_format_413_and_retryable_statuses_and_meta_init() {
        assert!(is_retryable_upload_status(429));
        assert!(is_retryable_upload_status(502));
        assert!(is_retryable_upload_status(503));
        assert!(!is_retryable_upload_status(413));
        assert!(!is_retryable_upload_status(400));

        let msg_413 = format_upload_http_error(413, "チャンク送信失敗");
        assert!(msg_413.contains("HTTP 413"));
        assert!(msg_413.contains("Cloudflare"));

        let cap_req = build_multimodal_capabilities_request("https://app.example.com")
            .expect("build capabilities request");
        assert_eq!(cap_req.plan.method, HttpMethod::Get);
        assert!(cap_req.plan.url.ends_with("/v1/multimodal/capabilities"));

        let payload = b"streaming-chunk-payload";
        let mut hasher = client_transport::StreamingSha256::new();
        hasher.update(&payload[..10]);
        hasher.update(&payload[10..]);
        let streamed_sha = hasher.finalize_hex();
        let direct_req = build_attachment_upload_init_request(
            "https://app.example.com",
            Some("csrf_tok"),
            "large.bin",
            "application/octet-stream",
            payload,
            "idem_001",
        )
        .expect("direct init");
        let meta_req = build_attachment_upload_init_request_with_meta(
            "https://app.example.com",
            Some("csrf_tok"),
            "large.bin",
            "application/octet-stream",
            payload.len() as u64,
            &streamed_sha,
            "idem_001",
        )
        .expect("meta init");
        assert_eq!(direct_req.body_json, meta_req.body_json);

        let mut ctrl = WebAppController::default();
        let current_epoch = ctrl.state.session.scope.session_epoch;
        let cap_dto = MultimodalCapabilitiesDto {
            enabled: true,
            upload_limits: Some(client_transport::MultimodalUploadLimitsDto {
                max_file_bytes: Some(10 * 1024 * 1024),
                max_task_bytes: Some(40 * 1024 * 1024),
                max_task_files: Some(4),
                max_chunk_bytes: Some(256 * 1024),
                max_request_bytes: Some(64 * 1024 * 1024),
            }),
            ..Default::default()
        };
        assert!(!apply_multimodal_capabilities_response(
            &mut ctrl,
            current_epoch.saturating_add(1),
            &cap_dto
        ));
        assert_eq!(ctrl.pick_policy.max_file_bytes, 20 * 1024 * 1024);
        assert!(apply_multimodal_capabilities_response(
            &mut ctrl,
            current_epoch,
            &cap_dto
        ));
        assert_eq!(ctrl.pick_policy.max_file_bytes, 10 * 1024 * 1024);
        assert_eq!(ctrl.pick_policy.max_batch_bytes, 40 * 1024 * 1024);
        assert_eq!(ctrl.pick_policy.max_batch_files, 4);
    }
}
