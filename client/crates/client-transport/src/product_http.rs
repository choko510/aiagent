//! Production HTTPS/TLS transport (`ProductClient`) backed by `reqwest` (`blocking` + `rustls-tls`,
//! `default-features = false`, zero OpenSSL).
//!
//! Security guarantees:
//! - TLS certificate and hostname verification are always enabled (fail-closed; no bypass API).
//! - Plaintext `http://` is forbidden by default; strict loopback `http://` requires the
//!   `allow-loopback-http` Cargo feature (which triggers `compile_error!` in release builds).
//! - Cross-origin redirects are blocked so `Cookie`, `Authorization`, and `X-CSRF-Token` never leak.
//! - Query-embedded tokens/secrets are rejected before sending any request.
//! - Response bodies are streamed with a strict byte cap (`max_response_bytes` / `max_download_bytes`).
//! - `401` / session-revoking `403` responses purge in-memory and `SecretStore` credentials.
//! - Side-effectful write / approval timeouts or disconnects return `TransportError::OutcomeUnknown`
//!   so callers never blindly retry without reconciliation.

#![cfg(all(not(target_arch = "wasm32"), feature = "native-http"))]

use crate::auth::{
    AuthCredentials, ProductClientConfig, ProductOrigin, RedirectPolicy, SecretString,
    TlsTrustPolicy,
};
use crate::autonomy::{
    CampaignControlRequestDto, CampaignControlResponseDto, CampaignDetailResponseDto,
    CampaignsListResponseDto, CreateCampaignRequestDto, CreateGoalRequestDto,
    CreateScheduleRequestDto, GoalCancelResponseDto, GoalDto, GoalPauseResponseDto,
    GoalResumeResponseDto, GoalsListResponseDto, ReviseGoalRequestDto, ScheduleDto,
    SchedulesListResponseDto, SteerGoalRequestDto, UpdateScheduleRequestDto,
};
use crate::dto::{
    ActivityResponseDto, ApprovalDecisionRequest, ApprovalDecisionResponse, AttachmentChunkAckDto,
    AttachmentUploadCompleteResponse, AttachmentUploadInitRequest, AttachmentUploadInitResponse,
    AuthSessionDto, ChannelDto, ChannelEnvelope, CreateChannelRequest, CreateNoteRequest,
    CreatePersonalChatRequest, CreateSpaceRequest, CreateSpaceResponse, CreateThreadRequest,
    CreateWatchRequest, DownloadedArtifact, ItemsEnvelope, LoginRequestDto,
    MAX_ATTACHMENT_CHUNK_BYTES, MessagePageDto, MessagePageQuery, MultimodalCapabilitiesDto,
    NoteDto, NoteEnvelope,
    PersonalChatDto, PersonalChatEnvelope, SendMessageRequest, SendMessageResponse, SpaceDto,
    SpaceEnvelope, StudioGenerateRequest, StudioGenerateResponse, StudioLifecycleRequest,
    StudioPreviewRequest, StudioPreviewResponse, StudioReleaseActionResponse,
    StudioRollbackRequest, StudioStateDto, TaskControlRequest, ThreadDto, ThreadEnvelope,
    UpdateChannelRequest, UpdateNoteRequest, UpdatePersonalChatRequest, UpdateSpaceRequest,
    WatchDto,
};
use crate::error::{TransportError, redact_secret_text};
use crate::privacy::{
    CreateLegalHoldRequest, DsarCancelResponse, DsarDownloadResponse, DsarExportRequest,
    DsarExportResponse, ErasureConfirmRequest, ErasureConfirmResponse, ErasurePreviewRequest,
    ErasurePreviewResponse, LegalHoldSummary, LegalHoldsListResponse, PRIVACY_MAX_RETENTION_DAYS,
    PRIVACY_MIN_RETENTION_DAYS, PrivacyInventoryResponse, PrivacyJobDetailResponse,
    PrivacyJobsListResponse, ReleaseLegalHoldResponse, RetentionPoliciesListResponse,
    RetentionPolicySummary, RunRetentionGcRequest, RunRetentionGcResponse,
    UpdateRetentionPolicyRequest,
};
use crate::profiles::{
    ConnectivityDiagnostics, ServerDiscoveryDocument, validate_discovery_origin,
};
use crate::remote_devices::{
    DeviceCapabilitiesDto, DeviceConsentEnvelopeDto, DeviceConsentUpdateRequestDto,
    DeviceDetailResponseDto, DeviceDispatchesResponseDto, DeviceEnvelopeDto,
    DevicePairApproveRequestDto, DevicePairApproveResponseDto, DevicePairAttachRequestDto,
    DevicePairAttachResponseDto, DevicePairStartRequestDto, DevicePairStartResponseDto,
    DevicesListResponseDto, RemoteDeviceTaskSubmitRequestDto, RemoteDeviceTaskSubmitResponseDto,
};
use crate::routes::{
    ROUTE_CAMPAIGNS, ROUTE_DEVICES, ROUTE_DEVICES_CAPABILITIES, ROUTE_DEVICES_PAIR_APPROVE,
    ROUTE_DEVICES_PAIR_ATTACH, ROUTE_DEVICES_PAIR_START, ROUTE_GOALS, ROUTE_PRIVACY_DSAR_EXPORT,
    ROUTE_PRIVACY_ERASURE_PREVIEW, ROUTE_PRIVACY_INVENTORY, ROUTE_PRIVACY_JOBS,
    ROUTE_PRIVACY_LEGAL_HOLDS, ROUTE_PRIVACY_RETENTION_GC_RUN, ROUTE_PRIVACY_RETENTION_POLICIES,
    ROUTE_SCHEDULES, ROUTE_TASKS, ROUTE_WELL_KNOWN_DISCOVERY, route_campaign,
    route_campaign_action, route_goal, route_goal_action, route_schedule, route_schedule_action,
};
use crate::secret_store::{
    SECRET_KEY_BEARER_TOKEN, SECRET_KEY_CSRF_TOKEN, SECRET_KEY_SESSION_COOKIE, SecretStore,
    scoped_secret_key,
};
use crate::sha256::sha256_hex;
use crate::sse_client::{DurableSseState, ProductSseStream};
use reqwest::Method;
use reqwest::blocking::{Client, Response};
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderMap, HeaderName, HeaderValue, ORIGIN,
    SET_COOKIE,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::error::Error as StdError;
use std::fmt;
use std::io::Read;
use std::sync::{Arc, RwLock};

#[derive(Debug)]
struct RedirectBlockedError {
    from_origin: String,
    to_origin: String,
}

impl fmt::Display for RedirectBlockedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "redirect blocked from {} to {}",
            self.from_origin, self.to_origin
        )
    }
}

impl StdError for RedirectBlockedError {}

/// Explicit TLS handshake verification state observed during a connectivity probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProbeStatus {
    /// A real HTTPS TLS handshake completed and peer certificate/hostname verified.
    Verified,
    /// A TLS handshake or certificate/hostname verification failed.
    Failed,
    /// TLS was not tested (pre-TLS DNS/TCP/timeout failure or plaintext loopback HTTP).
    NotTested,
}

/// Fine-grained failure classification for connectivity probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectivityFailureKind {
    Dns,
    TcpConnect,
    Timeout,
    Tls,
    HttpAuth,
    HttpStatus,
    RedirectBlocked,
    Protocol,
    Io,
}

impl ConnectivityFailureKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns_error",
            Self::TcpConnect => "tcp_connect_error",
            Self::Timeout => "timeout",
            Self::Tls => "tls_error",
            Self::HttpAuth => "http_auth_error",
            Self::HttpStatus => "http_status_error",
            Self::RedirectBlocked => "redirect_blocked",
            Self::Protocol => "protocol_error",
            Self::Io => "io_error",
        }
    }
}

/// Extended connectivity probe output combining [`ConnectivityDiagnostics`] with explicit
/// [`TlsProbeStatus`] and structured [`ConnectivityFailureKind`] classification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectivityProbeReport {
    pub diagnostics: ConnectivityDiagnostics,
    pub tls_status: TlsProbeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<ConnectivityFailureKind>,
}

/// Classifies a discovery/connectivity [`TransportError`] into a structured
/// [`ConnectivityFailureKind`] and explicit [`TlsProbeStatus`].
///
/// Guarantees that `TlsProbeStatus::Verified` is NEVER returned unless an HTTPS response
/// (or HTTP-layer error after TLS completion) was actually observed; pre-TLS I/O errors
/// (DNS, TCP connect refused, timeout) always return `TlsProbeStatus::NotTested`.
#[must_use]
pub fn classify_probe_error(
    origin_is_https: bool,
    err: &TransportError,
) -> (ConnectivityFailureKind, TlsProbeStatus) {
    let post_handshake_tls = if origin_is_https {
        TlsProbeStatus::Verified
    } else {
        TlsProbeStatus::NotTested
    };

    match err {
        TransportError::TlsError(_) => (ConnectivityFailureKind::Tls, TlsProbeStatus::Failed),
        TransportError::HttpStatus {
            status: 401 | 403, ..
        } => (ConnectivityFailureKind::HttpAuth, post_handshake_tls),
        TransportError::HttpStatus { .. } => {
            (ConnectivityFailureKind::HttpStatus, post_handshake_tls)
        }
        TransportError::CrossOriginRedirect { .. } => {
            (ConnectivityFailureKind::RedirectBlocked, post_handshake_tls)
        }
        TransportError::Parse(_)
        | TransportError::Protocol(_)
        | TransportError::ResponseTooLarge { .. } => {
            (ConnectivityFailureKind::Protocol, post_handshake_tls)
        }
        TransportError::Io(msg) | TransportError::OutcomeUnknown { message: msg, .. } => {
            let lower = msg.to_ascii_lowercase();
            let kind = if lower.contains("timed out")
                || lower.contains("timeout")
                || lower.contains("deadline has elapsed")
            {
                ConnectivityFailureKind::Timeout
            } else if lower.contains("dns")
                || lower.contains("failed to lookup address")
                || lower.contains("name or service not known")
                || lower.contains("no such host")
                || lower.contains("nodename nor servname")
                || lower.contains("temporary failure in name resolution")
                || lower.contains("getaddrinfo")
            {
                ConnectivityFailureKind::Dns
            } else if lower.contains("tcp connect")
                || lower.contains("connection refused")
                || lower.contains("connection reset")
                || lower.contains("network is unreachable")
                || lower.contains("host is unreachable")
                || lower.contains("error trying to connect")
                || lower.contains("os error 111")
                || lower.contains("os error 10061")
                || lower.contains("connect")
            {
                ConnectivityFailureKind::TcpConnect
            } else {
                ConnectivityFailureKind::Io
            };
            (kind, TlsProbeStatus::NotTested)
        }
        _ => (ConnectivityFailureKind::Protocol, TlsProbeStatus::NotTested),
    }
}

/// Production Spaces V8 REST + Attachment + Studio + Durable SSE client over `reqwest` + `rustls`.
pub struct ProductClient {
    config: ProductClientConfig,
    http: Client,
    /// Dedicated long-lived SSE client with `connect_timeout` ONLY and NO overall `.timeout()`
    /// so long-lived SSE streams never abort at 30s.
    sse_http: Client,
    credentials: RwLock<AuthCredentials>,
    secret_store: Option<Arc<dyn SecretStore>>,
}

impl fmt::Debug for ProductClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProductClient")
            .field("config", &self.config)
            .field("has_secret_store", &self.secret_store.is_some())
            .finish()
    }
}

impl ProductClient {
    pub fn new(config: ProductClientConfig) -> Result<Self, TransportError> {
        Self::with_secret_store(config, None)
    }

    pub fn with_secret_store(
        config: ProductClientConfig,
        secret_store: Option<Arc<dyn SecretStore>>,
    ) -> Result<Self, TransportError> {
        let http = build_reqwest_client(&config, true)?;
        let sse_http = build_reqwest_client(&config, false)?;

        let initial_creds = config.auth.clone();
        let has_initial_creds = !matches!(initial_creds, AuthCredentials::None);
        let client = Self {
            config,
            http,
            sse_http,
            credentials: RwLock::new(initial_creds),
            secret_store,
        };
        if has_initial_creds {
            client.persist_current_credentials()?;
        }
        Ok(client)
    }

    pub fn origin(&self) -> &ProductOrigin {
        &self.config.origin
    }

    pub fn config(&self) -> &ProductClientConfig {
        &self.config
    }

    /// Returns a cloned snapshot of the current in-memory [`AuthCredentials`]
    /// so companion HTTP clients (e.g. `CustomizationV2HttpClient`) share restored auth.
    pub fn current_credentials(&self) -> AuthCredentials {
        self.credentials
            .read()
            .map(|g| g.clone())
            .unwrap_or(AuthCredentials::None)
    }

    pub fn has_credentials(&self) -> bool {
        self.credentials
            .read()
            .map(|c| !matches!(*c, AuthCredentials::None))
            .unwrap_or(false)
    }

    pub fn current_auth_mode(&self) -> &'static str {
        self.credentials
            .read()
            .map(|c| c.auth_mode_label())
            .unwrap_or("unauthenticated")
    }

    pub fn set_credentials(&self, creds: AuthCredentials) -> Result<(), TransportError> {
        {
            let mut guard = self
                .credentials
                .write()
                .map_err(|_| TransportError::Protocol("credentials lock poisoned".to_string()))?;
            *guard = creds;
        }
        self.persist_current_credentials()
    }

    fn resolve_secret_key(&self, base_key: &str) -> Result<String, TransportError> {
        match self.config.profile_id.as_deref() {
            Some(pid) if !pid.trim().is_empty() => scoped_secret_key(pid, base_key),
            _ => Ok(base_key.to_string()),
        }
    }

    /// Synchronously purges all in-memory credentials (zeroizing `SecretString`s) and
    /// clears ONLY this client's credentials in the attached OS `SecretStore` if present.
    ///
    /// When `profile_id` is set, only this profile's scoped keys are deleted; when
    /// `profile_id` is `None`, only the unprofiled/default keys are deleted (never
    /// `store.purge_all()`), so other server profiles remain isolated and intact.
    pub fn purge_credentials(&self) {
        if let Ok(mut guard) = self.credentials.write() {
            *guard = AuthCredentials::None;
        }
        if let Some(ref store) = self.secret_store {
            for base_key in [
                SECRET_KEY_SESSION_COOKIE,
                SECRET_KEY_CSRF_TOKEN,
                SECRET_KEY_BEARER_TOKEN,
            ] {
                if let Ok(k) = self.resolve_secret_key(base_key) {
                    let _ = store.delete(&k);
                }
            }
        }
    }

    /// Returns the attached OS/platform `SecretStore` if configured.
    #[must_use]
    pub fn secret_store(&self) -> Option<&Arc<dyn SecretStore>> {
        self.secret_store.as_ref()
    }

    /// Restores credentials from the attached `SecretStore` into memory.
    pub fn restore_credentials_from_store(&self) -> Result<bool, TransportError> {
        let Some(ref store) = self.secret_store else {
            return Ok(false);
        };
        let cookie_key = self.resolve_secret_key(SECRET_KEY_SESSION_COOKIE)?;
        let csrf_key = self.resolve_secret_key(SECRET_KEY_CSRF_TOKEN)?;
        let bearer_key = self.resolve_secret_key(SECRET_KEY_BEARER_TOKEN)?;
        if let Some(cookie) = store.get(&cookie_key)? {
            let csrf_token = store.get(&csrf_key)?;
            let mut guard = self
                .credentials
                .write()
                .map_err(|_| TransportError::Protocol("credentials lock poisoned".to_string()))?;
            *guard = AuthCredentials::SessionCookie { cookie, csrf_token };
            return Ok(true);
        }
        if let Some(bearer) = store.get(&bearer_key)? {
            let mut guard = self
                .credentials
                .write()
                .map_err(|_| TransportError::Protocol("credentials lock poisoned".to_string()))?;
            *guard = AuthCredentials::Bearer(bearer);
            return Ok(true);
        }
        Ok(false)
    }

    fn persist_current_credentials(&self) -> Result<(), TransportError> {
        let Some(ref store) = self.secret_store else {
            return Ok(());
        };
        let cookie_key = self.resolve_secret_key(SECRET_KEY_SESSION_COOKIE)?;
        let csrf_key = self.resolve_secret_key(SECRET_KEY_CSRF_TOKEN)?;
        let bearer_key = self.resolve_secret_key(SECRET_KEY_BEARER_TOKEN)?;
        let guard = self
            .credentials
            .read()
            .map_err(|_| TransportError::Protocol("credentials lock poisoned".to_string()))?;
        match &*guard {
            AuthCredentials::None => {
                let _ = store.delete(&cookie_key);
                let _ = store.delete(&csrf_key);
                let _ = store.delete(&bearer_key);
            }
            AuthCredentials::Bearer(tok) => {
                store.set(&bearer_key, tok)?;
                let _ = store.delete(&cookie_key);
                let _ = store.delete(&csrf_key);
            }
            AuthCredentials::SessionCookie { cookie, csrf_token } => {
                store.set(&cookie_key, cookie)?;
                if let Some(csrf) = csrf_token {
                    store.set(&csrf_key, csrf)?;
                } else {
                    let _ = store.delete(&csrf_key);
                }
                let _ = store.delete(&bearer_key);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Server Discovery & Connectivity Diagnostics (`/.well-known/aiagent-md`)
    // -----------------------------------------------------------------------

    /// Fetches `GET /.well-known/aiagent-md` and strictly validates that the returned
    /// `canonicalOrigin` matches this client's configured origin (scheme + host + port).
    pub fn fetch_discovery(&self) -> Result<ServerDiscoveryDocument, TransportError> {
        let url = self.config.origin.url_for(ROUTE_WELL_KNOWN_DISCOVERY);
        let resp = self
            .http
            .get(&url)
            .header(ACCEPT, "application/json")
            .send()
            .map_err(|e| map_reqwest_error(e, "discovery.fetch", None, false))?;

        let status = resp.status().as_u16();
        let body = read_bounded_body(resp, self.config.max_response_bytes)?;
        if !(200..300).contains(&status) {
            let (code, message) = parse_error_body(&body);
            return Err(TransportError::HttpStatus {
                status,
                code,
                message: redact_secret_text(&message),
            });
        }

        let doc: ServerDiscoveryDocument = serde_json::from_slice(&body)
            .map_err(|e| TransportError::Parse(redact_secret_text(&e.to_string())))?;
        validate_discovery_origin(&self.config.origin, &doc)?;
        Ok(doc)
    }

    /// Probes server discovery, TLS validity, latency, auth status, and SSE capability.
    ///
    /// Never reports `tls_ok: true` unless an HTTPS TLS handshake was actually observed
    /// and verified (pre-TLS DNS/TCP/timeout errors and plaintext loopback HTTP report
    /// `tls_ok: false`).
    pub fn probe_connectivity(&self) -> ConnectivityDiagnostics {
        self.probe_connectivity_detailed().diagnostics
    }

    /// Detailed connectivity probe returning [`ConnectivityDiagnostics`] alongside an
    /// explicit [`TlsProbeStatus`] (`Verified`, `Failed`, or `NotTested`) and
    /// [`ConnectivityFailureKind`] classification.
    pub fn probe_connectivity_detailed(&self) -> ConnectivityProbeReport {
        let started = std::time::Instant::now();
        let origin = self.config.origin.origin().to_string();
        let origin_is_https = self.config.origin.is_https();

        match self.fetch_discovery() {
            Ok(doc) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let sse_capable = doc
                    .sse_capabilities
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(!doc.sse_capabilities.is_null());

                let tls_status = if origin_is_https {
                    TlsProbeStatus::Verified
                } else {
                    TlsProbeStatus::NotTested
                };
                let tls_ok = tls_status == TlsProbeStatus::Verified;

                let (auth_status, failure_kind) = if !self.has_credentials() {
                    ("unauthenticated".to_string(), None)
                } else {
                    match self.get_auth_session() {
                        Ok(sess) if sess.authenticated => ("authenticated".to_string(), None),
                        Ok(_) => ("unauthenticated".to_string(), None),
                        Err(TransportError::HttpStatus {
                            status: 401 | 403, ..
                        }) => (
                            "expired".to_string(),
                            Some(ConnectivityFailureKind::HttpAuth),
                        ),
                        Err(err) => {
                            let (kind, _) = classify_probe_error(origin_is_https, &err);
                            ("error".to_string(), Some(kind))
                        }
                    }
                };

                ConnectivityProbeReport {
                    diagnostics: ConnectivityDiagnostics {
                        origin,
                        discovery_ok: true,
                        tls_ok,
                        latency_ms,
                        auth_status,
                        sse_capable,
                        protocol_version: Some(doc.protocol_version),
                        server_identity: Some(doc.server_identity),
                        error: None,
                    },
                    tls_status,
                    failure_kind,
                }
            }
            Err(err) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let (failure_kind, tls_status) = classify_probe_error(origin_is_https, &err);
                let tls_ok = tls_status == TlsProbeStatus::Verified;
                let auth_status = match failure_kind {
                    ConnectivityFailureKind::HttpAuth => "auth_failed",
                    ConnectivityFailureKind::HttpStatus => "http_error",
                    ConnectivityFailureKind::Tls => "tls_error",
                    ConnectivityFailureKind::Dns => "dns_error",
                    ConnectivityFailureKind::TcpConnect => "tcp_connect_error",
                    ConnectivityFailureKind::Timeout => "timeout",
                    _ => "unreachable",
                }
                .to_string();

                ConnectivityProbeReport {
                    diagnostics: ConnectivityDiagnostics {
                        origin,
                        discovery_ok: false,
                        tls_ok,
                        latency_ms,
                        auth_status,
                        sse_capable: false,
                        protocol_version: None,
                        server_identity: None,
                        error: Some(format!(
                            "[{}] {}",
                            failure_kind.as_str(),
                            redact_secret_text(&err.to_string())
                        )),
                    },
                    tls_status,
                    failure_kind: Some(failure_kind),
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Auth / Session
    // -----------------------------------------------------------------------

    /// `POST /v1/auth/session` — exchanges token for session cookie + CSRF token.
    pub fn login(&self, req: &LoginRequestDto) -> Result<AuthSessionDto, TransportError> {
        self.login_at_endpoint("/v1/auth/session", req)
    }

    /// `POST /v1/auth/session` — Spaces V8 backend session creation route.
    pub fn create_session(&self, req: &LoginRequestDto) -> Result<AuthSessionDto, TransportError> {
        self.login_at_endpoint("/v1/auth/session", req)
    }

    fn login_at_endpoint(
        &self,
        endpoint: &str,
        req: &LoginRequestDto,
    ) -> Result<AuthSessionDto, TransportError> {
        let (headers, body) =
            self.send_json_raw(Method::POST, endpoint, Some(req), None, "auth.login", false)?;
        let session: AuthSessionDto = serde_json::from_slice(&body)
            .map_err(|e| TransportError::Parse(redact_secret_text(&e.to_string())))?;

        let cookie_pair = extract_session_cookie_from_headers(&headers);
        if let Some(cookie_str) = cookie_pair {
            let creds = AuthCredentials::session_cookie(cookie_str, session.csrf_token.clone())?;
            self.set_credentials(creds)?;
        } else if let Some(ref csrf) = session.csrf_token {
            self.update_csrf_token(csrf)?;
        }
        Ok(session)
    }

    /// `GET /v1/auth/session`
    pub fn get_auth_session(&self) -> Result<AuthSessionDto, TransportError> {
        let session: AuthSessionDto = self.get_json("/v1/auth/session")?;
        if let Some(ref csrf) = session.csrf_token {
            let _ = self.update_csrf_token(csrf);
        }
        Ok(session)
    }

    /// `DELETE /v1/auth/session` — revokes server session and unconditionally purges local credentials.
    pub fn logout(&self) -> Result<(), TransportError> {
        let res = self.send_json_raw::<()>(
            Method::DELETE,
            "/v1/auth/session",
            None,
            None,
            "auth.logout",
            false,
        );
        self.purge_credentials();
        res.map(|_| ())
    }

    fn update_csrf_token(&self, csrf: &str) -> Result<(), TransportError> {
        if csrf.trim().is_empty() {
            return Ok(());
        }
        let secret = SecretString::new(csrf.trim())?;
        {
            let mut guard = self
                .credentials
                .write()
                .map_err(|_| TransportError::Protocol("credentials lock poisoned".to_string()))?;
            if let AuthCredentials::SessionCookie { csrf_token, .. } = &mut *guard {
                *csrf_token = Some(secret);
            }
        }
        self.persist_current_credentials()
    }

    // -----------------------------------------------------------------------
    // Spaces, Channels, and Personal/Standalone Chats
    // -----------------------------------------------------------------------

    /// `GET /v1/ui/chats`
    pub fn list_chats(&self) -> Result<Vec<PersonalChatDto>, TransportError> {
        let env: ItemsEnvelope<PersonalChatDto> = self.get_json("/v1/ui/chats")?;
        Ok(env.items)
    }

    /// `POST /v1/ui/chats`
    pub fn create_chat(
        &self,
        req: &CreatePersonalChatRequest,
    ) -> Result<PersonalChatDto, TransportError> {
        let env: PersonalChatEnvelope =
            self.post_json("/v1/ui/chats", req, None, "chats.create", false)?;
        Ok(env.chat)
    }

    /// `PATCH /v1/ui/chats/{chat_id}`
    pub fn update_chat(
        &self,
        chat_id: &str,
        req: &UpdatePersonalChatRequest,
    ) -> Result<PersonalChatDto, TransportError> {
        validate_path_id(chat_id, "chat_id")?;
        let env: PersonalChatEnvelope = self.request_json(
            Method::PATCH,
            &format!("/v1/ui/chats/{chat_id}"),
            Some(req),
            None,
            "chats.update",
            false,
        )?;
        Ok(env.chat)
    }

    /// `DELETE /v1/ui/chats/{chat_id}`
    pub fn delete_chat(&self, chat_id: &str) -> Result<(), TransportError> {
        validate_path_id(chat_id, "chat_id")?;
        let _ = self.send_json_raw::<()>(
            Method::DELETE,
            &format!("/v1/ui/chats/{chat_id}"),
            None,
            None,
            "chats.delete",
            false,
        )?;
        Ok(())
    }

    /// `GET /v1/ui/spaces`
    pub fn list_spaces(&self) -> Result<Vec<SpaceDto>, TransportError> {
        let env: ItemsEnvelope<SpaceDto> = self.get_json("/v1/ui/spaces")?;
        Ok(env.items)
    }

    /// `POST /v1/ui/spaces`
    pub fn create_space(
        &self,
        req: &CreateSpaceRequest,
    ) -> Result<CreateSpaceResponse, TransportError> {
        self.post_json("/v1/ui/spaces", req, None, "spaces.create", false)
    }

    /// `PATCH /v1/ui/spaces/{space_id}`
    pub fn update_space(
        &self,
        space_id: &str,
        req: &UpdateSpaceRequest,
    ) -> Result<SpaceDto, TransportError> {
        validate_path_id(space_id, "space_id")?;
        let env: SpaceEnvelope = self.request_json(
            Method::PATCH,
            &format!("/v1/ui/spaces/{space_id}"),
            Some(req),
            None,
            "spaces.update",
            false,
        )?;
        Ok(env.space)
    }

    /// `DELETE /v1/ui/spaces/{space_id}`
    pub fn delete_space(&self, space_id: &str) -> Result<(), TransportError> {
        validate_path_id(space_id, "space_id")?;
        let _ = self.send_json_raw::<()>(
            Method::DELETE,
            &format!("/v1/ui/spaces/{space_id}"),
            None,
            None,
            "spaces.delete",
            false,
        )?;
        Ok(())
    }

    /// `GET /v1/ui/spaces/{space_id}/channels`
    pub fn list_space_channels(&self, space_id: &str) -> Result<Vec<ChannelDto>, TransportError> {
        validate_path_id(space_id, "space_id")?;
        let env: ItemsEnvelope<ChannelDto> =
            self.get_json(&format!("/v1/ui/spaces/{space_id}/channels"))?;
        Ok(env.items)
    }

    /// `POST /v1/ui/spaces/{space_id}/channels`
    pub fn create_space_channel(
        &self,
        space_id: &str,
        req: &CreateChannelRequest,
    ) -> Result<ChannelDto, TransportError> {
        validate_path_id(space_id, "space_id")?;
        let env: ChannelEnvelope = self.post_json(
            &format!("/v1/ui/spaces/{space_id}/channels"),
            req,
            None,
            "channels.create",
            false,
        )?;
        Ok(env.channel)
    }

    /// `POST /v1/ui/chats` — standalone channel/chat creation.
    pub fn create_standalone_channel(
        &self,
        req: &CreateChannelRequest,
    ) -> Result<ChannelDto, TransportError> {
        let env: ChannelEnvelope = self.post_json(
            "/v1/ui/chats",
            req,
            None,
            "channels.create_standalone",
            false,
        )?;
        Ok(env.channel)
    }

    /// `PATCH /v1/ui/channels/{channel_id}`
    pub fn update_channel(
        &self,
        channel_id: &str,
        req: &UpdateChannelRequest,
    ) -> Result<ChannelDto, TransportError> {
        validate_path_id(channel_id, "channel_id")?;
        let env: ChannelEnvelope = self.request_json(
            Method::PATCH,
            &format!("/v1/ui/channels/{channel_id}"),
            Some(req),
            None,
            "channels.update",
            false,
        )?;
        Ok(env.channel)
    }

    /// `DELETE /v1/ui/channels/{channel_id}`
    pub fn delete_channel(&self, channel_id: &str) -> Result<(), TransportError> {
        validate_path_id(channel_id, "channel_id")?;
        let _ = self.send_json_raw::<()>(
            Method::DELETE,
            &format!("/v1/ui/channels/{channel_id}"),
            None,
            None,
            "channels.delete",
            false,
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Messages & Keyset Cursor
    // -----------------------------------------------------------------------

    /// `GET /v1/ui/channels/{channel_id}/messages?before=...&after=...&limit=...`
    pub fn list_channel_messages_page(
        &self,
        channel_id: &str,
        query: &MessagePageQuery,
    ) -> Result<MessagePageDto, TransportError> {
        validate_path_id(channel_id, "channel_id")?;
        let qs = build_message_page_query(query)?;
        let path = if qs.is_empty() {
            format!("/v1/ui/channels/{channel_id}/messages")
        } else {
            format!("/v1/ui/channels/{channel_id}/messages?{qs}")
        };
        self.get_json(&path)
    }

    /// `POST /v1/ui/channels/{channel_id}/messages` with `Idempotency-Key` header,
    /// `model`, and `artifactIds`. Classifies timeout/disconnect as `OutcomeUnknown`.
    pub fn send_channel_message(
        &self,
        channel_id: &str,
        req: &SendMessageRequest,
    ) -> Result<SendMessageResponse, TransportError> {
        validate_path_id(channel_id, "channel_id")?;
        self.post_json(
            &format!("/v1/ui/channels/{channel_id}/messages"),
            req,
            req.idempotency_key.as_deref(),
            "messages.send",
            true,
        )
    }

    // -----------------------------------------------------------------------
    // Threads & Notes CRUD
    // -----------------------------------------------------------------------

    /// `GET /v1/ui/channels/{channel_id}/threads`
    pub fn list_channel_threads(&self, channel_id: &str) -> Result<Vec<ThreadDto>, TransportError> {
        validate_path_id(channel_id, "channel_id")?;
        let env: ItemsEnvelope<ThreadDto> =
            self.get_json(&format!("/v1/ui/channels/{channel_id}/threads"))?;
        Ok(env.items)
    }

    /// `POST /v1/ui/channels/{channel_id}/threads`
    pub fn create_thread(
        &self,
        channel_id: &str,
        req: &CreateThreadRequest,
    ) -> Result<ThreadDto, TransportError> {
        validate_path_id(channel_id, "channel_id")?;
        let env: ThreadEnvelope = self.post_json(
            &format!("/v1/ui/channels/{channel_id}/threads"),
            req,
            None,
            "threads.create",
            false,
        )?;
        Ok(env.thread)
    }

    /// `GET /v1/ui/threads/{thread_id}/messages?before=...&after=...&limit=...`
    pub fn list_thread_messages_page(
        &self,
        thread_id: &str,
        query: &MessagePageQuery,
    ) -> Result<MessagePageDto, TransportError> {
        validate_path_id(thread_id, "thread_id")?;
        let qs = build_message_page_query(query)?;
        let path = if qs.is_empty() {
            format!("/v1/ui/threads/{thread_id}/messages")
        } else {
            format!("/v1/ui/threads/{thread_id}/messages?{qs}")
        };
        self.get_json(&path)
    }

    /// `POST /v1/ui/threads/{thread_id}/messages`
    pub fn send_thread_message(
        &self,
        thread_id: &str,
        req: &SendMessageRequest,
    ) -> Result<SendMessageResponse, TransportError> {
        validate_path_id(thread_id, "thread_id")?;
        self.post_json(
            &format!("/v1/ui/threads/{thread_id}/messages"),
            req,
            req.idempotency_key.as_deref(),
            "threads.messages.send",
            true,
        )
    }

    /// `GET /v1/ui/notes?scopeKind=...&scopeId=...`
    pub fn list_notes(
        &self,
        scope_kind: &str,
        scope_id: &str,
    ) -> Result<Vec<NoteDto>, TransportError> {
        validate_path_id(scope_kind, "scope_kind")?;
        validate_path_id(scope_id, "scope_id")?;
        let env: ItemsEnvelope<NoteDto> = self.get_json(&format!(
            "/v1/ui/notes?scopeKind={scope_kind}&scopeId={scope_id}"
        ))?;
        Ok(env.items)
    }

    /// `POST /v1/ui/notes`
    pub fn create_note(&self, req: &CreateNoteRequest) -> Result<NoteDto, TransportError> {
        let env: NoteEnvelope = self.post_json("/v1/ui/notes", req, None, "notes.create", false)?;
        Ok(env.note)
    }

    /// `PATCH /v1/ui/notes/{note_id}`
    pub fn update_note(
        &self,
        note_id: &str,
        req: &UpdateNoteRequest,
    ) -> Result<NoteDto, TransportError> {
        validate_path_id(note_id, "note_id")?;
        let env: NoteEnvelope = self.request_json(
            Method::PATCH,
            &format!("/v1/ui/notes/{note_id}"),
            Some(req),
            None,
            "notes.update",
            false,
        )?;
        Ok(env.note)
    }

    /// `DELETE /v1/ui/notes/{note_id}`
    pub fn delete_note(&self, note_id: &str) -> Result<(), TransportError> {
        validate_path_id(note_id, "note_id")?;
        let _ = self.send_json_raw::<()>(
            Method::DELETE,
            &format!("/v1/ui/notes/{note_id}"),
            None,
            None,
            "notes.delete",
            false,
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Activity / Watches / Tasks / Approvals
    // -----------------------------------------------------------------------

    /// `GET /v1/ui/activity`
    pub fn get_activity(
        &self,
        filter: Option<&str>,
        limit: Option<usize>,
    ) -> Result<ActivityResponseDto, TransportError> {
        let filter_val = match filter {
            Some(f) if matches!(f, "all" | "running" | "watch" | "approval" | "completed") => f,
            Some(other) => {
                return Err(TransportError::InvalidPathSegment(format!(
                    "unsupported activity filter '{other}'"
                )));
            }
            None => "all",
        };
        let lim = limit.unwrap_or(100).clamp(1, 200);
        self.get_json(&format!("/v1/ui/activity?filter={filter_val}&limit={lim}"))
    }

    /// `GET /v1/watches`
    pub fn list_watches(&self) -> Result<Vec<WatchDto>, TransportError> {
        let env: ItemsEnvelope<WatchDto> = self.get_json("/v1/watches")?;
        Ok(env.items)
    }

    /// `POST /v1/watches`
    pub fn create_watch(&self, req: &CreateWatchRequest) -> Result<WatchDto, TransportError> {
        self.post_json("/v1/watches", req, None, "watches.create", false)
    }

    /// `POST /v1/watches/{watch_id}/{action}` (`pause` | `resume` | `retire` | `trigger`)
    pub fn control_watch(
        &self,
        watch_id: &str,
        action: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, TransportError> {
        validate_path_id(watch_id, "watch_id")?;
        if !matches!(action, "pause" | "resume" | "retire" | "trigger") {
            return Err(TransportError::InvalidPathSegment(format!(
                "unsupported watch action '{action}'"
            )));
        }
        self.post_json(
            &format!("/v1/watches/{watch_id}/{action}"),
            &serde_json::json!({}),
            idempotency_key,
            &format!("watches.{action}"),
            true,
        )
    }

    /// `DELETE /v1/watches/{watch_id}`
    pub fn delete_watch(&self, watch_id: &str) -> Result<(), TransportError> {
        validate_path_id(watch_id, "watch_id")?;
        let _ = self.send_json_raw::<()>(
            Method::DELETE,
            &format!("/v1/watches/{watch_id}"),
            None,
            None,
            "watches.delete",
            false,
        )?;
        Ok(())
    }

    /// `POST /v1/tasks/{task_id}/{action}` (`steer` | `cancel` | `pause` | `resume`)
    /// Sends `Idempotency-Key` and classifies timeout/disconnect as `OutcomeUnknown`.
    pub fn control_task(
        &self,
        task_id: &str,
        action: &str,
        req: &TaskControlRequest,
    ) -> Result<Value, TransportError> {
        validate_path_id(task_id, "task_id")?;
        if !matches!(action, "steer" | "cancel" | "pause" | "resume") {
            return Err(TransportError::InvalidPathSegment(format!(
                "unsupported task action '{action}'"
            )));
        }
        self.post_json(
            &format!("/v1/tasks/{task_id}/{action}"),
            req,
            Some(&req.idempotency_key),
            &format!("tasks.{action}"),
            true,
        )
    }

    /// `POST /v1/approvals/{approval_id}/decision` with `Idempotency-Key`.
    /// Timeout/disconnect is ALWAYS returned as `TransportError::OutcomeUnknown` so callers
    /// never blindly retry an approval decision.
    pub fn submit_approval_decision(
        &self,
        approval_id: &str,
        req: &ApprovalDecisionRequest,
    ) -> Result<ApprovalDecisionResponse, TransportError> {
        validate_path_id(approval_id, "approval_id")?;
        self.post_json(
            &format!("/v1/approvals/{approval_id}/decision"),
            req,
            Some(&req.idempotency_key),
            "approvals.decision",
            true,
        )
    }

    // -----------------------------------------------------------------------
    // Attachments 3-Step Upload & Authorized Download
    // -----------------------------------------------------------------------

    /// Fetches live multimodal upload limits and capabilities (`GET /v1/multimodal/capabilities`).
    pub fn get_multimodal_capabilities(&self) -> Result<MultimodalCapabilitiesDto, TransportError> {
        self.get_json("/v1/multimodal/capabilities")
    }

    /// Step 1: `POST /v1/multimodal/uploads`
    pub fn upload_attachment_init(
        &self,
        req: &AttachmentUploadInitRequest,
    ) -> Result<AttachmentUploadInitResponse, TransportError> {
        self.post_json(
            "/v1/multimodal/uploads",
            req,
            Some(&req.idempotency_key),
            "attachments.init",
            true,
        )
    }

    /// Step 2: `PUT /v1/multimodal/uploads/{upload_id}/chunks/{index}` with `X-Chunk-Sha256`.
    pub fn upload_attachment_chunk(
        &self,
        upload_id: &str,
        index: u32,
        chunk_bytes: &[u8],
    ) -> Result<AttachmentChunkAckDto, TransportError> {
        validate_path_id(upload_id, "upload_id")?;
        if chunk_bytes.is_empty() || chunk_bytes.len() > MAX_ATTACHMENT_CHUNK_BYTES {
            return Err(TransportError::Protocol(format!(
                "attachment chunk must be 1..={MAX_ATTACHMENT_CHUNK_BYTES} bytes"
            )));
        }
        let endpoint = format!("/v1/multimodal/uploads/{upload_id}/chunks/{index}");
        validate_product_endpoint_path(&endpoint)?;
        let chunk_sha = sha256_hex(chunk_bytes);

        let url = self.config.origin.url_for(&endpoint);
        let mut headers = self.build_request_headers(&Method::PUT, "application/json", None)?;
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        headers.insert(
            HeaderName::from_static("x-chunk-sha256"),
            HeaderValue::from_str(&chunk_sha)
                .map_err(|_| TransportError::Protocol("invalid chunk sha256 header".to_string()))?,
        );

        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .body(chunk_bytes.to_vec())
            .send()
            .map_err(|e| map_reqwest_error(e, "attachments.chunk", None, true))?;

        let status = resp.status().as_u16();
        let body = read_bounded_body(resp, self.config.max_response_bytes)?;
        if status == 413 {
            return Err(TransportError::HttpStatus {
                status: 413,
                code: Some("PAYLOAD_TOO_LARGE".to_string()),
                message: "upload chunk rejected with HTTP 413 (request body exceeded server or reverse-proxy limit such as Cloudflare)".to_string(),
            });
        }
        self.check_status_and_handle_auth(status, &body)?;
        serde_json::from_slice(&body)
            .map_err(|e| TransportError::Parse(redact_secret_text(&e.to_string())))
    }

    /// Step 3: `POST /v1/multimodal/uploads/{upload_id}/complete`
    pub fn upload_attachment_complete(
        &self,
        upload_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<AttachmentUploadCompleteResponse, TransportError> {
        validate_path_id(upload_id, "upload_id")?;
        self.post_json(
            &format!("/v1/multimodal/uploads/{upload_id}/complete"),
            &serde_json::json!({}),
            idempotency_key,
            "attachments.complete",
            true,
        )
    }

    /// Full 3-step attachment upload helper (`init` -> `chunk`s with SHA-256 -> `complete`),
    /// supporting server-advertised chunk size, idempotent chunk resume, and transient retry.
    pub fn upload_attachment_bytes(
        &self,
        file_name: &str,
        declared_media_type: &str,
        bytes: &[u8],
        idempotency_key: &str,
    ) -> Result<AttachmentUploadCompleteResponse, TransportError> {
        const MAX_CHUNK_ATTEMPTS: u32 = 3;
        if bytes.is_empty() {
            return Err(TransportError::Protocol(
                "cannot upload empty attachment".to_string(),
            ));
        }
        let total_sha = sha256_hex(bytes);
        let init = self.upload_attachment_init(&AttachmentUploadInitRequest {
            file_name: file_name.to_string(),
            declared_media_type: declared_media_type.to_string(),
            byte_length: bytes.len() as u64,
            sha256: total_sha,
            idempotency_key: idempotency_key.to_string(),
        })?;

        let chunk_size = init.effective_chunk_bytes();

        for (idx, chunk) in bytes.chunks(chunk_size).enumerate() {
            let idx_u32 = u32::try_from(idx).map_err(|_| {
                TransportError::Protocol("attachment exceeds maximum chunk count".to_string())
            })?;
            if init.is_chunk_received(idx_u32, chunk_size) {
                continue;
            }
            let mut attempt = 0u32;
            loop {
                attempt += 1;
                match self.upload_attachment_chunk(&init.upload_id, idx_u32, chunk) {
                    Ok(_) => break,
                    Err(err)
                        if attempt < MAX_CHUNK_ATTEMPTS
                            && is_retryable_upload_transport_error(&err) =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(
                            250 * u64::from(attempt),
                        ));
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        let mut complete_attempt = 0u32;
        loop {
            complete_attempt += 1;
            match self.upload_attachment_complete(&init.upload_id, Some(idempotency_key)) {
                Ok(done) => return Ok(done),
                Err(err)
                    if complete_attempt < MAX_CHUNK_ATTEMPTS
                        && is_retryable_upload_transport_error(&err) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(
                        250 * u64::from(complete_attempt),
                    ));
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Authorized download with strict size cap (`max_download_bytes`).
    /// `GET /v1/artifacts/generated/{artifact_id}/download`
    pub fn download_artifact(
        &self,
        artifact_id: &str,
    ) -> Result<DownloadedArtifact, TransportError> {
        validate_path_id(artifact_id, "artifact_id")?;
        let endpoint = format!("/v1/artifacts/generated/{artifact_id}/download");
        validate_product_endpoint_path(&endpoint)?;
        let url = self.config.origin.url_for(&endpoint);
        let headers = self.build_request_headers(&Method::GET, "*/*", None)?;

        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .map_err(|e| map_reqwest_error(e, "artifacts.download", None, false))?;

        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let bytes = read_bounded_body(resp, self.config.max_download_bytes)?;
        self.check_status_and_handle_auth(status, &bytes)?;
        Ok(DownloadedArtifact {
            content_type,
            bytes,
        })
    }

    // -----------------------------------------------------------------------
    // LLM Studio Gateway RPC (`/v1/ui/studio/*`)
    // -----------------------------------------------------------------------

    /// `GET /v1/ui/studio/state`
    pub fn get_studio_state(&self) -> Result<StudioStateDto, TransportError> {
        self.get_json("/v1/ui/studio/state")
    }

    /// `POST /v1/ui/studio/generate`
    pub fn studio_generate(
        &self,
        req: &StudioGenerateRequest,
    ) -> Result<StudioGenerateResponse, TransportError> {
        self.post_json(
            "/v1/ui/studio/generate",
            req,
            None,
            "studio.generate",
            false,
        )
    }

    /// `POST /v1/ui/studio/space-proposal` (read-only LLM Studio preview)
    pub fn studio_preview(
        &self,
        req: &StudioPreviewRequest,
    ) -> Result<StudioPreviewResponse, TransportError> {
        self.post_json(
            "/v1/ui/studio/space-proposal",
            req,
            None,
            "studio.preview",
            false,
        )
    }

    /// `POST /v1/ui/studio/releases/{release_id}/approve`
    pub fn studio_approve(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        validate_path_id(release_id, "release_id")?;
        self.post_json(
            &format!("/v1/ui/studio/releases/{release_id}/approve"),
            req,
            None,
            "studio.approve",
            true,
        )
    }

    /// `POST /v1/ui/studio/releases/{release_id}/install`
    pub fn studio_install(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        validate_path_id(release_id, "release_id")?;
        self.post_json(
            &format!("/v1/ui/studio/releases/{release_id}/install"),
            req,
            None,
            "studio.install",
            true,
        )
    }

    /// `POST /v1/ui/studio/releases/{release_id}/activate`
    pub fn studio_activate(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        validate_path_id(release_id, "release_id")?;
        self.post_json(
            &format!("/v1/ui/studio/releases/{release_id}/activate"),
            req,
            None,
            "studio.activate",
            true,
        )
    }

    /// `POST /v1/ui/studio/releases/{release_id}/revoke`
    pub fn studio_revoke(
        &self,
        release_id: &str,
        req: &StudioLifecycleRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        validate_path_id(release_id, "release_id")?;
        self.post_json(
            &format!("/v1/ui/studio/releases/{release_id}/revoke"),
            req,
            None,
            "studio.revoke",
            true,
        )
    }

    /// `POST /v1/ui/studio/rollback`
    pub fn studio_rollback(
        &self,
        req: &StudioRollbackRequest,
    ) -> Result<StudioReleaseActionResponse, TransportError> {
        self.post_json("/v1/ui/studio/rollback", req, None, "studio.rollback", true)
    }

    // -----------------------------------------------------------------------
    // Server-Mediated Remote Windows Device Management (`/v1/devices/*`)
    // -----------------------------------------------------------------------

    /// `GET /v1/devices/capabilities`
    pub fn get_device_capabilities(&self) -> Result<DeviceCapabilitiesDto, TransportError> {
        self.get_json(ROUTE_DEVICES_CAPABILITIES)
    }

    /// `GET /v1/devices`
    pub fn list_devices(&self) -> Result<DevicesListResponseDto, TransportError> {
        self.get_json(ROUTE_DEVICES)
    }

    /// `GET /v1/devices/{device_id}`
    pub fn get_device_detail(
        &self,
        device_id: &str,
    ) -> Result<DeviceDetailResponseDto, TransportError> {
        validate_path_id(device_id, "device_id")?;
        self.get_json(&format!("{ROUTE_DEVICES}/{device_id}"))
    }

    /// `POST /v1/devices/pair/start`
    pub fn start_device_pairing(
        &self,
        req: &DevicePairStartRequestDto,
        idempotency_key: Option<&str>,
    ) -> Result<DevicePairStartResponseDto, TransportError> {
        self.post_json(
            ROUTE_DEVICES_PAIR_START,
            req,
            idempotency_key,
            "device.pair.start",
            true,
        )
    }

    /// `POST /v1/devices/pair/attach`
    pub fn attach_device_pairing(
        &self,
        req: &DevicePairAttachRequestDto,
    ) -> Result<DevicePairAttachResponseDto, TransportError> {
        self.post_json(
            ROUTE_DEVICES_PAIR_ATTACH,
            req,
            None,
            "device.pair.attach",
            true,
        )
    }

    /// `POST /v1/devices/pair/approve`
    pub fn approve_device_pairing(
        &self,
        req: &DevicePairApproveRequestDto,
        idempotency_key: Option<&str>,
    ) -> Result<DevicePairApproveResponseDto, TransportError> {
        self.post_json(
            ROUTE_DEVICES_PAIR_APPROVE,
            req,
            idempotency_key,
            "device.pair.approve",
            true,
        )
    }

    /// `POST /v1/devices/{device_id}/consents`
    pub fn update_device_consent(
        &self,
        device_id: &str,
        req: &DeviceConsentUpdateRequestDto,
        idempotency_key: Option<&str>,
    ) -> Result<DeviceConsentEnvelopeDto, TransportError> {
        validate_path_id(device_id, "device_id")?;
        self.post_json(
            &format!("{ROUTE_DEVICES}/{device_id}/consents"),
            req,
            idempotency_key,
            "device.consent.update",
            true,
        )
    }

    /// `POST /v1/devices/{device_id}/pause`
    pub fn pause_device(
        &self,
        device_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<DeviceEnvelopeDto, TransportError> {
        validate_path_id(device_id, "device_id")?;
        self.request_json::<(), DeviceEnvelopeDto>(
            Method::POST,
            &format!("{ROUTE_DEVICES}/{device_id}/pause"),
            None,
            idempotency_key,
            "device.pause",
            true,
        )
    }

    /// `POST /v1/devices/{device_id}/resume`
    pub fn resume_device(
        &self,
        device_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<DeviceEnvelopeDto, TransportError> {
        validate_path_id(device_id, "device_id")?;
        self.request_json::<(), DeviceEnvelopeDto>(
            Method::POST,
            &format!("{ROUTE_DEVICES}/{device_id}/resume"),
            None,
            idempotency_key,
            "device.resume",
            true,
        )
    }

    /// `POST /v1/devices/{device_id}/emergency-stop`
    pub fn emergency_stop_device(
        &self,
        device_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<DeviceEnvelopeDto, TransportError> {
        validate_path_id(device_id, "device_id")?;
        self.request_json::<(), DeviceEnvelopeDto>(
            Method::POST,
            &format!("{ROUTE_DEVICES}/{device_id}/emergency-stop"),
            None,
            idempotency_key,
            "device.emergency_stop",
            true,
        )
    }

    /// `POST /v1/devices/{device_id}/revoke`
    pub fn revoke_device(
        &self,
        device_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<DeviceEnvelopeDto, TransportError> {
        validate_path_id(device_id, "device_id")?;
        self.request_json::<(), DeviceEnvelopeDto>(
            Method::POST,
            &format!("{ROUTE_DEVICES}/{device_id}/revoke"),
            None,
            idempotency_key,
            "device.revoke",
            true,
        )
    }

    /// `GET /v1/devices/{device_id}/dispatches`
    pub fn list_device_dispatches(
        &self,
        device_id: &str,
    ) -> Result<DeviceDispatchesResponseDto, TransportError> {
        validate_path_id(device_id, "device_id")?;
        self.get_json(&format!("{ROUTE_DEVICES}/{device_id}/dispatches"))
    }

    /// `POST /v1/tasks` — submits a server-orchestrated remote device task governed
    /// by Sentinel and server-side Approval (never direct device-to-device IPC).
    pub fn submit_remote_device_task(
        &self,
        req: &RemoteDeviceTaskSubmitRequestDto,
        idempotency_key: &str,
    ) -> Result<RemoteDeviceTaskSubmitResponseDto, TransportError> {
        self.post_json(
            ROUTE_TASKS,
            req,
            Some(idempotency_key),
            "device.task.submit",
            true,
        )
    }

    // -----------------------------------------------------------------------
    // CAMP-K Phase K2 Privacy Lifecycle (`/v1/privacy/*`)
    // -----------------------------------------------------------------------

    /// `GET /v1/privacy/inventory`
    pub fn get_privacy_inventory(&self) -> Result<PrivacyInventoryResponse, TransportError> {
        self.get_json(ROUTE_PRIVACY_INVENTORY)
    }

    /// `GET /v1/privacy/jobs`
    pub fn list_privacy_jobs(&self) -> Result<PrivacyJobsListResponse, TransportError> {
        self.get_json(ROUTE_PRIVACY_JOBS)
    }

    /// `POST /v1/privacy/dsar/export`
    pub fn request_dsar_export(
        &self,
        req: &DsarExportRequest,
        idempotency_key: Option<&str>,
    ) -> Result<DsarExportResponse, TransportError> {
        self.post_json(
            ROUTE_PRIVACY_DSAR_EXPORT,
            req,
            idempotency_key,
            "privacy.dsar.export",
            true,
        )
    }

    /// `POST /v1/privacy/erasure/preview`
    pub fn preview_privacy_erasure(
        &self,
        req: &ErasurePreviewRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ErasurePreviewResponse, TransportError> {
        self.post_json(
            ROUTE_PRIVACY_ERASURE_PREVIEW,
            req,
            idempotency_key,
            "privacy.erasure.preview",
            false,
        )
    }

    /// `POST /v1/privacy/erasure/{job_id}/confirm`
    ///
    /// Enforces two-step confirmation: rejects empty `confirm_token` and invalid `job_id`
    /// fail-closed before issuing any network request.
    pub fn confirm_privacy_erasure(
        &self,
        job_id: &str,
        req: &ErasureConfirmRequest,
        idempotency_key: Option<&str>,
    ) -> Result<ErasureConfirmResponse, TransportError> {
        validate_path_id(job_id, "job_id")?;
        if req.confirm_token.trim().is_empty() {
            return Err(TransportError::Protocol(
                "erasure confirmation requires a non-empty confirm_token from preview".to_string(),
            ));
        }
        self.post_json(
            &format!("/v1/privacy/erasure/{job_id}/confirm"),
            req,
            idempotency_key,
            "privacy.erasure.confirm",
            true,
        )
    }

    /// `GET /v1/privacy/legal-holds`
    pub fn list_privacy_legal_holds(&self) -> Result<LegalHoldsListResponse, TransportError> {
        self.get_json(ROUTE_PRIVACY_LEGAL_HOLDS)
    }

    /// `POST /v1/privacy/legal-holds`
    pub fn create_privacy_legal_hold(
        &self,
        req: &CreateLegalHoldRequest,
        idempotency_key: Option<&str>,
    ) -> Result<LegalHoldSummary, TransportError> {
        self.post_json(
            ROUTE_PRIVACY_LEGAL_HOLDS,
            req,
            idempotency_key,
            "privacy.legal_hold.create",
            true,
        )
    }

    /// `GET /v1/privacy/retention-policies`
    pub fn list_privacy_retention_policies(
        &self,
    ) -> Result<RetentionPoliciesListResponse, TransportError> {
        self.get_json(ROUTE_PRIVACY_RETENTION_POLICIES)
    }

    /// `PUT /v1/privacy/retention-policies`
    pub fn update_privacy_retention_policy(
        &self,
        req: &UpdateRetentionPolicyRequest,
        idempotency_key: Option<&str>,
    ) -> Result<RetentionPolicySummary, TransportError> {
        if !(PRIVACY_MIN_RETENTION_DAYS..=PRIVACY_MAX_RETENTION_DAYS).contains(&req.retention_days)
        {
            return Err(TransportError::Protocol(format!(
                "retention_days must be between {PRIVACY_MIN_RETENTION_DAYS} and {PRIVACY_MAX_RETENTION_DAYS}"
            )));
        }
        self.request_json(
            Method::PUT,
            ROUTE_PRIVACY_RETENTION_POLICIES,
            Some(req),
            idempotency_key,
            "privacy.retention_policy.update",
            true,
        )
    }

    /// `GET /v1/privacy/jobs/{job_id}`
    pub fn get_privacy_job(
        &self,
        job_id: &str,
    ) -> Result<PrivacyJobDetailResponse, TransportError> {
        validate_path_id(job_id, "job_id")?;
        self.get_json(&format!("{ROUTE_PRIVACY_JOBS}/{job_id}"))
    }

    /// `POST /v1/privacy/dsar/{job_id}/cancel`
    pub fn cancel_dsar_export(
        &self,
        job_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<DsarCancelResponse, TransportError> {
        validate_path_id(job_id, "job_id")?;
        let empty = serde_json::json!({});
        self.post_json(
            &format!("/v1/privacy/dsar/{job_id}/cancel"),
            &empty,
            idempotency_key,
            "privacy.dsar.cancel",
            true,
        )
    }

    /// `GET /v1/privacy/dsar/{job_id}/download`
    pub fn download_dsar_export(
        &self,
        job_id: &str,
    ) -> Result<DsarDownloadResponse, TransportError> {
        validate_path_id(job_id, "job_id")?;
        self.get_json(&format!("/v1/privacy/dsar/{job_id}/download"))
    }

    /// `POST /v1/privacy/erasure/{job_id}/resume`
    pub fn retry_privacy_erasure(
        &self,
        job_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<ErasureConfirmResponse, TransportError> {
        validate_path_id(job_id, "job_id")?;
        let empty = serde_json::json!({});
        self.post_json(
            &format!("/v1/privacy/erasure/{job_id}/resume"),
            &empty,
            idempotency_key,
            "privacy.erasure.retry",
            true,
        )
    }

    /// `POST /v1/privacy/legal-holds/{hold_id}/release`
    pub fn release_privacy_legal_hold(
        &self,
        hold_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<ReleaseLegalHoldResponse, TransportError> {
        validate_path_id(hold_id, "hold_id")?;
        let empty = serde_json::json!({});
        self.post_json(
            &format!("{ROUTE_PRIVACY_LEGAL_HOLDS}/{hold_id}/release"),
            &empty,
            idempotency_key,
            "privacy.legal_hold.release",
            true,
        )
    }

    /// `POST /v1/privacy/retention-gc/run`
    pub fn run_privacy_retention_gc(
        &self,
        req: &RunRetentionGcRequest,
        idempotency_key: Option<&str>,
    ) -> Result<RunRetentionGcResponse, TransportError> {
        self.post_json(
            ROUTE_PRIVACY_RETENTION_GC_RUN,
            req,
            idempotency_key,
            "privacy.retention_gc.run",
            true,
        )
    }

    // -----------------------------------------------------------------------
    // Browser Live Observation & Takeover (`/v1/browser/sessions/*`)
    // -----------------------------------------------------------------------

    /// `GET /v1/browser/sessions/{session_id}/live-observation`
    pub fn get_live_observation_status(
        &self,
        session_id: &str,
    ) -> Result<crate::observe_ws::LiveObservationStatusDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.get_json(&format!(
            "/v1/browser/sessions/{session_id}/live-observation"
        ))
    }

    /// `GET /v1/browser/sessions/{session_id}/observation`
    pub fn get_browser_observation(&self, session_id: &str) -> Result<Value, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.get_json(&format!("/v1/browser/sessions/{session_id}/observation"))
    }

    /// `POST /v1/browser/sessions/{session_id}/observations`
    pub fn create_observation(
        &self,
        session_id: &str,
        req: &crate::observe_ws::CreateObservationRequestDto,
        idempotency_key: Option<&str>,
    ) -> Result<crate::observe_ws::CreateObservationResponseDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/observations"),
            req,
            idempotency_key,
            "browser.observe.create",
            true,
        )
    }

    /// `GET /v1/browser/sessions/{session_id}/observations/{subscription_id}`
    pub fn get_observation_subscription(
        &self,
        session_id: &str,
        subscription_id: &str,
    ) -> Result<crate::observe_ws::ObservationSubscriptionDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        validate_path_id(subscription_id, "subscription_id")?;
        self.get_json(&format!(
            "/v1/browser/sessions/{session_id}/observations/{subscription_id}"
        ))
    }

    /// `POST /v1/browser/sessions/{session_id}/observations/{subscription_id}/tab`
    pub fn switch_observation_tab(
        &self,
        session_id: &str,
        subscription_id: &str,
        tab_id: &str,
    ) -> Result<crate::observe_ws::SwitchObservationTabResponseDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        validate_path_id(subscription_id, "subscription_id")?;
        let req = crate::observe_ws::SwitchObservationTabRequestDto {
            tab_id: tab_id.to_string(),
        };
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/observations/{subscription_id}/tab"),
            &req,
            None,
            "browser.observe.switch_tab",
            false,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/observations/{subscription_id}/close`
    pub fn close_observation(
        &self,
        session_id: &str,
        subscription_id: &str,
    ) -> Result<crate::observe_ws::CloseObservationResponseDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        validate_path_id(subscription_id, "subscription_id")?;
        let empty = serde_json::json!({});
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/observations/{subscription_id}/close"),
            &empty,
            None,
            "browser.observe.close",
            false,
        )
    }

    /// Builds the `wss://` (or loopback `ws://`) URL for
    /// `WS /v1/browser/sessions/{session_id}/observations/{subscription_id}/frames`
    /// without embedding any credentials in the query string.
    pub fn observe_frames_ws_url(
        &self,
        session_id: &str,
        subscription_id: &str,
    ) -> Result<String, TransportError> {
        validate_path_id(session_id, "session_id")?;
        validate_path_id(subscription_id, "subscription_id")?;
        let http_url = self.config.origin.url_for(&format!(
            "/v1/browser/sessions/{session_id}/observations/{subscription_id}/frames"
        ));
        let ws_url = if let Some(rest) = http_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = http_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            return Err(TransportError::InvalidOrigin(
                "cannot derive observe WebSocket URL from non-HTTP origin".to_string(),
            ));
        };
        crate::observe_ws::ObserveWsSubprotocolHeader::validate_ws_url(&ws_url)?;
        Ok(ws_url)
    }

    /// `GET /v1/browser/sessions/{session_id}/takeover/status`
    pub fn get_takeover_status(
        &self,
        session_id: &str,
    ) -> Result<crate::observe_ws::TakeoverStatusDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.get_json(&format!(
            "/v1/browser/sessions/{session_id}/takeover/status"
        ))
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/ticket`
    pub fn issue_takeover_ticket(
        &self,
        session_id: &str,
        req: &crate::observe_ws::IssueTakeoverTicketRequestDto,
    ) -> Result<crate::observe_ws::IssueTakeoverTicketResponseDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/ticket"),
            req,
            None,
            "browser.takeover.ticket",
            false,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/redeem`
    pub fn redeem_takeover_ticket(
        &self,
        session_id: &str,
        req: &crate::observe_ws::RedeemTakeoverTicketRequestDto,
    ) -> Result<crate::observe_ws::RedeemTakeoverTicketResponseDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/redeem"),
            req,
            None,
            "browser.takeover.redeem",
            false,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/input`
    pub fn forward_takeover_input(
        &self,
        session_id: &str,
        req: &crate::observe_ws::TakeoverInputRequestDto,
    ) -> Result<crate::observe_ws::TakeoverInputResponseDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/input"),
            req,
            req.idempotency_key.as_deref(),
            "browser.takeover.input",
            true,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/handback`
    pub fn handback_takeover_control(
        &self,
        session_id: &str,
        req: &crate::observe_ws::TakeoverHandbackRequestDto,
    ) -> Result<crate::observe_ws::TakeoverHandbackResponseDto, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/handback"),
            req,
            None,
            "browser.takeover.handback",
            false,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/start`
    pub fn start_takeover(&self, session_id: &str, body: &Value) -> Result<Value, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/start"),
            body,
            None,
            "browser.takeover.start",
            false,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/authenticate`
    pub fn authenticate_takeover(
        &self,
        session_id: &str,
        body: &Value,
    ) -> Result<Value, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/authenticate"),
            body,
            None,
            "browser.takeover.authenticate",
            false,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/complete`
    pub fn complete_takeover(
        &self,
        session_id: &str,
        body: &Value,
    ) -> Result<Value, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/complete"),
            body,
            None,
            "browser.takeover.complete",
            false,
        )
    }

    /// `POST /v1/browser/sessions/{session_id}/takeover/abort`
    pub fn abort_takeover(&self, session_id: &str, body: &Value) -> Result<Value, TransportError> {
        validate_path_id(session_id, "session_id")?;
        self.post_json(
            &format!("/v1/browser/sessions/{session_id}/takeover/abort"),
            body,
            None,
            "browser.takeover.abort",
            false,
        )
    }

    // -----------------------------------------------------------------------
    // CAMP-C R16-08 Autonomy APIs: Persistent Goals, Schedules, Campaigns
    // -----------------------------------------------------------------------

    /// `GET /v1/goals`
    pub fn list_goals(
        &self,
        state: Option<&str>,
        limit: Option<u32>,
    ) -> Result<GoalsListResponseDto, TransportError> {
        let mut params: Vec<String> = Vec::new();
        if let Some(st) = state.filter(|s| !s.is_empty()) {
            validate_path_id(st, "state")?;
            params.push(format!("state={st}"));
        }
        if let Some(lim) = limit {
            params.push(format!("limit={}", lim.clamp(1, 200)));
        }
        let endpoint = if params.is_empty() {
            ROUTE_GOALS.to_string()
        } else {
            format!("{ROUTE_GOALS}?{}", params.join("&"))
        };
        self.get_json(&endpoint)
    }

    /// `POST /v1/goals`
    pub fn create_goal(&self, req: &CreateGoalRequestDto) -> Result<GoalDto, TransportError> {
        self.post_json(ROUTE_GOALS, req, None, "goals.create", true)
    }

    /// `PATCH /v1/goals/{goal_id}` with optimistic concurrency (`expected_revision`).
    /// Maps HTTP 409 Conflict to [`TransportError::RevisionConflict`].
    pub fn revise_goal(
        &self,
        goal_id: &str,
        req: &ReviseGoalRequestDto,
    ) -> Result<GoalDto, TransportError> {
        validate_path_id(goal_id, "goal_id")?;
        self.request_json(
            Method::PATCH,
            &route_goal(goal_id).map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            Some(req),
            None,
            "goals.revise",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "goal", goal_id, Some(u64::from(req.expected_revision)))
        })
    }

    /// `POST /v1/goals/{goal_id}/steer` with optimistic concurrency (`expected_revision`).
    /// Maps HTTP 409 Conflict to [`TransportError::RevisionConflict`].
    pub fn steer_goal(
        &self,
        goal_id: &str,
        req: &SteerGoalRequestDto,
    ) -> Result<GoalDto, TransportError> {
        validate_path_id(goal_id, "goal_id")?;
        self.post_json(
            &route_goal_action(goal_id, "steer")
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            req,
            None,
            "goals.steer",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "goal", goal_id, Some(u64::from(req.expected_revision)))
        })
    }

    /// `POST /v1/goals/{goal_id}/pause`
    pub fn pause_goal(&self, goal_id: &str) -> Result<GoalPauseResponseDto, TransportError> {
        validate_path_id(goal_id, "goal_id")?;
        let empty = serde_json::json!({});
        self.post_json(
            &route_goal_action(goal_id, "pause")
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            &empty,
            None,
            "goals.pause",
            true,
        )
    }

    /// `POST /v1/goals/{goal_id}/resume`
    pub fn resume_goal(&self, goal_id: &str) -> Result<GoalResumeResponseDto, TransportError> {
        validate_path_id(goal_id, "goal_id")?;
        let empty = serde_json::json!({});
        self.post_json(
            &route_goal_action(goal_id, "resume")
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            &empty,
            None,
            "goals.resume",
            true,
        )
    }

    /// `POST /v1/goals/{goal_id}/cancel`
    pub fn cancel_goal(&self, goal_id: &str) -> Result<GoalCancelResponseDto, TransportError> {
        validate_path_id(goal_id, "goal_id")?;
        let empty = serde_json::json!({});
        self.post_json(
            &route_goal_action(goal_id, "cancel")
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            &empty,
            None,
            "goals.cancel",
            true,
        )
    }

    /// `GET /v1/schedules`
    pub fn list_schedules(
        &self,
        enabled: Option<bool>,
        limit: Option<u32>,
    ) -> Result<SchedulesListResponseDto, TransportError> {
        let mut params: Vec<String> = Vec::new();
        if let Some(en) = enabled {
            params.push(format!("enabled={en}"));
        }
        if let Some(lim) = limit {
            params.push(format!("limit={}", lim.clamp(1, 200)));
        }
        let endpoint = if params.is_empty() {
            ROUTE_SCHEDULES.to_string()
        } else {
            format!("{ROUTE_SCHEDULES}?{}", params.join("&"))
        };
        self.get_json(&endpoint)
    }

    /// `POST /v1/schedules`
    pub fn create_schedule(
        &self,
        req: &CreateScheduleRequestDto,
        idempotency_key: Option<&str>,
    ) -> Result<ScheduleDto, TransportError> {
        self.post_json(
            ROUTE_SCHEDULES,
            req,
            idempotency_key,
            "schedules.create",
            true,
        )
    }

    /// `PATCH /v1/schedules/{schedule_id}` with `If-Match: "<expected_record_version>"` CAS header.
    /// Maps HTTP 409 Conflict to [`TransportError::RevisionConflict`].
    pub fn patch_schedule(
        &self,
        schedule_id: &str,
        expected_record_version: u64,
        req: &UpdateScheduleRequestDto,
    ) -> Result<ScheduleDto, TransportError> {
        validate_path_id(schedule_id, "schedule_id")?;
        let if_match = format!("\"{expected_record_version}\"");
        self.request_json_with_if_match(
            Method::PATCH,
            &route_schedule(schedule_id)
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            Some(req),
            None,
            Some(&if_match),
            "schedules.patch",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "schedule", schedule_id, Some(expected_record_version))
        })
    }

    /// `POST /v1/schedules/{schedule_id}/pause` with `If-Match` CAS header.
    pub fn pause_schedule(
        &self,
        schedule_id: &str,
        expected_record_version: u64,
    ) -> Result<ScheduleDto, TransportError> {
        validate_path_id(schedule_id, "schedule_id")?;
        let if_match = format!("\"{expected_record_version}\"");
        let empty = serde_json::json!({});
        self.request_json_with_if_match(
            Method::POST,
            &route_schedule_action(schedule_id, "pause")
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            Some(&empty),
            None,
            Some(&if_match),
            "schedules.pause",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "schedule", schedule_id, Some(expected_record_version))
        })
    }

    /// `POST /v1/schedules/{schedule_id}/resume` with `If-Match` CAS header.
    pub fn resume_schedule(
        &self,
        schedule_id: &str,
        expected_record_version: u64,
    ) -> Result<ScheduleDto, TransportError> {
        validate_path_id(schedule_id, "schedule_id")?;
        let if_match = format!("\"{expected_record_version}\"");
        let empty = serde_json::json!({});
        self.request_json_with_if_match(
            Method::POST,
            &route_schedule_action(schedule_id, "resume")
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            Some(&empty),
            None,
            Some(&if_match),
            "schedules.resume",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "schedule", schedule_id, Some(expected_record_version))
        })
    }

    /// `POST /v1/schedules/{schedule_id}/disable` with `If-Match` CAS header.
    pub fn disable_schedule(
        &self,
        schedule_id: &str,
        expected_record_version: u64,
    ) -> Result<ScheduleDto, TransportError> {
        validate_path_id(schedule_id, "schedule_id")?;
        let if_match = format!("\"{expected_record_version}\"");
        let empty = serde_json::json!({});
        self.request_json_with_if_match(
            Method::POST,
            &route_schedule_action(schedule_id, "disable")
                .map_err(|e| TransportError::InvalidPathSegment(e.to_string()))?,
            Some(&empty),
            None,
            Some(&if_match),
            "schedules.disable",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "schedule", schedule_id, Some(expected_record_version))
        })
    }

    /// `GET /v1/campaigns`
    pub fn list_campaigns(
        &self,
        limit: Option<u32>,
    ) -> Result<CampaignsListResponseDto, TransportError> {
        let endpoint = match limit {
            Some(lim) => format!("{ROUTE_CAMPAIGNS}?limit={}", lim.clamp(1, 200)),
            None => ROUTE_CAMPAIGNS.to_string(),
        };
        self.get_json(&endpoint)
    }

    /// `GET /v1/campaigns/{campaign_id}`
    pub fn get_campaign(
        &self,
        campaign_id: &str,
    ) -> Result<CampaignDetailResponseDto, TransportError> {
        validate_path_id(campaign_id, "campaign_id")?;
        self.get_json(&route_campaign(campaign_id))
    }

    /// `POST /v1/campaigns`
    pub fn create_campaign(
        &self,
        req: &CreateCampaignRequestDto,
    ) -> Result<CampaignControlResponseDto, TransportError> {
        self.post_json(ROUTE_CAMPAIGNS, req, None, "campaigns.create", true)
    }

    /// `POST /v1/campaigns/{campaign_id}/pause`
    pub fn pause_campaign(
        &self,
        campaign_id: &str,
        expected_control_version: u64,
    ) -> Result<CampaignControlResponseDto, TransportError> {
        validate_path_id(campaign_id, "campaign_id")?;
        let body = CampaignControlRequestDto {
            expected_control_version,
            command_id: None,
        };
        self.post_json(
            &route_campaign_action(campaign_id, "pause"),
            &body,
            None,
            "campaigns.pause",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "campaign", campaign_id, Some(expected_control_version))
        })
    }

    /// `POST /v1/campaigns/{campaign_id}/resume`
    pub fn resume_campaign(
        &self,
        campaign_id: &str,
        expected_control_version: u64,
    ) -> Result<CampaignControlResponseDto, TransportError> {
        validate_path_id(campaign_id, "campaign_id")?;
        let body = CampaignControlRequestDto {
            expected_control_version,
            command_id: None,
        };
        self.post_json(
            &route_campaign_action(campaign_id, "resume"),
            &body,
            None,
            "campaigns.resume",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "campaign", campaign_id, Some(expected_control_version))
        })
    }

    /// `POST /v1/campaigns/{campaign_id}/stop` (cancels/stops campaign execution)
    pub fn cancel_campaign(
        &self,
        campaign_id: &str,
        expected_control_version: u64,
    ) -> Result<CampaignControlResponseDto, TransportError> {
        validate_path_id(campaign_id, "campaign_id")?;
        let body = CampaignControlRequestDto {
            expected_control_version,
            command_id: None,
        };
        self.post_json(
            &route_campaign_action(campaign_id, "stop"),
            &body,
            None,
            "campaigns.cancel",
            true,
        )
        .map_err(|err| {
            map_revision_conflict(err, "campaign", campaign_id, Some(expected_control_version))
        })
    }

    // -----------------------------------------------------------------------
    // Durable SSE Stream (`/v1/ui/channels/{channel_id}/stream`)
    // -----------------------------------------------------------------------

    /// Opens a durable SSE stream for `channel_id`, sending `Last-Event-ID` and `afterCursor`.
    /// Returns `Err(TransportError::CursorExpired410 { .. })` when the server responds with HTTP 410 Gone.
    pub fn open_channel_sse(
        &self,
        channel_id: &str,
        thread_id: Option<&str>,
        task_id: Option<&str>,
        state: DurableSseState,
    ) -> Result<ProductSseStream, TransportError> {
        let endpoint = state.build_channel_stream_endpoint(channel_id, thread_id, task_id)?;
        validate_product_endpoint_path(&endpoint)?;
        let url = self.config.origin.url_for(&endpoint);
        let mut headers = self.build_request_headers(&Method::GET, "text/event-stream", None)?;
        if let Some(last_id) = state.last_event_id() {
            if last_id.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                return Err(TransportError::Protocol(
                    "Last-Event-ID contains invalid control characters".to_string(),
                ));
            }
            headers.insert(
                HeaderName::from_static("last-event-id"),
                HeaderValue::from_str(last_id).map_err(|_| {
                    TransportError::Protocol("invalid Last-Event-ID header".to_string())
                })?,
            );
        }

        let resp = self
            .sse_http
            .get(&url)
            .headers(headers)
            .send()
            .map_err(|e| map_reqwest_error(e, "sse.open", None, false))?;

        let status = resp.status().as_u16();
        if status == 410 {
            let body = read_bounded_body(resp, 64 * 1024).unwrap_or_default();
            let msg: String = String::from_utf8_lossy(&body).chars().take(256).collect();
            return Err(TransportError::CursorExpired410 {
                last_event_id: state.last_event_id().map(ToString::to_string),
                message: redact_secret_text(&msg),
            });
        }
        if !(200..300).contains(&status) {
            let body = read_bounded_body(resp, 64 * 1024).unwrap_or_default();
            self.check_status_and_handle_auth(status, &body)?;
            return Err(TransportError::HttpStatus {
                status,
                code: None,
                message: format!("unexpected non-2xx SSE status {status}"),
            });
        }

        if let Some(ct) = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            && !ct.to_ascii_lowercase().contains("text/event-stream")
        {
            return Err(TransportError::Protocol(format!(
                "expected text/event-stream content-type, got '{ct}'"
            )));
        }

        Ok(ProductSseStream::new(resp, state))
    }

    // -----------------------------------------------------------------------
    // Internal HTTP execution helpers
    // -----------------------------------------------------------------------

    /// Executes a canonical public Workspace Hub HTTP request (`GET`, `POST`, `DELETE`, `PATCH`)
    /// returning the raw HTTP status code and UTF-8 response body without treating 4xx/5xx as
    /// transport panics, so callers can reflect authoritative server outcomes fail-closed.
    pub fn execute_workspace_hub_request(
        &self,
        method: &str,
        endpoint_and_query: &str,
        body_json: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<(u16, String), TransportError> {
        validate_product_endpoint_path(endpoint_and_query)?;
        let http_method = Method::from_bytes(method.trim().as_bytes())
            .map_err(|_| TransportError::Protocol(format!("invalid HTTP method: {method}")))?;
        let side_effectful = !matches!(http_method, Method::GET | Method::HEAD);
        let url = self.config.origin.url_for(endpoint_and_query);
        let headers =
            self.build_request_headers(&http_method, "application/json", idempotency_key)?;
        let mut builder = self.http.request(http_method, &url).headers(headers);
        if let Some(payload) = body_json {
            builder = builder
                .header(CONTENT_TYPE, "application/json")
                .body(payload.as_bytes().to_vec());
        }
        let resp = builder.send().map_err(|e| {
            map_reqwest_error(e, "workspace_hub.request", idempotency_key, side_effectful)
        })?;
        let status = resp.status().as_u16();
        let resp_body = match read_bounded_body(resp, self.config.max_response_bytes) {
            Ok(b) => b,
            Err(TransportError::Io(msg)) if side_effectful => {
                return Err(TransportError::OutcomeUnknown {
                    operation: "workspace_hub.request".to_string(),
                    idempotency_key: idempotency_key.map(ToString::to_string),
                    message: msg,
                });
            }
            Err(other) => return Err(other),
        };
        let text = String::from_utf8_lossy(&resp_body).into_owned();
        Ok((status, text))
    }

    pub fn get_json<T: DeserializeOwned>(
        &self,
        endpoint_and_query: &str,
    ) -> Result<T, TransportError> {
        self.request_json::<(), T>(
            Method::GET,
            endpoint_and_query,
            None,
            None,
            "http.get",
            false,
        )
    }

    pub(crate) fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        endpoint_and_query: &str,
        body: &B,
        idempotency_key: Option<&str>,
        operation: &str,
        side_effectful: bool,
    ) -> Result<T, TransportError> {
        self.request_json(
            Method::POST,
            endpoint_and_query,
            Some(body),
            idempotency_key,
            operation,
            side_effectful,
        )
    }

    fn request_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        endpoint_and_query: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
        operation: &str,
        side_effectful: bool,
    ) -> Result<T, TransportError> {
        self.request_json_with_if_match(
            method,
            endpoint_and_query,
            body,
            idempotency_key,
            None,
            operation,
            side_effectful,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_json_with_if_match<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        endpoint_and_query: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
        if_match: Option<&str>,
        operation: &str,
        side_effectful: bool,
    ) -> Result<T, TransportError> {
        let (_, resp_bytes) = self.send_json_raw_with_if_match(
            method,
            endpoint_and_query,
            body,
            idempotency_key,
            if_match,
            operation,
            side_effectful,
        )?;
        serde_json::from_slice::<T>(&resp_bytes)
            .map_err(|e| TransportError::Parse(redact_secret_text(&e.to_string())))
    }

    fn send_json_raw<B: Serialize>(
        &self,
        method: Method,
        endpoint_and_query: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
        operation: &str,
        side_effectful: bool,
    ) -> Result<(HeaderMap, Vec<u8>), TransportError> {
        self.send_json_raw_with_if_match(
            method,
            endpoint_and_query,
            body,
            idempotency_key,
            None,
            operation,
            side_effectful,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn send_json_raw_with_if_match<B: Serialize>(
        &self,
        method: Method,
        endpoint_and_query: &str,
        body: Option<&B>,
        idempotency_key: Option<&str>,
        if_match: Option<&str>,
        operation: &str,
        side_effectful: bool,
    ) -> Result<(HeaderMap, Vec<u8>), TransportError> {
        validate_product_endpoint_path(endpoint_and_query)?;
        let url = self.config.origin.url_for(endpoint_and_query);
        let mut headers =
            self.build_request_headers(&method, "application/json", idempotency_key)?;
        if let Some(etag) = if_match {
            if etag.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                return Err(TransportError::Protocol(
                    "If-Match header contains invalid control characters".to_string(),
                ));
            }
            headers.insert(
                HeaderName::from_static("if-match"),
                HeaderValue::from_str(etag)
                    .map_err(|_| TransportError::Protocol("invalid If-Match header".to_string()))?,
            );
        }

        let mut builder = self.http.request(method, &url).headers(headers);
        if let Some(payload) = body {
            let encoded = serde_json::to_vec(payload)
                .map_err(|e| TransportError::Protocol(redact_secret_text(&e.to_string())))?;
            builder = builder
                .header(CONTENT_TYPE, "application/json")
                .body(encoded);
        }

        let resp = builder
            .send()
            .map_err(|e| map_reqwest_error(e, operation, idempotency_key, side_effectful))?;

        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();
        let resp_body = match read_bounded_body(resp, self.config.max_response_bytes) {
            Ok(b) => b,
            Err(TransportError::Io(msg)) if side_effectful => {
                return Err(TransportError::OutcomeUnknown {
                    operation: operation.to_string(),
                    idempotency_key: idempotency_key.map(ToString::to_string),
                    message: msg,
                });
            }
            Err(other) => return Err(other),
        };

        self.check_status_and_handle_auth(status, &resp_body)?;
        Ok((resp_headers, resp_body))
    }

    fn build_request_headers(
        &self,
        method: &Method,
        accept: &str,
        idempotency_key: Option<&str>,
    ) -> Result<HeaderMap, TransportError> {
        if accept.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(TransportError::Protocol(
                "Accept header contains invalid control characters".to_string(),
            ));
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_str(accept)
                .map_err(|_| TransportError::Protocol("invalid Accept header".to_string()))?,
        );

        let is_mutation = matches!(
            *method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        if is_mutation {
            headers.insert(
                ORIGIN,
                HeaderValue::from_str(self.config.origin.origin()).map_err(|_| {
                    TransportError::InvalidOrigin("invalid Origin header".to_string())
                })?,
            );
        }

        if let Some(key) = idempotency_key {
            if key.is_empty()
                || key.len() > 128
                || key.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(TransportError::Protocol(
                    "invalid Idempotency-Key header".to_string(),
                ));
            }
            headers.insert(
                HeaderName::from_static("idempotency-key"),
                HeaderValue::from_str(key).map_err(|_| {
                    TransportError::Protocol("invalid Idempotency-Key header".to_string())
                })?,
            );
        }

        let creds = self
            .credentials
            .read()
            .map_err(|_| TransportError::Protocol("credentials lock poisoned".to_string()))?;
        match &*creds {
            AuthCredentials::None => {}
            AuthCredentials::Bearer(tok) => {
                let val = HeaderValue::from_str(&format!("Bearer {}", tok.expose()))
                    .map_err(|_| TransportError::Protocol("invalid Bearer header".to_string()))?;
                headers.insert(AUTHORIZATION, val);
            }
            AuthCredentials::SessionCookie { cookie, csrf_token } => {
                let cval = HeaderValue::from_str(cookie.expose())
                    .map_err(|_| TransportError::Protocol("invalid Cookie header".to_string()))?;
                headers.insert(COOKIE, cval);
                if let Some(csrf) = csrf_token {
                    let tval = HeaderValue::from_str(csrf.expose()).map_err(|_| {
                        TransportError::Protocol("invalid X-CSRF-Token header".to_string())
                    })?;
                    headers.insert(HeaderName::from_static("x-csrf-token"), tval);
                }
            }
        }

        Ok(headers)
    }

    fn check_status_and_handle_auth(&self, status: u16, body: &[u8]) -> Result<(), TransportError> {
        if (200..300).contains(&status) {
            return Ok(());
        }
        let (code, message) = parse_error_body(body);

        // Session expiration / scope revocation -> purge in-memory & SecretStore credentials.
        let should_purge = match status {
            401 => true,
            403 => !TransportError::is_non_revoking_forbidden_code(code.as_deref()),
            _ => false,
        };
        if should_purge {
            self.purge_credentials();
        }

        Err(TransportError::HttpStatus {
            status,
            code,
            message: redact_secret_text(&message),
        })
    }
}

fn is_retryable_upload_transport_error(err: &TransportError) -> bool {
    match err {
        TransportError::Io(_) | TransportError::OutcomeUnknown { .. } => true,
        TransportError::HttpStatus { status, .. } => *status == 429 || (500..=599).contains(status),
        _ => false,
    }
}

fn build_reqwest_client(
    config: &ProductClientConfig,
    include_overall_timeout: bool,
) -> Result<Client, TransportError> {
    let origin_for_redirect = config.origin.clone();
    let redirect_policy_cfg = config.redirect_policy;

    let reqwest_redirect = reqwest::redirect::Policy::custom(move |attempt| {
        let target = attempt.url();
        let target_scheme = target.scheme();
        let target_host = target.host_str().unwrap_or("");
        let target_port = target.port_or_known_default().unwrap_or(0);
        let target_origin = format!("{target_scheme}://{target_host}:{target_port}");

        match redirect_policy_cfg {
            RedirectPolicy::Forbid => attempt.error(RedirectBlockedError {
                from_origin: origin_for_redirect.origin().to_string(),
                to_origin: target_origin,
            }),
            RedirectPolicy::SameOriginOnly { max_redirects } => {
                if !origin_for_redirect.same_origin(target_scheme, target_host, target_port) {
                    return attempt.error(RedirectBlockedError {
                        from_origin: origin_for_redirect.origin().to_string(),
                        to_origin: target_origin,
                    });
                }
                if attempt.previous().len() >= max_redirects {
                    return attempt.stop();
                }
                attempt.follow()
            }
        }
    });

    // TLS certificate & hostname verification are ALWAYS enabled (rustls-tls + native roots,
    // fail-closed). Never calls danger_accept_invalid_certs or danger_accept_invalid_hostnames.
    let mut builder = Client::builder()
        .use_rustls_tls()
        .https_only(config.origin.is_https())
        .connect_timeout(config.connect_timeout)
        .redirect(reqwest_redirect)
        .user_agent("aiagent-client-product/0.1.0");

    if include_overall_timeout {
        builder = builder.timeout(config.overall_timeout);
    }

    match &config.tls_trust_policy {
        TlsTrustPolicy::SystemRoots => {}
        TlsTrustPolicy::ExplicitCaPem { pem_bytes } => {
            let certs = parse_explicit_ca_pem_bundle(pem_bytes)?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
    }

    builder
        .build()
        .map_err(|e| TransportError::TlsError(redact_secret_text(&e.to_string())))
}

fn read_bounded_body(mut resp: Response, limit_bytes: usize) -> Result<Vec<u8>, TransportError> {
    if let Some(cl) = resp.content_length()
        && cl > limit_bytes as u64
    {
        return Err(TransportError::ResponseTooLarge { limit_bytes });
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = resp.read(&mut buf).map_err(TransportError::io)?;
        if n == 0 {
            break;
        }
        if n > limit_bytes.saturating_sub(out.len()) {
            return Err(TransportError::ResponseTooLarge { limit_bytes });
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn parse_explicit_ca_pem_bundle(
    pem_bytes: &[u8],
) -> Result<Vec<reqwest::Certificate>, TransportError> {
    if pem_bytes.is_empty() {
        return Err(TransportError::TlsError(
            "invalid explicit CA PEM bundle: empty payload".to_string(),
        ));
    }
    let pem_str = std::str::from_utf8(pem_bytes).map_err(|_| {
        TransportError::TlsError("invalid explicit CA PEM bundle: non-UTF-8 content".to_string())
    })?;
    if pem_str.trim().is_empty() {
        return Err(TransportError::TlsError(
            "invalid explicit CA PEM bundle: empty payload".to_string(),
        ));
    }
    let begin_count = pem_str.matches("-----BEGIN CERTIFICATE-----").count();
    let end_count = pem_str.matches("-----END CERTIFICATE-----").count();
    if begin_count == 0 || begin_count != end_count {
        return Err(TransportError::TlsError(
            "invalid explicit CA PEM bundle: missing or unbalanced PEM certificate markers"
                .to_string(),
        ));
    }
    let certs = reqwest::Certificate::from_pem_bundle(pem_bytes).map_err(|e| {
        TransportError::TlsError(format!(
            "invalid explicit CA PEM bundle: {}",
            redact_secret_text(&e.to_string())
        ))
    })?;
    if certs.is_empty() || certs.len() != begin_count {
        return Err(TransportError::TlsError(format!(
            "invalid explicit CA PEM bundle: expected {begin_count} valid certificate(s), parsed {}",
            certs.len()
        )));
    }
    Ok(certs)
}

fn format_error_chain(err: &(dyn StdError + 'static)) -> String {
    let mut parts = Vec::new();
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        parts.push(e.to_string());
        current = e.source();
    }
    redact_secret_text(&parts.join(": "))
}

fn map_reqwest_error(
    err: reqwest::Error,
    operation: &str,
    idempotency_key: Option<&str>,
    side_effectful: bool,
) -> TransportError {
    if let Some(redir) = find_redirect_blocked_error(&err) {
        return TransportError::CrossOriginRedirect {
            from_origin: redir.from_origin.clone(),
            to_origin: redir.to_origin.clone(),
        };
    }

    let msg = format_error_chain(&err);
    let lower = msg.to_ascii_lowercase();
    if lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("handshake")
        || lower.contains("unknownissuer")
        || lower.contains("invalid peer")
        || lower.contains("alert")
    {
        return TransportError::TlsError(msg);
    }

    let annotated_msg =
        if err.is_timeout() && !lower.contains("timeout") && !lower.contains("timed out") {
            format!("timeout: {msg}")
        } else if err.is_connect() && !lower.contains("connect") && !lower.contains("dns") {
            format!("tcp connect error: {msg}")
        } else {
            msg
        };

    if side_effectful && (err.is_timeout() || err.is_body() || err.is_request() || err.is_connect())
    {
        return TransportError::OutcomeUnknown {
            operation: operation.to_string(),
            idempotency_key: idempotency_key.map(ToString::to_string),
            message: annotated_msg,
        };
    }

    TransportError::Io(annotated_msg)
}

fn find_redirect_blocked_error<'a>(
    err: &'a (dyn StdError + 'static),
) -> Option<&'a RedirectBlockedError> {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(redir) = e.downcast_ref::<RedirectBlockedError>() {
            return Some(redir);
        }
        current = e.source();
    }
    None
}

fn extract_session_cookie_from_headers(headers: &HeaderMap) -> Option<String> {
    let mut pairs = Vec::new();
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(raw) = val.to_str()
            && let Some(first_segment) = raw.split(';').next()
        {
            let trimmed = first_segment.trim();
            if trimmed.contains('=') {
                pairs.push(trimmed.to_string());
            }
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}

fn parse_error_body(body: &[u8]) -> (Option<String>, String) {
    let mut code: Option<String> = None;
    let mut msg = String::new();
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        if let Some(det) = val.get("detail") {
            if let Some(c) = det
                .get("code")
                .or_else(|| det.get("error"))
                .and_then(Value::as_str)
            {
                code = Some(c.to_string());
            }
            if let Some(m) = det.get("message").and_then(Value::as_str) {
                msg = m.to_string();
            } else if let Some(s) = det.as_str() {
                msg = s.to_string();
            }
        }
        if let Some(err_obj) = val.get("error") {
            if code.is_none() {
                if let Some(c) = err_obj.as_str() {
                    code = Some(c.to_string());
                } else if let Some(c) = err_obj.get("code").and_then(Value::as_str) {
                    code = Some(c.to_string());
                }
            }
            if msg.is_empty()
                && let Some(m) = err_obj.get("message").and_then(Value::as_str)
            {
                msg = m.to_string();
            }
        }
        if code.is_none()
            && let Some(c) = val.get("code").and_then(Value::as_str)
        {
            code = Some(c.to_string());
        }
        if msg.is_empty()
            && let Some(m) = val.get("message").and_then(Value::as_str)
        {
            msg = m.to_string();
        }
    }
    if msg.is_empty() {
        let raw_txt = String::from_utf8_lossy(body);
        msg = raw_txt.chars().take(256).collect();
    }
    (code, msg)
}

fn build_message_page_query(query: &MessagePageQuery) -> Result<String, TransportError> {
    if query.before.is_some() && query.after.is_some() {
        return Err(TransportError::InvalidPathSegment(
            "cannot specify both 'before' and 'after' keyset cursors".to_string(),
        ));
    }
    let mut params = Vec::new();
    if let Some(lim) = query.limit {
        params.push(format!("limit={}", lim.clamp(1, 500)));
    }
    if let Some(ref b) = query.before {
        validate_cursor_value(b)?;
        params.push(format!("before={b}"));
    }
    if let Some(ref a) = query.after {
        validate_cursor_value(a)?;
        params.push(format!("after={a}"));
    }
    Ok(params.join("&"))
}

fn validate_cursor_value(cursor: &str) -> Result<(), TransportError> {
    if cursor.is_empty()
        || cursor.len() > 256
        || !cursor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
    {
        return Err(TransportError::InvalidPathSegment(
            "invalid keyset cursor format".to_string(),
        ));
    }
    Ok(())
}

fn validate_path_id(id: &str, label: &str) -> Result<(), TransportError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(TransportError::InvalidPathSegment(format!(
            "invalid {label}"
        )));
    }
    Ok(())
}

/// Validates endpoint path and rejects URL query token embedding.
pub fn validate_product_endpoint_path(path: &str) -> Result<(), TransportError> {
    if !path.starts_with("/v1/")
        || path.contains("..")
        || path.contains('\\')
        || path.contains('#')
        || path.contains('\r')
        || path.contains('\n')
        || path.contains('\0')
        || path.chars().any(char::is_whitespace)
    {
        return Err(TransportError::InvalidPathSegment(
            "endpoint path must start with '/v1/' and contain no traversal or whitespace"
                .to_string(),
        ));
    }

    if let Some((_, query)) = path.split_once('?') {
        let lower_q = query.to_ascii_lowercase();
        for pair in lower_q.split('&') {
            if let Some((k, _)) = pair.split_once('=')
                && matches!(
                    k,
                    "token"
                        | "access_token"
                        | "api_key"
                        | "apikey"
                        | "secret"
                        | "ticket"
                        | "auth"
                        | "authorization"
                        | "csrf"
                        | "csrf_token"
                        | "csrftoken"
                        | "password"
                )
            {
                return Err(TransportError::Protocol(
                    "embedding credentials or tokens in URL query parameters is forbidden"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

fn map_revision_conflict(
    err: TransportError,
    resource: &str,
    resource_id: &str,
    expected_revision: Option<u64>,
) -> TransportError {
    match err {
        TransportError::HttpStatus {
            status: 409,
            message,
            ..
        } => TransportError::RevisionConflict {
            resource: resource.to_string(),
            resource_id: resource_id.to_string(),
            expected_revision,
            message,
        },
        other => other,
    }
}

#[cfg(test)]
mod autonomy_conflict_tests {
    use super::*;

    #[test]
    fn map_revision_conflict_converts_http_409_to_typed_error() {
        let err = TransportError::HttpStatus {
            status: 409,
            code: Some("REVISION_CONFLICT".to_string()),
            message: "record_version conflict: expected 2, current 3".to_string(),
        };
        let mapped = map_revision_conflict(err, "schedule", "sched-1", Some(2));
        assert!(mapped.is_revision_conflict());
        match mapped {
            TransportError::RevisionConflict {
                resource,
                resource_id,
                expected_revision,
                message,
            } => {
                assert_eq!(resource, "schedule");
                assert_eq!(resource_id, "sched-1");
                assert_eq!(expected_revision, Some(2));
                assert!(message.contains("record_version conflict"));
            }
            other => panic!("expected RevisionConflict, got {other:?}"),
        }
    }

    #[test]
    fn map_revision_conflict_preserves_non_409_errors() {
        let err = TransportError::HttpStatus {
            status: 422,
            code: None,
            message: "invalid cron".to_string(),
        };
        let mapped = map_revision_conflict(err, "schedule", "sched-1", Some(2));
        assert!(!mapped.is_revision_conflict());
    }
}
