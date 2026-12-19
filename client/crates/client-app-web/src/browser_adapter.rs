//! Browser Adapter for the Rust/WASM DOM Web Application.
//!
//! Provides host-testable and WASM-compatible browser security and protocol adapters:
//! - Same-origin cookie `fetch` + `X-CSRF-Token` enforcement
//! - Durable SSE (`Last-Event-ID` + `410 Gone` full resync)
//! - `wss://` Browser Live Observation with fail-closed hard-off and immediate wipe
//!   (`visibilitychange`, `STALE`, `PRIVACY_BLOCKED`, `REVOKED`, active takeover)
//! - File picker / drag-drop size and count limits
//! - Clipboard payload sanitization
//! - Safe Object URL download (refuses raw HTML / SVG / JS / WASM execution + content sniffing)
//! - Japanese IME (`compositionstart` / `compositionupdate` / `compositionend` + Enter guard)
//! - Deep link `#space/...` / `#chat/...` parser
//! - Browser capability detection and React-free `/recovery` fallback decision

use client_core::{
    BrowserObserveState, Capabilities, ImeCompositionGuard, ObserveFrameMeta, ObserveFreshness,
    ObserveRejectReason,
};
use client_transport::{
    ChatSseEvent, DurableSseState, ObserveFrameDecoder, ObserveWsSubprotocolHeader, SseFrame,
    SseReconnectPolicy, is_strict_loopback_host, redact_secret_text, sha256_hex,
};
use client_view_model::IME_PROCESS_KEY_CODE;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Default per-file attachment upload limit (20 MiB, matching backend `MmiLimits.max_file_bytes`).
pub const DEFAULT_MAX_PICK_FILE_BYTES: u64 = 20 * 1024 * 1024;
/// Default total batch upload limit (80 MiB, matching backend `MmiLimits.max_task_bytes`).
pub const DEFAULT_MAX_BATCH_BYTES: u64 = 80 * 1024 * 1024;
/// Default maximum files per picker/drag-drop batch.
pub const DEFAULT_MAX_BATCH_FILES: usize = 10;
/// Maximum clipboard payload size (1 MiB).
pub const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;
/// Static React-free recovery route when browser lacks required WASM/ESM/Stream capabilities.
pub const STATIC_RECOVERY_PATH: &str = "/recovery";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserAdapterError {
    InvalidOrigin(String),
    CrossOriginForbidden {
        expected_origin: String,
        target: String,
    },
    MissingCsrfToken,
    InvalidHeaderValue(String),
    ObserveHardOff,
    ObserveCapabilityDenied,
    ObserveBlockedByTakeover,
    ObserveSurfaceHidden,
    ObserveProtocol(String),
    ObserveRejected(ObserveRejectReason),
    FileEmpty {
        file_name: String,
    },
    FileTooLarge {
        file_name: String,
        byte_len: u64,
        max_bytes: u64,
    },
    BatchTooManyFiles {
        count: usize,
        max_files: usize,
    },
    BatchTooLarge {
        total_bytes: u64,
        max_bytes: u64,
    },
    UnsafeDownloadBlocked {
        reason: String,
    },
    ClipboardTooLarge {
        byte_len: usize,
        max_bytes: usize,
    },
    InvalidDeepLink(String),
    SseError(String),
}

impl fmt::Display for BrowserAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOrigin(msg) => write!(f, "invalid origin: {msg}"),
            Self::CrossOriginForbidden {
                expected_origin,
                target,
            } => write!(
                f,
                "cross-origin request blocked: '{target}' does not match '{expected_origin}'"
            ),
            Self::MissingCsrfToken => {
                f.write_str("X-CSRF-Token is required for state-mutating same-origin requests")
            }
            Self::InvalidHeaderValue(msg) => write!(f, "invalid header value: {msg}"),
            Self::ObserveHardOff => {
                f.write_str("browser observation is hard-disabled (fail-closed)")
            }
            Self::ObserveCapabilityDenied => {
                f.write_str("browser observation capability is not granted by server")
            }
            Self::ObserveBlockedByTakeover => {
                f.write_str("browser observation blocked while human takeover is active")
            }
            Self::ObserveSurfaceHidden => {
                f.write_str("browser observation blocked while document surface is hidden")
            }
            Self::ObserveProtocol(msg) => write!(f, "observe protocol error: {msg}"),
            Self::ObserveRejected(reason) => write!(f, "observe frame rejected: {reason:?}"),
            Self::FileEmpty { file_name } => write!(f, "file '{file_name}' is empty"),
            Self::FileTooLarge {
                file_name,
                byte_len,
                max_bytes,
            } => write!(
                f,
                "file '{file_name}' ({byte_len} bytes) exceeds limit ({max_bytes} bytes)"
            ),
            Self::BatchTooManyFiles { count, max_files } => {
                write!(f, "too many files ({count} > max {max_files})")
            }
            Self::BatchTooLarge {
                total_bytes,
                max_bytes,
            } => write!(
                f,
                "total batch size ({total_bytes} bytes) exceeds limit ({max_bytes} bytes)"
            ),
            Self::UnsafeDownloadBlocked { reason } => {
                write!(f, "unsafe active content download blocked: {reason}")
            }
            Self::ClipboardTooLarge {
                byte_len,
                max_bytes,
            } => write!(
                f,
                "clipboard payload ({byte_len} bytes) exceeds limit ({max_bytes} bytes)"
            ),
            Self::InvalidDeepLink(msg) => write!(f, "invalid deep link: {msg}"),
            Self::SseError(msg) => write!(f, "SSE error: {msg}"),
        }
    }
}

impl std::error::Error for BrowserAdapterError {}

// ============================================================================
// 1. Same-Origin Cookie Fetch + X-CSRF-Token Policy
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Head,
    Options,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    #[must_use]
    pub const fn is_mutating(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch | Self::Delete)
    }
}

/// Only `same-origin` credential mode is permitted for web product requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FetchCredentialsMode {
    SameOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRequestPlan {
    pub url: String,
    pub method: HttpMethod,
    pub credentials: FetchCredentialsMode,
    pub headers: BTreeMap<String, String>,
}

/// Normalizes and validates an application origin (`https://...` or strict loopback `http://...`).
pub fn validate_app_origin(origin: &str) -> Result<String, BrowserAdapterError> {
    let trimmed = origin.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', ' ', '@', '?', '#']) {
        return Err(BrowserAdapterError::InvalidOrigin(
            "origin contains forbidden characters or is empty".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        if rest.is_empty() || rest.contains('/') {
            return Err(BrowserAdapterError::InvalidOrigin(
                "https origin must contain only scheme and authority".to_owned(),
            ));
        }
        return Ok(lower);
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        if rest.contains('/') {
            return Err(BrowserAdapterError::InvalidOrigin(
                "http origin must contain only scheme and authority".to_owned(),
            ));
        }
        let host = extract_host_from_authority(rest);
        if is_strict_loopback_host(host) {
            return Ok(lower);
        }
        return Err(BrowserAdapterError::InvalidOrigin(
            "plaintext http:// is allowed only for strict loopback hosts".to_owned(),
        ));
    }
    Err(BrowserAdapterError::InvalidOrigin(
        "origin must use https:// (or strict loopback http://)".to_owned(),
    ))
}

fn extract_host_from_authority(authority: &str) -> &str {
    if let Some(bracketed) = authority.strip_prefix('[') {
        if let Some(end) = bracketed.find(']') {
            return &authority[..=end + 1];
        }
        return authority;
    }
    authority.split(':').next().unwrap_or(authority)
}

/// Builds a validated same-origin `fetch` request plan with cookie credentials and `X-CSRF-Token`.
pub fn build_same_origin_fetch_plan(
    app_origin: &str,
    target_url: &str,
    method: HttpMethod,
    csrf_token: Option<&str>,
) -> Result<FetchRequestPlan, BrowserAdapterError> {
    let normalized_origin = validate_app_origin(app_origin)?;
    let trimmed_target = target_url.trim();
    if trimmed_target.is_empty() || trimmed_target.contains(['\r', '\n', '\\']) {
        return Err(BrowserAdapterError::InvalidOrigin(
            "target URL is empty or contains control characters".to_owned(),
        ));
    }

    let resolved_url = if trimmed_target.starts_with('/') {
        if trimmed_target.starts_with("//") {
            return Err(BrowserAdapterError::CrossOriginForbidden {
                expected_origin: normalized_origin,
                target: trimmed_target.to_owned(),
            });
        }
        format!("{normalized_origin}{trimmed_target}")
    } else {
        let lower_target = trimmed_target.to_ascii_lowercase();
        let Some(after_scheme_idx) = lower_target.find("://") else {
            return Err(BrowserAdapterError::InvalidOrigin(
                "target URL must be relative '/' or absolute http(s)://".to_owned(),
            ));
        };
        let rest = &trimmed_target[after_scheme_idx + 3..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let target_origin =
            trimmed_target[..after_scheme_idx + 3 + authority_end].to_ascii_lowercase();
        if target_origin != normalized_origin {
            return Err(BrowserAdapterError::CrossOriginForbidden {
                expected_origin: normalized_origin,
                target: trimmed_target.to_owned(),
            });
        }
        trimmed_target.to_owned()
    };

    let mut headers = BTreeMap::new();
    headers.insert("Accept".to_owned(), "application/json".to_owned());
    headers.insert("X-Requested-With".to_owned(), "client-app-web".to_owned());

    if method.is_mutating() {
        let token = csrf_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(BrowserAdapterError::MissingCsrfToken)?;
        if token.contains(['\r', '\n']) {
            return Err(BrowserAdapterError::InvalidHeaderValue(
                "X-CSRF-Token contains newline characters".to_owned(),
            ));
        }
        headers.insert("X-CSRF-Token".to_owned(), token.to_owned());
        headers.insert("Content-Type".to_owned(), "application/json".to_owned());
    }

    Ok(FetchRequestPlan {
        url: resolved_url,
        method,
        credentials: FetchCredentialsMode::SameOrigin,
        headers,
    })
}

// ============================================================================
// 2. Durable SSE Adapter (Last-Event-ID + 410 Gone Full Resync)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserSseAction {
    Connected,
    /// `410 Gone` cursor expired: caller MUST perform full timeline reload and NOT blindly reconnect.
    FullResyncRequired,
    NeedsReauth,
    RevokedStop {
        previous: u64,
        observed: u64,
    },
    ScheduleReconnect {
        delay_ms: u64,
        attempt: u32,
    },
    Exhausted,
}

#[derive(Debug, Clone)]
pub struct BrowserSseAdapter {
    pub state: DurableSseState,
    pub policy: SseReconnectPolicy,
}

impl Default for BrowserSseAdapter {
    fn default() -> Self {
        Self::new(SseReconnectPolicy::default(), 0)
    }
}

impl BrowserSseAdapter {
    #[must_use]
    pub fn new(policy: SseReconnectPolicy, revocation_epoch: u64) -> Self {
        Self {
            state: DurableSseState::new(revocation_epoch, policy.clone()),
            policy,
        }
    }

    /// Builds a same-origin SSE stream fetch plan including `Last-Event-ID` when a cursor exists.
    pub fn build_stream_request(
        &self,
        app_origin: &str,
        channel_id: &str,
    ) -> Result<FetchRequestPlan, BrowserAdapterError> {
        let clean_channel = sanitize_path_segment(channel_id)?;
        let path = client_transport::routes::route_ui_channel_stream(&clean_channel, None);
        let mut plan = build_same_origin_fetch_plan(app_origin, &path, HttpMethod::Get, None)?;
        plan.headers
            .insert("Accept".to_owned(), "text/event-stream".to_owned());
        plan.headers
            .insert("Cache-Control".to_owned(), "no-cache".to_owned());
        if let Some(cursor) = self.state.last_event_id() {
            plan.headers
                .insert("Last-Event-ID".to_owned(), cursor.to_owned());
        }
        Ok(plan)
    }

    /// Processes an HTTP response status code from the SSE endpoint.
    pub fn on_http_status(&mut self, status_code: u16, jitter_seed: u64) -> BrowserSseAction {
        match status_code {
            200 => BrowserSseAction::Connected,
            410 => {
                // Reset durable state cursor on 410 Gone so caller performs full timeline resync.
                let rev = self.state.revocation_epoch();
                self.state = DurableSseState::new(rev, self.policy.clone());
                BrowserSseAction::FullResyncRequired
            }
            401 | 403 => BrowserSseAction::NeedsReauth,
            _ => self.schedule_reconnect(jitter_seed),
        }
    }

    /// Processes a parsed SSE frame, updating `Last-Event-ID` cursor and returning a typed event.
    pub fn on_frame(
        &mut self,
        frame: &SseFrame,
        _now_ms: u64,
    ) -> Result<ChatSseEvent, BrowserAdapterError> {
        self.state.record_frame(frame).map_err(|reason| {
            BrowserAdapterError::SseError(format!("SSE disconnected: {reason:?}"))
        })?;
        ChatSseEvent::from_frame(frame)
            .map_err(|e| BrowserAdapterError::SseError(redact_secret_text(&e.to_string())))
    }

    /// Checks revocation epoch fencing.
    pub fn on_revocation_epoch(&mut self, observed: u64) -> Option<BrowserSseAction> {
        let previous = self.state.revocation_epoch();
        if observed > previous {
            self.state = DurableSseState::new(observed, self.policy.clone());
            Some(BrowserSseAction::RevokedStop { previous, observed })
        } else {
            None
        }
    }

    pub fn schedule_reconnect(&mut self, jitter_seed: u64) -> BrowserSseAction {
        let attempt = self.state.attempt();
        match self.state.next_backoff_ms(jitter_seed) {
            Some(delay_ms) => BrowserSseAction::ScheduleReconnect { delay_ms, attempt },
            None => BrowserSseAction::Exhausted,
        }
    }

    /// Seeds the durable SSE cursor / `Last-Event-ID` when no cursor is currently set.
    /// Never overwrites an existing cursor or `Last-Event-ID`.
    pub fn seed_cursor_if_empty(&mut self, cursor: &str) {
        let trimmed = cursor.trim();
        if trimmed.is_empty()
            || self.state.after_cursor().is_some()
            || self.state.last_event_id().is_some()
        {
            return;
        }
        let frame = SseFrame {
            id: Some(trimmed.to_owned()),
            event: Some("heartbeat".to_owned()),
            data: String::new(),
            retry_ms: None,
        };
        let _ = self.state.record_frame(&frame);
    }
}

// ============================================================================
// 3. Browser Live Observation (`wss://` Fail-Closed Hard-Off + Immediate Wipe)
// ============================================================================

#[derive(Clone)]
pub struct ObserveWsConnectPlan {
    pub url: String,
    pub subprotocol: ObserveWsSubprotocolHeader,
}

impl fmt::Debug for ObserveWsConnectPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObserveWsConnectPlan")
            .field("url", &self.url)
            .field("subprotocol", &self.subprotocol)
            .finish()
    }
}

/// Browser adapter for read-only Browser Live Observation over `wss://`.
pub struct BrowserObserveAdapter;

impl BrowserObserveAdapter {
    /// Builds a validated `wss://` connect plan ONLY when all fail-closed gates pass.
    pub fn build_connect_plan(
        ws_url: &str,
        ticket: &str,
        observe_state: &BrowserObserveState,
        capabilities: &Capabilities,
    ) -> Result<ObserveWsConnectPlan, BrowserAdapterError> {
        if observe_state.production_hard_off {
            return Err(BrowserAdapterError::ObserveHardOff);
        }
        if !capabilities.can_observe_browser {
            return Err(BrowserAdapterError::ObserveCapabilityDenied);
        }
        if observe_state.takeover.is_active() {
            return Err(BrowserAdapterError::ObserveBlockedByTakeover);
        }
        if !observe_state.is_surface_visible {
            return Err(BrowserAdapterError::ObserveSurfaceHidden);
        }

        ObserveWsSubprotocolHeader::validate_ws_url(ws_url)
            .map_err(|e| BrowserAdapterError::ObserveProtocol(e.to_string()))?;
        let subprotocol = ObserveWsSubprotocolHeader::new(ticket)
            .map_err(|e| BrowserAdapterError::ObserveProtocol(e.to_string()))?;

        Ok(ObserveWsConnectPlan {
            url: ws_url.trim().to_owned(),
            subprotocol,
        })
    }

    /// Handles browser `visibilitychange` (immediately wipes frame buffer when hidden).
    pub fn on_visibility_change(observe_state: &mut BrowserObserveState, visible: bool) {
        observe_state.on_visibility_changed(visible);
    }

    /// Handles server status state strings (`LIVE`, `STALE`, `PRIVACY_BLOCKED`, `REVOKED`, `PAUSED`, `DISCONNECTED`).
    /// Immediately wipes frame bytes on `STALE`, `PRIVACY_BLOCKED`, or `REVOKED`.
    pub fn on_status_state(
        observe_state: &mut BrowserObserveState,
        state_str: &str,
    ) -> ObserveFreshness {
        let freshness = match state_str.trim().to_ascii_uppercase().as_str() {
            "LIVE" => ObserveFreshness::Live,
            "STALE" => ObserveFreshness::Stale,
            "PRIVACY_BLOCKED" | "PRIVACY" | "BLOCKED" => ObserveFreshness::PrivacyBlocked,
            "REVOKED" | "CLOSED_REVOKED" => ObserveFreshness::Revoked,
            "PAUSED" => ObserveFreshness::Paused,
            _ => ObserveFreshness::Disconnected,
        };
        observe_state.set_freshness(freshness);
        freshness
    }

    /// Decodes a binary `aiagent-observe-v1` frame and ingests it into [`BrowserObserveState`].
    /// Any privacy-blocked frame immediately wipes the buffer.
    pub fn decode_and_ingest_binary_frame(
        observe_state: &mut BrowserObserveState,
        task_id: &str,
        revocation_epoch: u64,
        raw_bytes: &[u8],
    ) -> Result<(), BrowserAdapterError> {
        let mut decoder = ObserveFrameDecoder::default();
        let decoded = decoder
            .decode_binary_frame(raw_bytes)
            .map_err(|e| BrowserAdapterError::ObserveProtocol(e.to_string()))?;

        if decoded.meta.is_privacy_blocked() {
            observe_state.set_freshness(ObserveFreshness::PrivacyBlocked);
            return Err(BrowserAdapterError::ObserveRejected(
                ObserveRejectReason::BlockedFreshness(ObserveFreshness::PrivacyBlocked),
            ));
        }

        let core_meta = ObserveFrameMeta {
            session_id: decoded.meta.session_id,
            subscription_id: decoded.meta.subscription_id,
            tab_id: decoded.meta.tab_id.unwrap_or_else(|| "tab-0".to_owned()),
            frame_seq: decoded.meta.frame_seq,
            captured_at: decoded.meta.captured_at.unwrap_or_default(),
            width: decoded.meta.width,
            height: decoded.meta.height,
            mime_type: decoded.meta.mime_type,
            session_generation: decoded.meta.session_generation,
            page_generation: decoded.meta.page_generation,
            safe_origin: decoded.meta.safe_origin,
        };

        let effective_rev = decoded.meta.revocation_epoch.unwrap_or(revocation_epoch);
        observe_state
            .ingest_frame(task_id, effective_rev, core_meta, decoded.image_bytes)
            .map_err(BrowserAdapterError::ObserveRejected)
    }
}

// ============================================================================
// 4. File Picker / Drag-Drop Size Limit Policy
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentPickPolicy {
    pub max_file_bytes: u64,
    pub max_batch_bytes: u64,
    pub max_batch_files: usize,
}

impl Default for AttachmentPickPolicy {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_PICK_FILE_BYTES,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_batch_files: DEFAULT_MAX_BATCH_FILES,
        }
    }
}

impl AttachmentPickPolicy {
    /// Updates policy limits from server-advertised `/v1/multimodal/capabilities` values,
    /// ignoring zero/unset fields so defaults remain intact on partial responses.
    pub fn apply_server_limits(
        &mut self,
        max_file_bytes: Option<u64>,
        max_batch_bytes: Option<u64>,
        max_batch_files: Option<usize>,
    ) {
        if let Some(v) = max_file_bytes
            && v > 0
        {
            self.max_file_bytes = v;
        }
        if let Some(v) = max_batch_bytes
            && v > 0
        {
            self.max_batch_bytes = v;
        }
        if let Some(v) = max_batch_files
            && v > 0
        {
            self.max_batch_files = v;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickedFileCandidate {
    pub file_name: String,
    pub mime_type: String,
    pub byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatedPickedFile {
    pub sanitized_name: String,
    pub mime_type: String,
    pub byte_len: u64,
}

/// Validates a batch of picked or drag-dropped files against size, count, and filename policies.
pub fn validate_picked_files(
    candidates: &[PickedFileCandidate],
    policy: &AttachmentPickPolicy,
) -> Result<Vec<ValidatedPickedFile>, BrowserAdapterError> {
    if candidates.len() > policy.max_batch_files {
        return Err(BrowserAdapterError::BatchTooManyFiles {
            count: candidates.len(),
            max_files: policy.max_batch_files,
        });
    }

    let mut total_bytes = 0u64;
    let mut validated = Vec::with_capacity(candidates.len());

    for cand in candidates {
        let sanitized_name = sanitize_download_filename(&cand.file_name);
        if cand.byte_len == 0 {
            return Err(BrowserAdapterError::FileEmpty {
                file_name: sanitized_name,
            });
        }
        if cand.byte_len > policy.max_file_bytes {
            return Err(BrowserAdapterError::FileTooLarge {
                file_name: sanitized_name,
                byte_len: cand.byte_len,
                max_bytes: policy.max_file_bytes,
            });
        }
        total_bytes = total_bytes.saturating_add(cand.byte_len);
        if total_bytes > policy.max_batch_bytes {
            return Err(BrowserAdapterError::BatchTooLarge {
                total_bytes,
                max_bytes: policy.max_batch_bytes,
            });
        }
        let mime = if cand.mime_type.trim().is_empty() {
            "application/octet-stream".to_owned()
        } else {
            cand.mime_type.trim().to_owned()
        };
        validated.push(ValidatedPickedFile {
            sanitized_name,
            mime_type: mime,
            byte_len: cand.byte_len,
        });
    }

    Ok(validated)
}

// ============================================================================
// 5. Clipboard Helper
// ============================================================================

/// Prepares text for safe browser clipboard writes (size-bounded, optional secret redaction).
pub fn prepare_clipboard_text(
    raw_text: &str,
    redact_secrets: bool,
) -> Result<String, BrowserAdapterError> {
    if raw_text.len() > MAX_CLIPBOARD_BYTES {
        return Err(BrowserAdapterError::ClipboardTooLarge {
            byte_len: raw_text.len(),
            max_bytes: MAX_CLIPBOARD_BYTES,
        });
    }
    if redact_secrets {
        Ok(redact_secret_text(raw_text))
    } else {
        Ok(raw_text.to_owned())
    }
}

// ============================================================================
// 6. Safe Object URL Download (Raw HTML / Script Execution Refused)
// ============================================================================

const FORBIDDEN_ACTIVE_MIME_PREFIXES: &[&str] = &[
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "application/javascript",
    "text/javascript",
    "application/ecmascript",
    "text/ecmascript",
    "application/x-javascript",
    "text/vbscript",
    "application/wasm",
    "text/xml",
    "application/xml",
    "multipart/related",
];

const FORBIDDEN_ACTIVE_EXTENSIONS: &[&str] = &[
    ".html", ".htm", ".xhtml", ".svg", ".svgz", ".js", ".mjs", ".cjs", ".wasm", ".xml", ".xsl",
    ".xslt", ".hta", ".mhtml", ".mht",
];

const SAFE_INERT_MIME_TYPES: &[&str] = &[
    "text/plain",
    "text/plain; charset=utf-8",
    "text/csv",
    "text/csv; charset=utf-8",
    "text/markdown",
    "application/json",
    "application/pdf",
    "application/octet-stream",
    "application/zip",
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeDownloadPlan {
    pub file_name: String,
    pub safe_mime_type: String,
    pub content_disposition: String,
    pub byte_len: usize,
    pub sha256: String,
}

/// Validates and prepares a safe Object URL download plan.
/// Strictly refuses raw HTML, SVG, JavaScript, XML, and WASM payloads (by MIME, extension, or content sniff).
pub fn prepare_safe_download(
    file_name: &str,
    declared_mime: &str,
    bytes: &[u8],
) -> Result<SafeDownloadPlan, BrowserAdapterError> {
    let clean_name = sanitize_download_filename(file_name);
    let lower_name = clean_name.to_ascii_lowercase();
    for ext in FORBIDDEN_ACTIVE_EXTENSIONS {
        if lower_name.ends_with(ext) {
            return Err(BrowserAdapterError::UnsafeDownloadBlocked {
                reason: format!("forbidden active file extension '{ext}'"),
            });
        }
    }

    let normalized_mime = declared_mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    for forbidden in FORBIDDEN_ACTIVE_MIME_PREFIXES {
        if normalized_mime == *forbidden {
            return Err(BrowserAdapterError::UnsafeDownloadBlocked {
                reason: format!("forbidden active MIME type '{normalized_mime}'"),
            });
        }
    }

    // Content sniffing: block disguised HTML/SVG/script/WASM payloads even when declared text/plain.
    if bytes.starts_with(b"\0asm") {
        return Err(BrowserAdapterError::UnsafeDownloadBlocked {
            reason: "WASM binary magic header detected in download payload".to_owned(),
        });
    }
    let sniff_len = bytes.len().min(512);
    let sniff_text = String::from_utf8_lossy(&bytes[..sniff_len])
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .to_ascii_lowercase();
    let forbidden_prefixes = [
        "<!doctype html",
        "<html",
        "<script",
        "<svg",
        "<?xml",
        "<iframe",
    ];
    for prefix in forbidden_prefixes {
        if sniff_text.starts_with(prefix) || sniff_text.contains("<script") {
            return Err(BrowserAdapterError::UnsafeDownloadBlocked {
                reason: format!("active markup/script signature '{prefix}' detected in content"),
            });
        }
    }

    let safe_mime_type = if SAFE_INERT_MIME_TYPES.contains(&normalized_mime.as_str()) {
        normalized_mime
    } else {
        "application/octet-stream".to_owned()
    };

    Ok(SafeDownloadPlan {
        content_disposition: format!("attachment; filename=\"{clean_name}\""),
        file_name: clean_name,
        safe_mime_type,
        byte_len: bytes.len(),
        sha256: sha256_hex(bytes),
    })
}

/// Tracks live `blob:` Object URLs so they can be deterministically revoked on logout/purge.
#[derive(Debug, Clone, Default)]
pub struct ObjectUrlRegistry {
    urls: Vec<String>,
}

impl ObjectUrlRegistry {
    pub fn register(&mut self, url: String) {
        if url.starts_with("blob:") && !self.urls.iter().any(|u| u == &url) {
            self.urls.push(url);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.urls.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
    }

    pub fn drain_for_revoke(&mut self) -> Vec<String> {
        std::mem::take(&mut self.urls)
    }
}

fn sanitize_download_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("download.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '\'' | '<' | '>' | '|' | ':' | '*' | '?'))
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "download.bin".to_owned()
    } else {
        cleaned.chars().take(180).collect()
    }
}

// ============================================================================
// 7. Japanese IME Composition Adapter (compositionstart/update/end + Enter Guard)
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserImeAdapter {
    pub guard: ImeCompositionGuard,
    pub preedit_text: String,
}

impl BrowserImeAdapter {
    pub fn on_composition_start(&mut self) {
        self.guard.on_composition_start();
        self.preedit_text.clear();
    }

    pub fn on_composition_update(&mut self, data: impl Into<String>) {
        self.guard.is_composing = true;
        self.preedit_text = data.into();
    }

    pub fn on_composition_end(&mut self, committed_text: impl Into<String>, now_ms: u64) {
        self.guard.on_composition_end(now_ms);
        self.preedit_text = committed_text.into();
    }

    /// Returns `true` ONLY when Enter should submit the composer message.
    /// Suppresses submission during IME composition, `keyCode == 229` (`VK_PROCESSKEY`),
    /// within the post-`compositionend` Safari grace window, or when `Shift+Enter` is pressed.
    #[must_use]
    pub fn should_submit_on_enter(
        &self,
        event_is_composing: bool,
        key_code: u32,
        shift_key: bool,
        now_ms: u64,
    ) -> bool {
        if shift_key {
            return false;
        }
        if event_is_composing || key_code == IME_PROCESS_KEY_CODE {
            return false;
        }
        !self.guard.should_suppress_enter_submit(now_ms)
    }
}

// ============================================================================
// 8. Deep Link Parser (`#space/...`, `#chat/...`, `#activity`, `#studio`, `#observe/...`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeepLinkTarget {
    Home,
    Space {
        space_id: String,
        channel_id: Option<String>,
    },
    Chat {
        chat_id: String,
    },
    Activity,
    Studio,
    Observe {
        session_id: String,
        task_id: String,
    },
}

impl DeepLinkTarget {
    #[must_use]
    pub fn to_hash(&self) -> String {
        match self {
            Self::Home => "#home".to_owned(),
            Self::Space {
                space_id,
                channel_id: Some(ch),
            } => format!("#space/{space_id}/{ch}"),
            Self::Space {
                space_id,
                channel_id: None,
            } => format!("#space/{space_id}"),
            Self::Chat { chat_id } => format!("#chat/{chat_id}"),
            Self::Activity => "#activity".to_owned(),
            Self::Studio => "#studio".to_owned(),
            Self::Observe {
                session_id,
                task_id,
            } => format!("#observe/{session_id}/{task_id}"),
        }
    }
}

/// Parses and validates a browser hash deep link (`#space/<id>[/<channel>]`, `#chat/<id>`, etc.).
pub fn parse_deep_link(raw_hash: &str) -> Result<DeepLinkTarget, BrowserAdapterError> {
    let trimmed = raw_hash
        .trim()
        .trim_start_matches('#')
        .trim_start_matches('/');
    if trimmed.is_empty() || trimmed == "home" {
        return Ok(DeepLinkTarget::Home);
    }
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    match parts.as_slice() {
        ["space", space_id] => Ok(DeepLinkTarget::Space {
            space_id: sanitize_path_segment(space_id)?,
            channel_id: None,
        }),
        ["space", space_id, channel_id] => Ok(DeepLinkTarget::Space {
            space_id: sanitize_path_segment(space_id)?,
            channel_id: Some(sanitize_path_segment(channel_id)?),
        }),
        ["space", space_id, "channel", channel_id] => Ok(DeepLinkTarget::Space {
            space_id: sanitize_path_segment(space_id)?,
            channel_id: Some(sanitize_path_segment(channel_id)?),
        }),
        ["chat", chat_id] => Ok(DeepLinkTarget::Chat {
            chat_id: sanitize_path_segment(chat_id)?,
        }),
        ["activity"] => Ok(DeepLinkTarget::Activity),
        ["studio"] => Ok(DeepLinkTarget::Studio),
        ["observe", session_id, task_id] => Ok(DeepLinkTarget::Observe {
            session_id: sanitize_path_segment(session_id)?,
            task_id: sanitize_path_segment(task_id)?,
        }),
        _ => Err(BrowserAdapterError::InvalidDeepLink(format!(
            "unsupported hash route '#{trimmed}'"
        ))),
    }
}

fn sanitize_path_segment(seg: &str) -> Result<String, BrowserAdapterError> {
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
            "invalid identifier segment '{s}'"
        )));
    }
    Ok(s.to_owned())
}

// ============================================================================
// 9. Browser Capability Detection & React-free `/recovery` Fallback Decision
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCapabilities {
    pub web_assembly: bool,
    pub es_modules: bool,
    pub readable_stream: bool,
    pub fetch_api: bool,
    pub web_socket: bool,
}

impl BrowserCapabilities {
    #[must_use]
    pub const fn modern_supported() -> Self {
        Self {
            web_assembly: true,
            es_modules: true,
            readable_stream: true,
            fetch_api: true,
            web_socket: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BrowserSupportDecision {
    Supported,
    FallbackToStaticRecovery {
        missing_features: Vec<String>,
        fallback_path: String,
    },
}

/// Evaluates browser capabilities and routes unsupported browsers to the `/recovery` static recovery page.
#[must_use]
pub fn evaluate_browser_support(caps: &BrowserCapabilities) -> BrowserSupportDecision {
    let mut missing = Vec::new();
    if !caps.web_assembly {
        missing.push("WebAssembly".to_owned());
    }
    if !caps.es_modules {
        missing.push("ES Modules".to_owned());
    }
    if !caps.readable_stream {
        missing.push("ReadableStream".to_owned());
    }
    if !caps.fetch_api {
        missing.push("Fetch API".to_owned());
    }
    if missing.is_empty() {
        BrowserSupportDecision::Supported
    } else {
        BrowserSupportDecision::FallbackToStaticRecovery {
            missing_features: missing,
            fallback_path: STATIC_RECOVERY_PATH.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_cursor_if_empty_seeds_once_and_never_overwrites_existing_cursor() {
        let mut adapter = BrowserSseAdapter::default();
        assert_eq!(adapter.state.after_cursor(), None);
        assert_eq!(adapter.state.last_event_id(), None);

        // Blank cursor is ignored.
        adapter.seed_cursor_if_empty("   ");
        assert_eq!(adapter.state.after_cursor(), None);
        assert_eq!(adapter.state.last_event_id(), None);

        // First non-empty cursor seeds both after_cursor and last_event_id.
        adapter.seed_cursor_if_empty(" cur_initial_001 ");
        assert_eq!(adapter.state.after_cursor(), Some("cur_initial_001"));
        assert_eq!(adapter.state.last_event_id(), Some("cur_initial_001"));

        // Subsequent seed call must NOT overwrite the existing cursor.
        adapter.seed_cursor_if_empty("cur_overwrite_attempt");
        assert_eq!(adapter.state.after_cursor(), Some("cur_initial_001"));
        assert_eq!(adapter.state.last_event_id(), Some("cur_initial_001"));

        // After advancing via an incoming SSE frame, seed_cursor_if_empty still does not overwrite.
        let frame = SseFrame {
            id: Some("cur_live_002".to_owned()),
            event: Some("heartbeat".to_owned()),
            data: String::new(),
            retry_ms: None,
        };
        let _ = adapter.on_frame(&frame, 1000).expect("valid frame");
        assert_eq!(adapter.state.after_cursor(), Some("cur_live_002"));
        adapter.seed_cursor_if_empty("cur_stale_000");
        assert_eq!(adapter.state.after_cursor(), Some("cur_live_002"));
    }

    #[test]
    fn attachment_pick_policy_defaults_match_backend_and_apply_server_limits() {
        let mut policy = AttachmentPickPolicy::default();
        assert_eq!(policy.max_file_bytes, 20 * 1024 * 1024);
        assert_eq!(policy.max_batch_bytes, 80 * 1024 * 1024);
        assert_eq!(policy.max_batch_files, 10);

        policy.apply_server_limits(Some(12 * 1024 * 1024), Some(48 * 1024 * 1024), Some(5));
        assert_eq!(policy.max_file_bytes, 12 * 1024 * 1024);
        assert_eq!(policy.max_batch_bytes, 48 * 1024 * 1024);
        assert_eq!(policy.max_batch_files, 5);

        // Zero / None values are ignored.
        policy.apply_server_limits(Some(0), None, Some(0));
        assert_eq!(policy.max_file_bytes, 12 * 1024 * 1024);
        assert_eq!(policy.max_batch_bytes, 48 * 1024 * 1024);
        assert_eq!(policy.max_batch_files, 5);
    }
}
