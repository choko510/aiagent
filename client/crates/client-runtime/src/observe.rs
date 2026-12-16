#[cfg(feature = "allow-loopback-http")]
use client_core::zeroize_bytes;
use client_core::{Action, ObserveFrameMeta as CoreObserveFrameMeta, ObserveFreshness};
use client_transport::{
    DEFAULT_MAX_OBSERVE_FRAME_BYTES, ObserveFrameDecoder, ObserveFrameMeta as WireObserveFrameMeta,
    ObserveWsSubprotocolHeader, TransportError,
};
use std::fmt;
#[cfg(feature = "allow-loopback-http")]
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(feature = "allow-loopback-http")]
use std::net::TcpStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[cfg(feature = "allow-loopback-http")]
use std::time::Duration;

/// Fail-closed policy for Browser Live Observation.
///
/// Defaults to `production_hard_off = true` so observation is disabled unless
/// explicitly opted in by verified configuration/capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservePolicy {
    pub production_hard_off: bool,
    pub max_frame_bytes: usize,
}

impl Default for ObservePolicy {
    fn default() -> Self {
        Self {
            production_hard_off: !client_core::unlock_all_enabled(),
            max_frame_bytes: DEFAULT_MAX_OBSERVE_FRAME_BYTES,
        }
    }
}

/// Request to connect to a task-scoped Browser Live Observation WebSocket.
///
/// Manual `Debug` redacts the opaque `ticket` so it never leaks into logs.
#[derive(Clone)]
pub struct ObserveConnectRequest {
    pub ws_url: String,
    pub ticket: String,
    pub task_id: String,
    pub session_id: String,
    pub subscription_id: String,
    pub revocation_epoch: u64,
}

impl fmt::Debug for ObserveConnectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObserveConnectRequest")
            .field("ws_url", &self.ws_url)
            .field("ticket", &"[REDACTED]")
            .field("task_id", &self.task_id)
            .field("session_id", &self.session_id)
            .field("subscription_id", &self.subscription_id)
            .field("revocation_epoch", &self.revocation_epoch)
            .finish()
    }
}

/// Validates a Browser Live Observation WebSocket URL.
///
/// Always rejects query-embedded credentials. In default/release builds (without
/// `allow-loopback-http`), plaintext `ws://` is strictly rejected (only `wss://` allowed).
pub fn validate_observe_ws_url(url: &str) -> Result<(), TransportError> {
    ObserveWsSubprotocolHeader::validate_ws_url(url)?;
    #[cfg(not(feature = "allow-loopback-http"))]
    {
        if !url.to_ascii_lowercase().starts_with("wss://") {
            return Err(TransportError::InvalidOrigin(
                "observe WebSocket URL must use wss:// in release builds".to_string(),
            ));
        }
    }
    Ok(())
}

/// Maps wire status string to [`ObserveFreshness`].
#[must_use]
pub fn parse_observe_freshness(state: &str, wipe_frame: bool) -> ObserveFreshness {
    let upper = state.trim().to_ascii_uppercase();
    match upper.as_str() {
        "LIVE" | "ACTIVE" | "STREAMING" if !wipe_frame => ObserveFreshness::Live,
        "STALE" => ObserveFreshness::Stale,
        "PRIVACY_BLOCKED" | "REDACTED" | "SENSITIVE" => ObserveFreshness::PrivacyBlocked,
        "REVOKED" | "TERMINATED" => ObserveFreshness::Revoked,
        "PAUSED" | "HUMAN_TAKEOVER_ACTIVE" => ObserveFreshness::Paused,
        _ if wipe_frame => ObserveFreshness::Stale,
        _ => ObserveFreshness::Disconnected,
    }
}

#[must_use]
pub fn wire_meta_to_core(meta: &WireObserveFrameMeta) -> CoreObserveFrameMeta {
    CoreObserveFrameMeta {
        session_id: meta.session_id.clone(),
        subscription_id: meta.subscription_id.clone(),
        tab_id: meta.tab_id.clone().unwrap_or_default(),
        frame_seq: meta.frame_seq,
        captured_at: meta.captured_at.clone().unwrap_or_default(),
        width: meta.width,
        height: meta.height,
        mime_type: meta.mime_type.clone(),
        session_generation: meta.session_generation,
        page_generation: meta.page_generation,
        safe_origin: meta.safe_origin.clone(),
    }
}

/// Decodes a binary observation frame with security verification and converts it
/// into a typed `client_core::Action`.
///
/// On privacy-blocked, stale, or revoked frames, any sensitive bytes are
/// immediately zeroized and a freshness transition action is emitted to trigger
/// immediate wipe in `client-core`.
pub fn decode_observe_binary_to_action(
    decoder: &mut ObserveFrameDecoder,
    session_epoch: u64,
    task_id: &str,
    default_revocation_epoch: u64,
    raw_frame: &[u8],
) -> Result<Action, (ObserveFreshness, String)> {
    match decoder.decode_binary_frame(raw_frame) {
        Ok(frame) => {
            let core_meta = wire_meta_to_core(&frame.meta);
            let rev_epoch = frame
                .meta
                .revocation_epoch
                .unwrap_or(default_revocation_epoch);
            Ok(Action::BrowserObserveFrameReceived {
                session_epoch,
                task_id: task_id.to_string(),
                revocation_epoch: rev_epoch,
                meta: core_meta,
                bytes: frame.image_bytes,
            })
        }
        Err(TransportError::RevocationFence { .. }) => Err((
            ObserveFreshness::Revoked,
            "observe frame rejected by revocation fence".to_string(),
        )),
        Err(TransportError::ObserveFrameError(msg)) => {
            let lower = msg.to_ascii_lowercase();
            let freshness = if lower.contains("privacy") {
                ObserveFreshness::PrivacyBlocked
            } else if lower.contains("stale") {
                ObserveFreshness::Stale
            } else if lower.contains("revoked") {
                ObserveFreshness::Revoked
            } else {
                ObserveFreshness::Disconnected
            };
            Err((freshness, msg))
        }
        Err(other) => Err((ObserveFreshness::Disconnected, other.to_string())),
    }
}

/// Decodes a server status text frame into `Action::BrowserObserveFreshnessChanged`.
pub fn decode_observe_status_to_action(
    decoder: &mut ObserveFrameDecoder,
    session_epoch: u64,
    text: &str,
) -> Result<Action, TransportError> {
    let status = decoder.decode_status_text(text)?;
    let freshness = parse_observe_freshness(&status.state, status.wipe_frame);
    if freshness == ObserveFreshness::Revoked {
        decoder.mark_revoked(decoder.revocation_epoch().saturating_add(1));
    }
    Ok(Action::BrowserObserveFreshnessChanged {
        session_epoch,
        freshness,
    })
}

/// Cancellation and visibility handle for an active observation stream.
#[derive(Debug, Clone)]
pub struct ObserveStreamControl {
    cancel: Arc<AtomicBool>,
    visible: Arc<AtomicBool>,
}

impl Default for ObserveStreamControl {
    fn default() -> Self {
        Self::new()
    }
}

impl ObserveStreamControl {
    #[must_use]
    pub fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            visible: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn set_visible(&self, visible: bool) {
        self.visible.store(visible, Ordering::SeqCst);
        if !visible {
            self.cancel();
        }
    }

    #[must_use]
    pub fn is_visible(&self) -> bool {
        self.visible.load(Ordering::SeqCst)
    }
}

/// Validates policy, URL, and subprotocol header before any WebSocket dial.
pub fn prepare_observe_handshake(
    policy: ObservePolicy,
    request: &ObserveConnectRequest,
) -> Result<ObserveWsSubprotocolHeader, TransportError> {
    if policy.production_hard_off {
        return Err(TransportError::Protocol(
            "browser live observation is disabled by production_hard_off".to_string(),
        ));
    }
    validate_observe_ws_url(&request.ws_url)?;
    ObserveWsSubprotocolHeader::new(&request.ticket)
}

/// Connects to a loopback `ws://` Browser Live Observation endpoint (dev/tests only)
/// using RFC 6455 framing and streams decoded `client_core::Action`s to `on_action`.
///
/// Immediately zeroizes sensitive frame payloads and terminates on cancel,
/// background/invisible surface, `PRIVACY_BLOCKED`, `STALE`, or `REVOKED`.
#[cfg(feature = "allow-loopback-http")]
pub fn stream_loopback_observe_ws<F>(
    policy: ObservePolicy,
    request: &ObserveConnectRequest,
    session_epoch: u64,
    control: &ObserveStreamControl,
    mut on_action: F,
) -> Result<(), TransportError>
where
    F: FnMut(Action),
{
    let subprotocol = prepare_observe_handshake(policy, request)?;
    let (host_port, path) = parse_loopback_ws_url(&request.ws_url)?;

    let mut stream = TcpStream::connect(&host_port).map_err(TransportError::io)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let handshake = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: {}\r\n\r\n",
        subprotocol.header_value()
    );
    stream
        .write_all(handshake.as_bytes())
        .map_err(TransportError::io)?;
    stream.flush().map_err(TransportError::io)?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(TransportError::io)?;
    if !status_line.contains(" 101 ") {
        return Err(TransportError::Protocol(format!(
            "observe WebSocket upgrade rejected: {}",
            status_line.trim()
        )));
    }
    loop {
        let mut header_line = String::new();
        let n = reader
            .read_line(&mut header_line)
            .map_err(TransportError::io)?;
        if n == 0 || header_line.trim_end_matches(['\r', '\n']).is_empty() {
            break;
        }
    }

    let mut decoder = ObserveFrameDecoder::new(policy.max_frame_bytes, request.revocation_epoch);

    while !control.is_cancelled() && control.is_visible() {
        let Some((opcode, mut payload)) = read_ws_frame(&mut reader, policy.max_frame_bytes)?
        else {
            break;
        };

        match opcode {
            0x2 => {
                // Binary frame
                match decode_observe_binary_to_action(
                    &mut decoder,
                    session_epoch,
                    &request.task_id,
                    request.revocation_epoch,
                    &payload,
                ) {
                    Ok(action) => {
                        zeroize_bytes(&mut payload);
                        on_action(action);
                    }
                    Err((freshness, _reason)) => {
                        zeroize_bytes(&mut payload);
                        on_action(Action::BrowserObserveFreshnessChanged {
                            session_epoch,
                            freshness,
                        });
                        if freshness.requires_immediate_wipe() {
                            break;
                        }
                    }
                }
            }
            0x1 => {
                // Text status frame
                let text = String::from_utf8_lossy(&payload).into_owned();
                zeroize_bytes(&mut payload);
                if let Ok(action) =
                    decode_observe_status_to_action(&mut decoder, session_epoch, &text)
                {
                    let should_stop = matches!(
                        action,
                        Action::BrowserObserveFreshnessChanged {
                            freshness: ObserveFreshness::Revoked,
                            ..
                        }
                    );
                    on_action(action);
                    if should_stop {
                        break;
                    }
                }
            }
            0x8 => {
                // Close frame
                zeroize_bytes(&mut payload);
                on_action(Action::BrowserObserveFreshnessChanged {
                    session_epoch,
                    freshness: ObserveFreshness::Disconnected,
                });
                break;
            }
            _ => {
                zeroize_bytes(&mut payload);
            }
        }
    }

    if !control.is_visible() {
        on_action(Action::BrowserObserveFreshnessChanged {
            session_epoch,
            freshness: ObserveFreshness::Disconnected,
        });
    }

    Ok(())
}

#[cfg(feature = "allow-loopback-http")]
fn parse_loopback_ws_url(url: &str) -> Result<(String, String), TransportError> {
    let rest = url
        .strip_prefix("ws://")
        .ok_or_else(|| TransportError::InvalidOrigin("expected ws:// loopback URL".to_string()))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host_only = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if !matches!(
        host_only.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    ) {
        return Err(TransportError::InvalidOrigin(
            "loopback ws:// is restricted to 127.0.0.1, localhost, or [::1]".to_string(),
        ));
    }
    Ok((authority.to_string(), path.to_string()))
}

#[cfg(feature = "allow-loopback-http")]
fn read_ws_frame<R: Read>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<(u8, Vec<u8>)>, TransportError> {
    let mut header = [0u8; 2];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(TransportError::io(e)),
    }

    let opcode = header[0] & 0x0F;
    let masked = (header[1] & 0x80) != 0;
    let len_code = (header[1] & 0x7F) as u64;
    let payload_len: usize = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).map_err(TransportError::io)?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).map_err(TransportError::io)?;
            let v = u64::from_be_bytes(ext);
            usize::try_from(v).map_err(|_| TransportError::ResponseTooLarge {
                limit_bytes: max_frame_bytes,
            })?
        }
        _ => unreachable!(),
    };

    if payload_len > max_frame_bytes {
        return Err(TransportError::ResponseTooLarge {
            limit_bytes: max_frame_bytes,
        });
    }

    let mask_key = if masked {
        let mut mk = [0u8; 4];
        reader.read_exact(&mut mk).map_err(TransportError::io)?;
        Some(mk)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    reader
        .read_exact(&mut payload)
        .map_err(TransportError::io)?;
    if let Some(mk) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mk[i % 4];
        }
    }

    Ok(Some((opcode, payload)))
}

// ============================================================================
// Browser Live Observation Subscription & Takeover Lifecycle Controller
// (SPEC-GAP-0084)
// ============================================================================

/// Bounded exponential backoff reconnect policy for Browser Live Observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObserveReconnectPolicy {
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub max_attempts: u32,
}

impl Default for ObserveReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay_ms: 500,
            max_delay_ms: 15_000,
            max_attempts: 5,
        }
    }
}

impl ObserveReconnectPolicy {
    #[must_use]
    pub fn delay_for_attempt(&self, attempt: u32) -> std::time::Duration {
        let shift = attempt.min(16);
        let mult = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let ms = self
            .initial_delay_ms
            .saturating_mul(mult)
            .min(self.max_delay_ms.max(self.initial_delay_ms));
        std::time::Duration::from_millis(ms)
    }

    #[must_use]
    pub fn should_reconnect(
        &self,
        attempt: u32,
        freshness: ObserveFreshness,
        bound_session_epoch: u64,
        current_session_epoch: u64,
    ) -> bool {
        if bound_session_epoch != current_session_epoch {
            return false;
        }
        if attempt >= self.max_attempts {
            return false;
        }
        !matches!(
            freshness,
            ObserveFreshness::Revoked | ObserveFreshness::PrivacyBlocked
        )
    }
}

/// Manages the end-to-end Browser Live Observation subscription and Human Takeover
/// lifecycle (`create -> stream -> switch tab -> close -> reconnect -> takeover -> handback`)
/// with strict `session_epoch` fencing and duplicate-input prevention.
#[derive(Debug, Clone)]
pub struct ObserveSubscriptionLifecycle {
    pub session_epoch: u64,
    pub revocation_epoch: u64,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub subscription_id: Option<String>,
    pub active_tab_id: Option<String>,
    pub session_generation: u64,
    pub page_generation: u64,
    pub freshness: ObserveFreshness,
    pub reconnect_attempt: u32,
    pub takeover_lease_id: Option<String>,
    next_input_sequence: u64,
    submitted_input_keys: std::collections::HashSet<String>,
}

impl ObserveSubscriptionLifecycle {
    #[must_use]
    pub fn new(session_epoch: u64, revocation_epoch: u64) -> Self {
        Self {
            session_epoch,
            revocation_epoch,
            session_id: None,
            task_id: None,
            subscription_id: None,
            active_tab_id: None,
            session_generation: 0,
            page_generation: 0,
            freshness: ObserveFreshness::Disconnected,
            reconnect_attempt: 0,
            takeover_lease_id: None,
            next_input_sequence: 1,
            submitted_input_keys: std::collections::HashSet::new(),
        }
    }

    /// Invalidates any active observation/takeover binding when the session epoch advances
    /// (logout, remote revoke, or server/workspace switch).
    pub fn on_session_epoch_changed(&mut self, new_epoch: u64) {
        self.session_epoch = new_epoch;
        self.subscription_id = None;
        self.takeover_lease_id = None;
        self.submitted_input_keys.clear();
        self.next_input_sequence = 1;
        self.reconnect_attempt = 0;
        self.freshness = ObserveFreshness::Disconnected;
    }

    /// Marks the observation stream live and resets the reconnect counter ONLY after
    /// a successful WebSocket handshake and receipt of a valid frame or LIVE status.
    pub fn on_stream_live(&mut self, current_session_epoch: u64) -> bool {
        if self.session_epoch != current_session_epoch {
            return false;
        }
        self.reconnect_attempt = 0;
        self.freshness = ObserveFreshness::Live;
        true
    }

    /// Creates a new Browser Live Observation subscription via `POST /v1/browser/sessions/{id}/observations`
    /// and returns a ready-to-dial [`ObserveConnectRequest`] (ticket passed via subprotocol header, never query).
    #[allow(clippy::too_many_arguments)]
    pub fn create_subscription(
        &mut self,
        client: &client_transport::ProductClient,
        session_id: &str,
        task_id: &str,
        tab_id: Option<&str>,
        fps: Option<f32>,
        format: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<ObserveConnectRequest, TransportError> {
        let req = client_transport::observe_ws::CreateObservationRequestDto {
            tab_id: tab_id.map(ToOwned::to_owned),
            fps,
            format: format.map(ToOwned::to_owned),
        };
        let created = client.create_observation(session_id, &req, idempotency_key)?;
        let ws_url = client.observe_frames_ws_url(&created.session_id, &created.subscription_id)?;

        self.session_id = Some(created.session_id.clone());
        self.task_id = Some(task_id.to_string());
        self.subscription_id = Some(created.subscription_id.clone());
        self.active_tab_id = Some(created.tab_id.clone());
        self.session_generation = created.session_generation;
        self.page_generation = created.page_generation;
        // HTTP 201 only mints a subscription ticket; stream is NOT Live until WS handshake
        // + first valid frame/LIVE status, and reconnect_attempt is NOT reset here so repeated
        // HTTP-201 + WS-failure loops remain strictly bounded by max_attempts.
        self.freshness = ObserveFreshness::Stale;

        Ok(ObserveConnectRequest {
            ws_url,
            ticket: created.ticket,
            task_id: task_id.to_string(),
            session_id: created.session_id,
            subscription_id: created.subscription_id,
            revocation_epoch: self.revocation_epoch,
        })
    }

    /// Switches the observed browser tab via `POST .../observations/{sub_id}/tab`.
    pub fn switch_tab(
        &mut self,
        client: &client_transport::ProductClient,
        tab_id: &str,
    ) -> Result<client_transport::observe_ws::SwitchObservationTabResponseDto, TransportError> {
        let session_id = self.session_id.as_deref().ok_or_else(|| {
            TransportError::Protocol("no active browser observation session".to_string())
        })?;
        let subscription_id = self.subscription_id.as_deref().ok_or_else(|| {
            TransportError::Protocol("no active browser observation subscription".to_string())
        })?;
        let resp = client.switch_observation_tab(session_id, subscription_id, tab_id)?;
        self.active_tab_id = Some(resp.tab_id.clone());
        self.page_generation = resp.page_generation;
        Ok(resp)
    }

    /// Closes the active observation subscription via `POST .../observations/{sub_id}/close`.
    pub fn close_subscription(
        &mut self,
        client: &client_transport::ProductClient,
    ) -> Result<Option<client_transport::observe_ws::CloseObservationResponseDto>, TransportError>
    {
        let (Some(session_id), Some(subscription_id)) =
            (self.session_id.clone(), self.subscription_id.take())
        else {
            self.freshness = ObserveFreshness::Disconnected;
            return Ok(None);
        };
        let resp = client.close_observation(&session_id, &subscription_id)?;
        self.freshness = ObserveFreshness::Disconnected;
        Ok(Some(resp))
    }

    /// Attempts a guarded reconnect by minting a fresh single-use observation ticket,
    /// returning `Ok(None)` if the epoch changed, the stream was revoked/privacy-blocked,
    /// or `max_attempts` was reached.
    pub fn prepare_reconnect(
        &mut self,
        client: &client_transport::ProductClient,
        current_session_epoch: u64,
        policy: &ObserveReconnectPolicy,
    ) -> Result<Option<(std::time::Duration, ObserveConnectRequest)>, TransportError> {
        if !policy.should_reconnect(
            self.reconnect_attempt,
            self.freshness,
            self.session_epoch,
            current_session_epoch,
        ) {
            return Ok(None);
        }
        let (Some(session_id), Some(task_id)) = (self.session_id.clone(), self.task_id.clone())
        else {
            return Ok(None);
        };
        let delay = policy.delay_for_attempt(self.reconnect_attempt);
        self.reconnect_attempt = self.reconnect_attempt.saturating_add(1);
        let tab_id = self.active_tab_id.clone();
        // Best-effort close previous subscription before minting a new one to prevent duplicate streams.
        if let Some(prev_sub_id) = self.subscription_id.take() {
            let _ = client.close_observation(&session_id, &prev_sub_id);
        }
        let req = self.create_subscription(
            client,
            &session_id,
            &task_id,
            tab_id.as_deref(),
            None,
            None,
            None,
        )?;
        Ok(Some((delay, req)))
    }

    /// Initiates Human Takeover handoff (`issue_takeover_ticket` -> `redeem_takeover_ticket`),
    /// wiping any active read-only observation subscription.
    pub fn start_takeover_handoff(
        &mut self,
        client: &client_transport::ProductClient,
        session_id: &str,
        reason: &str,
        ticket_ttl_seconds: Option<u32>,
        lease_ttl_seconds: Option<u32>,
    ) -> Result<client_transport::observe_ws::RedeemTakeoverTicketResponseDto, TransportError> {
        let ticket_resp = client.issue_takeover_ticket(
            session_id,
            &client_transport::observe_ws::IssueTakeoverTicketRequestDto {
                reason: reason.to_string(),
                ttl_seconds: ticket_ttl_seconds,
            },
        )?;
        let redeem_resp = client.redeem_takeover_ticket(
            session_id,
            &client_transport::observe_ws::RedeemTakeoverTicketRequestDto {
                ticket: ticket_resp.ticket,
                lease_ttl_seconds,
            },
        )?;
        self.session_id = Some(session_id.to_string());
        self.subscription_id = None;
        self.freshness = ObserveFreshness::Paused;
        self.takeover_lease_id = Some(redeem_resp.lease_id.clone());
        self.session_generation = redeem_resp.generation;
        self.next_input_sequence = 1;
        self.submitted_input_keys.clear();
        Ok(redeem_resp)
    }

    /// Forwards a single Human Takeover input event with strict local deduplication
    /// (rejects duplicate `idempotency_key` before issuing an HTTP call) and monotonic sequencing.
    pub fn send_takeover_input(
        &mut self,
        client: &client_transport::ProductClient,
        mut req: client_transport::observe_ws::TakeoverInputRequestDto,
    ) -> Result<client_transport::observe_ws::TakeoverInputResponseDto, TransportError> {
        let session_id = self.session_id.as_deref().ok_or_else(|| {
            TransportError::Protocol("no active browser session for takeover input".to_string())
        })?;
        let active_lease = self.takeover_lease_id.as_deref().ok_or_else(|| {
            TransportError::Protocol("human takeover lease is not active".to_string())
        })?;
        if req.lease_id != active_lease {
            return Err(TransportError::Protocol(
                "takeover input lease_id does not match active lease".to_string(),
            ));
        }
        let seq = req.sequence.unwrap_or(self.next_input_sequence);
        req.sequence = Some(seq);
        let idem_key = req
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("takeover-{active_lease}-{seq}"));
        if self.submitted_input_keys.contains(&idem_key) {
            return Err(TransportError::Protocol(format!(
                "duplicate takeover input rejected locally (idempotency_key={idem_key})"
            )));
        }
        req.idempotency_key = Some(idem_key.clone());

        let resp = client.forward_takeover_input(session_id, &req)?;
        self.submitted_input_keys.insert(idem_key);
        self.next_input_sequence = seq.saturating_add(1);
        Ok(resp)
    }

    /// Hands control back to the agent (`POST .../takeover/handback`), clearing the active lease.
    pub fn handback_takeover(
        &mut self,
        client: &client_transport::ProductClient,
        storage_state_attached: bool,
    ) -> Result<client_transport::observe_ws::TakeoverHandbackResponseDto, TransportError> {
        let session_id = self.session_id.as_deref().ok_or_else(|| {
            TransportError::Protocol("no active browser session for handback".to_string())
        })?;
        let lease_id = self.takeover_lease_id.clone();
        let resp = client.handback_takeover_control(
            session_id,
            &client_transport::observe_ws::TakeoverHandbackRequestDto {
                lease_id,
                storage_state_attached,
            },
        )?;
        self.takeover_lease_id = None;
        self.submitted_input_keys.clear();
        self.next_input_sequence = 1;
        self.session_generation = resp.generation;
        self.freshness = ObserveFreshness::Disconnected;
        Ok(resp)
    }
}

/// Streams Browser Live Observation frames over production TLS WebSocket (`wss://`, or loopback
/// `ws://` when `allow-loopback-http` is enabled) via `client_transport::observe_ws_client`.
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_observe_ws_production<F>(
    policy: ObservePolicy,
    request: &ObserveConnectRequest,
    session_epoch: u64,
    control: &ObserveStreamControl,
    expected_origin: Option<client_transport::ProductOrigin>,
    test_extra_ca_pem: Option<Vec<u8>>,
    mut emit_action: F,
) -> Result<(), TransportError>
where
    F: FnMut(Action),
{
    let _ = prepare_observe_handshake(policy, request)?;

    let mut decoder =
        ObserveFrameDecoder::new(DEFAULT_MAX_OBSERVE_FRAME_BYTES, request.revocation_epoch);
    let dial_cfg = client_transport::observe_ws_client::ObserveWsDialConfig {
        expected_origin,
        max_frame_bytes: DEFAULT_MAX_OBSERVE_FRAME_BYTES,
        test_extra_ca_pem,
        ..client_transport::observe_ws_client::ObserveWsDialConfig::default()
    };

    client_transport::observe_ws_client::stream_observe_ws(
        &request.ws_url,
        &request.ticket,
        &dial_cfg,
        || {},
        || {
            if control.is_cancelled() || !control.is_visible() {
                return client_transport::observe_ws_client::ObserveWsPollControl::Cancel;
            }
            client_transport::observe_ws_client::ObserveWsPollControl::Continue
        },
        |incoming| {
            if control.is_cancelled() {
                return false;
            }
            match incoming {
                client_transport::observe_ws_client::ObserveWsIncoming::Binary(payload) => {
                    match decode_observe_binary_to_action(
                        &mut decoder,
                        session_epoch,
                        &request.task_id,
                        request.revocation_epoch,
                        &payload,
                    ) {
                        Ok(action) => emit_action(action),
                        Err((freshness, _reason)) => {
                            emit_action(Action::BrowserObserveFreshnessChanged {
                                session_epoch,
                                freshness,
                            });
                            if matches!(
                                freshness,
                                ObserveFreshness::Revoked | ObserveFreshness::PrivacyBlocked
                            ) {
                                return false;
                            }
                        }
                    }
                }
                client_transport::observe_ws_client::ObserveWsIncoming::Text(text) => {
                    if let Ok(action) =
                        decode_observe_status_to_action(&mut decoder, session_epoch, &text)
                    {
                        let should_stop = matches!(
                            &action,
                            Action::BrowserObserveFreshnessChanged {
                                freshness: ObserveFreshness::Revoked,
                                ..
                            }
                        );
                        emit_action(action);
                        if should_stop {
                            return false;
                        }
                    }
                }
            }
            true
        },
    )
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn reconnect_policy_enforces_epoch_revocation_and_backoff_bounds() {
        let policy = ObserveReconnectPolicy {
            initial_delay_ms: 250,
            max_delay_ms: 2_000,
            max_attempts: 3,
        };
        assert_eq!(policy.delay_for_attempt(0).as_millis(), 250);
        assert_eq!(policy.delay_for_attempt(1).as_millis(), 500);
        assert_eq!(policy.delay_for_attempt(2).as_millis(), 1_000);
        assert_eq!(policy.delay_for_attempt(4).as_millis(), 2_000);

        assert!(policy.should_reconnect(0, ObserveFreshness::Disconnected, 2, 2));
        assert!(!policy.should_reconnect(0, ObserveFreshness::Disconnected, 2, 3));
        assert!(!policy.should_reconnect(0, ObserveFreshness::Revoked, 2, 2));
        assert!(!policy.should_reconnect(0, ObserveFreshness::PrivacyBlocked, 2, 2));
        assert!(!policy.should_reconnect(3, ObserveFreshness::Disconnected, 2, 2));
    }

    #[test]
    fn session_epoch_change_clears_subscription_and_takeover_state() {
        let mut lc = ObserveSubscriptionLifecycle::new(1, 0);
        lc.session_id = Some("sess-1".into());
        lc.subscription_id = Some("sub-1".into());
        lc.takeover_lease_id = Some("lease-1".into());
        lc.freshness = ObserveFreshness::Live;
        lc.on_session_epoch_changed(2);
        assert_eq!(lc.session_epoch, 2);
        assert!(lc.subscription_id.is_none());
        assert!(lc.takeover_lease_id.is_none());
        assert_eq!(lc.freshness, ObserveFreshness::Disconnected);
    }
}
