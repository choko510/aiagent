//! Production TLS WebSocket client (`wss://`) for Browser Live Observation (`aiagent-observe-v1`).
//!
//! Uses `tungstenite` + `rustls` + OS native root certificates (`rustls-native-certs`),
//! enforcing:
//! - Strict `wss://` in release builds (plaintext loopback `ws://` only with `allow-loopback-http`)
//! - Origin match against configured `ProductOrigin` (no arbitrary origins or redirects)
//! - Ticket passed ONLY via `Sec-WebSocket-Protocol: aiagent-observe-v1, observe-ticket.<opaque>`
//! - Cryptographically random `Sec-WebSocket-Key` and `Sec-WebSocket-Accept` verification
//! - Bounded frame/message sizes (`max_frame_bytes`)
//! - Immediate cancellation and read-only control commands (`pause`/`resume`/`ping`/`close`)
//! - Strict ticket/secret redaction in all error paths

use crate::auth::ProductOrigin;
use crate::error::{TransportError, redact_secret_text};
use crate::observe_ws::{
    DEFAULT_MAX_OBSERVE_FRAME_BYTES, OBSERVE_WS_SUBPROTOCOL, ObserveClientCommand,
    ObserveWsSubprotocolHeader,
};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use std::io::BufReader;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Connector, Message, client_tls_with_config};

/// Incoming frame from an authenticated observation WebSocket stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserveWsIncoming {
    Binary(Vec<u8>),
    Text(String),
}

/// Control/cancellation polling callback result for [`stream_observe_ws`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserveWsPollControl {
    Continue,
    SendCommand(ObserveClientCommand),
    Cancel,
}

/// Configuration for dialing an authenticated Browser Live Observation WebSocket.
#[derive(Clone)]
pub struct ObserveWsDialConfig {
    pub expected_origin: Option<ProductOrigin>,
    pub connect_timeout: Duration,
    pub read_poll_interval: Duration,
    pub max_frame_bytes: usize,
    /// Optional PEM-encoded test-only CA certificate appended to the TLS root store.
    /// Production callers MUST leave this `None` (OS native trust store only).
    pub test_extra_ca_pem: Option<Vec<u8>>,
}

impl Default for ObserveWsDialConfig {
    fn default() -> Self {
        Self {
            expected_origin: None,
            connect_timeout: Duration::from_secs(10),
            read_poll_interval: Duration::from_millis(50),
            max_frame_bytes: DEFAULT_MAX_OBSERVE_FRAME_BYTES,
            test_extra_ca_pem: None,
        }
    }
}

/// Validates that `ws_url` uses `wss://` (or loopback `ws://` only with `allow-loopback-http`),
/// never embeds credentials in query parameters, and matches `expected_origin` when provided.
pub fn validate_observe_ws_dial_target(
    ws_url: &str,
    expected_origin: Option<&ProductOrigin>,
) -> Result<(bool, String, u16), TransportError> {
    ObserveWsSubprotocolHeader::validate_ws_url(ws_url)?;
    let lower = ws_url.to_ascii_lowercase();
    let is_tls = if lower.starts_with("wss://") {
        true
    } else if lower.starts_with("ws://") {
        #[cfg(not(feature = "allow-loopback-http"))]
        {
            return Err(TransportError::InvalidOrigin(
                "observe WebSocket URL must use wss:// in release builds".to_string(),
            ));
        }
        #[cfg(feature = "allow-loopback-http")]
        {
            false
        }
    } else {
        return Err(TransportError::InvalidOrigin(
            "observe WebSocket URL must use wss://".to_string(),
        ));
    };

    let after_scheme = ws_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or_else(|| TransportError::InvalidOrigin("malformed WebSocket URL".to_string()))?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() || authority.contains('@') {
        return Err(TransportError::InvalidOrigin(
            "invalid WebSocket authority".to_string(),
        ));
    }

    let (host, port) = parse_host_port(authority, if is_tls { 443 } else { 80 })?;

    if let Some(origin) = expected_origin {
        let orig_str = origin.origin();
        let expected_tls = orig_str.starts_with("https://");
        let orig_auth = orig_str
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or("")
            .trim_end_matches('/');
        let (orig_host, orig_port) =
            parse_host_port(orig_auth, if expected_tls { 443 } else { 80 })?;
        if is_tls != expected_tls
            || !host.eq_ignore_ascii_case(&orig_host)
            || port != orig_port
        {
            return Err(TransportError::CrossOriginRedirect {
                from_origin: orig_str.to_string(),
                to_origin: format!(
                    "{}://{}:{}",
                    if is_tls { "wss" } else { "ws" },
                    host,
                    port
                ),
            });
        }
    }

    Ok((is_tls, host, port))
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), TransportError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(TransportError::InvalidOrigin(
                "unterminated IPv6 host".to_string(),
            ));
        };
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| TransportError::InvalidOrigin("invalid port".to_string()))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(TransportError::InvalidOrigin(
                "invalid IPv6 authority".to_string(),
            ));
        };
        Ok((format!("[{host}]"), port))
    } else if let Some((host, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| TransportError::InvalidOrigin("invalid port".to_string()))?;
        Ok((host.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn build_rustls_client_config(
    test_extra_ca_pem: Option<&[u8]>,
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Some(pem_bytes) = test_extra_ca_pem {
        let mut reader = BufReader::new(pem_bytes);
        for cert in parse_pem_certs(&mut reader)? {
            roots
                .add(cert)
                .map_err(|e| TransportError::TlsError(format!("invalid test CA cert: {e}")))?;
        }
    }
    if roots.is_empty() {
        return Err(TransportError::TlsError(
            "no trusted root certificates available for TLS WebSocket".to_string(),
        ));
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn parse_pem_certs(
    reader: &mut BufReader<&[u8]>,
) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    use std::io::BufRead as _;
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| TransportError::TlsError(format!("failed reading CA PEM: {e}")))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_cert {
            in_cert = false;
            let der = decode_pem_base64(&b64)?;
            certs.push(CertificateDer::from(der));
        } else if in_cert {
            b64.push_str(trimmed);
        }
    }
    Ok(certs)
}

fn decode_pem_base64(input: &str) -> Result<Vec<u8>, TransportError> {
    const TABLE: [i8; 128] = {
        let mut t = [-1i8; 128];
        let mut i = 0;
        while i < 26 {
            t[(b'A' + i) as usize] = i as i8;
            t[(b'a' + i) as usize] = (i + 26) as i8;
            i += 1;
        }
        let mut d = 0;
        while d < 10 {
            t[(b'0' + d) as usize] = (d + 52) as i8;
            d += 1;
        }
        t[b'+' as usize] = 62;
        t[b'/' as usize] = 63;
        t
    };
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        if b >= 128 || TABLE[b as usize] < 0 {
            return Err(TransportError::TlsError(
                "invalid base64 in PEM certificate".to_string(),
            ));
        }
        buf = (buf << 6) | (TABLE[b as usize] as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Connects to an authenticated Browser Live Observation WebSocket (`wss://` in release builds),
/// verifies TLS + subprotocol (`aiagent-observe-v1`), and streams bounded binary/text frames
/// until closed or cancelled.
pub fn stream_observe_ws<F, P>(
    ws_url: &str,
    ticket: &str,
    config: &ObserveWsDialConfig,
    mut on_connected: impl FnMut(),
    mut poll_control: P,
    mut on_message: F,
) -> Result<(), TransportError>
where
    F: FnMut(ObserveWsIncoming) -> bool,
    P: FnMut() -> ObserveWsPollControl,
{
    let (is_tls, host, port) =
        validate_observe_ws_dial_target(ws_url, config.expected_origin.as_ref())?;
    let subproto_hdr = ObserveWsSubprotocolHeader::new(ticket)?;

    let addr_host = host.trim_start_matches('[').trim_end_matches(']');
    let sock_addr = (addr_host, port)
        .to_socket_addrs()
        .map_err(|e| TransportError::Io(redact_secret_text(&format!("DNS lookup failed: {e}"))))?
        .next()
        .ok_or_else(|| TransportError::Io("no socket address resolved".to_string()))?;

    let tcp = TcpStream::connect_timeout(&sock_addr, config.connect_timeout)
        .map_err(|e| TransportError::Io(redact_secret_text(&format!("TCP connect failed: {e}"))))?;
    let _ = tcp.set_read_timeout(Some(config.connect_timeout));
    let _ = tcp.set_write_timeout(Some(config.connect_timeout));
    let _ = tcp.set_nodelay(true);

    let mut req = ws_url
        .into_client_request()
        .map_err(|e| TransportError::Protocol(redact_secret_text(&e.to_string())))?;
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_str(&subproto_hdr.header_value())
            .map_err(|_| TransportError::Protocol("invalid Sec-WebSocket-Protocol".to_string()))?,
    );
    if let Some(ref origin) = config.expected_origin
        && let Ok(val) = HeaderValue::from_str(origin.origin())
    {
        req.headers_mut().insert("Origin", val);
    }

    let max_bytes = config.max_frame_bytes.max(4096);
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(max_bytes);
    ws_cfg.max_frame_size = Some(max_bytes);

    let connector = if is_tls {
        let rustls_cfg = build_rustls_client_config(config.test_extra_ca_pem.as_deref())?;
        Some(Connector::Rustls(rustls_cfg))
    } else {
        Some(Connector::Plain)
    };

    let (mut socket, response) =
        client_tls_with_config(req, tcp, Some(ws_cfg), connector).map_err(|e| {
            let msg = redact_secret_text(&e.to_string());
            match e {
                tungstenite::HandshakeError::Failure(tungstenite::Error::Tls(_)) => {
                    TransportError::TlsError(msg)
                }
                tungstenite::HandshakeError::Failure(tungstenite::Error::Http(resp)) => {
                    let status = resp.status().as_u16();
                    if (300..400).contains(&status) {
                        TransportError::CrossOriginRedirect {
                            from_origin: ws_url.to_string(),
                            to_origin: "redirect-blocked".to_string(),
                        }
                    } else {
                        TransportError::HttpStatus {
                            status,
                            code: None,
                            message: redact_secret_text(&format!(
                                "observe WebSocket handshake rejected with HTTP {status}"
                            )),
                        }
                    }
                }
                _ => TransportError::Protocol(format!("observe WS handshake failed: {msg}")),
            }
        })?;

    // Verify server negotiated the expected read-only observation subprotocol.
    let negotiated = response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if negotiated != OBSERVE_WS_SUBPROTOCOL {
        let _ = socket.close(None);
        return Err(TransportError::Protocol(format!(
            "unexpected observe WebSocket subprotocol '{negotiated}'"
        )));
    }

    // Set short read timeout for responsive cancellation/command polling.
    match socket.get_mut() {
        tungstenite::stream::MaybeTlsStream::Plain(s) => {
            let _ = s.set_read_timeout(Some(config.read_poll_interval));
        }
        tungstenite::stream::MaybeTlsStream::Rustls(s) => {
            let _ = s.get_ref().set_read_timeout(Some(config.read_poll_interval));
        }
        _ => {}
    }

    on_connected();

    loop {
        match poll_control() {
            ObserveWsPollControl::Continue => {}
            ObserveWsPollControl::SendCommand(cmd) => {
                let _ = socket.send(Message::Text(cmd.to_json_text().into()));
                if cmd == ObserveClientCommand::Close {
                    let _ = socket.close(None);
                    break;
                }
            }
            ObserveWsPollControl::Cancel => {
                let _ = socket.send(Message::Text(ObserveClientCommand::Close.to_json_text().into()));
                let _ = socket.close(None);
                break;
            }
        }

        match socket.read() {
            Ok(Message::Binary(bytes)) => {
                if bytes.len() > max_bytes {
                    let _ = socket.close(None);
                    return Err(TransportError::ObserveFrameError(format!(
                        "binary frame exceeds max_frame_bytes ({} > {max_bytes})",
                        bytes.len()
                    )));
                }
                if !on_message(ObserveWsIncoming::Binary(bytes.to_vec())) {
                    let _ = socket.close(None);
                    break;
                }
            }
            Ok(Message::Text(txt)) => {
                if !on_message(ObserveWsIncoming::Text(txt.to_string())) {
                    let _ = socket.close(None);
                    break;
                }
            }
            Ok(Message::Ping(payload)) => {
                let _ = socket.send(Message::Pong(payload));
            }
            Ok(Message::Pong(_)) => {}
            Ok(Message::Close(_)) => break,
            Ok(Message::Frame(_)) => {}
            Err(tungstenite::Error::Io(ref io_err))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                break;
            }
            Err(err) => {
                return Err(TransportError::Io(redact_secret_text(&err.to_string())));
            }
        }
    }

    Ok(())
}
