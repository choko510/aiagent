use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore};
use tokio::time::timeout;

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

const BRIDGE_JS: &str = include_str!("bridge.js");
const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8080";

const MAX_CONCURRENT_CONNS: usize = 128;
const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

fn build_rustls_client_config() -> rustls::ClientConfig {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("supported rustls protocol versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

#[derive(Clone)]
pub struct ProxyState {
    server_url: Arc<RwLock<String>>,
    config_path: Option<PathBuf>,
    http: reqwest::Client,
    tls_connector: tokio_rustls::TlsConnector,
    bound_port: u16,
    bridge_token: Arc<String>,
}

impl ProxyState {
    pub fn new(config_dir: Option<PathBuf>, bound_port: u16) -> Self {
        let config_path = config_dir.map(|d| d.join("server_config.json"));
        let mut initial = std::env::var("AIAGENT_SERVER_URL")
            .ok()
            .and_then(|s| {
                let norm = normalize_server_url(&s);
                if !norm.is_empty() && validate_server_url(&norm).is_ok() {
                    Some(norm)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());

        if let Some(ref p) = config_path
            && let Ok(raw) = std::fs::read_to_string(p)
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(u) = v.get("serverUrl").and_then(|x| x.as_str())
            && validate_server_url(u).is_ok()
        {
            initial = normalize_server_url(u);
        }

        let tls_config = build_rustls_client_config();
        let tls_connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config.clone()));
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .tls_backend_preconfigured(tls_config)
            .build()
            .expect("reqwest client");

        let bridge_token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );

        Self {
            server_url: Arc::new(RwLock::new(initial)),
            config_path,
            http,
            tls_connector,
            bound_port,
            bridge_token: Arc::new(bridge_token),
        }
    }

    pub async fn get_server_url(&self) -> String {
        self.server_url.read().await.clone()
    }

    pub async fn set_server_url(&self, raw: &str) -> Result<(String, bool), String> {
        validate_server_url(raw)?;
        let norm = normalize_server_url(raw);
        let mut guard = self.server_url.write().await;
        let changed = *guard != norm;
        *guard = norm.clone();
        drop(guard);

        if let Some(ref p) = self.config_path {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let json = serde_json::json!({ "serverUrl": norm });
            let _ = std::fs::write(p, serde_json::to_string_pretty(&json).unwrap_or_default());
        }
        Ok((norm, changed))
    }

    fn expected_host(&self) -> String {
        format!("127.0.0.1:{}", self.bound_port)
    }

    fn expected_origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.bound_port)
    }
}

fn normalize_server_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

fn is_disallowed_ip(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']');
    let Ok(ip) = h.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast();
            }
            v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

fn validate_server_url(raw: &str) -> Result<(), String> {
    validate_server_url_with_policy(raw, !cfg!(debug_assertions))
}

fn validate_server_url_with_policy(raw: &str, require_https_remote: bool) -> Result<(), String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("Unsupported scheme: {other}")),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not contain userinfo".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("URL must not contain query or fragment".to_string());
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err("URL must not contain a path".to_string());
    }
    let Some(host) = parsed.host_str() else {
        return Err("URL must include a host".to_string());
    };
    if is_disallowed_ip(host) {
        return Err("Link-local or unspecified IP addresses are not allowed".to_string());
    }
    if require_https_remote && parsed.scheme() == "http" && !is_loopback_host(host) {
        return Err("Remote servers must use https:// in release builds".to_string());
    }
    Ok(())
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn is_allowed_host(headers: &[(String, String)], expected_host: &str) -> bool {
    header_value(headers, "host").is_some_and(|h| h.eq_ignore_ascii_case(expected_host))
}

fn is_allowed_same_origin(
    headers: &[(String, String)],
    expected_origin: &str,
    require_origin_header: bool,
) -> bool {
    if let Some(sfs) = header_value(headers, "sec-fetch-site")
        && !sfs.eq_ignore_ascii_case("same-origin")
        && !sfs.eq_ignore_ascii_case("none")
    {
        return false;
    }
    match header_value(headers, "origin") {
        Some(origin) => origin.eq_ignore_ascii_case(expected_origin),
        None => !require_origin_header,
    }
}

fn connection_wants_close(val: &str) -> bool {
    val.split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
}

pub async fn start_local_proxy(config_dir: Option<PathBuf>) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?
        .port();

    let state = ProxyState::new(config_dir, port);
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    tokio::spawn(async move {
        loop {
            let Ok(permit) = semaphore.clone().acquire_owned().await else {
                break;
            };
            let Ok((stream, _)) = listener.accept().await else {
                drop(permit);
                continue;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_connection(stream, st).await;
            });
        }
    });

    Ok(port)
}

async fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    max_bytes: usize,
    dur: Duration,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let res = timeout(dur, async {
        loop {
            let available = reader.fill_buf().await.map_err(|e| e.to_string())?;
            if available.is_empty() {
                return Ok::<usize, String>(buf.len());
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if buf.len() + take > max_bytes {
                    return Err("line_too_long".to_string());
                }
                buf.extend_from_slice(&available[..take]);
                reader.consume(take);
                return Ok(buf.len());
            }
            let len = available.len();
            if buf.len() + len > max_bytes {
                return Err("line_too_long".to_string());
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    })
    .await;

    match res {
        Ok(Ok(0)) => Ok(None),
        Ok(Ok(_)) => Ok(Some(String::from_utf8_lossy(&buf).into_owned())),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("timeout".to_string()),
    }
}

async fn handle_connection(stream: TcpStream, state: ProxyState) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    let expected_host = state.expected_host();
    let expected_origin = state.expected_origin();

    loop {
        let req_line =
            match read_bounded_line(&mut reader, MAX_REQUEST_LINE_BYTES, IDLE_TIMEOUT).await {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(()),
                Err(e) if e == "timeout" => return Ok(()),
                Err(_) => {
                    let _ = write_simple_response(
                        reader.get_mut(),
                        414,
                        "URI Too Long",
                        "text/plain; charset=utf-8",
                        b"Request line too long",
                        false,
                        None,
                        None,
                    )
                    .await;
                    return Ok(());
                }
            };
        let trimmed = req_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let method = parts[0].to_string();
        let target = parts[1].to_string();

        let mut headers: Vec<(String, String)> = Vec::new();
        let mut total_header_bytes: usize = 0;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut has_transfer_encoding = false;
        let mut is_ws_upgrade = false;
        let mut keep_alive = true;
        let mut bad_request = false;
        let mut host_count: usize = 0;
        let mut origin_count: usize = 0;
        let mut sfs_count: usize = 0;

        loop {
            let line = match read_bounded_line(&mut reader, MAX_HEADER_BYTES, READ_TIMEOUT).await {
                Ok(Some(l)) => l,
                Ok(None) => return Ok(()),
                Err(_) => {
                    let _ = write_simple_response(
                        reader.get_mut(),
                        431,
                        "Request Header Fields Too Large",
                        "text/plain; charset=utf-8",
                        b"Headers too large",
                        false,
                        None,
                        None,
                    )
                    .await;
                    return Ok(());
                }
            };
            total_header_bytes += line.len();
            if total_header_bytes > MAX_HEADER_BYTES || headers.len() >= MAX_HEADERS {
                let _ = write_simple_response(
                    reader.get_mut(),
                    431,
                    "Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    b"Headers too large",
                    false,
                    None,
                    None,
                )
                .await;
                return Ok(());
            }
            let h = line
                .strip_suffix("\r\n")
                .or_else(|| line.strip_suffix('\n'))
                .unwrap_or(&line);
            if h.is_empty() {
                break;
            }
            if h.contains('\r') || h.contains('\n') {
                bad_request = true;
                continue;
            }
            if let Some((k, v)) = h.split_once(':') {
                let key = k.trim().to_string();
                let val = v.trim().to_string();
                if key.is_empty() || key.chars().any(char::is_whitespace) {
                    bad_request = true;
                } else if key.eq_ignore_ascii_case("content-length") {
                    if content_length.is_some() {
                        bad_request = true;
                    } else {
                        match val.parse::<usize>() {
                            Ok(parsed_len) => content_length = Some(parsed_len),
                            Err(_) => bad_request = true,
                        }
                    }
                } else if key.eq_ignore_ascii_case("transfer-encoding") {
                    has_transfer_encoding = true;
                    if val.to_ascii_lowercase().contains("chunked") {
                        is_chunked = true;
                    }
                } else if key.eq_ignore_ascii_case("host") {
                    host_count += 1;
                } else if key.eq_ignore_ascii_case("origin") {
                    origin_count += 1;
                } else if key.eq_ignore_ascii_case("sec-fetch-site") {
                    sfs_count += 1;
                } else if key.eq_ignore_ascii_case("upgrade")
                    && val.eq_ignore_ascii_case("websocket")
                {
                    is_ws_upgrade = true;
                } else if key.eq_ignore_ascii_case("connection") && connection_wants_close(&val) {
                    keep_alive = false;
                }
                headers.push((key, val));
            } else {
                bad_request = true;
            }
        }

        if bad_request
            || (has_transfer_encoding && content_length.is_some())
            || host_count > 1
            || origin_count > 1
            || sfs_count > 1
        {
            write_simple_response(
                reader.get_mut(),
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                b"Malformed or ambiguous HTTP headers",
                false,
                None,
                None,
            )
            .await?;
            return Ok(());
        }

        // Strict Host header validation prevents DNS rebinding attacks
        if !is_allowed_host(&headers, &expected_host) {
            write_simple_response(
                reader.get_mut(),
                403,
                "Forbidden",
                "text/plain; charset=utf-8",
                b"Forbidden host",
                false,
                None,
                None,
            )
            .await?;
            return Ok(());
        }

        let path_only = target.split('?').next().unwrap_or(&target);

        if is_ws_upgrade {
            if !is_api_path(path_only) || !is_allowed_same_origin(&headers, &expected_origin, true)
            {
                write_simple_response(
                    reader.get_mut(),
                    403,
                    "Forbidden",
                    "text/plain; charset=utf-8",
                    b"Forbidden WebSocket target or origin",
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            return handle_ws_tunnel(reader, &method, &target, &headers, &state).await;
        }

        let mut body = Vec::new();
        if is_chunked {
            loop {
                let Some(sz_line) = read_bounded_line(&mut reader, 1024, READ_TIMEOUT).await?
                else {
                    return Ok(());
                };
                let sz_hex = sz_line.trim().split(';').next().unwrap_or("");
                let Ok(sz) = usize::from_str_radix(sz_hex, 16) else {
                    write_simple_response(
                        reader.get_mut(),
                        400,
                        "Bad Request",
                        "text/plain; charset=utf-8",
                        b"Invalid chunk size",
                        false,
                        None,
                        None,
                    )
                    .await?;
                    return Ok(());
                };
                if sz == 0 {
                    for _ in 0..=MAX_HEADERS {
                        match read_bounded_line(&mut reader, MAX_HEADER_BYTES, READ_TIMEOUT).await {
                            Ok(Some(trailer))
                                if trailer.trim_end_matches(['\r', '\n']).is_empty() =>
                            {
                                break;
                            }
                            Ok(Some(_)) => continue,
                            _ => break,
                        }
                    }
                    break;
                }
                if body.len().saturating_add(sz) > MAX_REQUEST_BODY_BYTES {
                    write_simple_response(
                        reader.get_mut(),
                        413,
                        "Payload Too Large",
                        "text/plain; charset=utf-8",
                        b"Request body exceeds limit",
                        false,
                        None,
                        None,
                    )
                    .await?;
                    return Ok(());
                }
                let mut chunk = vec![0u8; sz];
                timeout(READ_TIMEOUT, reader.read_exact(&mut chunk))
                    .await
                    .map_err(|_| "timeout".to_string())?
                    .map_err(|e| e.to_string())?;
                body.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                let _ = timeout(READ_TIMEOUT, reader.read_exact(&mut crlf)).await;
            }
        } else if let Some(cl) = content_length
            && cl > 0
        {
            if cl > MAX_REQUEST_BODY_BYTES {
                write_simple_response(
                    reader.get_mut(),
                    413,
                    "Payload Too Large",
                    "text/plain; charset=utf-8",
                    b"Request body exceeds limit",
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            body.resize(cl, 0);
            timeout(READ_TIMEOUT, reader.read_exact(&mut body))
                .await
                .map_err(|_| "timeout".to_string())?
                .map_err(|e| e.to_string())?;
        }

        let stream_mut = reader.get_mut();
        let is_mutating = matches!(
            method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        );

        if path_only == "/_tauri/bridge.js" {
            if !is_allowed_same_origin(&headers, &expected_origin, false) {
                write_simple_response(
                    stream_mut,
                    403,
                    "Forbidden",
                    "text/plain; charset=utf-8",
                    b"Forbidden",
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            let payload = format!(
                "window.__AIAGENT_TAURI_BRIDGE_TOKEN__ = {};\n{}",
                serde_json::to_string(state.bridge_token.as_str()).unwrap_or_default(),
                BRIDGE_JS
            );
            write_simple_response(
                stream_mut,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                payload.as_bytes(),
                keep_alive,
                None,
                None,
            )
            .await?;
        } else if path_only == "/_tauri/capabilities" {
            let token_ok = header_value(&headers, "x-tauri-bridge-token")
                .is_some_and(|t| t == state.bridge_token.as_str());
            let origin_ok = is_allowed_same_origin(&headers, &expected_origin, false);
            if !token_ok || !origin_ok {
                write_simple_response(
                    stream_mut,
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    br#"{"error":"forbidden"}"#,
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            if method.eq_ignore_ascii_case("GET") {
                let platform = if cfg!(target_os = "windows") {
                    "windows"
                } else {
                    "other"
                };
                let payload = serde_json::json!({
                    "platform": platform,
                    "codexImportSupported": cfg!(target_os = "windows"),
                })
                .to_string();
                write_simple_response(
                    stream_mut,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    payload.as_bytes(),
                    keep_alive,
                    None,
                    None,
                )
                .await?;
            } else {
                write_simple_response(
                    stream_mut,
                    405,
                    "Method Not Allowed",
                    "text/plain",
                    b"Method Not Allowed",
                    keep_alive,
                    None,
                    None,
                )
                .await?;
            }
        } else if path_only == "/_tauri/codex/inspect" {
            let token_ok = header_value(&headers, "x-tauri-bridge-token")
                .is_some_and(|t| t == state.bridge_token.as_str());
            let origin_ok = is_allowed_same_origin(&headers, &expected_origin, false);
            if !token_ok || !origin_ok {
                write_simple_response(
                    stream_mut,
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    br#"{"error":"forbidden"}"#,
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            if !method.eq_ignore_ascii_case("GET") {
                write_simple_response(
                    stream_mut,
                    405,
                    "Method Not Allowed",
                    "text/plain",
                    b"Method Not Allowed",
                    keep_alive,
                    None,
                    None,
                )
                .await?;
            } else {
                #[cfg(target_os = "windows")]
                {
                    let codex_home = std::env::var("CODEX_HOME").ok();
                    let userprofile = std::env::var("USERPROFILE").ok();
                    let result = match crate::codex_import::resolve_codex_auth_path(
                        codex_home.as_deref(),
                        userprofile.as_deref(),
                    ) {
                        Some(path) => crate::codex_import::inspect_codex_auth_file(&path),
                        None => crate::codex_import::CodexInspectResult::NotFound,
                    };
                    let payload =
                        serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_owned());
                    write_simple_response(
                        stream_mut,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        payload.as_bytes(),
                        keep_alive,
                        None,
                        None,
                    )
                    .await?;
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let payload = serde_json::json!({
                        "error": "codex_import_windows_only",
                        "reason": "このPCのCodexインポートはWindowsデスクトップアプリでのみ利用できます"
                    })
                    .to_string();
                    write_simple_response(
                        stream_mut,
                        403,
                        "Forbidden",
                        "application/json; charset=utf-8",
                        payload.as_bytes(),
                        keep_alive,
                        None,
                        None,
                    )
                    .await?;
                }
            }
        } else if path_only == "/_tauri/codex/transfer" {
            let token_ok = header_value(&headers, "x-tauri-bridge-token")
                .is_some_and(|t| t == state.bridge_token.as_str());
            let origin_ok = is_allowed_same_origin(&headers, &expected_origin, true);
            if !token_ok || !origin_ok {
                write_simple_response(
                    stream_mut,
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    br#"{"error":"forbidden"}"#,
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            if !method.eq_ignore_ascii_case("POST") {
                write_simple_response(
                    stream_mut,
                    405,
                    "Method Not Allowed",
                    "text/plain",
                    b"Method Not Allowed",
                    keep_alive,
                    None,
                    None,
                )
                .await?;
            } else {
                #[cfg(target_os = "windows")]
                {
                    let parsed_req = serde_json::from_slice::<serde_json::Value>(&body).ok();
                    let ticket_opt = parsed_req.as_ref().and_then(|v| {
                        v.get("ticketId")
                            .or_else(|| v.get("ticket_id"))
                            .and_then(|s| s.as_str())
                            .map(str::to_string)
                    });
                    let device_id = parsed_req
                        .as_ref()
                        .and_then(|v| {
                            v.get("deviceId")
                                .or_else(|| v.get("device_id"))
                                .and_then(|s| s.as_str())
                                .map(str::to_string)
                        })
                        .unwrap_or_default();
                    let server_id = parsed_req
                        .as_ref()
                        .and_then(|v| {
                            v.get("serverId")
                                .or_else(|| v.get("server_id"))
                                .and_then(|s| s.as_str())
                                .map(str::to_string)
                        })
                        .unwrap_or_default();
                    let target_generation = parsed_req.as_ref().and_then(|v| {
                        v.get("targetGeneration")
                            .or_else(|| v.get("target_generation"))
                            .and_then(|n| n.as_u64())
                    });
                    let (status, reason, payload) = match ticket_opt {
                        Some(ticket_id) => {
                            let codex_home = std::env::var("CODEX_HOME").ok();
                            let userprofile = std::env::var("USERPROFILE").ok();
                            match crate::codex_import::resolve_codex_auth_path(
                                codex_home.as_deref(),
                                userprofile.as_deref(),
                            ) {
                                Some(path) => {
                                    let upstream = state.get_server_url().await;
                                    match crate::codex_import::transfer_codex_auth_direct(
                                        &state.http,
                                        &upstream,
                                        &ticket_id,
                                        &device_id,
                                        &server_id,
                                        target_generation,
                                        &headers,
                                        &path,
                                    )
                                    .await
                                    {
                                        Ok(outcome) => (
                                            200,
                                            "OK",
                                            serde_json::to_string(&outcome)
                                                .unwrap_or_else(|_| "{}".to_owned()),
                                        ),
                                        Err(err) => {
                                            let st = err.upstream_status.unwrap_or(400);
                                            let rsn = match st {
                                                401 => "Unauthorized",
                                                403 => "Forbidden",
                                                404 => "Not Found",
                                                409 => "Conflict",
                                                410 => "Gone",
                                                502 => "Bad Gateway",
                                                _ => "Bad Request",
                                            };
                                            (
                                                st,
                                                rsn,
                                                serde_json::to_string(&err)
                                                    .unwrap_or_else(|_| "{}".to_owned()),
                                            )
                                        }
                                    }
                                }
                                None => (
                                    404,
                                    "Not Found",
                                    serde_json::json!({
                                        "code": "not_found",
                                        "message": "ローカルの Codex 認証ファイルが見つかりません。"
                                    })
                                    .to_string(),
                                ),
                            }
                        }
                        None => (
                            400,
                            "Bad Request",
                            serde_json::json!({
                                "code": "invalid_ticket_id",
                                "message": "ticketId is required"
                            })
                            .to_string(),
                        ),
                    };
                    write_simple_response(
                        stream_mut,
                        status,
                        reason,
                        "application/json; charset=utf-8",
                        payload.as_bytes(),
                        keep_alive,
                        None,
                        None,
                    )
                    .await?;
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let payload = serde_json::json!({
                        "error": "codex_import_windows_only",
                        "reason": "このPCのCodexインポートはWindowsデスクトップアプリでのみ利用できます"
                    })
                    .to_string();
                    write_simple_response(
                        stream_mut,
                        403,
                        "Forbidden",
                        "application/json; charset=utf-8",
                        payload.as_bytes(),
                        keep_alive,
                        None,
                        None,
                    )
                    .await?;
                }
            }
        } else if path_only == "/_tauri/server" {
            let token_ok = header_value(&headers, "x-tauri-bridge-token")
                .is_some_and(|t| t == state.bridge_token.as_str());
            let origin_ok = is_allowed_same_origin(&headers, &expected_origin, is_mutating);
            if !token_ok || !origin_ok {
                write_simple_response(
                    stream_mut,
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    br#"{"error":"forbidden"}"#,
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            if method.eq_ignore_ascii_case("GET") {
                let url = state.get_server_url().await;
                let payload = serde_json::json!({ "serverUrl": url }).to_string();
                write_simple_response(
                    stream_mut,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    payload.as_bytes(),
                    keep_alive,
                    None,
                    None,
                )
                .await?;
            } else if method.eq_ignore_ascii_case("POST") {
                let (status, reason, payload, extra_hdr) =
                    match serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| {
                            v.get("serverUrl")
                                .and_then(|s| s.as_str())
                                .map(str::to_string)
                        }) {
                        Some(u) => match state.set_server_url(&u).await {
                            Ok((norm, changed)) => (
                                200,
                                "OK",
                                serde_json::json!({ "serverUrl": norm }).to_string(),
                                if changed {
                                    Some("Clear-Site-Data: \"cookies\", \"storage\"\r\n")
                                } else {
                                    None
                                },
                            ),
                            Err(err) => (
                                400,
                                "Bad Request",
                                serde_json::json!({ "error": err }).to_string(),
                                None,
                            ),
                        },
                        None => (
                            400,
                            "Bad Request",
                            serde_json::json!({ "error": "serverUrl is required" }).to_string(),
                            None,
                        ),
                    };
                write_simple_response(
                    stream_mut,
                    status,
                    reason,
                    "application/json; charset=utf-8",
                    payload.as_bytes(),
                    keep_alive,
                    None,
                    extra_hdr,
                )
                .await?;
            } else {
                write_simple_response(
                    stream_mut,
                    405,
                    "Method Not Allowed",
                    "text/plain",
                    b"Method Not Allowed",
                    keep_alive,
                    None,
                    None,
                )
                .await?;
            }
        } else if is_api_path(path_only) {
            if !is_allowed_same_origin(&headers, &expected_origin, is_mutating) {
                write_simple_response(
                    stream_mut,
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    br#"{"error":"cross_origin_forbidden"}"#,
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(());
            }
            let proxy_keep_alive = proxy_http_request(
                stream_mut, &state, &method, &target, &headers, body, keep_alive,
            )
            .await?;
            if !proxy_keep_alive {
                break;
            }
        } else {
            serve_static_asset(stream_mut, path_only, keep_alive, state.bound_port).await?;
        }

        if !keep_alive {
            break;
        }
    }
    Ok(())
}

fn is_api_path(path: &str) -> bool {
    path.starts_with("/v1/")
        || path == "/v1"
        || path.starts_with("/api/")
        || path.starts_with("/.well-known/")
        || path == "/healthz"
        || path == "/recovery"
}

async fn serve_static_asset(
    stream: &mut TcpStream,
    path_only: &str,
    keep_alive: bool,
    bound_port: u16,
) -> Result<(), String> {
    let lookup_path = if path_only == "/" || path_only.is_empty() {
        "/index.html"
    } else {
        path_only
    };

    if lookup_path == "/index.html"
        && let Some((mime, bytes)) = lookup_embedded_asset("/index.html")
    {
        let html = String::from_utf8_lossy(bytes);
        let injected = if let Some(pos) = html.rfind("</body>") {
            format!(
                "{}<script src=\"/_tauri/bridge.js\"></script>{}",
                &html[..pos],
                &html[pos..]
            )
        } else {
            format!("{html}<script src=\"/_tauri/bridge.js\"></script>")
        };
        let csp = format!(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' ws://127.0.0.1:{bound_port}; img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self';"
        );
        return write_simple_response(
            stream,
            200,
            "OK",
            mime,
            injected.as_bytes(),
            keep_alive,
            Some(&csp),
            None,
        )
        .await;
    }

    if let Some((mime, bytes)) = lookup_embedded_asset(lookup_path) {
        return write_simple_response(stream, 200, "OK", mime, bytes, keep_alive, None, None).await;
    }

    // Fallback aliases for unhashed pkg names if requested
    if lookup_path == "/pkg/client_app_web.js"
        && let Some((_, manifest_bytes)) = lookup_embedded_asset("/asset-manifest.json")
        && let Ok(m) = serde_json::from_slice::<serde_json::Value>(manifest_bytes)
        && let Some(js_path) = m.get("jsPath").and_then(|v| v.as_str())
    {
        let key = format!("/{}", js_path.trim_start_matches("./"));
        if let Some((mime, bytes)) = lookup_embedded_asset(&key) {
            return write_simple_response(stream, 200, "OK", mime, bytes, keep_alive, None, None)
                .await;
        }
    }
    if lookup_path == "/pkg/client_app_web_bg.wasm"
        && let Some((_, manifest_bytes)) = lookup_embedded_asset("/asset-manifest.json")
        && let Ok(m) = serde_json::from_slice::<serde_json::Value>(manifest_bytes)
        && let Some(wasm_path) = m.get("wasmPath").and_then(|v| v.as_str())
    {
        let key = format!("/{}", wasm_path.trim_start_matches("./"));
        if let Some((mime, bytes)) = lookup_embedded_asset(&key) {
            return write_simple_response(stream, 200, "OK", mime, bytes, keep_alive, None, None)
                .await;
        }
    }

    write_simple_response(
        stream,
        404,
        "Not Found",
        "text/plain; charset=utf-8",
        b"Not Found",
        keep_alive,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_simple_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
    csp: Option<&str>,
    extra_headers: Option<&str>,
) -> Result<(), String> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: {conn}\r\n",
        body.len()
    );
    if let Some(policy) = csp {
        head.push_str(&format!("Content-Security-Policy: {policy}\r\n"));
    }
    if let Some(extra) = extra_headers {
        head.push_str(extra);
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(body).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

fn rewrite_set_cookie_for_localhost(raw: &str) -> String {
    let cookie_name = raw
        .split(';')
        .next()
        .and_then(|pair| pair.split('=').next())
        .map(str::trim)
        .unwrap_or("");
    let requires_secure_prefix =
        cookie_name.starts_with("__Host-") || cookie_name.starts_with("__Secure-");

    let mut parts: Vec<String> = Vec::new();
    for seg in raw.split(';') {
        let s = seg.trim();
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("domain=") {
            continue;
        }
        if lower == "secure" && !requires_secure_prefix {
            continue;
        }
        if lower == "samesite=none" && !requires_secure_prefix {
            parts.push("SameSite=Lax".to_string());
            continue;
        }
        parts.push(s.to_string());
    }
    parts.join("; ")
}

async fn proxy_http_request(
    stream: &mut TcpStream,
    state: &ProxyState,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
    keep_alive: bool,
) -> Result<bool, String> {
    let base = state.get_server_url().await;
    let url = format!("{base}{target}");
    let req_method = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut req = state.http.request(req_method, &url);

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("accept-encoding")
            || k.eq_ignore_ascii_case("x-tauri-bridge-token")
        {
            continue;
        }
        if k.eq_ignore_ascii_case("origin") {
            req = req.header("Origin", &base);
            continue;
        }
        if k.eq_ignore_ascii_case("referer") {
            req = req.header("Referer", format!("{base}/"));
            continue;
        }
        req = req.header(k.as_str(), v.as_str());
    }
    if !body.is_empty() {
        req = req.body(body);
    }

    let mut resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            let msg = serde_json::json!({
                "error": "upstream_unreachable",
                "message": format!("サーバー ({base}) に接続できません: {err}")
            })
            .to_string();
            write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "application/json; charset=utf-8",
                msg.as_bytes(),
                false,
                None,
                None,
            )
            .await?;
            return Ok(false);
        }
    };

    let status = resp.status();
    let reason = status.canonical_reason().unwrap_or("OK");
    let is_sse = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    let mut out_head = format!("HTTP/1.1 {} {reason}\r\n", status.as_u16());
    for (k, v) in resp.headers() {
        let name = k.as_str();
        if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if let Ok(val_str) = v.to_str() {
            if name.eq_ignore_ascii_case("set-cookie") {
                let rewritten = rewrite_set_cookie_for_localhost(val_str);
                out_head.push_str(&format!("Set-Cookie: {rewritten}\r\n"));
            } else {
                out_head.push_str(&format!("{name}: {val_str}\r\n"));
            }
        }
    }

    if is_sse {
        out_head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        stream
            .write_all(out_head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        while let Ok(Some(chunk)) = resp.chunk().await {
            if chunk.is_empty() {
                continue;
            }
            let prefix = format!("{:x}\r\n", chunk.len());
            if stream.write_all(prefix.as_bytes()).await.is_err()
                || stream.write_all(&chunk).await.is_err()
                || stream.write_all(b"\r\n").await.is_err()
                || stream.flush().await.is_err()
            {
                break;
            }
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        let _ = stream.flush().await;
        return Err("sse_closed".to_string());
    }

    let mut full_body = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if full_body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                    write_simple_response(
                        stream,
                        502,
                        "Bad Gateway",
                        "application/json; charset=utf-8",
                        br#"{"error":"upstream_response_too_large"}"#,
                        false,
                        None,
                        None,
                    )
                    .await?;
                    return Ok(false);
                }
                full_body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => {
                let msg = serde_json::json!({
                    "error": "upstream_read_failed",
                    "message": format!("アップストリーム応答の読み取りに失敗しました: {err}")
                })
                .to_string();
                write_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    "application/json; charset=utf-8",
                    msg.as_bytes(),
                    false,
                    None,
                    None,
                )
                .await?;
                return Ok(false);
            }
        }
    }

    let conn = if keep_alive { "keep-alive" } else { "close" };
    out_head.push_str(&format!(
        "Content-Length: {}\r\nConnection: {conn}\r\n\r\n",
        full_body.len()
    ));
    stream
        .write_all(out_head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&full_body)
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(keep_alive)
}

fn build_ws_upgrade_request(
    method: &str,
    target: &str,
    host_header: &str,
    base: &str,
    headers: &[(String, String)],
) -> String {
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host_header}\r\n");
    let mut saw_origin = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("x-tauri-bridge-token") {
            continue;
        }
        if k.eq_ignore_ascii_case("origin") {
            req.push_str(&format!("Origin: {base}\r\n"));
            saw_origin = true;
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !saw_origin {
        req.push_str(&format!("Origin: {base}\r\n"));
    }
    req.push_str("\r\n");
    req
}

async fn relay_ws_stream<U>(
    mut client: TcpStream,
    mut upstream: U,
    upgrade_req: &str,
    buffered_tail: &[u8],
) -> Result<(), String>
where
    U: AsyncRead + AsyncWrite + Unpin,
{
    upstream
        .write_all(upgrade_req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !buffered_tail.is_empty() {
        upstream
            .write_all(buffered_tail)
            .await
            .map_err(|e| e.to_string())?;
    }
    upstream.flush().await.map_err(|e| e.to_string())?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_ws_tunnel(
    reader: BufReader<TcpStream>,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    state: &ProxyState,
) -> Result<(), String> {
    let base = state.get_server_url().await;
    let Ok(parsed) = url::Url::parse(&base) else {
        return Ok(());
    };
    let is_tls = parsed.scheme() == "https";
    let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
    let default_port = if is_tls { 443 } else { 80 };
    let port = parsed.port_or_known_default().unwrap_or(default_port);
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let addr = format!("{host}:{port}");

    let upgrade_req = build_ws_upgrade_request(method, target, &host_header, &base, headers);
    let buffered_tail = reader.buffer().to_vec();
    let client = reader.into_inner();

    let tcp = timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| "upstream_connect_timeout".to_string())?
        .map_err(|e| e.to_string())?;

    if is_tls {
        let tls_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
        let server_name = rustls_pki_types::ServerName::try_from(tls_host)
            .map_err(|_| format!("Invalid TLS server name: {host}"))?;
        let tls_stream = timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            state.tls_connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "tls_handshake_timeout".to_string())?
        .map_err(|e| e.to_string())?;
        relay_ws_stream(client, tls_stream, &upgrade_req, &buffered_tail).await
    } else {
        relay_ws_stream(client, tcp, &upgrade_req, &buffered_tail).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_server_url_enforces_scheme_host_and_release_https() {
        assert!(validate_server_url_with_policy("https://example.com", true).is_ok());
        assert!(validate_server_url_with_policy("http://127.0.0.1:8080", true).is_ok());
        assert!(validate_server_url_with_policy("http://localhost:8080/", true).is_ok());
        assert!(validate_server_url_with_policy("http://example.com", true).is_err());
        assert!(validate_server_url_with_policy("http://example.com", false).is_ok());
        assert!(validate_server_url_with_policy("https://user:pass@example.com", true).is_err());
        assert!(validate_server_url_with_policy("https://example.com/api", true).is_err());
        assert!(validate_server_url_with_policy("https://example.com?a=1", true).is_err());
        assert!(validate_server_url_with_policy("http://169.254.169.254", false).is_err());
        assert!(validate_server_url_with_policy("https://[::ffff:169.254.169.254]", true).is_err());
        assert!(validate_server_url_with_policy("http://[::ffff:0.0.0.0]:8080", false).is_err());
        assert!(validate_server_url_with_policy("http://0.0.0.0:8080", false).is_err());
        assert!(validate_server_url_with_policy("file:///etc/passwd", false).is_err());
    }

    #[test]
    fn is_api_path_includes_well_known_and_v1() {
        assert!(is_api_path("/v1/ui/v2/state"));
        assert!(is_api_path("/.well-known/aiagent-md"));
        assert!(is_api_path("/api/health"));
        assert!(is_api_path("/healthz"));
        assert!(!is_api_path("/index.html"));
        assert!(!is_api_path("/pkg/client_app_web.js"));
    }

    #[test]
    fn rewrite_set_cookie_strips_secure_domain_and_downgrades_samesite_none() {
        let raw =
            "aiagent_session=abc; Path=/; HttpOnly; Secure; Domain=example.com; SameSite=None";
        let out = rewrite_set_cookie_for_localhost(raw);
        assert!(!out.contains("Secure"));
        assert!(!out.contains("Domain="));
        assert!(out.contains("SameSite=Lax"));
        assert!(out.contains("HttpOnly"));

        let host_cookie = "__Host-session=xyz; Path=/; HttpOnly; Secure; SameSite=None";
        let host_out = rewrite_set_cookie_for_localhost(host_cookie);
        assert!(host_out.contains("Secure"));
        assert!(host_out.contains("SameSite=None"));
    }

    #[test]
    fn host_origin_and_connection_helpers_behave_strictly() {
        let hdrs = vec![
            ("Host".to_string(), "127.0.0.1:41234".to_string()),
            ("Origin".to_string(), "http://127.0.0.1:41234".to_string()),
            ("Sec-Fetch-Site".to_string(), "same-origin".to_string()),
        ];
        assert!(is_allowed_host(&hdrs, "127.0.0.1:41234"));
        assert!(!is_allowed_host(&hdrs, "127.0.0.1:9999"));
        assert!(is_allowed_same_origin(
            &hdrs,
            "http://127.0.0.1:41234",
            true
        ));
        assert!(!is_allowed_same_origin(&hdrs, "http://evil.example", true));
        assert!(connection_wants_close("keep-alive, close"));
        assert!(!connection_wants_close("keep-alive"));
    }
}
