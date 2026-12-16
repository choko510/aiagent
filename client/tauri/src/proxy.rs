use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

const BRIDGE_JS: &str = include_str!("bridge.js");
const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8080";

#[derive(Clone)]
pub struct ProxyState {
    server_url: Arc<RwLock<String>>,
    config_path: Option<PathBuf>,
    http: reqwest::Client,
}

impl ProxyState {
    pub fn new(config_dir: Option<PathBuf>) -> Self {
        let config_path = config_dir.map(|d| d.join("server_config.json"));
        let mut initial = std::env::var("AIAGENT_SERVER_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());

        if let Some(ref p) = config_path
            && let Ok(raw) = std::fs::read_to_string(p)
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(u) = v.get("serverUrl").and_then(|x| x.as_str())
            && validate_server_url(u).is_ok()
        {
            initial = normalize_server_url(u);
        }

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");

        Self {
            server_url: Arc::new(RwLock::new(initial)),
            config_path,
            http,
        }
    }

    pub async fn get_server_url(&self) -> String {
        self.server_url.read().await.clone()
    }

    pub async fn set_server_url(&self, raw: &str) -> Result<String, String> {
        validate_server_url(raw)?;
        let norm = normalize_server_url(raw);
        *self.server_url.write().await = norm.clone();
        if let Some(ref p) = self.config_path {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let json = serde_json::json!({ "serverUrl": norm });
            let _ = std::fs::write(p, serde_json::to_string_pretty(&json).unwrap_or_default());
        }
        Ok(norm)
    }
}

fn normalize_server_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

fn validate_server_url(raw: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => Ok(()),
        other => Err(format!("Unsupported scheme: {other}")),
    }
}

pub async fn start_local_proxy(config_dir: Option<PathBuf>) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?
        .port();

    let state = ProxyState::new(config_dir);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let _ = handle_connection(stream, st).await;
            });
        }
    });

    Ok(port)
}

async fn handle_connection(stream: TcpStream, state: ProxyState) -> Result<(), String> {
    let mut reader = BufReader::new(stream);
    loop {
        let mut req_line = String::new();
        let n = reader
            .read_line(&mut req_line)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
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
        let mut content_length: usize = 0;
        let mut is_chunked = false;
        let mut is_ws_upgrade = false;
        let mut keep_alive = true;

        loop {
            let mut line = String::new();
            let hlen = reader
                .read_line(&mut line)
                .await
                .map_err(|e| e.to_string())?;
            if hlen == 0 {
                return Ok(());
            }
            let h = line.trim_end_matches(['\r', '\n']);
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                let key = k.trim().to_string();
                let val = v.trim().to_string();
                if key.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<usize>().unwrap_or(0);
                } else if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if key.eq_ignore_ascii_case("upgrade")
                    && val.eq_ignore_ascii_case("websocket")
                {
                    is_ws_upgrade = true;
                } else if key.eq_ignore_ascii_case("connection")
                    && val.eq_ignore_ascii_case("close")
                {
                    keep_alive = false;
                }
                headers.push((key, val));
            }
        }

        if is_ws_upgrade {
            return handle_ws_tunnel(reader, &method, &target, &headers, &state).await;
        }

        let mut body = Vec::new();
        if is_chunked {
            loop {
                let mut sz_line = String::new();
                reader
                    .read_line(&mut sz_line)
                    .await
                    .map_err(|e| e.to_string())?;
                let sz_hex = sz_line.trim().split(';').next().unwrap_or("0");
                let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
                if sz == 0 {
                    // Consume trailing CRLF
                    let mut end = String::new();
                    let _ = reader.read_line(&mut end).await;
                    break;
                }
                let mut chunk = vec![0u8; sz];
                reader
                    .read_exact(&mut chunk)
                    .await
                    .map_err(|e| e.to_string())?;
                body.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf).await;
            }
        } else if content_length > 0 {
            body.resize(content_length, 0);
            reader
                .read_exact(&mut body)
                .await
                .map_err(|e| e.to_string())?;
        }

        let path_only = target.split('?').next().unwrap_or(&target);
        let stream_mut = reader.get_mut();

        if path_only == "/_tauri/bridge.js" {
            write_simple_response(
                stream_mut,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                BRIDGE_JS.as_bytes(),
                keep_alive,
                false,
            )
            .await?;
        } else if path_only == "/_tauri/server" {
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
                    false,
                )
                .await?;
            } else if method.eq_ignore_ascii_case("POST") {
                let resp = match serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("serverUrl").and_then(|s| s.as_str()).map(str::to_string))
                {
                    Some(u) => match state.set_server_url(&u).await {
                        Ok(norm) => (
                            200,
                            "OK",
                            serde_json::json!({ "serverUrl": norm }).to_string(),
                        ),
                        Err(err) => (
                            400,
                            "Bad Request",
                            serde_json::json!({ "error": err }).to_string(),
                        ),
                    },
                    None => (
                        400,
                        "Bad Request",
                        serde_json::json!({ "error": "serverUrl is required" }).to_string(),
                    ),
                };
                write_simple_response(
                    stream_mut,
                    resp.0,
                    resp.1,
                    "application/json; charset=utf-8",
                    resp.2.as_bytes(),
                    keep_alive,
                    false,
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
                    false,
                )
                .await?;
            }
        } else if is_api_path(path_only) {
            proxy_http_request(stream_mut, &state, &method, &target, &headers, body, keep_alive)
                .await?;
        } else {
            serve_static_asset(stream_mut, path_only, keep_alive).await?;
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
        || path == "/healthz"
        || path == "/recovery"
}

async fn serve_static_asset(
    stream: &mut TcpStream,
    path_only: &str,
    keep_alive: bool,
) -> Result<(), String> {
    let lookup_path = if path_only == "/" || path_only.is_empty() {
        "/index.html"
    } else {
        path_only
    };

    if lookup_path == "/index.html" {
        if let Some((mime, bytes)) = lookup_embedded_asset("/index.html") {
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
            return write_simple_response(
                stream,
                200,
                "OK",
                mime,
                injected.as_bytes(),
                keep_alive,
                true,
            )
            .await;
        }
    }

    if let Some((mime, bytes)) = lookup_embedded_asset(lookup_path) {
        return write_simple_response(stream, 200, "OK", mime, bytes, keep_alive, false).await;
    }

    // Fallback aliases for unhashed pkg names if requested
    if lookup_path == "/pkg/client_app_web.js"
        && let Some((_, manifest_bytes)) = lookup_embedded_asset("/asset-manifest.json")
        && let Ok(m) = serde_json::from_slice::<serde_json::Value>(manifest_bytes)
        && let Some(js_path) = m.get("jsPath").and_then(|v| v.as_str())
    {
        let key = format!("/{}", js_path.trim_start_matches("./"));
        if let Some((mime, bytes)) = lookup_embedded_asset(&key) {
            return write_simple_response(stream, 200, "OK", mime, bytes, keep_alive, false).await;
        }
    }
    if lookup_path == "/pkg/client_app_web_bg.wasm"
        && let Some((_, manifest_bytes)) = lookup_embedded_asset("/asset-manifest.json")
        && let Ok(m) = serde_json::from_slice::<serde_json::Value>(manifest_bytes)
        && let Some(wasm_path) = m.get("wasmPath").and_then(|v| v.as_str())
    {
        let key = format!("/{}", wasm_path.trim_start_matches("./"));
        if let Some((mime, bytes)) = lookup_embedded_asset(&key) {
            return write_simple_response(stream, 200, "OK", mime, bytes, keep_alive, false).await;
        }
    }

    write_simple_response(
        stream,
        404,
        "Not Found",
        "text/plain; charset=utf-8",
        b"Not Found",
        keep_alive,
        false,
    )
    .await
}

async fn write_simple_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
    with_csp: bool,
) -> Result<(), String> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: {conn}\r\n",
        body.len()
    );
    if with_csp {
        head.push_str(
            "Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data: blob:;\r\n",
        );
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
    let mut parts: Vec<String> = Vec::new();
    for seg in raw.split(';') {
        let s = seg.trim();
        let lower = s.to_ascii_lowercase();
        if lower == "secure" || lower.starts_with("domain=") {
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
) -> Result<(), String> {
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
            return write_simple_response(
                stream,
                502,
                "Bad Gateway",
                "application/json; charset=utf-8",
                msg.as_bytes(),
                keep_alive,
                false,
            )
            .await;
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

    let full_body = resp.bytes().await.unwrap_or_default();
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
    let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addr = format!("{host}:{port}");

    let mut upstream = TcpStream::connect(&addr).await.map_err(|e| e.to_string())?;
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    upstream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut client = reader.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}
