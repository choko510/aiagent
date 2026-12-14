//! Canonical HTTP Screenshot Artifact Uploader (W4-I04 / J-FINAL-01).
//!
//! Uploads >64 KiB captured ROI PNG screenshots to the backend Artifact/Evidence
//! Authority (`POST /v1/devices/{device_id}/artifacts/screenshot`) without
//! bloating 64 KiB WSS frames or adding new crate dependencies.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use aiagent_device_drivers::runtime::{
    ScreenshotArtifactRef, ScreenshotArtifactUploadRequest, ScreenshotArtifactUploader,
};
use serde_json::{json, Value};
use url::Url;

const MAX_PNG_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_RETENTION_SECONDS: u64 = 86_400;

/// Minimal RFC 4648 Base64 encoder (zero extra crate dependencies).
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Product HTTP uploader calling `POST /v1/devices/{device_id}/artifacts/screenshot`.
#[derive(Clone, Debug)]
pub struct HttpScreenshotArtifactUploader {
    api_base_url: Url,
    bearer_token: String,
    retention_seconds: u64,
    timeout: Duration,
}

impl HttpScreenshotArtifactUploader {
    pub fn new(api_base_url: &str, bearer_token: impl Into<String>) -> Result<Self, String> {
        let parsed =
            Url::parse(api_base_url.trim()).map_err(|e| format!("INVALID_ARTIFACT_API_URL:{e}"))?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(format!("UNSUPPORTED_ARTIFACT_API_SCHEME:{scheme}"));
        }
        let token = bearer_token.into();
        if token.trim().is_empty() {
            return Err("ARTIFACT_UPLOAD_BEARER_TOKEN_REQUIRED".to_string());
        }
        Ok(Self {
            api_base_url: parsed,
            bearer_token: token,
            retention_seconds: DEFAULT_RETENTION_SECONDS,
            timeout: Duration::from_secs(15),
        })
    }

    pub fn with_retention_seconds(mut self, seconds: u64) -> Self {
        self.retention_seconds = seconds.clamp(60, 86_400 * 30);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl ScreenshotArtifactUploader for HttpScreenshotArtifactUploader {
    fn upload_screenshot(
        &self,
        req: &ScreenshotArtifactUploadRequest,
    ) -> Result<ScreenshotArtifactRef, String> {
        if req.png_bytes.len() < 8
            || req.png_bytes.len() > MAX_PNG_BYTES
            || !req.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        {
            return Err("INVALID_PNG_PAYLOAD".to_string());
        }
        if req.device_id.trim().is_empty() {
            return Err("DEVICE_ID_REQUIRED".to_string());
        }
        if self.api_base_url.scheme() != "http" {
            // Production HTTPS transport is handled by the mTLS reverse proxy / TLS wrapper;
            // raw TcpStream refuses plaintext downgrade on https:// URLs (fail-closed).
            return Err("HTTPS_TLS_TRANSPORT_REQUIRED_FOR_ARTIFACT_UPLOAD".to_string());
        }

        let host = self
            .api_base_url
            .host_str()
            .ok_or_else(|| "ARTIFACT_API_HOST_MISSING".to_string())?;
        let port = self.api_base_url.port_or_known_default().unwrap_or(80);
        let base_path = self.api_base_url.path().trim_end_matches('/');
        let path = format!(
            "{base_path}/v1/devices/{}/artifacts/screenshot",
            req.device_id
        );

        let body_json = json!({
            "pngBase64": encode_base64(&req.png_bytes),
            "taskId": if req.task_id.trim().is_empty() { Value::Null } else { Value::String(req.task_id.clone()) },
            "runId": if req.run_id.trim().is_empty() { Value::Null } else { Value::String(req.run_id.clone()) },
            "deviceReceipt": format!("roi:{}:{}", req.tool_intent_id, req.window_generation),
            "retentionSeconds": self.retention_seconds,
        });
        let body_bytes = serde_json::to_vec(&body_json)
            .map_err(|e| format!("ARTIFACT_BODY_ENCODE_ERROR:{e}"))?;

        let mut stream = TcpStream::connect((host, port))
            .map_err(|e| format!("ARTIFACT_UPLOAD_CONNECT_FAILED:{e}"))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let host_hdr = if port == 80 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let http_req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.bearer_token,
            body_bytes.len(),
        );
        stream
            .write_all(http_req.as_bytes())
            .and_then(|_| stream.write_all(&body_bytes))
            .and_then(|_| stream.flush())
            .map_err(|e| format!("ARTIFACT_UPLOAD_WRITE_FAILED:{e}"))?;

        let mut raw_resp = Vec::new();
        stream
            .read_to_end(&mut raw_resp)
            .map_err(|e| format!("ARTIFACT_UPLOAD_READ_FAILED:{e}"))?;

        let split = raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "ARTIFACT_UPLOAD_MALFORMED_HTTP_RESPONSE".to_string())?;
        let header_str = std::str::from_utf8(&raw_resp[..split])
            .map_err(|_| "ARTIFACT_UPLOAD_INVALID_HTTP_HEADERS".to_string())?;
        let status_line = header_str.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let resp_body = &raw_resp[split + 4..];
        if status_code != 200 && status_code != 201 {
            return Err(format!("ARTIFACT_UPLOAD_HTTP_{status_code}"));
        }

        let parsed: Value = serde_json::from_slice(resp_body)
            .map_err(|e| format!("ARTIFACT_UPLOAD_INVALID_JSON:{e}"))?;
        let art = parsed.get("artifact").unwrap_or(&parsed);
        let artifact_id = art
            .get("artifactId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let sha256 = art
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let media_type = art
            .get("mediaType")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let byte_length = art.get("byteLength").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let receipt = art
            .get("receipt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let scope = art.get("scope").cloned().unwrap_or_else(|| json!({}));

        if artifact_id.is_empty()
            || !sha256.eq_ignore_ascii_case(&req.sha256)
            || byte_length != req.png_bytes.len()
            || media_type != "image/png"
        {
            return Err("ARTIFACT_UPLOAD_RECEIPT_VERIFICATION_FAILED".to_string());
        }

        Ok(ScreenshotArtifactRef {
            artifact_id,
            sha256,
            media_type,
            byte_length,
            scope,
            receipt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn http_screenshot_uploader_transfers_over_64kib_png_and_verifies_receipt() {
        let mut png = Vec::with_capacity(80 * 1024);
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.resize(80 * 1024, 0xAB);
        let digest = format!("{:x}", Sha256::digest(&png));
        let expected_len = png.len();
        let digest_clone = digest.clone();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = vec![0u8; 256 * 1024];
            let n = sock.read(&mut buf).expect("read");
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(req_text.contains("POST /v1/devices/dev-j1/artifacts/screenshot HTTP/1.1"));
            assert!(req_text.contains("Authorization: Bearer tok-j1"));
            let body = serde_json::to_vec(&json!({
                "artifact": {
                    "artifactId": "art-j1-80k",
                    "sha256": digest_clone,
                    "mediaType": "image/png",
                    "byteLength": expected_len,
                    "scope": {"deviceId": "dev-j1"},
                    "receipt": "screenshot-artifact:art-j1-80k"
                }
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).unwrap();
            sock.write_all(&body).unwrap();
        });

        let uploader =
            HttpScreenshotArtifactUploader::new(&format!("http://{}", addr), "tok-j1").unwrap();
        let req = ScreenshotArtifactUploadRequest {
            tenant_id: "t1".into(),
            owner_user_id: "u1".into(),
            workspace_id: "w1".into(),
            task_id: "task-1".into(),
            run_id: "run-1".into(),
            device_id: "dev-j1".into(),
            tool_intent_id: "intent-1".into(),
            window_generation: "wg-1".into(),
            width: 800,
            height: 600,
            media_type: "image/png".into(),
            sha256: digest.clone(),
            png_bytes: png,
        };
        let art = uploader.upload_screenshot(&req).expect("upload ok");
        assert_eq!(art.artifact_id, "art-j1-80k");
        assert_eq!(art.sha256, digest);
        assert_eq!(art.byte_length, expected_len);
        assert_eq!(art.media_type, "image/png");
        srv.join().unwrap();
    }
}
