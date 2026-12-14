//! Canonical HTTP Screenshot Artifact Uploader (W4-I04 / J-FINAL-01).
//!
//! Uploads >64 KiB captured ROI PNG screenshots to the backend Artifact/Evidence
//! Authority (`POST /v1/devices/{device_id}/artifacts/screenshot`) without
//! bloating 64 KiB WSS frames or adding new crate dependencies.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use aiagent_device_core::identity::DeviceIdentity;
use aiagent_device_drivers::runtime::{
    ScreenshotArtifactRef, ScreenshotArtifactUploadRequest, ScreenshotArtifactUploader,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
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
#[derive(Clone)]
pub struct HttpScreenshotArtifactUploader {
    api_base_url: Url,
    bearer_token: String,
    retention_seconds: u64,
    timeout: Duration,
    receipt_signer: Option<Arc<dyn Fn(&[u8]) -> [u8; 64] + Send + Sync>>,
    goal_revision: i64,
    lease_epoch: i64,
    restore_incarnation: i64,
}

impl std::fmt::Debug for HttpScreenshotArtifactUploader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpScreenshotArtifactUploader")
            .field("api_base_url", &self.api_base_url.as_str())
            .field("retention_seconds", &self.retention_seconds)
            .field("has_device_identity", &self.receipt_signer.is_some())
            .field("goal_revision", &self.goal_revision)
            .field("lease_epoch", &self.lease_epoch)
            .field("restore_incarnation", &self.restore_incarnation)
            .finish()
    }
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
            receipt_signer: None,
            goal_revision: 1,
            lease_epoch: 1,
            restore_incarnation: 0,
        })
    }

    pub fn with_device_identity(mut self, identity: Arc<DeviceIdentity>) -> Self {
        self.receipt_signer = Some(Arc::new(move |payload: &[u8]| {
            identity.sign_receipt_bytes(payload)
        }));
        self
    }

    #[cfg(test)]
    fn with_receipt_signer(mut self, signer: Arc<dyn Fn(&[u8]) -> [u8; 64] + Send + Sync>) -> Self {
        self.receipt_signer = Some(signer);
        self
    }

    pub fn with_run_fence(
        mut self,
        goal_revision: i64,
        lease_epoch: i64,
        restore_incarnation: i64,
    ) -> Self {
        self.goal_revision = goal_revision;
        self.lease_epoch = lease_epoch;
        self.restore_incarnation = restore_incarnation;
        self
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

pub fn derive_http_api_base_from_ws(ws_url: &str) -> Result<String, String> {
    let parsed = Url::parse(ws_url.trim()).map_err(|e| format!("INVALID_WS_URL:{e}"))?;
    let http_scheme = match parsed.scheme() {
        "ws" => "http",
        "wss" => "https",
        "http" => "http",
        "https" => "https",
        other => return Err(format!("UNSUPPORTED_WS_SCHEME:{other}")),
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| "WS_URL_MISSING_HOST".to_string())?;
    match parsed.port() {
        Some(p) => Ok(format!("{http_scheme}://{host}:{p}")),
        None => Ok(format!("{http_scheme}://{host}")),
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

        let content_sha256: String = Sha256::digest(&req.png_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dispatch_id = if req.tool_intent_id.trim().is_empty() {
            format!("dispatch:{}:{}", req.run_id, req.window_generation)
        } else {
            req.tool_intent_id.clone()
        };
        let sig_b64 = if let Some(signer) = &self.receipt_signer {
            let receipt_payload = format!(
                "aiagent-device-screenshot-v1|{}|{}|{}|{}|{}|{}|{}|{}||{}|{}|{}",
                req.device_id,
                dispatch_id,
                req.tool_intent_id,
                req.task_id,
                req.run_id,
                self.goal_revision,
                self.lease_epoch,
                self.restore_incarnation,
                req.window_generation,
                content_sha256,
                req.png_bytes.len(),
            );
            let sig = signer(receipt_payload.as_bytes());
            Value::String(encode_base64(&sig))
        } else {
            Value::Null
        };
        let body_json = json!({
            "pngBase64": encode_base64(&req.png_bytes),
            "evidenceSource": "device_capture",
            "taskId": if req.task_id.trim().is_empty() { Value::Null } else { Value::String(req.task_id.clone()) },
            "runId": if req.run_id.trim().is_empty() { Value::Null } else { Value::String(req.run_id.clone()) },
            "dispatchId": dispatch_id,
            "toolIntentId": req.tool_intent_id,
            "windowIdentity": "",
            "windowGeneration": req.window_generation,
            "goalRevision": self.goal_revision,
            "leaseEpoch": self.lease_epoch,
            "restoreIncarnation": self.restore_incarnation,
            "contentSha256": content_sha256,
            "deviceReceiptSignature": sig_b64,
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
    use std::sync::Mutex;
    use std::thread;

    fn read_full_http_request(sock: &mut std::net::TcpStream) -> Vec<u8> {
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        let mut header_end: Option<usize> = None;
        let mut content_len: usize = 0;
        loop {
            let n = sock.read(&mut buf).expect("read");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let hdr = std::str::from_utf8(&raw[..pos]).unwrap();
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            if let Some(h_end) = header_end {
                if raw.len() >= h_end + content_len {
                    break;
                }
            }
        }
        raw
    }

    #[test]
    fn http_screenshot_uploader_transfers_over_64kib_png_and_verifies_signed_receipt() {
        let mut png = Vec::with_capacity(80 * 1024);
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.resize(80 * 1024, 0xAB);
        let digest = format!("{:x}", Sha256::digest(&png));
        let expected_len = png.len();
        let digest_clone = digest.clone();

        let captured_payload: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_payload);
        let signer: Arc<dyn Fn(&[u8]) -> [u8; 64] + Send + Sync> = Arc::new(move |payload| {
            *captured_clone.lock().unwrap() = payload.to_vec();
            let mut sig = [0u8; 64];
            let h = Sha256::digest(payload);
            sig[..32].copy_from_slice(&h);
            sig[32..].copy_from_slice(&h);
            sig
        });

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let raw = read_full_http_request(&mut sock);
            let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let req_hdr = std::str::from_utf8(&raw[..split]).unwrap();
            assert!(req_hdr.contains("POST /v1/devices/dev-j1/artifacts/screenshot HTTP/1.1"));
            assert!(req_hdr.contains("Authorization: Bearer tok-j1"));

            let req_json: Value = serde_json::from_slice(&raw[split + 4..]).expect("json body");
            assert_eq!(req_json["evidenceSource"], "device_capture");
            assert_eq!(req_json["contentSha256"], digest_clone);
            assert_eq!(req_json["goalRevision"], 3);
            assert_eq!(req_json["leaseEpoch"], 5);
            assert_eq!(req_json["restoreIncarnation"], 2);
            let sig_b64 = req_json["deviceReceiptSignature"]
                .as_str()
                .expect("signature present");
            assert!(!sig_b64.is_empty());

            let body = serde_json::to_vec(&json!({
                "artifact": {
                    "artifactId": "art-j1-80k",
                    "sha256": digest_clone,
                    "mediaType": "image/png",
                    "byteLength": expected_len,
                    "scope": {"deviceId": "dev-j1", "evidenceSource": "device_capture"},
                    "receipt": format!("device-capture-verified:dev-j1:{}", &digest_clone[..16])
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

        let uploader = HttpScreenshotArtifactUploader::new(&format!("http://{}", addr), "tok-j1")
            .unwrap()
            .with_receipt_signer(signer)
            .with_run_fence(3, 5, 2);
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
        let signed = String::from_utf8(captured_payload.lock().unwrap().clone()).unwrap();
        let expected_payload = format!(
            "aiagent-device-screenshot-v1|dev-j1|intent-1|intent-1|task-1|run-1|3|5|2||wg-1|{}|{}",
            digest, expected_len
        );
        assert_eq!(signed, expected_payload);
        srv.join().unwrap();
    }

    #[test]
    fn derive_http_api_base_from_ws_maps_schemes() {
        assert_eq!(
            derive_http_api_base_from_ws("wss://gw.example.test:8443/v1/device-ws").unwrap(),
            "https://gw.example.test:8443"
        );
        assert_eq!(
            derive_http_api_base_from_ws("ws://127.0.0.1:18080/v1/device-ws").unwrap(),
            "http://127.0.0.1:18080"
        );
        assert!(derive_http_api_base_from_ws("ftp://invalid.test/ws").is_err());
    }
}
