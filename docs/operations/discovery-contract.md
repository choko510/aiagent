# Universal Connectivity Discovery Contract (`/.well-known/aiagent-md`)

## 1. Endpoint Specification

- **Path**: `GET /.well-known/aiagent-md`
- **Authentication**: Unauthenticated (public discovery endpoint on the canonical origin)
- **Response Headers**:
  - `Content-Type: application/json`
  - `Cache-Control: no-store`
- **Status Codes**:
  - `200 OK`: Valid discovery payload.
  - `421 Misdirected Request`: `Host` header does not match `AIAGENT_PUBLIC_ORIGIN` (or `AIAGENT_ALLOWED_HOSTS`).
  - `429 Too Many Requests`: Per-client-IP rate limit exceeded (`Retry-After` header included).

## 2. Response Schema (`schemaVersion: "1.0"`)

```json
{
  "schemaVersion": "1.0",
  "protocolVersion": "1.0",
  "serverIdentity": "aiagent-9c1f2e3a4b5c6d7e8f9a0b1c",
  "canonicalOrigin": "https://ai.example.com",
  "apiBase": "/v1",
  "authCapabilities": {
    "bearerToken": true,
    "webSessionCookie": true,
    "csrfRequiredForCookieMutations": true
  },
  "sseCapabilities": {
    "supported": true,
    "heartbeatSeconds": 25,
    "lastEventIdSupported": true,
    "cursorRecovery": true
  },
  "deviceGatewayCapabilities": {
    "enabled": false,
    "wssConnectPath": "/v1/device/connect",
    "wssPairPath": "/v1/device/pair",
    "subprotocol": "aiagent-device.v1"
  },
  "clientCompatibility": {
    "minClientVersion": "0.1.0",
    "supportedPlatforms": ["web", "windows", "android", "ios"]
  }
}
```

### Field Semantics

| Field | Type | Description |
|---|---|---|
| `schemaVersion` | `string` | Discovery document schema version (`"1.0"`). |
| `protocolVersion` | `string` | Wire protocol version (`"1.0"`). |
| `serverIdentity` | `string` | Stable, non-secret server identifier from `AIAGENT_SERVER_ID` or deterministic SHA-256 of non-secret deployment metadata. Used by clients for profile binding and QR pairing verification. |
| `canonicalOrigin` | `string` | Normalized `AIAGENT_PUBLIC_ORIGIN` if configured; otherwise derived from the trusted effective request origin (`scheme://host[:port]`). |
| `apiBase` | `string` | Base path for REST/SSE APIs (`"/v1"`). |
| `authCapabilities` | `object` | Advertised authentication modes (`bearerToken`, `webSessionCookie`, `csrfRequiredForCookieMutations`). |
| `sseCapabilities` | `object` | SSE support, maximum idle heartbeat interval (`25` seconds), `Last-Event-ID` support, and cursor recovery. |
| `deviceGatewayCapabilities` | `object` | Whether opt-in Device Gateway is enabled, canonical WSS paths (`/v1/device/connect`, `/v1/device/pair`), and subprotocol (`aiagent-device.v1`). |
| `clientCompatibility` | `object` | Minimum supported client version and supported client platforms. |

## 3. Security & Non-Disclosure Invariants

1. **Zero Secret / Internal Topology Leakage**: The discovery response MUST NEVER include internal container IPs, Docker bridge addresses, PostgreSQL DSNs, database names, RPC endpoints, API tokens, or stack/OS version banners.
2. **Client-Side Origin Verification (Anti-SSRF / Anti-Redirect)**:
   - Clients MUST verify that `canonicalOrigin` matches the user-entered origin (`scheme`, `host`, and effective `port`).
   - Clients MUST reject non-`https://` origins unless the host is loopback (`127.0.0.1`, `::1`, `localhost`).
   - Clients MUST NOT follow cross-origin redirects with credentials.
3. **Trusted Proxy Enforcement**:
   - `api` honors `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-For`, and RFC 7239 `Forwarded` ONLY when the immediate TCP peer IP is in `AIAGENT_TRUSTED_PROXY_CIDRS` (never `*` or `/0`).
   - Requests from untrusted IPs have all forwarded headers ignored.
4. **Host Header Validation**:
   - When `AIAGENT_PUBLIC_ORIGIN` is configured, requests whose effective host/port does not match `AIAGENT_PUBLIC_ORIGIN` (or `AIAGENT_ALLOWED_HOSTS`) fail closed with `421 Misdirected Request` (`{"error": "HOST_HEADER_MISMATCH"}`).
   - `/healthz` and `/readyz` remain reachable on loopback and internal Docker service hostnames (`127.0.0.1`, `::1`, `localhost`, `api`, `edge`).
