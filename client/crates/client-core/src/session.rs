use crate::ports::SecretString;
use serde::{Deserialize, Serialize};

/// Authentication transport mode reported by `/v1/auth/session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    Unauthenticated,
    SessionCookie,
    BearerToken,
}

/// Current authentication gate state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    #[default]
    Unauthenticated,
    Authenticating,
    Authenticated,
    NeedsReauth {
        reason: String,
    },
}

/// Server-driven capability flags.
///
/// All fields default to `false` (fail-closed) and must only be populated from
/// verified server session/capability payloads; clients must never forge permissions locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub can_send_messages: bool,
    pub can_approve: bool,
    pub can_manage_studio: bool,
    pub can_observe_browser: bool,
    pub can_takeover_browser: bool,
    pub can_manage_devices: bool,
    pub can_use_marketplace: bool,
    pub can_use_ntlint: bool,
    /// Always `false` in Wave 4 / R1-R5 (CUI-T18: untrusted dynamic WASM guests forbidden).
    pub wasm_guest_enabled: bool,
}

impl Capabilities {
    /// Fail-closed empty capabilities set.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            can_send_messages: false,
            can_approve: false,
            can_manage_studio: false,
            can_observe_browser: false,
            can_takeover_browser: false,
            can_manage_devices: false,
            can_use_marketplace: false,
            can_use_ntlint: false,
            wasm_guest_enabled: false,
        }
    }

    /// Sanitizes server-provided capabilities (preserves `wasm_guest_enabled` when `unlock_all_enabled()`).
    #[must_use]
    pub fn sanitized_from_server(mut server_caps: Self) -> Self {
        if !crate::unlock_all_enabled() {
            server_caps.wasm_guest_enabled = false;
        }
        server_caps
    }
}

/// Multi-tenant / session / revocation scope fence.
///
/// Every asynchronous response must carry the `session_epoch` active when the
/// request was dispatched. If the current `session_epoch` has advanced (e.g. via
/// logout or account/workspace switch), the response is discarded.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeEpoch {
    pub account_id: Option<String>,
    pub tenant_id: Option<String>,
    pub workspace_id: Option<String>,
    pub channel_id: Option<String>,
    pub task_id: Option<String>,
    pub session_epoch: u64,
    pub revocation_epoch: u64,
}

impl ScopeEpoch {
    #[must_use]
    pub const fn matches_session_epoch(&self, candidate_epoch: u64) -> bool {
        self.session_epoch == candidate_epoch
    }

    #[must_use]
    pub const fn is_stale_response(
        &self,
        response_session_epoch: u64,
        response_revocation_epoch: Option<u64>,
    ) -> bool {
        if response_session_epoch != self.session_epoch {
            return true;
        }
        if let Some(rev) = response_revocation_epoch
            && rev < self.revocation_epoch
        {
            return true;
        }
        false
    }

    pub fn bump_session_epoch(&mut self) -> u64 {
        self.session_epoch = self.session_epoch.saturating_add(1);
        self.session_epoch
    }

    pub fn advance_revocation_epoch(&mut self, new_epoch: u64) -> bool {
        if new_epoch > self.revocation_epoch {
            self.revocation_epoch = new_epoch;
            true
        } else {
            false
        }
    }
}

/// Verified server session payload passed into [`SessionState::apply_authenticated_session`].
#[derive(Debug, Clone)]
pub struct AuthenticatedSessionInput {
    pub auth_mode: AuthMode,
    pub principal_label: Option<String>,
    pub account_id: String,
    pub tenant_id: Option<String>,
    pub workspace_id: String,
    pub revocation_epoch: u64,
    pub capabilities: Capabilities,
    pub csrf_token: Option<SecretString>,
    pub expires_at_ms: Option<u64>,
}

/// Authenticated session state owned by the core reducer.
#[derive(Debug, Clone, Default)]
pub struct SessionState {
    pub status: AuthStatus,
    pub auth_mode: AuthMode,
    pub principal_label: Option<String>,
    pub scope: ScopeEpoch,
    pub capabilities: Capabilities,
    /// Ephemeral in-memory CSRF token (never persisted to KV storage).
    pub csrf_token: Option<SecretString>,
    pub expires_at_ms: Option<u64>,
    /// Client-side Object URLs allocated for attachment/artifact previews; revoked on purge.
    pub object_urls: Vec<String>,
}

impl SessionState {
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        matches!(self.status, AuthStatus::Authenticated)
    }

    pub fn apply_authenticated_session(&mut self, input: AuthenticatedSessionInput) {
        self.status = AuthStatus::Authenticated;
        self.auth_mode = input.auth_mode;
        self.principal_label = input.principal_label;
        self.scope.account_id = Some(input.account_id);
        self.scope.tenant_id = input.tenant_id;
        self.scope.workspace_id = Some(input.workspace_id);
        self.scope.advance_revocation_epoch(input.revocation_epoch);
        self.capabilities = Capabilities::sanitized_from_server(input.capabilities);
        self.csrf_token = input.csrf_token;
        self.expires_at_ms = input.expires_at_ms;
    }

    pub fn register_object_url(&mut self, url: String) {
        if !url.is_empty() && !self.object_urls.contains(&url) {
            self.object_urls.push(url);
        }
    }

    pub fn unregister_object_url(&mut self, url: &str) {
        self.object_urls.retain(|u| u != url);
    }

    /// Synchronously clears all session credentials, capabilities, and scope identifiers,
    /// bumps `session_epoch`, and returns any registered object URLs to revoke.
    pub fn purge_and_bump_epoch(&mut self, status: AuthStatus) -> Vec<String> {
        self.status = status;
        self.auth_mode = AuthMode::Unauthenticated;
        self.principal_label = None;
        self.scope.account_id = None;
        self.scope.tenant_id = None;
        self.scope.workspace_id = None;
        self.scope.channel_id = None;
        self.scope.task_id = None;
        self.scope.bump_session_epoch();
        self.capabilities = Capabilities::none();
        self.csrf_token = None;
        self.expires_at_ms = None;
        std::mem::take(&mut self.object_urls)
    }
}
