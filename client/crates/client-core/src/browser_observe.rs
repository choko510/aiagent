use crate::ports::zeroize_bytes;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Freshness / privacy state of a Browser Live Observation stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObserveFreshness {
    Live,
    Stale,
    PrivacyBlocked,
    Revoked,
    Paused,
    #[default]
    Disconnected,
}

impl ObserveFreshness {
    #[must_use]
    pub const fn requires_immediate_wipe(self) -> bool {
        matches!(self, Self::Stale | Self::PrivacyBlocked | Self::Revoked)
    }
}

/// Metadata header from a binary Browser Live Observation frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserveFrameMeta {
    pub session_id: String,
    pub subscription_id: String,
    pub tab_id: String,
    pub frame_seq: u64,
    pub captured_at: String,
    pub width: u32,
    pub height: u32,
    pub mime_type: String,
    pub session_generation: u64,
    pub page_generation: u64,
    pub safe_origin: Option<String>,
}

/// Sensitive frame byte buffer that zeroizes its contents on `wipe()` and `Drop`.
#[derive(Clone, Default)]
pub struct FrameBuffer {
    bytes: Vec<u8>,
}

impl FrameBuffer {
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn replace(&mut self, next: Vec<u8>) {
        self.wipe();
        self.bytes = next;
    }

    /// Immediately zeroizes every byte in the frame buffer and releases memory.
    pub fn wipe(&mut self) {
        if !self.bytes.is_empty() {
            zeroize_bytes(&mut self.bytes);
            self.bytes.clear();
            self.bytes.shrink_to_fit();
        }
    }
}

impl fmt::Debug for FrameBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FrameBuffer(<{} bytes>)", self.bytes.len())
    }
}

impl Drop for FrameBuffer {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Independent trusted state machine for Human Browser Takeover.
///
/// Separate from read-only observation; when takeover is active, observation
/// frames are strictly blocked and wiped (`HUMAN_TAKEOVER_ACTIVE`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverTrustedState {
    #[default]
    Idle,
    Requested {
        session_id: String,
    },
    Authenticating {
        session_id: String,
    },
    Active {
        session_id: String,
    },
    Aborted {
        session_id: String,
        reason: String,
    },
}

impl TakeoverTrustedState {
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserveRejectReason {
    ProductionHardOff,
    SurfaceNotVisible,
    HumanTakeoverActive,
    TaskScopeMismatch,
    StaleRevocationEpoch,
    StaleSessionGeneration,
    BlockedFreshness(ObserveFreshness),
}

/// Task-scoped, read-only Browser Live Observation state with immediate frame wipe.
#[derive(Debug, Clone)]
pub struct BrowserObserveState {
    /// Production fail-closed hard-off flag (defaults to `true` = observation disabled).
    pub production_hard_off: bool,
    pub scoped_task_id: Option<String>,
    pub session_id: Option<String>,
    pub subscription_id: Option<String>,
    /// Always `true`: observation channel is strictly read-only.
    read_only: bool,
    pub session_generation: u64,
    pub page_generation: u64,
    pub revocation_epoch: u64,
    pub freshness: ObserveFreshness,
    pub latest_frame_meta: Option<ObserveFrameMeta>,
    frame_bytes: FrameBuffer,
    pub takeover: TakeoverTrustedState,
    pub is_surface_visible: bool,
    /// Explicit per-session user consent toggle for live observation.
    pub explicit_user_toggle: bool,
}

impl Default for BrowserObserveState {
    fn default() -> Self {
        Self {
            production_hard_off: !crate::unlock_all_enabled(),
            scoped_task_id: None,
            session_id: None,
            subscription_id: None,
            read_only: true,
            session_generation: 0,
            page_generation: 0,
            revocation_epoch: 0,
            freshness: ObserveFreshness::Disconnected,
            latest_frame_meta: None,
            frame_bytes: FrameBuffer::default(),
            takeover: TakeoverTrustedState::Idle,
            is_surface_visible: true,
            explicit_user_toggle: false,
        }
    }
}

impl BrowserObserveState {
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[must_use]
    pub fn frame_bytes(&self) -> &[u8] {
        self.frame_bytes.as_slice()
    }

    #[must_use]
    pub fn has_frame(&self) -> bool {
        !self.frame_bytes.is_empty() && self.latest_frame_meta.is_some()
    }

    /// Configures a task-scoped observation target (still gated by `production_hard_off`).
    pub fn bind_scope(
        &mut self,
        task_id: String,
        session_id: String,
        subscription_id: String,
        revocation_epoch: u64,
    ) {
        self.wipe();
        self.scoped_task_id = Some(task_id);
        self.session_id = Some(session_id);
        self.subscription_id = Some(subscription_id);
        self.revocation_epoch = self.revocation_epoch.max(revocation_epoch);
        self.session_generation = 0;
        self.page_generation = 0;
        self.freshness = ObserveFreshness::Disconnected;
    }

    /// Synchronously zeroizes all frame bytes and clears frame metadata.
    pub fn wipe(&mut self) {
        self.frame_bytes.wipe();
        self.latest_frame_meta = None;
    }

    /// Ingests an observation frame only if all security, scope, generation, and visibility checks pass.
    pub fn ingest_frame(
        &mut self,
        task_id: &str,
        revocation_epoch: u64,
        meta: ObserveFrameMeta,
        bytes: Vec<u8>,
    ) -> Result<(), ObserveRejectReason> {
        if self.production_hard_off {
            self.wipe();
            return Err(ObserveRejectReason::ProductionHardOff);
        }
        if crate::unlock_all_enabled() && !self.explicit_user_toggle {
            self.wipe();
            return Err(ObserveRejectReason::ProductionHardOff);
        }
        if !self.is_surface_visible {
            self.wipe();
            return Err(ObserveRejectReason::SurfaceNotVisible);
        }
        if self.takeover.is_active() {
            self.wipe();
            return Err(ObserveRejectReason::HumanTakeoverActive);
        }
        if self.scoped_task_id.as_deref() != Some(task_id) {
            return Err(ObserveRejectReason::TaskScopeMismatch);
        }
        if revocation_epoch < self.revocation_epoch {
            return Err(ObserveRejectReason::StaleRevocationEpoch);
        }
        if meta.session_generation < self.session_generation {
            return Err(ObserveRejectReason::StaleSessionGeneration);
        }
        if matches!(
            self.freshness,
            ObserveFreshness::PrivacyBlocked | ObserveFreshness::Revoked
        ) {
            self.wipe();
            return Err(ObserveRejectReason::BlockedFreshness(self.freshness));
        }

        self.revocation_epoch = revocation_epoch;
        self.session_generation = meta.session_generation;
        self.page_generation = meta.page_generation;
        self.freshness = ObserveFreshness::Live;
        self.latest_frame_meta = Some(meta);
        self.frame_bytes.replace(bytes);
        Ok(())
    }

    /// Updates freshness; immediately calls `wipe()` on `STALE`, `PRIVACY_BLOCKED`, or `REVOKED`.
    pub fn set_freshness(&mut self, freshness: ObserveFreshness) {
        self.freshness = freshness;
        if freshness.requires_immediate_wipe() {
            self.wipe();
        }
    }

    pub fn on_visibility_changed(&mut self, visible: bool) {
        self.is_surface_visible = visible;
        if !visible {
            self.wipe();
        }
    }

    pub fn on_app_backgrounded(&mut self) {
        self.is_surface_visible = false;
        self.wipe();
    }

    pub fn on_window_minimized(&mut self) {
        self.is_surface_visible = false;
        self.wipe();
    }

    pub fn on_revocation_epoch(&mut self, new_epoch: u64) {
        if new_epoch > self.revocation_epoch {
            self.revocation_epoch = new_epoch;
            self.freshness = ObserveFreshness::Revoked;
            self.wipe();
        }
    }

    pub fn request_takeover(&mut self, session_id: String) {
        self.takeover = TakeoverTrustedState::Requested { session_id };
    }

    pub fn activate_takeover(&mut self, session_id: String) {
        self.takeover = TakeoverTrustedState::Active { session_id };
        self.freshness = ObserveFreshness::Paused;
        self.wipe();
    }

    pub fn abort_takeover(&mut self, session_id: String, reason: String) {
        self.takeover = TakeoverTrustedState::Aborted { session_id, reason };
    }

    /// Full purge on logout/scope switch. Preserves `production_hard_off`.
    pub fn purge(&mut self) {
        self.wipe();
        self.scoped_task_id = None;
        self.session_id = None;
        self.subscription_id = None;
        self.session_generation = 0;
        self.page_generation = 0;
        self.freshness = ObserveFreshness::Disconnected;
        self.takeover = TakeoverTrustedState::Idle;
    }
}
