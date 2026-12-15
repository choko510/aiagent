//! Product Workspace Hub facade and shared [`WorkspaceHubViewModel`] projection for Web.
//!
//! Preserves backward-compatible re-exports of `crate::workspace::*` while wiring Web
//! (`WorkspacePlatform::Web`) directly to the shared pure-Rust
//! [`client_view_model::WorkspaceHubViewModel`] so Web, Desktop, Android, and iOS share
//! one typed journey model with zero duplicated business logic.

pub use crate::workspace::*;

use client_core::ProductWorkspaceState;
use client_view_model::{
    ArtifactHandoffVm, AutonomyJourneyVm, ConnectorOAuthState, ConnectorQuotaVm,
    DevCycleEvidenceVm, ExecutionTargetKind, IntegrationsJourneyVm, MemoryApprovalVm,
    NotificationDigestVm, PrivacyViewModelState, RemoteDeviceProjectionInput,
    RemoteDevicesProjectionInput, TelegramLinkVm, WatchChangeDiffVm, WorkspaceActionState,
    WorkspaceHubInput, WorkspaceHubSection, WorkspaceHubViewModel, WorkspaceLocale,
    WorkspacePlatform, WorkspaceWatchVm,
};

/// Projects Web [`ProductWorkspaceState`] into the shared cross-platform
/// [`WorkspaceHubViewModel`] with explicit `WorkspacePlatform::Web` constraints
/// (server-mediated remote device management via `/v1/devices/*`, never local PC execution).
#[must_use]
pub fn project_web_workspace_hub(
    ws: &ProductWorkspaceState,
    active_section: WorkspaceHubSection,
    locale: WorkspaceLocale,
) -> WorkspaceHubViewModel {
    let mut privacy_state = PrivacyViewModelState::new();
    privacy_state.set_privacy_admin(ws.privacy_admin);

    let watches: Vec<WorkspaceWatchVm> = ws
        .watches
        .iter()
        .map(|w| WorkspaceWatchVm {
            watch_id: w.id.clone(),
            title: w.name.clone(),
            status: w.status.clone(),
            interval_seconds: None,
            last_checked_at: (!w.last_run_at.is_empty()).then(|| w.last_run_at.clone()),
            unread_diff_count: ws
                .change_snapshots
                .iter()
                .filter(|c| c.watch_id == w.id)
                .count() as u32,
        })
        .collect();

    let change_diffs: Vec<WatchChangeDiffVm> = ws
        .change_snapshots
        .iter()
        .map(|c| WatchChangeDiffVm {
            diff_id: c.id.clone(),
            watch_id: c.watch_id.clone(),
            summary: c.summary.clone(),
            changed_fields: Vec::new(),
            severity: c.severity.clone(),
            detected_at: (!c.detected_at.is_empty()).then(|| c.detected_at.clone()),
        })
        .collect();

    let telegram_binding = ws
        .notification_bindings
        .iter()
        .find(|b| b.channel_type.eq_ignore_ascii_case("telegram"));

    let telegram = TelegramLinkVm {
        linked: telegram_binding.is_some_and(|b| b.enabled),
        bot_username: telegram_binding.map(|b| b.target.clone()),
        chat_label: telegram_binding.map(|b| b.id.clone()),
        status: telegram_binding
            .map(|b| if b.enabled { "linked" } else { "disabled" }.to_string())
            .unwrap_or_else(|| "not_linked".to_string()),
        pending_code_expires_at: None,
    };

    let connectors: Vec<ConnectorQuotaVm> = ws
        .connectors
        .iter()
        .map(|c| ConnectorQuotaVm {
            connector_id: c.id.clone(),
            provider: c.connector_type.clone(),
            display_name: c.name.clone(),
            oauth_state: ConnectorOAuthState::parse(&c.status),
            quota_used: 0,
            quota_limit: None,
            quota_reset_at: None,
            degraded_reason: (!c.enabled).then(|| "connector disabled".to_string()),
        })
        .collect();

    let memory_approvals: Vec<MemoryApprovalVm> = ws
        .memory_consents
        .iter()
        .map(|m| MemoryApprovalVm {
            consent_id: m.id.clone(),
            memory_key: m.scope.clone(),
            scope: m.scope.clone(),
            proposed_summary: format!("Consent scope: {}", m.scope),
            status: if m.granted { "APPROVED" } else { "PENDING" }.to_string(),
            requires_explicit_approval: !m.granted,
        })
        .collect();

    let dev_cycles: Vec<DevCycleEvidenceVm> = ws
        .dev_cycles
        .iter()
        .map(|c| DevCycleEvidenceVm {
            project_id: c.project_id.clone(),
            cycle_id: c.id.clone(),
            status: c.status.clone(),
            test_summary: c.summary.clone(),
            review_summary: c.status.clone(),
            performance_summary: "recorded".to_string(),
            ntlint_summary: "checked".to_string(),
            scip_summary: "indexed".to_string(),
            evidence_complete: c.status.eq_ignore_ascii_case("completed")
                || c.status.eq_ignore_ascii_case("verified"),
            blocking_issues: Vec::new(),
        })
        .collect();

    let remote_devices_input = RemoteDevicesProjectionInput {
        devices: ws
            .device_sessions
            .iter()
            .map(|d| RemoteDeviceProjectionInput {
                device_id: d.session_id.clone(),
                display_name: d.device_name.clone(),
                origin: "server_relay".to_string(),
                device_claim_epoch: 1,
                connection_generation: 1,
                revocation_generation: 0,
                online: d.status.eq_ignore_ascii_case("online")
                    || d.status.eq_ignore_ascii_case("active"),
                paused: d.paused,
                emergency_stopped: false,
                revoked: false,
                last_seen_at: None,
            })
            .collect(),
        selected_device_id: ws.device_sessions.first().map(|d| d.session_id.clone()),
        ..RemoteDevicesProjectionInput::default()
    };

    let handoff_artifacts: Vec<ArtifactHandoffVm> = ws
        .generated_artifacts
        .iter()
        .map(|a| ArtifactHandoffVm {
            artifact_id: a.id.clone(),
            file_name: a.title.clone(),
            mime_type: if a.mime_type.is_empty() {
                "application/octet-stream".to_string()
            } else {
                a.mime_type.clone()
            },
            byte_length: a.byte_size,
            preview_kind: a.kind.clone(),
            handoff_target: None,
            handoff_status: a.status.clone(),
            requires_confirmation: true,
        })
        .collect();

    let action_state = if let Some(err) = &ws.error_banner {
        WorkspaceActionState::Failed {
            detail: err.clone(),
        }
    } else if let Some(loading) = &ws.loading_section {
        WorkspaceActionState::PendingServerConfirmation {
            action_kind: loading.clone(),
            request_path: client_transport::ROUTE_UI_SPACES.to_string(),
        }
    } else {
        WorkspaceActionState::Idle
    };

    let input = WorkspaceHubInput {
        active_section,
        autonomy: AutonomyJourneyVm {
            goals: Vec::new(),
            watches,
            change_diffs,
            digest: NotificationDigestVm {
                channel: telegram_binding
                    .map(|b| b.channel_type.clone())
                    .unwrap_or_else(|| "in_app".to_string()),
                unread_count: ws.notification_outbox.len() as u32,
                digest_schedule: "scheduled".to_string(),
                quiet_hours_active: false,
                latest_digest_summary: ws.notify_dry_run_preview.clone(),
                pending_deliveries: ws
                    .notification_outbox
                    .iter()
                    .filter(|o| o.status.eq_ignore_ascii_case("pending"))
                    .count() as u32,
            },
        },
        feedback_corrections: Vec::new(),
        memory_approvals,
        privacy: Some(privacy_state.project()),
        integrations: IntegrationsJourneyVm {
            telegram,
            connectors,
        },
        dev_cycles,
        remote_devices_input,
        preferred_execution_target: Some(ExecutionTargetKind::RemoteApprovedDevice),
        execution_approval_status: Some("approval_required".to_string()),
        handoff_artifacts,
        action_state,
    };

    WorkspaceHubViewModel::project(input, WorkspacePlatform::Web, locale)
}

/// Renders the shared cross-platform Workspace Hub parity section HTML for Web.
#[must_use]
pub fn render_shared_workspace_hub_parity_html(
    ws: &ProductWorkspaceState,
    active_section: WorkspaceHubSection,
    locale: WorkspaceLocale,
) -> String {
    project_web_workspace_hub(ws, active_section, locale).render_accessible_html()
}

#[cfg(test)]
mod tests {
    use super::*;
    use client_core::product_workspace::{
        ChangeSnapshotItem, ConnectorItem, DevCycleItem, DeviceSessionItem, GeneratedArtifactItem,
        MemoryConsentItem, NotificationBindingItem, WatchItem,
    };

    #[test]
    fn web_workspace_hub_projects_shared_view_model_in_ja_and_en() {
        let mut ws = ProductWorkspaceState::default();
        ws.watches.push(WatchItem {
            id: "w-1".to_string(),
            name: "Docs watcher".to_string(),
            schedule: "*/15 * * * *".to_string(),
            status: "ACTIVE".to_string(),
            enabled: true,
            last_run_at: "2026-12-15T04:00:00Z".to_string(),
        });
        ws.change_snapshots.push(ChangeSnapshotItem {
            id: "diff-1".to_string(),
            watch_id: "w-1".to_string(),
            summary: "New API version detected".to_string(),
            severity: "info".to_string(),
            detected_at: "2026-12-15T04:10:00Z".to_string(),
        });
        ws.memory_consents.push(MemoryConsentItem {
            id: "mc-1".to_string(),
            scope: "workspace.notes".to_string(),
            granted: false,
            updated_at: "2026-12-15T04:00:00Z".to_string(),
        });
        ws.notification_bindings.push(NotificationBindingItem {
            id: "nb-tg".to_string(),
            channel_type: "telegram".to_string(),
            target: "@serein_bot".to_string(),
            enabled: true,
        });
        ws.connectors.push(ConnectorItem {
            id: "conn-1".to_string(),
            name: "GitHub".to_string(),
            connector_type: "github".to_string(),
            status: "connected".to_string(),
            enabled: true,
            auth_mode: "oauth2".to_string(),
        });
        ws.dev_cycles.push(DevCycleItem {
            id: "cyc-1".to_string(),
            project_id: "proj-1".to_string(),
            status: "verified".to_string(),
            summary: "12 passed".to_string(),
        });
        ws.device_sessions.push(DeviceSessionItem {
            session_id: "dev-win-1".to_string(),
            device_name: "Workstation-Win11".to_string(),
            status: "online".to_string(),
            consent_granted: true,
            paused: false,
        });
        ws.generated_artifacts.push(GeneratedArtifactItem {
            id: "art-1".to_string(),
            title: "summary.png".to_string(),
            kind: "image".to_string(),
            status: "ready".to_string(),
            version: 1,
            created_at: "2026-12-15T04:15:00Z".to_string(),
            sha256: "abc".to_string(),
            byte_size: 4096,
            mime_type: "image/png".to_string(),
        });

        let vm_ja = project_web_workspace_hub(
            &ws,
            WorkspaceHubSection::DevelopmentExecution,
            WorkspaceLocale::Ja,
        );
        assert_eq!(vm_ja.platform, WorkspacePlatform::Web);
        assert!(
            !vm_ja
                .development_execution
                .device_execution
                .local_execution_allowed
        );
        assert!(vm_ja.platform_constraint_banner.contains("/v1/devices/*"));
        assert!(vm_ja.integrations.telegram.linked);

        let html_en = render_shared_workspace_hub_parity_html(
            &ws,
            WorkspaceHubSection::Autonomy,
            WorkspaceLocale::En,
        );
        assert!(html_en.contains("data-platform=\"web\""));
        assert!(html_en.contains("Docs watcher"));
        assert!(html_en.contains("New API version detected"));
    }
}
