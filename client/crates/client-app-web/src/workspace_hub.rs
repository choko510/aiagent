//! Product Workspace Hub facade and shared [`WorkspaceHubViewModel`] projection for Web.
//!
//! Preserves backward-compatible re-exports of `crate::workspace::*` while wiring Web
//! (`WorkspacePlatform::Web`) directly to the shared pure-Rust
//! [`client_view_model::WorkspaceHubViewModel`] so Web, Desktop, Android, and iOS share
//! one typed journey model with zero duplicated business logic.

pub use crate::workspace::*;

use client_core::ProductWorkspaceState;
use client_view_model::autonomy::PersistentGoalControlVm;
use client_view_model::{
    ArtifactHandoffVm, AutonomyJourneyVm, ConnectorOAuthState, ConnectorQuotaVm,
    DevCycleEvidenceVm, ExecutionTargetKind, FeedbackCorrectionVm, IntegrationsJourneyVm,
    MemoryApprovalVm, NotificationDigestVm, PrivacyViewModelState, RemoteDeviceProjectionInput,
    RemoteDevicesProjectionInput, TelegramLinkVm, WatchChangeDiffVm, WorkspaceActionState,
    WorkspaceHubAction, WorkspaceHubInput, WorkspaceHubSection, WorkspaceHubViewModel,
    WorkspaceLocale, WorkspacePlatform, WorkspaceWatchVm,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// API-backed quota details for a connector (populated from `GET /v1/connectors`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebConnectorQuotaSnapshot {
    pub quota_used: u64,
    pub quota_limit: Option<u64>,
    pub quota_reset_at: Option<String>,
}

/// API-backed Workspace Hub domain data loaded from canonical `/v1/*` endpoints.
///
/// Populated only from live server responses (never fabricated) and purged on logout/switch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebWorkspaceHubDomains {
    pub goals: Vec<PersistentGoalControlVm>,
    pub feedback_corrections: Vec<FeedbackCorrectionVm>,
    pub connector_quotas: BTreeMap<String, WebConnectorQuotaSnapshot>,
    pub dev_evidence: BTreeMap<String, DevCycleEvidenceVm>,
    pub telegram_override: Option<TelegramLinkVm>,
    pub selected_device_id: Option<String>,
    pub action_state: WorkspaceActionState,
}

impl WebWorkspaceHubDomains {
    pub fn clear(&mut self) {
        self.goals.clear();
        self.feedback_corrections.clear();
        self.connector_quotas.clear();
        self.dev_evidence.clear();
        self.telegram_override = None;
        self.selected_device_id = None;
        self.action_state = WorkspaceActionState::Idle;
    }
}

/// Projects Web [`ProductWorkspaceState`] into the shared cross-platform
/// [`WorkspaceHubViewModel`] with explicit `WorkspacePlatform::Web` constraints
/// (server-mediated remote device management via `/v1/devices/*`, never local PC execution).
#[must_use]
pub fn project_web_workspace_hub(
    ws: &ProductWorkspaceState,
    active_section: WorkspaceHubSection,
    locale: WorkspaceLocale,
) -> WorkspaceHubViewModel {
    project_web_workspace_hub_with_domains(
        ws,
        &WebWorkspaceHubDomains::default(),
        active_section,
        locale,
    )
}

/// Projects Web [`ProductWorkspaceState`] together with live API-backed
/// [`WebWorkspaceHubDomains`] into [`WorkspaceHubViewModel`].
#[must_use]
pub fn project_web_workspace_hub_with_domains(
    ws: &ProductWorkspaceState,
    domains: &WebWorkspaceHubDomains,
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

    let telegram = domains
        .telegram_override
        .clone()
        .unwrap_or_else(|| TelegramLinkVm {
            linked: telegram_binding.is_some_and(|b| b.enabled),
            bot_username: telegram_binding.map(|b| b.target.clone()),
            chat_label: telegram_binding.map(|b| b.id.clone()),
            status: telegram_binding
                .map(|b| if b.enabled { "linked" } else { "disabled" }.to_string())
                .unwrap_or_else(|| "not_linked".to_string()),
            pending_code_expires_at: None,
        });

    let connectors: Vec<ConnectorQuotaVm> = ws
        .connectors
        .iter()
        .map(|c| {
            let quota = domains.connector_quotas.get(&c.id);
            ConnectorQuotaVm {
                connector_id: c.id.clone(),
                provider: c.connector_type.clone(),
                display_name: c.name.clone(),
                oauth_state: ConnectorOAuthState::parse(&c.status),
                quota_used: quota.map_or(0, |q| q.quota_used),
                quota_limit: quota.and_then(|q| q.quota_limit),
                quota_reset_at: quota.and_then(|q| q.quota_reset_at.clone()),
                degraded_reason: (!c.enabled).then(|| "connector disabled".to_string()),
            }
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
        .map(|c| {
            if let Some(api_ev) = domains.dev_evidence.get(&c.id) {
                return api_ev.clone();
            }
            let status_lower = c.status.trim().to_ascii_lowercase();
            let is_complete = status_lower == "completed" || status_lower == "verified";
            let is_failed = matches!(
                status_lower.as_str(),
                "failed" | "error" | "blocked" | "aborted" | "rejected"
            );
            let mut blocking_issues = Vec::new();
            if is_failed && !c.summary.trim().is_empty() {
                blocking_issues.push(c.summary.clone());
            }
            DevCycleEvidenceVm {
                project_id: c.project_id.clone(),
                cycle_id: c.id.clone(),
                status: c.status.clone(),
                test_summary: c.summary.clone(),
                review_summary: c.status.clone(),
                performance_summary: String::new(),
                ntlint_summary: String::new(),
                scip_summary: String::new(),
                evidence_complete: is_complete,
                blocking_issues,
            }
        })
        .collect();

    let selected_device_id = domains
        .selected_device_id
        .clone()
        .or_else(|| ws.device_sessions.first().map(|d| d.session_id.clone()));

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
        selected_device_id,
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

    let action_state = if !matches!(domains.action_state, WorkspaceActionState::Idle) {
        domains.action_state.clone()
    } else if let Some(err) = &ws.error_banner {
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
            goals: domains.goals.clone(),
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
        feedback_corrections: domains.feedback_corrections.clone(),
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

/// Renders the shared cross-platform Workspace Hub parity section HTML for Web using
/// live API-backed [`WebWorkspaceHubDomains`].
#[must_use]
pub fn render_shared_workspace_hub_parity_html_with_domains(
    ws: &ProductWorkspaceState,
    domains: &WebWorkspaceHubDomains,
    active_section: WorkspaceHubSection,
    locale: WorkspaceLocale,
) -> String {
    project_web_workspace_hub_with_domains(ws, domains, active_section, locale)
        .render_accessible_html()
}

/// Parses a `data-workspace-hub-action` click or form submission into a typed
/// [`WorkspaceHubAction`].
pub fn parse_workspace_hub_action_from_dom(
    action_kind: &str,
    payload_json: Option<&str>,
    form_fields: &BTreeMap<String, String>,
) -> Result<WorkspaceHubAction, String> {
    if let Some(raw) = payload_json
        && !raw.trim().is_empty()
    {
        return serde_json::from_str::<WorkspaceHubAction>(raw)
            .map_err(|e| format!("invalid workspace hub action payload: {e}"));
    }
    match action_kind.trim() {
        "submit_feedback_correction" => {
            let target_run_id = form_fields
                .get("target_run_id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let correction_summary = form_fields
                .get("correction_summary")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if target_run_id.is_empty() || correction_summary.is_empty() {
                return Err("target_run_id and correction_summary are required".to_string());
            }
            Ok(WorkspaceHubAction::SubmitFeedbackCorrection {
                target_run_id,
                correction_summary,
            })
        }
        "request_privacy_erasure" => {
            let confirmation_phrase = form_fields
                .get("confirmation_phrase")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if confirmation_phrase.is_empty() {
                return Err("confirmation_phrase is required".to_string());
            }
            Ok(WorkspaceHubAction::RequestPrivacyErasure {
                confirmation_phrase,
            })
        }
        "start_telegram_link" => Ok(WorkspaceHubAction::StartTelegramLink),
        "unlink_telegram" => Ok(WorkspaceHubAction::UnlinkTelegram),
        "request_dsar_export" => Ok(WorkspaceHubAction::RequestDsarExport),
        other => Err(format!("unsupported workspace hub action: {other}")),
    }
}

/// Applies a JSON response from a canonical `/v1/*` domain endpoint onto [`WebWorkspaceHubDomains`].
pub fn apply_workspace_hub_domain_json(
    domains: &mut WebWorkspaceHubDomains,
    route_path: &str,
    status: u16,
    body: &serde_json::Value,
) {
    if !(200..300).contains(&status) {
        let detail = body
            .get("detail")
            .or_else(|| body.get("message"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {status} for {route_path}"));
        domains.action_state = WorkspaceActionState::Failed { detail };
        return;
    }

    if route_path.starts_with(client_transport::routes::ROUTE_GOALS) {
        if let Some(arr) = body
            .get("goals")
            .or_else(|| body.get("items"))
            .and_then(|v| v.as_array())
        {
            domains.goals = arr
                .iter()
                .filter_map(|item| {
                    let goal_id = item
                        .get("goal_id")
                        .or_else(|| item.get("goalId"))
                        .or_else(|| item.get("id"))
                        .and_then(|v| v.as_str())?
                        .to_string();
                    let objective = item
                        .get("objective")
                        .or_else(|| item.get("title"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let state = item
                        .get("state")
                        .or_else(|| item.get("status"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("active")
                        .to_string();
                    let completed_cycles = item
                        .get("completed_cycles")
                        .or_else(|| item.get("completedCycles"))
                        .or_else(|| item.get("spent_steps"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as u32;
                    let max_cycles = item
                        .get("max_cycles")
                        .or_else(|| item.get("maxCycles"))
                        .or_else(|| item.get("max_steps"))
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u32);
                    let next_eval_at = item
                        .get("next_eval_at")
                        .or_else(|| item.get("nextEvalAt"))
                        .or_else(|| item.get("next_run_at"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let pause_reason = item
                        .get("pause_reason")
                        .or_else(|| item.get("pauseReason"))
                        .or_else(|| item.get("last_error"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    Some(PersistentGoalControlVm {
                        goal_id,
                        objective,
                        state,
                        completed_cycles,
                        max_cycles,
                        next_eval_at,
                        pause_reason,
                        ..PersistentGoalControlVm::default()
                    })
                })
                .collect();
        }
    } else if route_path.starts_with("/v1/feedback-learning") {
        if let Some(arr) = body
            .get("records")
            .or_else(|| body.get("items"))
            .or_else(|| body.get("feedback"))
            .and_then(|v| v.as_array())
        {
            domains.feedback_corrections = arr
                .iter()
                .filter_map(|item| {
                    let feedback_id = item
                        .get("feedback_id")
                        .or_else(|| item.get("id"))
                        .or_else(|| item.get("key"))
                        .and_then(|v| v.as_str())?
                        .to_string();
                    let target_run_id = item
                        .get("source_task_id")
                        .or_else(|| item.get("scope_id"))
                        .or_else(|| item.get("target_run_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let summary = item
                        .get("reason")
                        .or_else(|| item.get("summary"))
                        .or_else(|| item.get("value"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let status = item
                        .get("status")
                        .or_else(|| item.get("intent"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("recorded")
                        .to_string();
                    let updated_at = item
                        .get("updated_at")
                        .or_else(|| item.get("created_at"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    Some(FeedbackCorrectionVm {
                        feedback_id,
                        target_run_id,
                        correction_summary: summary,
                        status,
                        submitted_at: updated_at,
                    })
                })
                .collect();
        }
    } else if route_path.starts_with("/v1/channels/telegram") {
        let linked = body
            .get("linked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let bot_username = body
            .get("bot_username")
            .or_else(|| body.get("botUsername"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let chat_label = body
            .get("chat_label")
            .or_else(|| body.get("chatLabel"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let st = body
            .get("status")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| if linked { "linked" } else { "not_linked" }.to_string());
        let pending_code_expires_at = body
            .get("expires_at")
            .or_else(|| body.get("pending_code_expires_at"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        domains.telegram_override = Some(TelegramLinkVm {
            linked,
            bot_username,
            chat_label,
            status: st,
            pending_code_expires_at,
        });
    } else if route_path.starts_with("/v1/connectors") {
        if let Some(arr) = body
            .get("connectors")
            .or_else(|| body.get("items"))
            .and_then(|v| v.as_array())
        {
            for item in arr {
                if let Some(cid) = item
                    .get("id")
                    .or_else(|| item.get("connector_id"))
                    .and_then(|v| v.as_str())
                {
                    let quota_used = item
                        .get("quota_used")
                        .or_else(|| item.get("quotaUsed"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let quota_limit = item
                        .get("quota_limit")
                        .or_else(|| item.get("quotaLimit"))
                        .and_then(|v| v.as_u64());
                    let quota_reset_at = item
                        .get("quota_reset_at")
                        .or_else(|| item.get("quotaResetAt"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    domains.connector_quotas.insert(
                        cid.to_string(),
                        WebConnectorQuotaSnapshot {
                            quota_used,
                            quota_limit,
                            quota_reset_at,
                        },
                    );
                }
            }
        }
    } else if route_path.starts_with(client_transport::routes::ROUTE_DEVELOPMENT_CYCLES)
        && let Some(arr) = body
            .get("cycles")
            .or_else(|| body.get("items"))
            .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(cid) = item
                .get("id")
                .or_else(|| item.get("cycle_id"))
                .and_then(|v| v.as_str())
            {
                let status = item
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let evidence_complete = item
                    .get("evidence_complete")
                    .or_else(|| item.get("evidenceComplete"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or_else(|| {
                        status.eq_ignore_ascii_case("completed")
                            || status.eq_ignore_ascii_case("verified")
                    });
                let blocking_issues = item
                    .get("blocking_issues")
                    .or_else(|| item.get("blockingIssues"))
                    .and_then(|v| v.as_array())
                    .map(|xs| {
                        xs.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                domains.dev_evidence.insert(
                    cid.to_string(),
                    DevCycleEvidenceVm {
                        project_id: item
                            .get("project_id")
                            .or_else(|| item.get("projectId"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        cycle_id: cid.to_string(),
                        status,
                        test_summary: item
                            .get("test_summary")
                            .or_else(|| item.get("summary"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        review_summary: item
                            .get("review_summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        performance_summary: item
                            .get("performance_summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        ntlint_summary: item
                            .get("ntlint_summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        scip_summary: item
                            .get("scip_summary")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        evidence_complete,
                        blocking_issues,
                    },
                );
            }
        }
    }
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

    #[test]
    fn b_aud_02_failed_dev_cycle_never_fabricates_recorded_checked_indexed_summaries() {
        let mut ws = ProductWorkspaceState::default();
        ws.dev_cycles.push(DevCycleItem {
            id: "cyc-fail-1".to_string(),
            project_id: "proj-1".to_string(),
            status: "failed".to_string(),
            summary: "2 unit tests failed".to_string(),
        });
        let vm = project_web_workspace_hub(
            &ws,
            WorkspaceHubSection::DevelopmentExecution,
            WorkspaceLocale::En,
        );
        let cycle = &vm.development_execution.dev_cycles[0];
        assert!(!cycle.evidence_complete);
        assert_ne!(cycle.performance_summary, "recorded");
        assert_ne!(cycle.ntlint_summary, "checked");
        assert_ne!(cycle.scip_summary, "indexed");
        assert!(cycle.performance_summary.is_empty());
        assert!(cycle.ntlint_summary.is_empty());
        assert!(cycle.scip_summary.is_empty());
        assert_eq!(cycle.blocking_issues, vec!["2 unit tests failed"]);
    }

    #[test]
    fn b_aud_02_projects_real_api_backed_goals_feedback_and_connector_quotas() {
        let mut ws = ProductWorkspaceState::default();
        ws.connectors.push(ConnectorItem {
            id: "conn-gh".to_string(),
            name: "GitHub".to_string(),
            connector_type: "github".to_string(),
            status: "connected".to_string(),
            enabled: true,
            auth_mode: "oauth2".to_string(),
        });
        let mut domains = WebWorkspaceHubDomains::default();
        apply_workspace_hub_domain_json(
            &mut domains,
            "/v1/goals",
            200,
            &serde_json::json!({
                "goals": [{
                    "goal_id": "g-42",
                    "objective": "Ship Wave5",
                    "state": "active",
                    "spent_steps": 3,
                    "max_steps": 10
                }]
            }),
        );
        apply_workspace_hub_domain_json(
            &mut domains,
            "/v1/feedback-learning",
            200,
            &serde_json::json!({
                "records": [{
                    "id": "fb-7",
                    "scope_id": "run-7",
                    "reason": "Keep Japanese headings",
                    "intent": "correction"
                }]
            }),
        );
        apply_workspace_hub_domain_json(
            &mut domains,
            "/v1/connectors",
            200,
            &serde_json::json!({
                "connectors": [{
                    "id": "conn-gh",
                    "quota_used": 145,
                    "quota_limit": 5000,
                    "quota_reset_at": "2026-12-16T06:00:00Z"
                }]
            }),
        );

        let vm = project_web_workspace_hub_with_domains(
            &ws,
            &domains,
            WorkspaceHubSection::Autonomy,
            WorkspaceLocale::En,
        );
        assert_eq!(vm.autonomy.goals.len(), 1);
        assert_eq!(vm.autonomy.goals[0].goal_id, "g-42");
        assert_eq!(vm.memory_privacy.feedback_corrections.len(), 1);
        assert_eq!(
            vm.memory_privacy.feedback_corrections[0].feedback_id,
            "fb-7"
        );
        assert_eq!(vm.integrations.connectors[0].quota_used, 145);
        assert_eq!(vm.integrations.connectors[0].quota_limit, Some(5000));
    }

    #[test]
    fn b_aud_02_parses_dom_action_buttons_and_forms_into_typed_actions() {
        let pause_payload = serde_json::to_string(&WorkspaceHubAction::PauseGoal {
            goal_id: "g-9".to_string(),
        })
        .unwrap();
        let parsed = parse_workspace_hub_action_from_dom(
            "pause_goal",
            Some(&pause_payload),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            parsed,
            WorkspaceHubAction::PauseGoal {
                goal_id: "g-9".to_string()
            }
        );

        let mut fields = BTreeMap::new();
        fields.insert("target_run_id".to_string(), "run-99".to_string());
        fields.insert("correction_summary".to_string(), "Use Tokyo TZ".to_string());
        let fb = parse_workspace_hub_action_from_dom("submit_feedback_correction", None, &fields)
            .unwrap();
        assert_eq!(
            fb,
            WorkspaceHubAction::SubmitFeedbackCorrection {
                target_run_id: "run-99".to_string(),
                correction_summary: "Use Tokyo TZ".to_string()
            }
        );
    }
}
