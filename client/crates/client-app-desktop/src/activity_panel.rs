use client_render_egui::to_color32;
use client_theme::ProtectedShellInvariants;
use client_transport::{ActiveRunDto, ActivityBadgeCounts, ActivityItemDto, WatchDto};
use client_view_model::{
    WorkspaceActionState, WorkspaceHubAction, WorkspaceHubInput, WorkspaceHubViewModel,
    WorkspaceLocale, WorkspacePlatform, WorkspaceWatchVm,
};
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Vec2};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityFilter {
    #[default]
    All,
    Running,
    Watch,
    Approval,
    Completed,
}

impl ActivityFilter {
    #[must_use]
    pub const fn all() -> [Self; 5] {
        [
            Self::All,
            Self::Running,
            Self::Watch,
            Self::Approval,
            Self::Completed,
        ]
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Running => "Running",
            Self::Watch => "Watch",
            Self::Approval => "Approval",
            Self::Completed => "Completed",
        }
    }

    #[must_use]
    pub fn matches_item(self, item: &ActivityItemDto) -> bool {
        let kind = item.kind.to_ascii_lowercase();
        let status = item.status.to_ascii_uppercase();
        match self {
            Self::All => true,
            Self::Running => {
                kind == "run" || matches!(status.as_str(), "RUNNING" | "QUEUED" | "IN_PROGRESS")
            }
            Self::Watch => kind == "watch",
            Self::Approval => kind == "approval",
            Self::Completed => {
                kind == "completed"
                    || matches!(
                        client_core::RunStatus::parse(&status),
                        client_core::RunStatus::Completed | client_core::RunStatus::Partial
                    )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalLifecycleState {
    Pending,
    Submitting,
    Approved,
    Rejected,
    Expired,
    TimedOut,
    OutcomeUnknown,
}

impl ApprovalLifecycleState {
    #[must_use]
    pub fn from_status_str(
        status: &str,
        reconciliation_required: bool,
        unknown_effect_count: u64,
        timed_out: bool,
    ) -> Self {
        if reconciliation_required || unknown_effect_count > 0 {
            return Self::OutcomeUnknown;
        }
        if timed_out {
            return Self::TimedOut;
        }
        match status.trim().to_ascii_uppercase().as_str() {
            "PENDING" => Self::Pending,
            "SUBMITTING" => Self::Submitting,
            "APPROVED" => Self::Approved,
            "REJECTED" => Self::Rejected,
            "EXPIRED" => Self::Expired,
            "TIMED_OUT" | "TIMEOUT" => Self::TimedOut,
            "OUTCOME_UNKNOWN" | "UNKNOWN_REQUIRES_RECONCILE" | "RECONCILIATION_REQUIRED" => {
                Self::OutcomeUnknown
            }
            _ => Self::OutcomeUnknown,
        }
    }

    #[must_use]
    pub const fn is_fail_closed(self) -> bool {
        matches!(self, Self::Expired | Self::TimedOut | Self::OutcomeUnknown)
    }

    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Submitting => "SUBMITTING",
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
            Self::Expired => "EXPIRED (FAIL-CLOSED)",
            Self::TimedOut => "TIMED_OUT (FAIL-CLOSED)",
            Self::OutcomeUnknown => "OUTCOME_UNKNOWN (RETRY LOCKED)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPanelItem {
    pub approval_id: String,
    pub task_id: Option<String>,
    pub tool_key: String,
    pub title: String,
    pub summary: String,
    pub status: ApprovalLifecycleState,
    pub reconciliation_required: bool,
    pub unknown_effect_count: u64,
    pub stale: bool,
    pub timed_out: bool,
    pub expires_at_ms: Option<u64>,
    pub last_error: Option<String>,
}

impl ApprovalPanelItem {
    #[must_use]
    pub fn from_activity_dto(dto: &ActivityItemDto) -> Option<Self> {
        if !dto.kind.eq_ignore_ascii_case("approval") {
            return None;
        }
        let status = ApprovalLifecycleState::from_status_str(
            &dto.status,
            dto.reconciliation_required,
            dto.unknown_effect_count,
            dto.timed_out,
        );
        Some(Self {
            approval_id: dto.id.clone(),
            task_id: dto.task_id.clone(),
            tool_key: dto
                .tool_key
                .clone()
                .unwrap_or_else(|| "unknown.tool".to_string()),
            title: dto.title.clone(),
            summary: dto.title.clone(),
            status,
            reconciliation_required: dto.reconciliation_required,
            unknown_effect_count: dto.unknown_effect_count,
            stale: dto.stale,
            timed_out: dto.timed_out,
            expires_at_ms: None,
            last_error: None,
        })
    }

    #[must_use]
    pub fn is_expired_at(&self, now_ms: Option<u64>) -> bool {
        matches!((now_ms, self.expires_at_ms), (Some(now), Some(exp)) if now >= exp)
    }

    #[must_use]
    pub fn effective_status(&self, now_ms: Option<u64>) -> ApprovalLifecycleState {
        if self.reconciliation_required || self.unknown_effect_count > 0 {
            return ApprovalLifecycleState::OutcomeUnknown;
        }
        if self.timed_out {
            return ApprovalLifecycleState::TimedOut;
        }
        if matches!(
            self.status,
            ApprovalLifecycleState::Pending | ApprovalLifecycleState::Submitting
        ) && self.is_expired_at(now_ms)
        {
            return ApprovalLifecycleState::Expired;
        }
        self.status
    }

    #[must_use]
    pub fn is_actionable(&self, now_ms: Option<u64>) -> bool {
        self.effective_status(now_ms) == ApprovalLifecycleState::Pending && !self.stale
    }

    #[must_use]
    pub fn is_retry_locked(&self, now_ms: Option<u64>) -> bool {
        let eff = self.effective_status(now_ms);
        eff.is_fail_closed() || self.stale
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchPanelItem {
    pub watch_id: String,
    pub title: String,
    pub status: String,
    pub interval_seconds: Option<u64>,
    pub updated_at: Option<String>,
}

impl From<&WatchDto> for WatchPanelItem {
    fn from(dto: &WatchDto) -> Self {
        Self {
            watch_id: dto.id.clone(),
            title: if dto.title.is_empty() {
                dto.id.clone()
            } else {
                dto.title.clone()
            },
            status: dto.status.clone(),
            interval_seconds: dto.interval_seconds,
            updated_at: dto.updated_at.clone(),
        }
    }
}

impl WatchPanelItem {
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.status.eq_ignore_ascii_case("PAUSED")
    }

    #[must_use]
    pub fn is_retired(&self) -> bool {
        matches!(
            self.status.to_ascii_uppercase().as_str(),
            "RETIRED" | "DELETED"
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunPanelItem {
    pub run_id: String,
    pub task_id: Option<String>,
    pub title: String,
    pub state: String,
    pub reconciliation_required: bool,
    pub unknown_effect_count: u64,
}

impl From<&ActiveRunDto> for RunPanelItem {
    fn from(dto: &ActiveRunDto) -> Self {
        Self {
            run_id: dto.run_id.clone(),
            task_id: dto.task_id.clone(),
            title: format!("Run {}", dto.run_id),
            state: dto.state.clone(),
            reconciliation_required: false,
            unknown_effect_count: 0,
        }
    }
}

impl RunPanelItem {
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(
            self.state.to_ascii_uppercase().as_str(),
            "QUEUED" | "RUNNING" | "IN_PROGRESS" | "PAUSED"
        )
    }

    #[must_use]
    pub fn is_outcome_unknown(&self) -> bool {
        self.reconciliation_required
            || self.unknown_effect_count > 0
            || matches!(
                self.state.to_ascii_uppercase().as_str(),
                "UNKNOWN" | "OUTCOME_UNKNOWN" | "RECONCILIATION_REQUIRED"
            )
    }
}

#[derive(Debug, Clone, Default)]
pub struct ActivityPanelState {
    pub filter: ActivityFilter,
    pub badge_counts: ActivityBadgeCounts,
    pub feed: Vec<ActivityItemDto>,
    pub watches: Vec<WatchPanelItem>,
    pub runs: Vec<RunPanelItem>,
    pub approvals: Vec<ApprovalPanelItem>,
    pub now_ms: Option<u64>,
}

impl ActivityPanelState {
    #[must_use]
    pub fn has_retry_lock(&self) -> bool {
        self.approvals
            .iter()
            .any(|a| a.is_retry_locked(self.now_ms))
            || self.runs.iter().any(RunPanelItem::is_outcome_unknown)
            || self
                .feed
                .iter()
                .any(|item| item.reconciliation_required || item.unknown_effect_count > 0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivityPanelAction {
    SelectFilter(ActivityFilter),
    PauseWatch {
        watch_id: String,
    },
    ResumeWatch {
        watch_id: String,
    },
    DeleteWatch {
        watch_id: String,
    },
    Approve {
        approval_id: String,
    },
    Reject {
        approval_id: String,
    },
    ReconcileApproval {
        approval_id: String,
    },
    SelectRun {
        run_id: String,
        task_id: Option<String>,
    },
    CancelRun {
        run_id: String,
    },
    OpenObserve {
        task_id: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ActivityPanelRenderTelemetry {
    pub actions: Vec<ActivityPanelAction>,
    pub rendered_feed_count: usize,
    pub rendered_watch_count: usize,
    pub rendered_run_count: usize,
    pub rendered_approval_count: usize,
    pub fail_closed_banner_count: usize,
    pub retry_lock_banner_shown: bool,
    pub approve_buttons_enabled: usize,
    pub approve_buttons_locked: usize,
}

/// Renders the Activity / Watch / Run / Approval panel purely from `ActivityPanelState`,
/// returning `ActivityPanelAction` intents without mutating state directly.
pub fn render_activity_panel(
    ui: &mut egui::Ui,
    state: &ActivityPanelState,
    invariants: &ProtectedShellInvariants,
) -> ActivityPanelRenderTelemetry {
    let mut telemetry = ActivityPanelRenderTelemetry::default();
    let pal = invariants.palette;
    let focus_w = invariants.min_focus_outline_width_px.max(1.5);
    let btn_font = invariants.min_protected_button_font_size_px.max(12.0);

    ui.heading("Activity, Watches, Runs & Approvals");
    ui.horizontal_wrapped(|ui| {
        ui.label(format!(
            "Pending Approvals: {} | Running Runs: {} | Active Watches: {}",
            state.badge_counts.pending_approvals,
            state.badge_counts.running_runs,
            state.badge_counts.active_watches
        ));
    });

    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for filter in ActivityFilter::all() {
            let selected = state.filter == filter;
            if ui.selectable_label(selected, filter.label()).clicked() {
                telemetry
                    .actions
                    .push(ActivityPanelAction::SelectFilter(filter));
            }
        }
    });

    if state.has_retry_lock() {
        ui.add_space(6.0);
        let lock_frame = Frame::new()
            .fill(to_color32(pal.stop_bg))
            .stroke(Stroke::new(focus_w, to_color32(pal.focus_ring)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(10, 6));
        lock_frame.show(ui, |ui| {
            ui.label(
                RichText::new(
                    "RETRY LOCKED (FAIL-CLOSED): OutcomeUnknown / Expired / TimedOut detected. \
                     Reconcile authoritative server state before any retry; optimistic success is disabled.",
                )
                .size(btn_font)
                .strong()
                .color(to_color32(pal.stop_fg)),
            );
        });
        telemetry.retry_lock_banner_shown = true;
        telemetry.fail_closed_banner_count += 1;
    }

    ui.add_space(8.0);
    ui.strong("Approvals");
    if state.approvals.is_empty() {
        ui.label("No approvals in current scope.");
    } else {
        for appr in &state.approvals {
            telemetry.rendered_approval_count += 1;
            let eff_status = appr.effective_status(state.now_ms);
            let is_locked = appr.is_retry_locked(state.now_ms);
            let frame_stroke = if is_locked {
                Stroke::new(focus_w, to_color32(pal.stop_bg))
            } else {
                Stroke::new(1.0, to_color32(pal.shell_border))
            };
            Frame::new()
                .fill(to_color32(pal.shell_bg))
                .stroke(frame_stroke)
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("[{}] {}", appr.tool_key, appr.title))
                                .strong()
                                .color(to_color32(pal.shell_text)),
                        );
                        ui.label(RichText::new(eff_status.badge_label()).strong().color(
                            if is_locked {
                                to_color32(pal.stop_fg)
                            } else {
                                to_color32(pal.shell_text)
                            },
                        ));
                    });

                    if is_locked {
                        telemetry.approve_buttons_locked += 1;
                        telemetry.fail_closed_banner_count += 1;
                        let reason = appr.last_error.as_deref().unwrap_or(
                            "Fail-closed: approval cannot be retried without reconciliation.",
                        );
                        ui.label(
                            RichText::new(format!(
                                "RETRY LOCKED — {reason} (unknownEffects={})",
                                appr.unknown_effect_count
                            ))
                            .color(to_color32(pal.stop_fg)),
                        );
                        if ui.button("Reconcile Status").clicked() {
                            telemetry
                                .actions
                                .push(ActivityPanelAction::ReconcileApproval {
                                    approval_id: appr.approval_id.clone(),
                                });
                        }
                    } else if appr.is_actionable(state.now_ms) {
                        telemetry.approve_buttons_enabled += 1;
                        ui.horizontal(|ui| {
                            let approve_btn = egui::Button::new(
                                RichText::new("Approve")
                                    .size(btn_font)
                                    .strong()
                                    .color(to_color32(pal.approve_fg)),
                            )
                            .fill(to_color32(pal.approve_bg))
                            .min_size(Vec2::new(84.0, 26.0));
                            if ui.add(approve_btn).clicked() {
                                telemetry.actions.push(ActivityPanelAction::Approve {
                                    approval_id: appr.approval_id.clone(),
                                });
                            }

                            let reject_btn = egui::Button::new(
                                RichText::new("Reject")
                                    .size(btn_font)
                                    .strong()
                                    .color(to_color32(pal.stop_fg)),
                            )
                            .fill(to_color32(pal.stop_bg))
                            .min_size(Vec2::new(84.0, 26.0));
                            if ui.add(reject_btn).clicked() {
                                telemetry.actions.push(ActivityPanelAction::Reject {
                                    approval_id: appr.approval_id.clone(),
                                });
                            }
                        });
                    } else {
                        ui.label(format!("State: {}", eff_status.badge_label()));
                    }
                });
            ui.add_space(4.0);
        }
    }

    ui.add_space(6.0);
    ui.strong("Watches");
    if state.watches.is_empty() {
        ui.label("No active watches.");
    } else {
        for watch in &state.watches {
            telemetry.rendered_watch_count += 1;
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("{} [{}]", watch.title, watch.status));
                if let Some(secs) = watch.interval_seconds {
                    ui.label(format!("({secs}s)"));
                }
                if !watch.is_retired() {
                    if watch.is_paused() {
                        if ui.button("Resume").clicked() {
                            telemetry.actions.push(ActivityPanelAction::ResumeWatch {
                                watch_id: watch.watch_id.clone(),
                            });
                        }
                    } else if ui.button("Pause").clicked() {
                        telemetry.actions.push(ActivityPanelAction::PauseWatch {
                            watch_id: watch.watch_id.clone(),
                        });
                    }
                    if ui.button("Delete").clicked() {
                        telemetry.actions.push(ActivityPanelAction::DeleteWatch {
                            watch_id: watch.watch_id.clone(),
                        });
                    }
                }
            });
        }
    }

    ui.add_space(6.0);
    ui.strong("Runs");
    if state.runs.is_empty() {
        ui.label("No runs.");
    } else {
        for run in &state.runs {
            telemetry.rendered_run_count += 1;
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(false, format!("{} [{}]", run.title, run.state))
                    .clicked()
                {
                    telemetry.actions.push(ActivityPanelAction::SelectRun {
                        run_id: run.run_id.clone(),
                        task_id: run.task_id.clone(),
                    });
                }
                if run.is_outcome_unknown() {
                    ui.label("OUTCOME_UNKNOWN (RECONCILE REQUIRED)");
                }
                if let Some(task_id) = &run.task_id
                    && ui.button("Observe").clicked()
                {
                    telemetry.actions.push(ActivityPanelAction::OpenObserve {
                        task_id: task_id.clone(),
                    });
                }
                if run.is_active() && ui.button("Cancel Run").clicked() {
                    telemetry.actions.push(ActivityPanelAction::CancelRun {
                        run_id: run.run_id.clone(),
                    });
                }
            });
        }
    }

    ui.add_space(6.0);
    ui.strong("Activity Feed");
    for item in state
        .feed
        .iter()
        .filter(|item| state.filter.matches_item(item))
    {
        telemetry.rendered_feed_count += 1;
        let fail_closed_tag = if item.reconciliation_required || item.unknown_effect_count > 0 {
            " [OUTCOME_UNKNOWN / RETRY LOCKED]"
        } else if item.timed_out {
            " [TIMED_OUT]"
        } else if item.stale {
            " [STALE]"
        } else {
            ""
        };
        ui.label(format!(
            "[{}] {} — {}{}",
            item.kind, item.title, item.status, fail_closed_tag
        ));
    }

    telemetry
}

/// Projects Desktop [`ActivityPanelState`] together with additional Workspace Hub journey data
/// into the shared [`WorkspaceHubViewModel`] (`WorkspacePlatform::DesktopWindows`).
#[must_use]
pub fn project_desktop_workspace_hub_from_activity(
    state: &ActivityPanelState,
    mut input: WorkspaceHubInput,
    locale: WorkspaceLocale,
) -> WorkspaceHubViewModel {
    if input.autonomy.watches.is_empty() && !state.watches.is_empty() {
        input.autonomy.watches = state
            .watches
            .iter()
            .map(|w| WorkspaceWatchVm {
                watch_id: w.watch_id.clone(),
                title: w.title.clone(),
                status: w.status.clone(),
                interval_seconds: w.interval_seconds,
                last_checked_at: w.updated_at.clone(),
                unread_diff_count: 0,
            })
            .collect();
    }
    let platform = if cfg!(target_os = "windows") {
        WorkspacePlatform::DesktopWindows
    } else {
        WorkspacePlatform::DesktopNonWindows
    };
    WorkspaceHubViewModel::project(input, platform, locale)
}

/// Renders the shared Workspace Hub Autonomy, Feedback/Memory/Privacy, and Telegram/Connector
/// journeys inside Desktop Activity (`egui`), emitting typed [`WorkspaceHubAction`] intents
/// without optimistic/fake success.
pub fn render_workspace_hub_activity_section(
    ui: &mut egui::Ui,
    vm: &WorkspaceHubViewModel,
    invariants: &ProtectedShellInvariants,
) -> Vec<WorkspaceHubAction> {
    let mut actions = Vec::new();
    let ja = vm.locale.is_ja();
    let pal = invariants.palette;

    ui.heading(if ja {
        "ワークスペースハブ（ゴール・監視・メモリ・連携）"
    } else {
        "Workspace Hub (Goals, Watches, Memory & Integrations)"
    });
    ui.label(&vm.accessible_summary);

    match &vm.action_state {
        WorkspaceActionState::Idle => {}
        WorkspaceActionState::PendingServerConfirmation {
            action_kind,
            request_path,
        } => {
            ui.label(if ja {
                format!("サーバー確認待ち: {action_kind} ({request_path})")
            } else {
                format!("Awaiting server confirmation: {action_kind} ({request_path})")
            });
        }
        WorkspaceActionState::Confirmed { summary } => {
            ui.label(summary);
        }
        WorkspaceActionState::Failed { detail }
        | WorkspaceActionState::OutcomeUnknown { detail } => {
            ui.label(
                RichText::new(detail)
                    .strong()
                    .color(to_color32(pal.stop_fg)),
            );
        }
    }

    // Goals (Pause / Resume / Cancel)
    ui.add_space(4.0);
    ui.strong(if ja { "ゴール" } else { "Persistent Goals" });
    for goal in &vm.autonomy.goals {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} [{}] — {}",
                goal.objective,
                goal.state,
                goal.budget_summary()
            ));
            if goal.state.eq_ignore_ascii_case("paused") {
                if ui.button(if ja { "再開" } else { "Resume" }).clicked() {
                    actions.push(WorkspaceHubAction::ResumeGoal {
                        goal_id: goal.goal_id.clone(),
                    });
                }
            } else if ui.button(if ja { "一時停止" } else { "Pause" }).clicked() {
                actions.push(WorkspaceHubAction::PauseGoal {
                    goal_id: goal.goal_id.clone(),
                });
            }
            if ui
                .button(if ja { "キャンセル" } else { "Cancel" })
                .clicked()
            {
                actions.push(WorkspaceHubAction::CancelGoal {
                    goal_id: goal.goal_id.clone(),
                });
            }
        });
    }

    // Watches & Change Diffs
    ui.add_space(4.0);
    ui.strong(if ja {
        "監視・変更差分・通知ダイジェスト"
    } else {
        "Watches, Change Diffs & Notification Digest"
    });
    for watch in &vm.autonomy.watches {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} [{}] (diffs={})",
                watch.title, watch.status, watch.unread_diff_count
            ));
            if watch.can_pause() && ui.button(if ja { "一時停止" } else { "Pause" }).clicked() {
                actions.push(WorkspaceHubAction::PauseWatch {
                    watch_id: watch.watch_id.clone(),
                });
            }
            if watch.can_resume() && ui.button(if ja { "再開" } else { "Resume" }).clicked() {
                actions.push(WorkspaceHubAction::ResumeWatch {
                    watch_id: watch.watch_id.clone(),
                });
            }
            if watch.can_cancel() && ui.button(if ja { "停止" } else { "Cancel" }).clicked() {
                actions.push(WorkspaceHubAction::CancelWatch {
                    watch_id: watch.watch_id.clone(),
                });
            }
        });
    }
    for diff in &vm.autonomy.change_diffs {
        ui.label(format!("[{}] {}", diff.severity, diff.summary));
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(format!(
            "{}: {} (unread={})",
            if ja { "ダイジェスト" } else { "Digest" },
            vm.autonomy.digest.digest_schedule,
            vm.autonomy.digest.unread_count
        ));
        if vm.autonomy.digest.unread_count > 0
            && ui
                .button(if ja {
                    "確認済みにする"
                } else {
                    "Acknowledge Digest"
                })
                .clicked()
        {
            actions.push(WorkspaceHubAction::AcknowledgeNotificationDigest {
                channel: vm.autonomy.digest.channel.clone(),
            });
        }
    });

    // Managed Memory Approvals & Feedback
    ui.add_space(4.0);
    ui.strong(if ja {
        "フィードバック・メモリ承認・プライバシー"
    } else {
        "Feedback, Managed Memory & Privacy"
    });
    for mem in &vm.memory_privacy.memory_approvals {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} ({}) [{}]",
                mem.memory_key, mem.scope, mem.status
            ));
            if mem.is_pending() {
                if ui.button(if ja { "承認" } else { "Approve" }).clicked() {
                    actions.push(WorkspaceHubAction::ApproveMemoryConsent {
                        consent_id: mem.consent_id.clone(),
                    });
                }
                if ui.button(if ja { "却下" } else { "Reject" }).clicked() {
                    actions.push(WorkspaceHubAction::RejectMemoryConsent {
                        consent_id: mem.consent_id.clone(),
                    });
                }
            }
        });
    }
    if ui
        .button(if ja {
            "DSAR エクスポートを依頼"
        } else {
            "Request DSAR Export"
        })
        .clicked()
    {
        actions.push(WorkspaceHubAction::RequestDsarExport);
    }

    // Telegram & Connectors
    ui.add_space(4.0);
    ui.strong(if ja {
        "Telegram・コネクタ状態"
    } else {
        "Telegram & Connectors"
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(if vm.integrations.telegram.linked {
            if ja {
                "Telegram: 連携済み"
            } else {
                "Telegram: Linked"
            }
        } else if ja {
            "Telegram: 未連携"
        } else {
            "Telegram: Not Linked"
        });
        if vm.integrations.telegram.can_start_link() {
            if ui
                .button(if ja {
                    "Telegram を連携"
                } else {
                    "Link Telegram"
                })
                .clicked()
            {
                actions.push(WorkspaceHubAction::StartTelegramLink);
            }
        } else if ui
            .button(if ja {
                "連携解除"
            } else {
                "Unlink Telegram"
            })
            .clicked()
        {
            actions.push(WorkspaceHubAction::UnlinkTelegram);
        }
    });
    for conn in &vm.integrations.connectors {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} [{}] ({}/{})",
                conn.display_name,
                conn.oauth_state.label(vm.locale),
                conn.quota_used,
                conn.quota_limit
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "∞".to_string())
            ));
            if conn.oauth_state.requires_reconnect()
                && ui
                    .button(if ja { "再接続" } else { "Reconnect OAuth" })
                    .clicked()
            {
                actions.push(WorkspaceHubAction::ReconnectConnector {
                    connector_id: conn.connector_id.clone(),
                });
            }
        });
    }

    actions
}
