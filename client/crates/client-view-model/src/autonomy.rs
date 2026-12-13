//! CAMP-C R11 / R16-08 product controls view-models for Persistent Goals, Autonomous Opportunity Radar,
//! Endless Run Campaigns, Recurring Schedules, and Notification Intelligence (Web & Desktop Rust clients).

use serde::{Deserialize, Serialize};

/// Format micro-USD as a readable dollar string (e.g. `1_250_000` -> `$1.25`).
#[must_use]
pub fn format_micro_usd(micro_usd: u64) -> String {
    let dollars = micro_usd / 1_000_000;
    let cents = (micro_usd % 1_000_000) / 10_000;
    format!("${dollars}.{cents:02}")
}

/// Goal recurrence mode. `OneShot` is the safe default; infinite execution is never enabled by default.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalKindVm {
    #[default]
    OneShot,
    Periodic,
    UntilAchieved,
    UntilStopped,
}

impl GoalKindVm {
    #[must_use]
    pub const fn as_api_str(self) -> &'static str {
        match self {
            Self::OneShot => "one_shot",
            Self::Periodic => "periodic",
            Self::UntilAchieved => "until_achieved",
            Self::UntilStopped => "until_stopped",
        }
    }

    #[must_use]
    pub fn from_api_str(raw: &str) -> Self {
        match raw {
            "periodic" => Self::Periodic,
            "until_achieved" => Self::UntilAchieved,
            "until_stopped" => Self::UntilStopped,
            _ => Self::OneShot,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OneShot => "One-Shot",
            Self::Periodic => "Periodic",
            Self::UntilAchieved => "Until Achieved",
            Self::UntilStopped => "Until Stopped (Endless)",
        }
    }
}

/// Persistent Goal creation & status control view-model (R1/R2/R3/R11/R16-08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistentGoalControlVm {
    pub goal_id: String,
    pub objective: String,
    pub goal_kind: GoalKindVm,
    /// Infinite execution must never be enabled by default.
    pub infinite_run_enabled: bool,
    pub read_only_default: bool,
    pub timezone_id: String,
    pub state: String,
    pub pause_reason: Option<String>,
    pub last_wake_reason: Option<String>,
    pub next_eval_at: Option<String>,
    pub budget_micro_usd: u64,
    pub spent_micro_usd: u64,
    #[serde(default)]
    pub reserved_micro_usd: u64,
    #[serde(default)]
    pub daily_budget_micro_usd: Option<u64>,
    #[serde(default)]
    pub daily_spent_micro_usd: u64,
    #[serde(default)]
    pub cycle_budget_micro_usd: Option<u64>,
    pub completed_cycles: u32,
    pub max_cycles: Option<u32>,
    pub consecutive_failures: u32,
    pub idle_tick_count: u64,
    pub revision: u32,
}

impl Default for PersistentGoalControlVm {
    fn default() -> Self {
        Self {
            goal_id: String::new(),
            objective: String::new(),
            goal_kind: GoalKindVm::OneShot,
            infinite_run_enabled: false,
            read_only_default: true,
            timezone_id: "UTC".to_string(),
            state: "active".to_string(),
            pause_reason: None,
            last_wake_reason: None,
            next_eval_at: None,
            budget_micro_usd: 1_000_000,
            spent_micro_usd: 0,
            reserved_micro_usd: 0,
            daily_budget_micro_usd: None,
            daily_spent_micro_usd: 0,
            cycle_budget_micro_usd: None,
            completed_cycles: 0,
            max_cycles: Some(5),
            consecutive_failures: 0,
            idle_tick_count: 0,
            revision: 1,
        }
    }
}

impl PersistentGoalControlVm {
    #[must_use]
    pub fn status_explanation(&self) -> String {
        if let Some(reason) = &self.pause_reason {
            format!("Paused ({reason}); owner resume required")
        } else if self.state == "sleeping_budget" {
            "Paused: budget exhausted".to_string()
        } else if self.state == "active" && self.idle_tick_count > 0 {
            format!(
                "Idle heartbeat ({} unchanged ticks, 0 LLM calls)",
                self.idle_tick_count
            )
        } else {
            format!("State: {}", self.state)
        }
    }

    /// Formats total, daily, and per-cycle budget spent vs cap for the Autonomy UI.
    #[must_use]
    pub fn budget_summary(&self) -> String {
        let total = format!(
            "Total: {} / {}",
            format_micro_usd(self.spent_micro_usd),
            format_micro_usd(self.budget_micro_usd)
        );
        let daily = match self.daily_budget_micro_usd {
            Some(cap) => format!(
                "Daily: {} / {}",
                format_micro_usd(self.daily_spent_micro_usd),
                format_micro_usd(cap)
            ),
            None => format!(
                "Daily: {} / uncapped",
                format_micro_usd(self.daily_spent_micro_usd)
            ),
        };
        let cycle = match self.cycle_budget_micro_usd {
            Some(cap) => format!("Cycle cap: {}", format_micro_usd(cap)),
            None => "Cycle cap: uncapped".to_string(),
        };
        format!("{total} | {daily} | {cycle}")
    }
}

/// Autonomous Opportunity Radar frontier & coverage view-model (R4/R5/R6/R11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarFrontierVm {
    pub plan_id: String,
    pub cycle_number: u32,
    pub status: String,
    pub coverage_ratio: f64,
    pub population_known: bool,
    pub coverage_disclosure: String,
    pub verified_count: u32,
    pub needs_review_count: u32,
    pub excluded_count: u32,
    pub bias_warnings: Vec<String>,
    pub actual_cost_micro_usd: u64,
}

impl RadarFrontierVm {
    #[must_use]
    pub fn market_coverage_label(&self) -> String {
        if self.population_known {
            format!("Catalog coverage: {:.0}%", self.coverage_ratio * 100.0)
        } else {
            format!(
                "Observed frontier only (total market unknown; {:.0}% of planned slots)",
                self.coverage_ratio * 100.0
            )
        }
    }
}

/// Endless Run Campaign multi-cycle & QUOTA_WAIT view-model (R7/R8/R11/R16-08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CampaignCycleStatusVm {
    pub campaign_id: String,
    pub state: String,
    pub quota_wait_reason: Option<String>,
    pub retry_after_utc: Option<String>,
    pub completed_cycles: u32,
    pub max_cycles: u32,
    pub verified_successes: u32,
    pub total_cost_micro_usd: u64,
    #[serde(default)]
    pub max_cost_micro_usd: u64,
    #[serde(default = "default_control_version")]
    pub control_version: u64,
    #[serde(default)]
    pub goal_revision: String,
}

fn default_control_version() -> u64 {
    1
}

impl CampaignCycleStatusVm {
    #[must_use]
    pub fn wait_summary(&self) -> String {
        if self.state == "QUOTA_WAIT" {
            let until = self.retry_after_utc.as_deref().unwrap_or("unknown");
            let reason = self
                .quota_wait_reason
                .as_deref()
                .unwrap_or("provider quota");
            format!("Waiting for quota ({reason}) until {until}; 0 LLM calls while parked")
        } else {
            format!(
                "State: {} ({}/{} cycles, {} verified)",
                self.state, self.completed_cycles, self.max_cycles, self.verified_successes
            )
        }
    }

    #[must_use]
    pub fn budget_summary(&self) -> String {
        if self.max_cost_micro_usd > 0 {
            format!(
                "Campaign cost: {} / {}",
                format_micro_usd(self.total_cost_micro_usd),
                format_micro_usd(self.max_cost_micro_usd)
            )
        } else {
            format!(
                "Campaign cost: {}",
                format_micro_usd(self.total_cost_micro_usd)
            )
        }
    }
}

/// Recurring Schedule control view-model (R9/R11/R16-08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleControlVm {
    pub schedule_id: String,
    #[serde(default)]
    pub goal: String,
    pub kind: String,
    pub cron_expr: Option<String>,
    pub timezone_id: String,
    pub catchup_policy: String,
    pub next_fire_at: Option<String>,
    pub enabled: bool,
    pub record_version: u64,
    pub definition_revision: u64,
}

impl ScheduleControlVm {
    /// Explicitly distinguishes disabling future schedule fires from cancelling an already-running task.
    #[must_use]
    pub fn disable_vs_cancel_notice() -> &'static str {
        "Disabling a schedule stops future runs only. Already-running tasks must be cancelled separately."
    }
}

/// Notification Intelligence policy & durable digest status view-model (R10/R11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationPolicyVm {
    pub timezone_id: String,
    pub quiet_start_hour: u8,
    pub quiet_end_hour: u8,
    pub pending_digest_count: u32,
    pub required_alerts_bypass_quiet: bool,
}

impl Default for NotificationPolicyVm {
    fn default() -> Self {
        Self {
            timezone_id: "UTC".to_string(),
            quiet_start_hour: 23,
            quiet_end_hour: 7,
            pending_digest_count: 0,
            required_alerts_bypass_quiet: true,
        }
    }
}

// ============================================================================
// Interactive Autonomy Panel State & Action Intents (CAMP-C R16-08 / C-11)
// ============================================================================

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomyTab {
    #[default]
    Goals,
    Schedules,
    Campaigns,
}

impl AutonomyTab {
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Goals, Self::Schedules, Self::Campaigns]
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Goals => "Persistent Goals",
            Self::Schedules => "Schedules",
            Self::Campaigns => "Endless Run Campaigns",
        }
    }
}

/// Error banner surfaced in the Autonomy panel, including automatic Revision Conflict refetch state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutonomyErrorBanner {
    pub code: String,
    pub message: String,
    pub is_revision_conflict: bool,
    pub refetch_triggered: bool,
}

/// Typed user operations emitted by the Autonomy UI panel and executed against Backend HTTP APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AutonomyActionIntent {
    RefreshAll,
    RefreshGoals,
    RefreshSchedules,
    RefreshCampaigns,
    CreateGoal {
        objective: String,
        goal_kind: GoalKindVm,
        endless_run_enabled: bool,
        timezone_id: String,
        budget_micro_usd: u64,
        daily_budget_micro_usd: Option<u64>,
        cycle_budget_micro_usd: Option<u64>,
        max_cycles: Option<u32>,
    },
    EditGoal {
        goal_id: String,
        expected_revision: u32,
        objective: Option<String>,
        budget_micro_usd: Option<u64>,
        daily_budget_micro_usd: Option<u64>,
        cycle_budget_micro_usd: Option<u64>,
        max_cycles: Option<u32>,
    },
    SteerGoal {
        goal_id: String,
        expected_revision: u32,
        steer_note: String,
    },
    PauseGoal {
        goal_id: String,
    },
    ResumeGoal {
        goal_id: String,
    },
    CancelGoal {
        goal_id: String,
    },
    CreateSchedule {
        goal: String,
        cron_expr: String,
        timezone_id: String,
        catchup_policy: String,
    },
    EditSchedule {
        schedule_id: String,
        expected_record_version: u64,
        goal: Option<String>,
        cron_expr: Option<String>,
        timezone_id: Option<String>,
    },
    PauseSchedule {
        schedule_id: String,
        expected_record_version: u64,
    },
    ResumeSchedule {
        schedule_id: String,
        expected_record_version: u64,
    },
    DisableSchedule {
        schedule_id: String,
        expected_record_version: u64,
    },
    CreateCampaign {
        goal_text: String,
        endless_run_enabled: bool,
        max_cycles: u32,
        max_cost_micro_usd: u64,
    },
    PauseCampaign {
        campaign_id: String,
        expected_control_version: u64,
    },
    ResumeCampaign {
        campaign_id: String,
        expected_control_version: u64,
    },
    CancelCampaign {
        campaign_id: String,
        expected_control_version: u64,
    },
}

/// Interactive state container for the Autonomy Product UI panel (R16-08).
///
/// Invariants:
/// - `endless_run_enabled` is ALWAYS `false` by default (explicit user opt-in required).
/// - HTTP `409 Conflict` (`RevisionConflict`) displays an error banner and triggers an automatic
///   refetch of the latest server state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutonomyPanelState {
    pub active_tab: AutonomyTab,
    /// Endless Run is strictly default-off; explicit user opt-in is required before starting endless runs.
    pub endless_run_enabled: bool,
    pub goals: Vec<PersistentGoalControlVm>,
    pub schedules: Vec<ScheduleControlVm>,
    pub campaigns: Vec<CampaignCycleStatusVm>,
    pub error_banner: Option<AutonomyErrorBanner>,
    pub status_message: Option<String>,
    pub pending_refetch: Option<AutonomyTab>,
    pub refetch_count: u32,
}

impl Default for AutonomyPanelState {
    fn default() -> Self {
        Self {
            active_tab: AutonomyTab::Goals,
            endless_run_enabled: false,
            goals: Vec::new(),
            schedules: Vec::new(),
            campaigns: Vec::new(),
            error_banner: None,
            status_message: None,
            pending_refetch: None,
            refetch_count: 0,
        }
    }
}

impl AutonomyPanelState {
    /// Returns true only when the user has explicitly opted into Endless Run mode.
    #[must_use]
    pub const fn can_start_endless_run(&self) -> bool {
        self.endless_run_enabled
    }

    /// Returns true when a revision conflict has armed a pending refetch for a tab.
    #[must_use]
    pub const fn has_pending_refetch(&self) -> bool {
        self.pending_refetch.is_some()
    }

    /// Handles a typed HTTP `409 Conflict` (`RevisionConflict`) by surfacing an error banner
    /// and returning the automatic refetch intent for the affected resource collection.
    pub fn handle_revision_conflict(
        &mut self,
        resource: &str,
        resource_id: &str,
        message: &str,
    ) -> AutonomyActionIntent {
        self.error_banner = Some(AutonomyErrorBanner {
            code: "REVISION_CONFLICT".to_string(),
            message: format!(
                "Revision conflict on {resource} '{resource_id}' ({message}). Refreshing latest server state..."
            ),
            is_revision_conflict: true,
            refetch_triggered: true,
        });
        let (conflict_tab, intent) = match resource {
            "goal" => (AutonomyTab::Goals, AutonomyActionIntent::RefreshGoals),
            "schedule" => (
                AutonomyTab::Schedules,
                AutonomyActionIntent::RefreshSchedules,
            ),
            "campaign" => (
                AutonomyTab::Campaigns,
                AutonomyActionIntent::RefreshCampaigns,
            ),
            _ => (self.active_tab, AutonomyActionIntent::RefreshAll),
        };
        self.pending_refetch = Some(conflict_tab);
        self.refetch_count = self.refetch_count.saturating_add(1);
        intent
    }

    pub fn handle_error(&mut self, code: impl Into<String>, message: impl Into<String>) {
        self.error_banner = Some(AutonomyErrorBanner {
            code: code.into(),
            message: message.into(),
            is_revision_conflict: false,
            refetch_triggered: false,
        });
    }

    pub fn clear_error(&mut self) {
        self.error_banner = None;
    }

    pub fn complete_refetch(&mut self) {
        self.pending_refetch = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_goal_never_enables_infinite_run() {
        let vm = PersistentGoalControlVm::default();
        assert_eq!(vm.goal_kind, GoalKindVm::OneShot);
        assert!(!vm.infinite_run_enabled);
        assert!(vm.read_only_default);
        assert!(vm.max_cycles.is_some());
    }

    #[test]
    fn autonomy_panel_keeps_endless_run_default_off() {
        let state = AutonomyPanelState::default();
        assert!(!state.endless_run_enabled);
        assert!(!state.can_start_endless_run());
        assert_eq!(state.active_tab, AutonomyTab::Goals);
        assert!(state.error_banner.is_none());
    }

    #[test]
    fn revision_conflict_triggers_error_banner_and_auto_refetch() {
        let mut state = AutonomyPanelState::default();
        let intent = state.handle_revision_conflict(
            "schedule",
            "sched-42",
            "record_version conflict: expected 2, current 3",
        );
        assert_eq!(intent, AutonomyActionIntent::RefreshSchedules);
        assert_eq!(state.pending_refetch, Some(AutonomyTab::Schedules));
        assert!(state.has_pending_refetch());
        assert_eq!(state.refetch_count, 1);
        let banner = state.error_banner.as_ref().expect("banner set");
        assert!(banner.is_revision_conflict);
        assert!(banner.refetch_triggered);
        assert_eq!(banner.code, "REVISION_CONFLICT");
        state.complete_refetch();
        assert_eq!(state.pending_refetch, None);
        assert!(!state.has_pending_refetch());
    }

    #[test]
    fn goal_budget_summary_displays_total_daily_and_cycle_caps() {
        let vm = PersistentGoalControlVm {
            budget_micro_usd: 5_000_000,
            spent_micro_usd: 1_250_000,
            daily_budget_micro_usd: Some(1_000_000),
            daily_spent_micro_usd: 250_000,
            cycle_budget_micro_usd: Some(200_000),
            ..PersistentGoalControlVm::default()
        };
        let summary = vm.budget_summary();
        assert!(summary.contains("Total: $1.25 / $5.00"), "got {summary}");
        assert!(summary.contains("Daily: $0.25 / $1.00"), "got {summary}");
        assert!(summary.contains("Cycle cap: $0.20"), "got {summary}");
    }

    #[test]
    fn radar_frontier_discloses_unknown_market_population() {
        let vm = RadarFrontierVm {
            plan_id: "plan-1".to_string(),
            cycle_number: 2,
            status: "PARTIAL".to_string(),
            coverage_ratio: 0.5,
            population_known: false,
            coverage_disclosure: "partial".to_string(),
            verified_count: 2,
            needs_review_count: 1,
            excluded_count: 1,
            bias_warnings: vec!["single_provider".to_string()],
            actual_cost_micro_usd: 4200,
        };
        let label = vm.market_coverage_label();
        assert!(label.contains("total market unknown"));
    }

    #[test]
    fn campaign_quota_wait_and_schedule_notice_are_explicit() {
        let camp = CampaignCycleStatusVm {
            campaign_id: "camp-1".to_string(),
            state: "QUOTA_WAIT".to_string(),
            quota_wait_reason: Some("429_rate_limit".to_string()),
            retry_after_utc: Some("2026-12-13T10:00:00Z".to_string()),
            completed_cycles: 1,
            max_cycles: 5,
            verified_successes: 1,
            total_cost_micro_usd: 1500,
            max_cost_micro_usd: 1_000_000,
            control_version: 2,
            goal_revision: "1".to_string(),
        };
        assert!(camp.wait_summary().contains("0 LLM calls while parked"));
        assert!(ScheduleControlVm::disable_vs_cancel_notice().contains("future runs only"));
        assert!(NotificationPolicyVm::default().required_alerts_bypass_quiet);
    }
}
