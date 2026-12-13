//! CAMP-C R11 product controls view-models for Persistent Goals, Autonomous Opportunity Radar,
//! Endless Run Campaigns, Recurring Schedules, and Notification Intelligence (Web & Desktop Rust clients).

use serde::{Deserialize, Serialize};

/// Goal recurrence mode. `OneShot` is the safe default; infinite execution is never enabled by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalKindVm {
    OneShot,
    Periodic,
    UntilAchieved,
    UntilStopped,
}

impl Default for GoalKindVm {
    fn default() -> Self {
        Self::OneShot
    }
}

/// Persistent Goal creation & status control view-model (R1/R2/R3/R11).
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
            format!("Idle heartbeat ({} unchanged ticks, 0 LLM calls)", self.idle_tick_count)
        } else {
            format!("State: {}", self.state)
        }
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

/// Endless Run Campaign multi-cycle & QUOTA_WAIT view-model (R7/R8/R11).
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
}

impl CampaignCycleStatusVm {
    #[must_use]
    pub fn wait_summary(&self) -> String {
        if self.state == "QUOTA_WAIT" {
            let until = self.retry_after_utc.as_deref().unwrap_or("unknown");
            let reason = self.quota_wait_reason.as_deref().unwrap_or("provider quota");
            format!("Waiting for quota ({reason}) until {until}; 0 LLM calls while parked")
        } else {
            format!(
                "State: {} ({}/{} cycles, {} verified)",
                self.state, self.completed_cycles, self.max_cycles, self.verified_successes
            )
        }
    }
}

/// Recurring Schedule control view-model (R9/R11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleControlVm {
    pub schedule_id: String,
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
        };
        assert!(camp.wait_summary().contains("0 LLM calls while parked"));
        assert!(ScheduleControlVm::disable_vs_cancel_notice().contains("future runs only"));
        assert!(NotificationPolicyVm::default().required_alerts_bypass_quiet);
    }
}
