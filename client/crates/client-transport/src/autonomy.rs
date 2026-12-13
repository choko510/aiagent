//! Typed DTOs for CAMP-C R16-08 Autonomy APIs:
//! - Persistent Goals (`/v1/goals`)
//! - Recurring & One-Shot Schedules (`/v1/schedules`)
//! - Endless Run Campaigns (`/v1/campaigns`)

use serde::{Deserialize, Serialize};
use serde_json::Value;

// ============================================================================
// Persistent Goals (`/v1/goals`) — snake_case wire format
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalDto {
    pub id: String,
    pub objective: String,
    #[serde(default = "default_goal_kind")]
    pub goal_kind: String,
    #[serde(default = "default_active_state")]
    pub state: String,
    #[serde(default = "default_revision")]
    pub revision: u32,
    #[serde(default = "default_utc_tz")]
    pub timezone_id: String,
    #[serde(default)]
    pub budget_micro_usd: u64,
    #[serde(default)]
    pub reserved_micro_usd: u64,
    #[serde(default)]
    pub spent_micro_usd: u64,
    #[serde(default)]
    pub daily_budget_micro_usd: Option<u64>,
    #[serde(default)]
    pub daily_spent_micro_usd: u64,
    #[serde(default)]
    pub cycle_budget_micro_usd: Option<u64>,
    #[serde(default)]
    pub completed_cycles: u32,
    #[serde(default)]
    pub max_cycles: Option<u32>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub idle_tick_count: u64,
    #[serde(default)]
    pub pause_reason: Option<String>,
    #[serde(default)]
    pub last_wake_reason: Option<String>,
    #[serde(default)]
    pub next_eval_at: Option<String>,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub constraints_json: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalsListResponseDto {
    #[serde(default)]
    pub goals: Vec<GoalDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGoalRequestDto {
    pub objective: String,
    #[serde(default = "default_goal_kind")]
    pub goal_kind: String,
    #[serde(default = "default_goal_budget")]
    pub budget_micro_usd: u64,
    #[serde(default = "default_utc_tz")]
    pub timezone_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_budget_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cycle_budget_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cycles: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_expr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_consecutive_failures: Option<u32>,
}

impl Default for CreateGoalRequestDto {
    fn default() -> Self {
        Self {
            objective: String::new(),
            // Safe default: one_shot (endless run is NEVER enabled by default).
            goal_kind: default_goal_kind(),
            budget_micro_usd: default_goal_budget(),
            timezone_id: default_utc_tz(),
            daily_budget_micro_usd: None,
            cycle_budget_micro_usd: None,
            max_cycles: Some(5),
            cron_expr: None,
            constraints: Vec::new(),
            priority: None,
            max_consecutive_failures: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviseGoalRequestDto {
    pub expected_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objective: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraints: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_budget_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cycle_budget_micro_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cycles: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_consecutive_failures: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteerGoalRequestDto {
    pub expected_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objective: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraints: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub steer_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalPauseResponseDto {
    pub paused: bool,
    pub goal_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalResumeResponseDto {
    pub resumed: bool,
    pub goal_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalCancelResponseDto {
    pub cancelled: bool,
    pub goal_id: String,
    #[serde(default)]
    pub active_task_cancelled: bool,
}

// ============================================================================
// Recurring & One-Shot Schedules (`/v1/schedules`) — camelCase response
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleDto {
    pub schedule_id: String,
    pub kind: String,
    #[serde(default)]
    pub cron_expr: Option<String>,
    #[serde(default)]
    pub run_at: Option<String>,
    #[serde(default = "default_utc_tz")]
    pub timezone_id: String,
    #[serde(default)]
    pub goal: String,
    #[serde(default = "default_profile")]
    pub profile_code: String,
    #[serde(default = "default_catchup")]
    pub catchup_policy: String,
    #[serde(default = "default_max_catchup")]
    pub max_catchup: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_u64_one")]
    pub definition_revision: u64,
    #[serde(default = "default_u64_one")]
    pub record_version: u64,
    #[serde(default)]
    pub next_fire_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulesListResponseDto {
    #[serde(default)]
    pub schedules: Vec<ScheduleDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateScheduleRequestDto {
    pub goal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_expr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_at: Option<String>,
    #[serde(default = "default_utc_tz")]
    pub timezone_id: String,
    #[serde(default = "default_catchup")]
    pub catchup_policy: String,
    #[serde(default = "default_max_catchup")]
    pub max_catchup: u32,
    #[serde(default = "default_profile")]
    pub profile_code: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateScheduleRequestDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_record_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_expr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catchup_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_catchup: Option<u32>,
}

// ============================================================================
// Endless Run Campaigns (`/v1/campaigns`) — camelCase wire format
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CampaignSummaryDto {
    pub id: String,
    pub state: String,
    #[serde(default = "default_u64_one")]
    pub control_version: u64,
    #[serde(default)]
    pub goal_revision: String,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CampaignsListResponseDto {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub items: Vec<CampaignSummaryDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CampaignDetailResponseDto {
    #[serde(default)]
    pub schema_version: String,
    pub campaign_id: String,
    pub state: String,
    #[serde(default = "default_u64_one")]
    pub control_version: u64,
    #[serde(default)]
    pub goal_revision: String,
    #[serde(default)]
    pub campaign: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCampaignRequestDto {
    pub goal_text: String,
    #[serde(default = "default_max_cycles")]
    pub max_cycles: u32,
    #[serde(default = "default_deadline_hours")]
    pub deadline_hours: u32,
    #[serde(default = "default_goal_budget")]
    pub max_cost_micro_usd: u64,
    #[serde(default = "default_profile")]
    pub profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CampaignControlRequestDto {
    pub expected_control_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CampaignControlResponseDto {
    #[serde(default)]
    pub schema_version: String,
    pub campaign_id: String,
    pub state: String,
    #[serde(default = "default_u64_one")]
    pub control_version: u64,
    #[serde(default)]
    pub goal_revision: String,
    #[serde(default)]
    pub dispatched: u32,
}

fn default_goal_kind() -> String {
    "one_shot".to_string()
}

fn default_active_state() -> String {
    "active".to_string()
}

fn default_revision() -> u32 {
    1
}

fn default_u64_one() -> u64 {
    1
}

fn default_utc_tz() -> String {
    "UTC".to_string()
}

fn default_goal_budget() -> u64 {
    1_000_000
}

fn default_profile() -> String {
    "default".to_string()
}

fn default_catchup() -> String {
    "latest".to_string()
}

fn default_max_catchup() -> u32 {
    3
}

fn default_max_cycles() -> u32 {
    5
}

fn default_deadline_hours() -> u32 {
    24
}
