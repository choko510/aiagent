//! Unified Rust Autonomy egui panel (`CAMP-C R16-08 / C-11`).
//!
//! Renders real interactive product controls for:
//! - Persistent Goals (create, edit/steer with `expected_revision`, pause, resume, cancel,
//!   and Total / Daily / Cycle budget spent vs cap display)
//! - Recurring & One-Shot Schedules (create, edit with `If-Match` `record_version`,
//!   pause, resume, disable, plus disable-vs-cancel notice)
//! - Endless Run Campaigns (status, cost display, pause, resume, cancel, with
//!   **Endless Run strictly default-off** requiring explicit user opt-in)
//! - Error banner & automatic Revision Conflict (`409 Conflict`) refetch workflow.

use crate::theme_bridge::to_color32;
use client_theme::ProtectedShellInvariants;
use client_view_model::autonomy::{
    AutonomyActionIntent, AutonomyPanelState, AutonomyTab, GoalKindVm, ScheduleControlVm,
};
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke};
use std::collections::BTreeMap;

/// Local UI draft inputs for the Autonomy panel (Goals, Schedules, Campaigns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutonomyPanelDraft {
    // New Goal form
    pub new_goal_objective: String,
    pub new_goal_kind: GoalKindVm,
    pub new_goal_timezone: String,
    pub new_goal_budget_micro_usd: String,
    pub new_goal_daily_budget_micro_usd: String,
    pub new_goal_cycle_budget_micro_usd: String,
    pub new_goal_max_cycles: String,
    // Inline Goal edit / steer drafts keyed by goal_id
    pub goal_edit_objectives: BTreeMap<String, String>,
    pub goal_steer_notes: BTreeMap<String, String>,
    // New Schedule form
    pub new_schedule_goal: String,
    pub new_schedule_cron: String,
    pub new_schedule_timezone: String,
    pub new_schedule_catchup: String,
    // Inline Schedule edit drafts keyed by schedule_id
    pub schedule_edit_goals: BTreeMap<String, String>,
    pub schedule_edit_crons: BTreeMap<String, String>,
    // New Campaign form
    pub new_campaign_goal: String,
    pub new_campaign_max_cycles: String,
    pub new_campaign_max_cost_micro_usd: String,
}

impl Default for AutonomyPanelDraft {
    fn default() -> Self {
        Self {
            new_goal_objective: String::new(),
            // Safe default: OneShot (Endless Run is NEVER enabled by default)
            new_goal_kind: GoalKindVm::OneShot,
            new_goal_timezone: "UTC".to_string(),
            new_goal_budget_micro_usd: "1000000".to_string(),
            new_goal_daily_budget_micro_usd: "500000".to_string(),
            new_goal_cycle_budget_micro_usd: "200000".to_string(),
            new_goal_max_cycles: "5".to_string(),
            goal_edit_objectives: BTreeMap::new(),
            goal_steer_notes: BTreeMap::new(),
            new_schedule_goal: String::new(),
            new_schedule_cron: "0 9 * * *".to_string(),
            new_schedule_timezone: "UTC".to_string(),
            new_schedule_catchup: "latest".to_string(),
            schedule_edit_goals: BTreeMap::new(),
            schedule_edit_crons: BTreeMap::new(),
            new_campaign_goal: String::new(),
            new_campaign_max_cycles: "5".to_string(),
            new_campaign_max_cost_micro_usd: "1000000".to_string(),
        }
    }
}

/// Outbound events & telemetry returned by [`AutonomyPanel::render`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutonomyPanelEvents {
    pub emitted_intents: Vec<AutonomyActionIntent>,
    pub endless_run_opt_in_toggled: Option<bool>,
    pub refetch_requested: bool,
    pub rendered_error_banner: bool,
}

/// Renders the interactive Autonomy panel using `egui` and `ProtectedShellInvariants`.
pub struct AutonomyPanel;

impl AutonomyPanel {
    pub fn render(
        ui: &mut egui::Ui,
        state: &mut AutonomyPanelState,
        draft: &mut AutonomyPanelDraft,
        invariants: &ProtectedShellInvariants,
    ) -> AutonomyPanelEvents {
        let mut events = AutonomyPanelEvents::default();
        let pal = invariants.palette;

        // If a prior 409 Revision Conflict armed pending_refetch, emit automatic refetch intent
        // for the conflicted tab (not state.active_tab) so switching tabs never drops the refetch.
        if let Some(conflict_tab) = state.pending_refetch {
            let refresh_intent = match conflict_tab {
                AutonomyTab::Goals => AutonomyActionIntent::RefreshGoals,
                AutonomyTab::Schedules => AutonomyActionIntent::RefreshSchedules,
                AutonomyTab::Campaigns => AutonomyActionIntent::RefreshCampaigns,
            };
            events.emitted_intents.push(refresh_intent);
            events.refetch_requested = true;
            state.complete_refetch();
        }

        let card_frame = Frame::new()
            .fill(to_color32(pal.shell_bg))
            .stroke(Stroke::new(1.0, to_color32(pal.shell_border)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 10));

        card_frame.show(ui, |ui| {
            // Header bar: title + tab switcher + Refresh + explicit Endless Run opt-in toggle
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Autonomy Controls")
                        .strong()
                        .size(15.0)
                        .color(to_color32(pal.shell_text)),
                );
                ui.separator();
                for &tab in AutonomyTab::all() {
                    let selected = state.active_tab == tab;
                    if ui.selectable_label(selected, tab.label()).clicked() && !selected {
                        state.active_tab = tab;
                    }
                }
                ui.separator();
                if ui.button("Refresh").clicked() {
                    events
                        .emitted_intents
                        .push(AutonomyActionIntent::RefreshAll);
                    events.refetch_requested = true;
                }
                let prev_opt_in = state.endless_run_enabled;
                ui.checkbox(
                    &mut state.endless_run_enabled,
                    "Enable Endless Run (explicit opt-in)",
                );
                if state.endless_run_enabled != prev_opt_in {
                    events.endless_run_opt_in_toggled = Some(state.endless_run_enabled);
                    if !state.endless_run_enabled && draft.new_goal_kind == GoalKindVm::UntilStopped
                    {
                        draft.new_goal_kind = GoalKindVm::OneShot;
                    }
                }
            });

            // Error banner (including Revision Conflict auto-refetch notification)
            if let Some(banner) = state.error_banner.clone() {
                events.rendered_error_banner = true;
                ui.add_space(6.0);
                let banner_stroke = if banner.is_revision_conflict {
                    Color32::from_rgb(234, 179, 8)
                } else {
                    Color32::from_rgb(239, 68, 68)
                };
                Frame::new()
                    .fill(Color32::from_rgb(48, 24, 24))
                    .stroke(Stroke::new(1.5, banner_stroke))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("[{}] {}", banner.code, banner.message))
                                    .strong()
                                    .color(Color32::from_rgb(254, 226, 226)),
                            );
                            if banner.is_revision_conflict && ui.button("Refresh Latest").clicked()
                            {
                                events
                                    .emitted_intents
                                    .push(AutonomyActionIntent::RefreshAll);
                                events.refetch_requested = true;
                            }
                            if ui.button("Dismiss").clicked() {
                                state.clear_error();
                            }
                        });
                    });
            }

            if let Some(status) = &state.status_message {
                ui.add_space(4.0);
                ui.label(RichText::new(status).color(Color32::from_rgb(134, 239, 172)));
            }

            ui.add_space(8.0);
            match state.active_tab {
                AutonomyTab::Goals => Self::render_goals_tab(ui, state, draft, &mut events),
                AutonomyTab::Schedules => Self::render_schedules_tab(ui, state, draft, &mut events),
                AutonomyTab::Campaigns => Self::render_campaigns_tab(ui, state, draft, &mut events),
            }
        });

        events
    }

    fn render_goals_tab(
        ui: &mut egui::Ui,
        state: &mut AutonomyPanelState,
        draft: &mut AutonomyPanelDraft,
        events: &mut AutonomyPanelEvents,
    ) {
        ui.group(|ui| {
            ui.label(RichText::new("Create Persistent Goal").strong());
            ui.horizontal(|ui| {
                ui.label("Objective:");
                ui.text_edit_singleline(&mut draft.new_goal_objective);
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Mode:");
                for kind in [
                    GoalKindVm::OneShot,
                    GoalKindVm::Periodic,
                    GoalKindVm::UntilAchieved,
                    GoalKindVm::UntilStopped,
                ] {
                    let allowed = kind != GoalKindVm::UntilStopped || state.can_start_endless_run();
                    let resp = ui.add_enabled(
                        allowed,
                        egui::Button::selectable(draft.new_goal_kind == kind, kind.label()),
                    );
                    if resp.clicked() {
                        draft.new_goal_kind = kind;
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Timezone:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_goal_timezone).desired_width(110.0),
                );
                ui.label("Total Budget (micro-USD):");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_goal_budget_micro_usd)
                        .desired_width(90.0),
                );
                ui.label("Daily Cap:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_goal_daily_budget_micro_usd)
                        .desired_width(90.0),
                );
                ui.label("Cycle Cap:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_goal_cycle_budget_micro_usd)
                        .desired_width(90.0),
                );
                ui.label("Max Cycles:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_goal_max_cycles).desired_width(50.0),
                );
            });
            let can_create = !draft.new_goal_objective.trim().is_empty()
                && (draft.new_goal_kind != GoalKindVm::UntilStopped
                    || state.can_start_endless_run());
            if ui
                .add_enabled(can_create, egui::Button::new("Create Goal"))
                .clicked()
            {
                let budget = draft
                    .new_goal_budget_micro_usd
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(1_000_000);
                let daily = draft
                    .new_goal_daily_budget_micro_usd
                    .trim()
                    .parse::<u64>()
                    .ok();
                let cycle = draft
                    .new_goal_cycle_budget_micro_usd
                    .trim()
                    .parse::<u64>()
                    .ok();
                let max_cycles = draft.new_goal_max_cycles.trim().parse::<u32>().ok();
                events
                    .emitted_intents
                    .push(AutonomyActionIntent::CreateGoal {
                        objective: draft.new_goal_objective.trim().to_string(),
                        goal_kind: draft.new_goal_kind,
                        endless_run_enabled: state.endless_run_enabled
                            && draft.new_goal_kind == GoalKindVm::UntilStopped,
                        timezone_id: draft.new_goal_timezone.trim().to_string(),
                        budget_micro_usd: budget,
                        daily_budget_micro_usd: daily,
                        cycle_budget_micro_usd: cycle,
                        max_cycles,
                    });
                draft.new_goal_objective.clear();
            }
        });

        ui.add_space(6.0);
        if state.goals.is_empty() {
            ui.label("No persistent goals yet.");
            return;
        }

        for goal in &state.goals {
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&goal.objective).strong());
                    ui.label(format!(
                        "[{} | rev {} | {}]",
                        goal.goal_kind.label(),
                        goal.revision,
                        goal.timezone_id
                    ));
                });
                ui.label(goal.status_explanation());
                ui.label(
                    RichText::new(goal.budget_summary()).color(Color32::from_rgb(147, 197, 253)),
                );

                let edit_buf = draft
                    .goal_edit_objectives
                    .entry(goal.goal_id.clone())
                    .or_insert_with(|| goal.objective.clone());
                ui.horizontal(|ui| {
                    ui.label("Edit Objective:");
                    ui.text_edit_singleline(edit_buf);
                    if ui.button("Save Edit").clicked() && !edit_buf.trim().is_empty() {
                        events.emitted_intents.push(AutonomyActionIntent::EditGoal {
                            goal_id: goal.goal_id.clone(),
                            expected_revision: goal.revision,
                            objective: Some(edit_buf.trim().to_string()),
                            budget_micro_usd: None,
                            daily_budget_micro_usd: None,
                            cycle_budget_micro_usd: None,
                            max_cycles: None,
                        });
                    }
                });

                let steer_buf = draft
                    .goal_steer_notes
                    .entry(goal.goal_id.clone())
                    .or_default();
                ui.horizontal(|ui| {
                    ui.label("Steer:");
                    ui.text_edit_singleline(steer_buf);
                    if ui.button("Send Steer").clicked() && !steer_buf.trim().is_empty() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::SteerGoal {
                                goal_id: goal.goal_id.clone(),
                                expected_revision: goal.revision,
                                steer_note: steer_buf.trim().to_string(),
                            });
                        steer_buf.clear();
                    }
                });

                ui.horizontal(|ui| {
                    if ui.button("Pause").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::PauseGoal {
                                goal_id: goal.goal_id.clone(),
                            });
                    }
                    if ui.button("Resume").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::ResumeGoal {
                                goal_id: goal.goal_id.clone(),
                            });
                    }
                    if ui.button("Cancel").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::CancelGoal {
                                goal_id: goal.goal_id.clone(),
                            });
                    }
                });
            });
        }
    }

    fn render_schedules_tab(
        ui: &mut egui::Ui,
        state: &mut AutonomyPanelState,
        draft: &mut AutonomyPanelDraft,
        events: &mut AutonomyPanelEvents,
    ) {
        ui.label(
            RichText::new(ScheduleControlVm::disable_vs_cancel_notice())
                .italics()
                .color(Color32::from_rgb(253, 224, 71)),
        );
        ui.add_space(4.0);

        ui.group(|ui| {
            ui.label(RichText::new("Create Recurring Schedule").strong());
            ui.horizontal(|ui| {
                ui.label("Goal:");
                ui.text_edit_singleline(&mut draft.new_schedule_goal);
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Cron:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_schedule_cron).desired_width(110.0),
                );
                ui.label("Timezone:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_schedule_timezone)
                        .desired_width(110.0),
                );
                ui.label("Catchup:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_schedule_catchup).desired_width(80.0),
                );
            });
            let can_create = !draft.new_schedule_goal.trim().is_empty()
                && !draft.new_schedule_cron.trim().is_empty();
            if ui
                .add_enabled(can_create, egui::Button::new("Create Schedule"))
                .clicked()
            {
                events
                    .emitted_intents
                    .push(AutonomyActionIntent::CreateSchedule {
                        goal: draft.new_schedule_goal.trim().to_string(),
                        cron_expr: draft.new_schedule_cron.trim().to_string(),
                        timezone_id: draft.new_schedule_timezone.trim().to_string(),
                        catchup_policy: draft.new_schedule_catchup.trim().to_string(),
                    });
                draft.new_schedule_goal.clear();
            }
        });

        ui.add_space(6.0);
        if state.schedules.is_empty() {
            ui.label("No schedules configured.");
            return;
        }

        for sched in &state.schedules {
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(if sched.goal.is_empty() {
                            &sched.schedule_id
                        } else {
                            &sched.goal
                        })
                        .strong(),
                    );
                    ui.label(format!(
                        "[{} | {} | ver {} | rev {} | {}]",
                        sched.kind,
                        sched.cron_expr.as_deref().unwrap_or("one_shot"),
                        sched.record_version,
                        sched.definition_revision,
                        if sched.enabled { "enabled" } else { "disabled" }
                    ));
                });
                if let Some(next_fire) = &sched.next_fire_at {
                    ui.label(format!("Next fire ({}): {next_fire}", sched.timezone_id));
                }

                let goal_buf = draft
                    .schedule_edit_goals
                    .entry(sched.schedule_id.clone())
                    .or_insert_with(|| sched.goal.clone());
                let cron_buf = draft
                    .schedule_edit_crons
                    .entry(sched.schedule_id.clone())
                    .or_insert_with(|| sched.cron_expr.clone().unwrap_or_default());
                ui.horizontal_wrapped(|ui| {
                    ui.label("Goal:");
                    ui.text_edit_singleline(goal_buf);
                    ui.label("Cron:");
                    ui.add(egui::TextEdit::singleline(cron_buf).desired_width(100.0));
                    if ui.button("Save Edit").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::EditSchedule {
                                schedule_id: sched.schedule_id.clone(),
                                expected_record_version: sched.record_version,
                                goal: Some(goal_buf.trim().to_string()).filter(|s| !s.is_empty()),
                                cron_expr: Some(cron_buf.trim().to_string())
                                    .filter(|s| !s.is_empty()),
                                timezone_id: None,
                            });
                    }
                });

                ui.horizontal(|ui| {
                    if ui.button("Pause").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::PauseSchedule {
                                schedule_id: sched.schedule_id.clone(),
                                expected_record_version: sched.record_version,
                            });
                    }
                    if ui.button("Resume").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::ResumeSchedule {
                                schedule_id: sched.schedule_id.clone(),
                                expected_record_version: sched.record_version,
                            });
                    }
                    if ui.button("Disable").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::DisableSchedule {
                                schedule_id: sched.schedule_id.clone(),
                                expected_record_version: sched.record_version,
                            });
                    }
                });
            });
        }
    }

    fn render_campaigns_tab(
        ui: &mut egui::Ui,
        state: &mut AutonomyPanelState,
        draft: &mut AutonomyPanelDraft,
        events: &mut AutonomyPanelEvents,
    ) {
        ui.group(|ui| {
            ui.label(RichText::new("Start Endless Run Campaign").strong());
            if !state.can_start_endless_run() {
                ui.label(
                    RichText::new(
                        "Endless Run is OFF by default. Check 'Enable Endless Run (explicit opt-in)' above to create a campaign.",
                    )
                    .color(Color32::from_rgb(253, 224, 71)),
                );
            }
            ui.horizontal(|ui| {
                ui.label("Goal:");
                ui.text_edit_singleline(&mut draft.new_campaign_goal);
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Max Cycles:");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_campaign_max_cycles)
                        .desired_width(60.0),
                );
                ui.label("Cost Cap (micro-USD):");
                ui.add(
                    egui::TextEdit::singleline(&mut draft.new_campaign_max_cost_micro_usd)
                        .desired_width(100.0),
                );
            });
            let can_start = state.can_start_endless_run() && !draft.new_campaign_goal.trim().is_empty();
            if ui.add_enabled(can_start, egui::Button::new("Start Campaign")).clicked() {
                let max_cycles = draft.new_campaign_max_cycles.trim().parse::<u32>().unwrap_or(5);
                let max_cost = draft
                    .new_campaign_max_cost_micro_usd
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(1_000_000);
                events.emitted_intents.push(AutonomyActionIntent::CreateCampaign {
                    goal_text: draft.new_campaign_goal.trim().to_string(),
                    endless_run_enabled: state.endless_run_enabled,
                    max_cycles,
                    max_cost_micro_usd: max_cost,
                });
                draft.new_campaign_goal.clear();
            }
        });

        ui.add_space(6.0);
        if state.campaigns.is_empty() {
            ui.label("No active campaigns.");
            return;
        }

        for camp in &state.campaigns {
            ui.group(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&camp.campaign_id).strong());
                    ui.label(format!("[cv {}]", camp.control_version));
                });
                ui.label(camp.wait_summary());
                ui.label(
                    RichText::new(camp.budget_summary()).color(Color32::from_rgb(147, 197, 253)),
                );
                ui.horizontal(|ui| {
                    if ui.button("Pause").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::PauseCampaign {
                                campaign_id: camp.campaign_id.clone(),
                                expected_control_version: camp.control_version,
                            });
                    }
                    if ui.button("Resume").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::ResumeCampaign {
                                campaign_id: camp.campaign_id.clone(),
                                expected_control_version: camp.control_version,
                            });
                    }
                    if ui.button("Cancel").clicked() {
                        events
                            .emitted_intents
                            .push(AutonomyActionIntent::CancelCampaign {
                                campaign_id: camp.campaign_id.clone(),
                                expected_control_version: camp.control_version,
                            });
                    }
                });
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use client_view_model::autonomy::{CampaignCycleStatusVm, PersistentGoalControlVm};

    #[test]
    fn autonomy_panel_renders_all_tabs_with_endless_run_default_off() {
        let ctx = egui::Context::default();
        let invariants = ProtectedShellInvariants::default();
        let mut state = AutonomyPanelState {
            goals: vec![PersistentGoalControlVm {
                goal_id: "goal-1".to_string(),
                objective: "Track GPU prices".to_string(),
                budget_micro_usd: 5_000_000,
                spent_micro_usd: 500_000,
                daily_budget_micro_usd: Some(1_000_000),
                daily_spent_micro_usd: 100_000,
                cycle_budget_micro_usd: Some(250_000),
                ..PersistentGoalControlVm::default()
            }],
            schedules: vec![ScheduleControlVm {
                schedule_id: "sched-1".to_string(),
                goal: "Daily digest".to_string(),
                kind: "cron".to_string(),
                cron_expr: Some("0 9 * * *".to_string()),
                timezone_id: "Asia/Tokyo".to_string(),
                catchup_policy: "latest".to_string(),
                next_fire_at: Some("2026-12-14T00:00:00Z".to_string()),
                enabled: true,
                record_version: 2,
                definition_revision: 1,
            }],
            campaigns: vec![CampaignCycleStatusVm {
                campaign_id: "camp-1".to_string(),
                state: "RUNNING".to_string(),
                quota_wait_reason: None,
                retry_after_utc: None,
                completed_cycles: 1,
                max_cycles: 5,
                verified_successes: 1,
                total_cost_micro_usd: 200_000,
                max_cost_micro_usd: 1_000_000,
                control_version: 3,
                goal_revision: "1".to_string(),
            }],
            ..AutonomyPanelState::default()
        };
        let mut draft = AutonomyPanelDraft::default();
        assert!(!state.endless_run_enabled);
        assert_eq!(draft.new_goal_kind, GoalKindVm::OneShot);

        for tab in AutonomyTab::all() {
            state.active_tab = *tab;
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                let ev = AutonomyPanel::render(ui, &mut state, &mut draft, &invariants);
                assert!(!ev.rendered_error_banner);
            });
            out.textures_delta.clear();
        }
    }

    #[test]
    fn autonomy_panel_emits_auto_refetch_and_renders_error_banner_on_revision_conflict() {
        let ctx = egui::Context::default();
        let invariants = ProtectedShellInvariants::default();
        let mut state = AutonomyPanelState {
            // Active tab differs from conflicted resource ("schedule") to verify pending_refetch
            // tracks the conflicted tab rather than active_tab (C-P2 #8).
            active_tab: AutonomyTab::Goals,
            ..AutonomyPanelState::default()
        };
        let mut draft = AutonomyPanelDraft::default();

        let _ = state.handle_revision_conflict("schedule", "sched-1", "expected 2, current 3");
        assert_eq!(state.pending_refetch, Some(AutonomyTab::Schedules));
        let mut captured = AutonomyPanelEvents::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            captured = AutonomyPanel::render(ui, &mut state, &mut draft, &invariants);
        });
        out.textures_delta.clear();

        assert!(captured.rendered_error_banner);
        assert!(captured.refetch_requested);
        assert_eq!(
            captured.emitted_intents,
            vec![AutonomyActionIntent::RefreshSchedules]
        );
        assert_eq!(state.pending_refetch, None);
    }
}
