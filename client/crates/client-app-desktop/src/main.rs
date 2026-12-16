use client_app_desktop::bench::{BenchTracker, DesktopBenchReport, max_val, mean, percentile_95};
use client_app_desktop::cli::{BenchMode, CliConfig, EXPERIMENTAL_BADGE_TEXT};
use client_app_desktop::fonts::install_system_fonts;
use client_app_desktop::state::DesktopAppState;
use eframe::egui;
use std::time::{Duration, Instant};

struct ExperimentalDesktopApp {
    state: DesktopAppState,
    cli: CliConfig,
    process_start: Instant,
    first_frame_marked: bool,
    /// Only instantiated when an explicit benchmark mode is requested (`--bench-scroll`,
    /// `--bench-launch`, `--smoke-bench`). Normal product runs allocate zero benchmark vectors.
    bench: Option<BenchTracker>,
}

impl ExperimentalDesktopApp {
    fn new(cc: &eframe::CreationContext<'_>, cli: CliConfig, process_start: Instant) -> Self {
        let font_info = install_system_fonts(&cc.egui_ctx);
        let state = DesktopAppState::new(&cli, &cc.egui_ctx, font_info);

        if let Some(hold_secs) = cli.idle_hold_secs {
            let ctx_close = cc.egui_ctx.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs_f64(hold_secs));
                ctx_close.send_viewport_cmd(egui::ViewportCommand::Close);
                ctx_close.request_repaint();
            });
        }

        let bench = (cli.bench_mode != BenchMode::None).then(|| BenchTracker::new(process_start));

        Self {
            state,
            cli,
            process_start,
            first_frame_marked: false,
            bench,
        }
    }

    fn write_bench_report(&mut self, scenario: &str) {
        let Some(out_path) = &self.cli.bench_out else {
            return;
        };
        let Some(tracker) = &self.bench else {
            return;
        };
        let report = DesktopBenchReport {
            scenario: scenario.to_string(),
            renderer: "glow".to_string(),
            experimental_badge: EXPERIMENTAL_BADGE_TEXT.to_string(),
            fixture_count: self.state.messages.len(),
            first_interactive_ms: tracker.first_frame_ms.unwrap_or(0.0),
            frame_count: tracker.update_cpu_ms.len(),
            update_cpu_mean_ms: mean(&tracker.update_cpu_ms),
            update_cpu_p95_ms: percentile_95(&tracker.update_cpu_ms),
            update_cpu_max_ms: max_val(&tracker.update_cpu_ms),
            frame_interval_mean_ms: mean(&tracker.frame_intervals_ms),
            frame_interval_p95_ms: percentile_95(&tracker.frame_intervals_ms),
            frame_interval_max_ms: max_val(&tracker.frame_intervals_ms),
            max_visible_items: tracker.visible_counts.iter().copied().max().unwrap_or(0),
            min_visible_items: tracker.visible_counts.iter().copied().min().unwrap_or(0),
            total_virtual_height: self.state.virtualizer.total_height(),
            scroll_anchor_preserved: tracker.scroll_anchor_ok,
            safe_start_source: self.state.safe_start_source_label().to_string(),
            proportional_jp_font: self.state.font_info.proportional_jp.clone(),
            monospace_font: self.state.font_info.monospace_font.clone(),
            update_cpu_samples_ms: tracker.update_cpu_ms.clone(),
            frame_interval_samples_ms: tracker.frame_intervals_ms.clone(),
        };
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            let _ = std::fs::write(out_path, json);
        }
    }
}

impl eframe::App for ExperimentalDesktopApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let bench_active = self.bench.as_ref().is_some_and(|t| !t.finished);
        let frame_start = bench_active.then(Instant::now);
        if let (Some(tracker), Some(start)) = (self.bench.as_mut(), frame_start) {
            tracker.record_frame_start(start);
        }

        // Poll Windows tray actions (no-op on non-Windows) and handle window close interception (R11-06).
        self.state.poll_windows_tray_actions(ui.ctx());
        if ui.ctx().input(|i| i.viewport().close_requested()) {
            let _intercepted = self.state.handle_window_close_requested(ui.ctx());
        }

        if self.cli.bench_mode == BenchMode::Scroll10k && bench_active {
            let total_h = self.state.virtualizer.total_height();
            let step = self.bench.as_ref().map_or(0, |t| t.scroll_step);
            let max_steps = 150usize;
            if step < max_steps {
                let t_norm = if step < max_steps / 2 {
                    step as f32 / (max_steps as f32 / 2.0)
                } else {
                    1.0 - ((step - max_steps / 2) as f32 / (max_steps as f32 / 2.0))
                };
                let max_scroll = (total_h - self.state.last_viewport_h).max(1.0);
                self.state.program_scroll_y = Some(max_scroll * t_norm);
                if let Some(tracker) = self.bench.as_mut() {
                    tracker.scroll_step += 1;
                }
                ui.ctx().request_repaint();
            } else {
                let mid_y = (total_h * 0.4).max(100.0);
                let anchor = self
                    .state
                    .virtualizer
                    .capture_anchor(mid_y, self.state.last_viewport_h);
                if let Some(last) = self.state.messages.last_mut() {
                    last.content
                        .push_str("\nAnchor test extra lines\nLine 2\nLine 3");
                }
                self.state
                    .virtualizer
                    .sync_messages(&self.state.messages, self.state.last_content_w);
                let restored = self
                    .state
                    .virtualizer
                    .resolve_anchor(&anchor, self.state.last_viewport_h);
                if let Some(tracker) = self.bench.as_mut() {
                    tracker.scroll_anchor_ok = (restored - mid_y).abs() < 2.0;
                    tracker.stop();
                }
                self.write_bench_report("p03_scroll_10k");
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        let tel = self.state.render_ui(ui);
        if let (Some(tracker), Some(start)) = (self.bench.as_mut(), frame_start) {
            let update_ms = start.elapsed().as_secs_f64() * 1000.0;
            tracker.record_frame_end(update_ms, tel.visible_message_count);
        }

        if !self.first_frame_marked {
            self.first_frame_marked = true;
            self.state.mark_first_frame_succeeded();
            if let Some(tracker) = self.bench.as_mut() {
                let first_ms = tracker.process_start.elapsed().as_secs_f64() * 1000.0;
                tracker.first_frame_ms = Some(first_ms);
                println!("FIRST_FRAME_MS={first_ms:.3}");
                if matches!(
                    self.cli.bench_mode,
                    BenchMode::Launch | BenchMode::SmokeBench
                ) && !tracker.finished
                {
                    tracker.stop();
                    let scenario = if self.cli.bench_mode == BenchMode::SmokeBench {
                        "smoke_bench"
                    } else {
                        "p02_launch"
                    };
                    self.write_bench_report(scenario);
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        if let Some(hold_secs) = self.cli.idle_hold_secs
            && self.process_start.elapsed().as_secs_f64() >= hold_secs
        {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.state.shutdown_on_exit();
    }
}

fn main() -> eframe::Result<()> {
    let process_start = Instant::now();
    let cli = CliConfig::parse_args();

    // Strictly Glow only (wgpu excluded per Wave 0 Windows benchmark failure).
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("aiagent-md — Spaces V8")
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([720.0, 520.0]),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };

    eframe::run_native(
        "aiagent-md Spaces V8",
        options,
        Box::new(move |cc| {
            Ok(Box::new(ExperimentalDesktopApp::new(
                cc,
                cli,
                process_start,
            )))
        }),
    )
}
