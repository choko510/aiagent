//! Lazy-initialized background IPC worker owning `DeviceBridge<WindowsPipeStream>` on Windows.
//!
//! # R11 Security & Lifecycle Invariants
//! - Never spawned in `AgentLaunchMode::UiOnly` (`launch_mode.ensure_ipc_allowed()` fails closed).
//! - Spawns `aiagent-device.exe` exclusively via `aiagent_device_ipc::cli::canonical_launch_args`
//!   with piped bounded `stderr` capture and 7-point bounded startup readiness verification (`10_000 ms`).
//! - All mutating commands require a sealed `TrustedShellToken` minted on the trusted UI shell thread.
//! - `emergency_stop_blocking` and `probe_direct_emergency_stop` connect directly to the dedicated
//!   Emergency Stop Named Pipe (`\\.\pipe\aiagent-device-estop-v1-<sid_hash>`), completely bypassing
//!   the FIFO `cmd_tx` worker queue so in-flight commands can never starve Emergency Stop.
//! - `shutdown()` uses a bounded wait (`<= 500 ms`) and detaches if stalled, never blocking the
//!   egui UI render thread indefinitely.
//! - UI event draining (`try_drain_events`) is strictly non-blocking.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aiagent_device_ipc::cli::canonical_launch_args;
use aiagent_device_ipc::windows_pipe::{
    WindowsEstopPipeClient, WindowsPipeClient, WindowsPipeStream,
};
use aiagent_device_ipc::{
    CommandAck, DeviceStatusSnapshot, IpcError, IpcEvent, IpcTransport, LifecycleMode,
    RuntimeLifecycleState,
};

use crate::bridge::{DeviceBridge, StopOutcome, DEFAULT_UI_EVENT_QUEUE_CAPACITY};
use crate::error::{BridgeError, StartupErrorKind};
use crate::lifecycle::{is_lifecycle_mode_compatible, AgentLaunchMode};
use crate::trusted_shell::{PrivilegedCommand, TrustedShellToken};

/// Default bounded startup readiness timeout (10 seconds per R11-01).
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_millis(10_000);
/// Readiness polling interval.
const STARTUP_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Maximum stderr bytes retained from a failed child process.
const MAX_STDERR_TAIL_BYTES: usize = 2_048;
/// Bounded wait when shutting down the background worker on the UI thread (R11-02).
const WORKER_SHUTDOWN_BOUNDED_WAIT: Duration = Duration::from_millis(500);
/// Bounded wait for daemon exit / pipe closure during ordered UiOnly shutdown.
const UI_ONLY_SHUTDOWN_CONFIRM_TIMEOUT: Duration = Duration::from_millis(3_000);
/// Win32 `ERROR_FILE_NOT_FOUND` (2) when a Named Pipe does not exist.
const WIN32_ERROR_FILE_NOT_FOUND: i32 = 2;

static ESTOP_REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

/// Outcome of probing for an existing local daemon when transitioning to `UiOnly`
/// while no UI-owned worker is currently attached (P2-1 Rev-B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeUiOnlyShutdownOutcome {
    /// Named Pipe returned `ERROR_FILE_NOT_FOUND` (2): no daemon is running.
    PipeNotFound,
    /// Existing daemon accepted `ConfigureLifecycle(UiOnly, autostart=false)` and pipe disappearance was confirmed.
    Confirmed,
    /// Existing daemon could not be reached, rejected the command, or did not exit within the bounded window.
    Unreachable(String),
}

/// Events pushed from the background Windows Named Pipe IPC worker to the UI thread.
#[derive(Debug, Clone)]
pub enum WindowsWorkerEvent {
    LifecycleStateChanged(RuntimeLifecycleState),
    Connected {
        snapshot: Box<DeviceStatusSnapshot>,
    },
    Disconnected {
        reason: String,
    },
    StartupFailed {
        kind: StartupErrorKind,
        message: String,
    },
    UiOnlyShutdownConfirmed,
    UiOnlyShutdownUnconfirmed {
        reason: String,
    },
    IpcEvent(IpcEvent),
    CommandSucceeded {
        label: String,
        ack: CommandAck,
    },
    CommandFailed {
        label: String,
        error: String,
    },
}

enum WorkerRequest {
    OpenSession {
        account_scope: String,
    },
    RefreshSnapshot,
    DispatchPrivileged {
        token: TrustedShellToken,
        command: PrivilegedCommand,
        label: String,
    },
    TransitionToUiOnly {
        token: TrustedShellToken,
    },
    UiClosing {
        token: TrustedShellToken,
        ui_instance_id: String,
        keep_in_tray: bool,
        done_tx: Sender<Result<(), String>>,
    },
    Shutdown,
}

/// Handle to the background Windows Named Pipe IPC worker thread.
pub struct WindowsDeviceBridgeWorker {
    cmd_tx: Option<Sender<WorkerRequest>>,
    event_rx: Receiver<WindowsWorkerEvent>,
    exited: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl WindowsDeviceBridgeWorker {
    /// Spawns the background IPC worker for `Unified` or `Headless` mode.
    ///
    /// Fails closed with `BridgeError::UiOnlyMode` if `launch_mode == AgentLaunchMode::UiOnly`
    /// without spawning any thread, opening any Named Pipe, or launching `aiagent-device.exe`.
    pub fn spawn(
        launch_mode: AgentLaunchMode,
        account_scope: impl Into<String>,
    ) -> Result<Self, BridgeError> {
        launch_mode.ensure_ipc_allowed()?;
        let initial_account_scope = account_scope.into();
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerRequest>();
        let (event_tx, event_rx) = mpsc::channel::<WindowsWorkerEvent>();
        let exited = Arc::new(AtomicBool::new(false));
        let exited_bg = Arc::clone(&exited);

        let join_handle = thread::Builder::new()
            .name("windows-device-bridge-ipc".to_string())
            .spawn(move || {
                run_worker_loop(launch_mode, initial_account_scope, cmd_rx, event_tx);
                exited_bg.store(true, Ordering::Release);
            })
            .map_err(|err| BridgeError::Ipc(IpcError::Io(err)))?;

        Ok(Self {
            cmd_tx: Some(cmd_tx),
            event_rx,
            exited,
            join_handle: Some(join_handle),
        })
    }

    /// Non-blocking drain of pending worker events for the egui render loop.
    pub fn try_drain_events(&self, max_batch: usize) -> Vec<WindowsWorkerEvent> {
        let limit = max_batch.max(1);
        let mut out = Vec::new();
        while out.len() < limit {
            match self.event_rx.try_recv() {
                Ok(ev) => out.push(ev),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        out
    }

    /// Requests the worker to open or reconnect the Named Pipe session.
    pub fn open_session(&self, account_scope: impl Into<String>) -> Result<(), String> {
        self.send_request(WorkerRequest::OpenSession {
            account_scope: account_scope.into(),
        })
    }

    /// Requests a fresh authoritative snapshot from the local device service.
    pub fn refresh_snapshot(&self) -> Result<(), String> {
        self.send_request(WorkerRequest::RefreshSnapshot)
    }

    /// Dispatches a privileged command authenticated with a sealed `TrustedShellToken`.
    pub fn dispatch_privileged(
        &self,
        token: TrustedShellToken,
        command: PrivilegedCommand,
        label: impl Into<String>,
    ) -> Result<(), String> {
        self.send_request(WorkerRequest::DispatchPrivileged {
            token,
            command,
            label: label.into(),
        })
    }

    /// Initiates the ordered `UiOnly` shutdown sequence over IPC without blocking the UI thread.
    /// The worker emits `UiOnlyShutdownConfirmed` only after ACK + pipe/process closure,
    /// or `UiOnlyShutdownUnconfirmed` if verification fails.
    pub fn request_ui_only_shutdown(&self, token: TrustedShellToken) -> Result<(), String> {
        self.send_request(WorkerRequest::TransitionToUiOnly { token })
    }

    /// Sends `PrivilegedCommand::UiClosing` with a short bounded timeout before window exit.
    pub fn notify_ui_closing_bounded(
        &self,
        token: TrustedShellToken,
        ui_instance_id: String,
        keep_in_tray: bool,
        timeout: Duration,
    ) -> Result<(), String> {
        let (done_tx, done_rx) = mpsc::channel();
        self.send_request(WorkerRequest::UiClosing {
            token,
            ui_instance_id,
            keep_in_tray,
            done_tx,
        })?;
        match done_rx.recv_timeout(timeout.min(WORKER_SHUTDOWN_BOUNDED_WAIT)) {
            Ok(res) => res,
            Err(_) => Err("UiClosing IPC acknowledgement timed out".to_string()),
        }
    }

    /// Executes a direct, out-of-band Emergency Stop over `WindowsEstopPipeClient`
    /// (`\\.\pipe\aiagent-device-estop-v1-<sid_hash>`), completely bypassing the FIFO
    /// `cmd_tx` worker queue so in-flight commands can never delay or starve Emergency Stop (R11-03).
    ///
    /// Fail-closed: returns `StopOutcome::Stopped` ONLY when `EmergencyStopAck` is received
    /// from the verified same-user `aiagent-device.exe` process.
    pub fn emergency_stop_blocking(
        &self,
        _token: TrustedShellToken,
        reason: impl Into<String>,
        timeout: Duration,
    ) -> StopOutcome {
        send_direct_estop(reason.into(), timeout, false)
    }

    /// Probes the dedicated Emergency Stop Named Pipe directly without spawning `aiagent-device.exe`.
    ///
    /// Used in `UiOnly` mode (R11-02): if the pipe does not exist (`ERROR_FILE_NOT_FOUND`),
    /// returns `StopOutcome::OfflineNotRunning` (NoRunningAgent). If a daemon IS unexpectedly
    /// running, stops it immediately and returns `StopOutcome::Stopped`. Any other failure
    /// returns `StopOutcome::Unreachable`.
    pub fn probe_direct_emergency_stop(
        _token: TrustedShellToken,
        reason: impl Into<String>,
        timeout: Duration,
    ) -> StopOutcome {
        send_direct_estop(reason.into(), timeout, true)
    }

    /// Probes the primary Named Pipe without spawning `aiagent-device.exe` when `UiOnly` is
    /// requested with no active worker (P2-1 Rev-B).
    ///
    /// Returns `PipeNotFound` ONLY when the pipe returns `ERROR_FILE_NOT_FOUND` (2).
    /// If an existing daemon is listening, connects, dispatches `ConfigureLifecycle(UiOnly, autostart=false)`,
    /// and confirms pipe disappearance; otherwise returns `Unreachable`.
    pub fn probe_and_request_ui_only_shutdown(
        token: TrustedShellToken,
        account_scope: &str,
    ) -> ProbeUiOnlyShutdownOutcome {
        let pipe = match WindowsPipeClient::connect_current_user() {
            Ok(stream) => stream,
            Err(IpcError::Io(ref io_err))
                if io_err.raw_os_error() == Some(WIN32_ERROR_FILE_NOT_FOUND) =>
            {
                return ProbeUiOnlyShutdownOutcome::PipeNotFound;
            }
            Err(err) => {
                return ProbeUiOnlyShutdownOutcome::Unreachable(format!(
                    "failed to probe local device pipe for UiOnly shutdown: {err}"
                ));
            }
        };

        let mut bridge =
            DeviceBridge::new(AgentLaunchMode::Headless, DEFAULT_UI_EVENT_QUEUE_CAPACITY);
        if let Err(err) = bridge.connect(pipe, std::process::id(), true, account_scope) {
            return ProbeUiOnlyShutdownOutcome::Unreachable(format!(
                "existing daemon rejected UiOnly shutdown handshake: {err}"
            ));
        }

        let ack_res = bridge.dispatch_privileged(
            &token,
            PrivilegedCommand::ConfigureLifecycleExtended {
                mode: AgentLaunchMode::UiOnly,
                autostart_on_login: false,
                persist_in_background_on_ui_close: false,
                tray_enabled: false,
            },
        );
        bridge.disconnect();

        match ack_res {
            Ok(_) => {
                if confirm_daemon_shutdown(&mut None, UI_ONLY_SHUTDOWN_CONFIRM_TIMEOUT) {
                    ProbeUiOnlyShutdownOutcome::Confirmed
                } else {
                    ProbeUiOnlyShutdownOutcome::Unreachable(
                        "existing daemon acknowledged UiOnly but pipe disappearance was not confirmed within 3000ms".to_string(),
                    )
                }
            }
            Err(err) => ProbeUiOnlyShutdownOutcome::Unreachable(format!(
                "existing daemon failed to apply UiOnly shutdown: {err}"
            )),
        }
    }

    /// Passively checks whether the current user's local device IPC Named Pipe is absent
    /// (`ERROR_FILE_NOT_FOUND`), without spawning `aiagent-device.exe` or sending any IPC commands.
    pub fn is_local_daemon_pipe_absent() -> bool {
        match WindowsPipeClient::connect_current_user() {
            Ok(mut stream) => {
                let _ = stream.close();
                false
            }
            Err(IpcError::Io(ref io_err))
                if io_err.raw_os_error() == Some(WIN32_ERROR_FILE_NOT_FOUND) =>
            {
                true
            }
            Err(_) => false,
        }
    }

    /// Signals the background worker to shut down with a bounded wait (`<= 500 ms`),
    /// detaching if stalled so the egui UI render thread NEVER deadlocks (R11-02).
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(WorkerRequest::Shutdown);
        }
        let deadline = Instant::now() + WORKER_SHUTDOWN_BOUNDED_WAIT;
        while !self.exited.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if let Some(handle) = self.join_handle.take() {
            if self.exited.load(Ordering::Acquire) {
                let _ = handle.join();
            }
            // Otherwise detach handle cleanly; never block UI thread indefinitely.
        }
    }

    fn send_request(&self, req: WorkerRequest) -> Result<(), String> {
        let Some(tx) = self.cmd_tx.as_ref() else {
            return Err("Windows device IPC worker is shut down".to_string());
        };
        tx.send(req)
            .map_err(|_| "Windows device IPC worker channel is disconnected".to_string())
    }
}

impl Drop for WindowsDeviceBridgeWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(WorkerRequest::Shutdown);
        }
        // Detach handle on drop so closing the UI never deadlocks on a stalled pipe.
        let _ = self.join_handle.take();
    }
}

fn send_direct_estop(
    reason: String,
    timeout: Duration,
    treat_missing_pipe_as_offline: bool,
) -> StopOutcome {
    let seq = ESTOP_REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let req_id = format!("estop-direct-{seq}");
    match WindowsEstopPipeClient::send_emergency_stop(req_id, reason, timeout) {
        Ok(ack) => StopOutcome::Stopped {
            stopped_at_epoch_ms: ack.stopped_at_epoch_ms,
            preempted_lease: true,
        },
        Err(IpcError::Io(ref io_err))
            if treat_missing_pipe_as_offline
                && io_err.raw_os_error() == Some(WIN32_ERROR_FILE_NOT_FOUND) =>
        {
            StopOutcome::OfflineNotRunning
        }
        Err(err) => StopOutcome::Unreachable {
            reason: err.to_string(),
        },
    }
}

fn run_worker_loop(
    launch_mode: AgentLaunchMode,
    mut account_scope: String,
    cmd_rx: Receiver<WorkerRequest>,
    event_tx: Sender<WindowsWorkerEvent>,
) {
    let mut bridge =
        DeviceBridge::<WindowsPipeStream>::new(launch_mode, DEFAULT_UI_EVENT_QUEUE_CAPACITY);
    let mut spawned_child: Option<Child> = None;

    connect_or_spawn(
        &mut bridge,
        &mut spawned_child,
        launch_mode,
        &account_scope,
        &event_tx,
    );

    loop {
        match cmd_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(WorkerRequest::OpenSession {
                account_scope: new_scope,
            }) => {
                account_scope = new_scope;
                bridge.disconnect();
                connect_or_spawn(
                    &mut bridge,
                    &mut spawned_child,
                    launch_mode,
                    &account_scope,
                    &event_tx,
                );
            }
            Ok(WorkerRequest::RefreshSnapshot) => {
                if !bridge.is_connected() {
                    connect_or_spawn(
                        &mut bridge,
                        &mut spawned_child,
                        launch_mode,
                        &account_scope,
                        &event_tx,
                    );
                }
                match bridge.refresh_snapshot() {
                    Ok(snap) => {
                        let _ = event_tx.send(WindowsWorkerEvent::IpcEvent(
                            IpcEvent::SnapshotUpdated(Box::new(snap)),
                        ));
                    }
                    Err(err) => {
                        handle_transport_error_if_needed(&mut bridge, &err, &event_tx);
                        let _ = event_tx.send(WindowsWorkerEvent::CommandFailed {
                            label: "RefreshSnapshot".to_string(),
                            error: err.to_string(),
                        });
                    }
                }
            }
            Ok(WorkerRequest::DispatchPrivileged {
                token,
                command,
                label,
            }) => {
                if !bridge.is_connected() {
                    connect_or_spawn(
                        &mut bridge,
                        &mut spawned_child,
                        launch_mode,
                        &account_scope,
                        &event_tx,
                    );
                }
                match bridge.dispatch_privileged(&token, command) {
                    Ok(ack) => {
                        if let CommandAck::Snapshot(ref snap) = ack {
                            let _ = event_tx.send(WindowsWorkerEvent::IpcEvent(
                                IpcEvent::SnapshotUpdated(snap.clone()),
                            ));
                        }
                        let _ = event_tx.send(WindowsWorkerEvent::CommandSucceeded { label, ack });
                    }
                    Err(err) => {
                        handle_transport_error_if_needed(&mut bridge, &err, &event_tx);
                        let _ = event_tx.send(WindowsWorkerEvent::CommandFailed {
                            label,
                            error: err.to_string(),
                        });
                    }
                }
            }
            Ok(WorkerRequest::TransitionToUiOnly { token }) => {
                let _ = event_tx.send(WindowsWorkerEvent::LifecycleStateChanged(
                    RuntimeLifecycleState::DisableRequested,
                ));
                let ui_only_cmd = || PrivilegedCommand::ConfigureLifecycleExtended {
                    mode: AgentLaunchMode::UiOnly,
                    autostart_on_login: false,
                    persist_in_background_on_ui_close: false,
                    tray_enabled: false,
                };
                let mut ack_res = if bridge.is_connected() {
                    bridge.dispatch_privileged(&token, ui_only_cmd())
                } else {
                    Err(BridgeError::NotConnected)
                };
                // If out-of-band Emergency Stop preempted the controller lease (or the existing
                // session dropped), reconnect a fresh Named Pipe session to acquire a new
                // controller lease and retry `ConfigureLifecycleExtended(UiOnly)` once.
                if let Err(ref err) = ack_res {
                    if should_reconnect_for_lifecycle_retry(err) {
                        bridge.disconnect();
                        match WindowsPipeClient::connect_current_user() {
                            Ok(pipe) => {
                                match bridge.connect(pipe, std::process::id(), true, &account_scope)
                                {
                                    Ok(_) => {
                                        ack_res = bridge.dispatch_privileged(&token, ui_only_cmd());
                                    }
                                    Err(reconnect_err) => {
                                        ack_res = Err(reconnect_err);
                                    }
                                }
                            }
                            Err(IpcError::Io(ref io_err))
                                if io_err.raw_os_error() == Some(WIN32_ERROR_FILE_NOT_FOUND) =>
                            {
                                ack_res = Ok(CommandAck::Accepted {
                                    message: "daemon pipe already closed".to_string(),
                                });
                            }
                            Err(pipe_err) => {
                                ack_res = Err(BridgeError::Ipc(pipe_err));
                            }
                        }
                    }
                }
                bridge.disconnect();

                match ack_res {
                    Ok(_) => {
                        let _ = event_tx.send(WindowsWorkerEvent::LifecycleStateChanged(
                            RuntimeLifecycleState::Stopping,
                        ));
                        if confirm_daemon_shutdown(
                            &mut spawned_child,
                            UI_ONLY_SHUTDOWN_CONFIRM_TIMEOUT,
                        ) {
                            let _ = event_tx.send(WindowsWorkerEvent::UiOnlyShutdownConfirmed);
                        } else {
                            let _ = event_tx.send(WindowsWorkerEvent::UiOnlyShutdownUnconfirmed {
                                reason: "daemon acknowledged UiOnly but pipe/process exit was not confirmed within 3000ms".to_string(),
                            });
                        }
                    }
                    Err(err) => {
                        let _ = event_tx.send(WindowsWorkerEvent::UiOnlyShutdownUnconfirmed {
                            reason: format!("failed to deliver UiOnly shutdown over IPC: {err}"),
                        });
                    }
                }
                break;
            }
            Ok(WorkerRequest::UiClosing {
                token,
                ui_instance_id,
                keep_in_tray,
                done_tx,
            }) => {
                let mut res = if bridge.is_connected() {
                    bridge.dispatch_privileged(
                        &token,
                        PrivilegedCommand::UiClosing {
                            ui_instance_id: ui_instance_id.clone(),
                            keep_in_tray,
                        },
                    )
                } else {
                    Err(BridgeError::NotConnected)
                };
                if let Err(ref err) = res {
                    if should_reconnect_for_lifecycle_retry(err) {
                        bridge.disconnect();
                        if let Ok(pipe) = WindowsPipeClient::connect_current_user() {
                            if bridge
                                .connect(pipe, std::process::id(), true, &account_scope)
                                .is_ok()
                            {
                                res = bridge.dispatch_privileged(
                                    &token,
                                    PrivilegedCommand::UiClosing {
                                        ui_instance_id,
                                        keep_in_tray,
                                    },
                                );
                            }
                        }
                    }
                }
                let final_res = match res {
                    Ok(_) | Err(BridgeError::NotConnected) => Ok(()),
                    Err(e) => Err(e.to_string()),
                };
                let _ = done_tx.send(final_res);
                if !keep_in_tray {
                    bridge.disconnect();
                    break;
                }
            }
            Ok(WorkerRequest::Shutdown) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                bridge.disconnect();
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }

        if bridge.is_connected() {
            match bridge.poll_ui_events(32) {
                Ok(events) => {
                    for ev in events {
                        let _ = event_tx.send(WindowsWorkerEvent::IpcEvent(ev));
                    }
                }
                Err(err) => {
                    bridge.disconnect();
                    let _ = event_tx.send(WindowsWorkerEvent::Disconnected {
                        reason: err.to_string(),
                    });
                }
            }
        }
    }
}

fn should_reconnect_for_lifecycle_retry(err: &BridgeError) -> bool {
    match err {
        BridgeError::NotConnected => true,
        BridgeError::Ipc(
            IpcError::LeaseExpired { .. }
            | IpcError::LeaseContention { .. }
            | IpcError::SessionMismatch { .. }
            | IpcError::LeaseOwnerMismatch { .. }
            | IpcError::Closed,
        ) => true,
        BridgeError::CommandRejected { code, .. } => matches!(
            code.as_str(),
            "LEASE_EXPIRED" | "LEASE_CONTENTION" | "SESSION_MISMATCH" | "LEASE_OWNER_MISMATCH"
        ),
        _ => false,
    }
}

fn confirm_daemon_shutdown(spawned_child: &mut Option<Child>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let child_exited = match spawned_child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(Some(_))),
            None => true,
        };
        let pipe_gone = WindowsDeviceBridgeWorker::is_local_daemon_pipe_absent();
        if child_exited && pipe_gone {
            *spawned_child = None;
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

fn handle_transport_error_if_needed(
    bridge: &mut DeviceBridge<WindowsPipeStream>,
    err: &BridgeError,
    event_tx: &Sender<WindowsWorkerEvent>,
) {
    if matches!(err, BridgeError::Ipc(_)) {
        bridge.disconnect();
        let _ = event_tx.send(WindowsWorkerEvent::Disconnected {
            reason: err.to_string(),
        });
    }
}

fn connect_or_spawn(
    bridge: &mut DeviceBridge<WindowsPipeStream>,
    spawned_child: &mut Option<Child>,
    launch_mode: AgentLaunchMode,
    account_scope: &str,
    event_tx: &Sender<WindowsWorkerEvent>,
) {
    if !launch_mode.should_connect_ipc() {
        return;
    }

    let _ = event_tx.send(WindowsWorkerEvent::LifecycleStateChanged(
        RuntimeLifecycleState::Starting,
    ));

    let deadline = Instant::now() + DEFAULT_STARTUP_TIMEOUT;

    // Step 1: Check if an existing daemon is already accepting Named Pipe connections.
    let mut connected_pipe = match WindowsPipeClient::connect_current_user() {
        Ok(stream) => Some(stream),
        Err(first_err) => {
            if !launch_mode.should_spawn_local_agent() {
                emit_startup_error(
                    event_tx,
                    StartupErrorKind::IpcConnectFailed {
                        reason: first_err.to_string(),
                    },
                );
                return;
            }
            // Spawn sibling aiagent-device.exe using canonical CLI args & piped stderr.
            match spawn_sibling_device_agent(launch_mode) {
                Ok(child) => {
                    *spawned_child = Some(child);
                }
                Err(kind) => {
                    emit_startup_error(event_tx, kind);
                    return;
                }
            }

            let mut last_err = first_err.to_string();
            let mut found = None;
            while Instant::now() < deadline {
                // Fail fast if child process exited prematurely.
                if let Some(child) = spawned_child.as_mut() {
                    if let Ok(Some(status)) = child.try_wait() {
                        let stderr_tail = read_bounded_stderr_tail(child);
                        *spawned_child = None;
                        emit_startup_error(
                            event_tx,
                            StartupErrorKind::ProcessExited {
                                exit_code: status.code(),
                                stderr_tail,
                            },
                        );
                        return;
                    }
                }

                match WindowsPipeClient::connect_current_user() {
                    Ok(stream) => {
                        found = Some(stream);
                        break;
                    }
                    Err(err) => {
                        last_err = err.to_string();
                        thread::sleep(STARTUP_POLL_INTERVAL);
                    }
                }
            }

            if found.is_none() {
                emit_startup_error(
                    event_tx,
                    StartupErrorKind::StartupTimeout {
                        waited_ms: DEFAULT_STARTUP_TIMEOUT.as_millis() as u64,
                        last_error: last_err,
                    },
                );
                return;
            }
            found
        }
    };

    let Some(pipe) = connected_pipe.take() else {
        return;
    };

    let _ = event_tx.send(WindowsWorkerEvent::LifecycleStateChanged(
        RuntimeLifecycleState::Connecting,
    ));

    // Steps 4-7: Protocol version, authenticated handshake, lifecycle mode consistency, initial snapshot.
    match bridge.connect(pipe, std::process::id(), true, account_scope) {
        Ok(snapshot) => {
            let expected_mode = LifecycleMode::from(launch_mode);
            let actual_mode = snapshot.lifecycle_mode;
            if !is_lifecycle_mode_compatible(expected_mode, actual_mode) {
                bridge.disconnect();
                emit_startup_error(
                    event_tx,
                    StartupErrorKind::LifecycleMismatch {
                        expected: format!("{expected_mode:?}"),
                        actual: format!("{actual_mode:?}"),
                    },
                );
                return;
            }
            let snap_clone = snapshot.clone();
            let _ = event_tx.send(WindowsWorkerEvent::Connected {
                snapshot: Box::new(snap_clone),
            });
        }
        Err(err) => {
            let kind = classify_handshake_error(&err);
            emit_startup_error(event_tx, kind);
        }
    }
}

fn classify_handshake_error(err: &BridgeError) -> StartupErrorKind {
    match err {
        BridgeError::Ipc(IpcError::VersionMismatch { client, server }) => {
            StartupErrorKind::ProtocolMismatch {
                client: *client,
                server: *server,
            }
        }
        BridgeError::Ipc(IpcError::InvalidScope(reason))
        | BridgeError::Ipc(IpcError::UnauthorizedPeer { reason }) => {
            StartupErrorKind::IdentityScopeMismatch {
                reason: reason.clone(),
            }
        }
        BridgeError::Ipc(IpcError::HandshakeFailed(reason))
            if reason.to_ascii_lowercase().contains("scope")
                || reason.to_ascii_lowercase().contains("identity") =>
        {
            StartupErrorKind::IdentityScopeMismatch {
                reason: reason.clone(),
            }
        }
        other => StartupErrorKind::IpcConnectFailed {
            reason: other.to_string(),
        },
    }
}

fn emit_startup_error(event_tx: &Sender<WindowsWorkerEvent>, kind: StartupErrorKind) {
    let message = match &kind {
        StartupErrorKind::BinaryNotFound { path } => {
            format!("Local device agent binary not found at {path}")
        }
        StartupErrorKind::SpawnFailed { reason } => {
            format!("Failed to spawn aiagent-device.exe: {reason}")
        }
        StartupErrorKind::ProcessExited {
            exit_code,
            stderr_tail,
        } => {
            let code_str = exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            if stderr_tail.is_empty() {
                format!("aiagent-device.exe exited prematurely (code={code_str})")
            } else {
                format!("aiagent-device.exe exited prematurely (code={code_str}): {stderr_tail}")
            }
        }
        StartupErrorKind::IpcConnectFailed { reason } => {
            format!("Local Windows IPC connection failed: {reason}")
        }
        StartupErrorKind::StartupTimeout {
            waited_ms,
            last_error,
        } => {
            format!("Local device agent startup timed out after {waited_ms}ms: {last_error}")
        }
        StartupErrorKind::ProtocolMismatch { client, server } => {
            format!("IPC protocol version mismatch: client={client}, server={server}")
        }
        StartupErrorKind::IdentityScopeMismatch { reason } => {
            format!("Identity scope mismatch during IPC handshake: {reason}")
        }
        StartupErrorKind::LifecycleMismatch { expected, actual } => {
            format!(
                "Lifecycle mode mismatch on IPC handshake: expected={expected}, actual={actual}"
            )
        }
    };
    let _ = event_tx.send(WindowsWorkerEvent::LifecycleStateChanged(
        RuntimeLifecycleState::Failed,
    ));
    let _ = event_tx.send(WindowsWorkerEvent::StartupFailed { kind, message });
}

fn read_bounded_stderr_tail(child: &mut Child) -> String {
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = stderr
        .by_ref()
        .take((MAX_STDERR_TAIL_BYTES * 2) as u64)
        .read_to_end(&mut buf);
    if buf.len() > MAX_STDERR_TAIL_BYTES {
        buf = buf[buf.len() - MAX_STDERR_TAIL_BYTES..].to_vec();
    }
    String::from_utf8_lossy(&buf).trim().to_string()
}

fn spawn_sibling_device_agent(launch_mode: AgentLaunchMode) -> Result<Child, StartupErrorKind> {
    let lifecycle_mode = LifecycleMode::from(launch_mode);
    let args =
        canonical_launch_args(lifecycle_mode).map_err(|err| StartupErrorKind::SpawnFailed {
            reason: err.to_string(),
        })?;

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .ok_or_else(|| StartupErrorKind::SpawnFailed {
            reason: "cannot resolve current executable directory".to_string(),
        })?;
    let agent_path = exe_dir.join("aiagent-device.exe");
    if !agent_path.exists() {
        return Err(StartupErrorKind::BinaryNotFound {
            path: agent_path.display().to_string(),
        });
    }

    let mut cmd = Command::new(&agent_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn().map_err(|err| StartupErrorKind::SpawnFailed {
        reason: err.to_string(),
    })
}
