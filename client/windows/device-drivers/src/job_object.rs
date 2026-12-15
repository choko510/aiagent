//! Process lifetime containment using Win32 Job Objects (`KILL_ON_JOB_CLOSE`)
//! on Windows and deterministic kill-on-drop guards on non-Windows platforms.

use std::process::Child;

/// Errors returned while binding or terminating a supervised child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobObjectError {
    pub code: &'static str,
    pub detail: String,
}

impl std::fmt::Display for JobObjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for JobObjectError {}

#[cfg(windows)]
mod win32_job {
    use super::JobObjectError;
    use core::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(job_attributes: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            info_class: u32,
            info: *const c_void,
            info_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn TerminateJobObject(job: *mut c_void, exit_code: u32) -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
    }

    pub(super) struct PlatformJob {
        handle: *mut c_void,
    }

    // Safety: Win32 Job object handles are thread-safe kernel handles owned exclusively
    // by PlatformJob and closed exactly once in Drop.
    unsafe impl Send for PlatformJob {}
    unsafe impl Sync for PlatformJob {}

    impl PlatformJob {
        pub(super) fn create_and_assign(child: &Child) -> Result<Self, JobObjectError> {
            let handle = unsafe { CreateJobObjectW(core::ptr::null_mut(), core::ptr::null()) };
            if handle.is_null() {
                return Err(JobObjectError {
                    code: "JOB_OBJECT_CREATE_FAILED",
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }
            let job = Self { handle };
            let mut info: JobObjectExtendedLimitInformation = unsafe { core::mem::zeroed() };
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let len = u32::try_from(core::mem::size_of::<JobObjectExtendedLimitInformation>())
                .map_err(|_| JobObjectError {
                    code: "JOB_OBJECT_SIZE_OVERFLOW",
                    detail: "struct size exceeds u32".into(),
                })?;
            let ok = unsafe {
                SetInformationJobObject(
                    job.handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw const info).cast(),
                    len,
                )
            };
            if ok == 0 {
                return Err(JobObjectError {
                    code: "JOB_OBJECT_LIMIT_FAILED",
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }
            let assigned = unsafe { AssignProcessToJobObject(job.handle, child.as_raw_handle()) };
            if assigned == 0 {
                return Err(JobObjectError {
                    code: "JOB_OBJECT_ASSIGN_FAILED",
                    detail: std::io::Error::last_os_error().to_string(),
                });
            }
            Ok(job)
        }

        pub(super) fn terminate(&mut self, exit_code: u32) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.handle, exit_code);
                }
            }
        }
    }

    impl Drop for PlatformJob {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.handle, 1);
                    let _ = CloseHandle(self.handle);
                }
                self.handle = core::ptr::null_mut();
            }
        }
    }
}

#[cfg(not(windows))]
mod unix_job {
    use super::JobObjectError;
    use std::process::Child;

    pub(super) struct PlatformJob;

    impl PlatformJob {
        pub(super) fn create_and_assign(_child: &Child) -> Result<Self, JobObjectError> {
            Ok(Self)
        }

        pub(super) fn terminate(&mut self, _exit_code: u32) {}
    }
}

#[cfg(not(windows))]
use unix_job::PlatformJob;
#[cfg(windows)]
use win32_job::PlatformJob;

/// Owns a spawned local driver child process and guarantees termination on drop,
/// timeout, or emergency stop.
pub struct ChildJobGuard {
    child: Option<Child>,
    job: Option<PlatformJob>,
}

impl ChildJobGuard {
    /// Assigns an already-spawned child to a Win32 Job Object (`KILL_ON_JOB_CLOSE`)
    /// or non-Windows kill-on-drop guard. Kills the child immediately if assignment fails.
    pub fn bind(mut child: Child) -> Result<Self, JobObjectError> {
        match PlatformJob::create_and_assign(&child) {
            Ok(job) => Ok(Self {
                child: Some(child),
                job: Some(job),
            }),
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(err)
            }
        }
    }

    pub fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    pub fn id(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Terminates the job object / process tree and reaps the child handle.
    pub fn terminate(&mut self) {
        if let Some(job) = self.job.as_mut() {
            job.terminate(1);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.job = None;
    }

    /// Waits up to `timeout` for normal exit; kills the whole job if exceeded.
    pub fn wait_bounded(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<std::process::ExitStatus, JobObjectError> {
        self.wait_bounded_cancellable(timeout, None)
    }

    /// Waits up to `timeout` for normal exit while observing `cancel`; kills the whole
    /// job/process tree immediately on cancellation or timeout so no orphan child survives.
    pub fn wait_bounded_cancellable(
        &mut self,
        timeout: std::time::Duration,
        cancel: Option<&aiagent_device_exec::CancelToken>,
    ) -> Result<std::process::ExitStatus, JobObjectError> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if cancel.is_some_and(aiagent_device_exec::CancelToken::is_cancelled) {
                self.terminate();
                return Err(JobObjectError {
                    code: "CHILD_CANCELLED",
                    detail: "child cancelled by stop/revoke/disconnect and terminated".into(),
                });
            }
            let Some(child) = self.child.as_mut() else {
                return Err(JobObjectError {
                    code: "CHILD_ALREADY_TERMINATED",
                    detail: "child missing".into(),
                });
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.child = None;
                    self.job = None;
                    return Ok(status);
                }
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        self.terminate();
                        return Err(JobObjectError {
                            code: "CHILD_TIMEOUT",
                            detail: "child exceeded deadline and was terminated".into(),
                        });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => {
                    self.terminate();
                    return Err(JobObjectError {
                        code: "CHILD_WAIT_FAILED",
                        detail: err.to_string(),
                    });
                }
            }
        }
    }
}

impl Drop for ChildJobGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn child_job_sleeper_helper() {
        if std::env::var_os("AIAGENT_JOB_HELPER_SLEEP").is_none() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(30));
    }

    #[test]
    fn dropping_job_guard_terminates_child_process() {
        let exe = std::env::current_exe().unwrap();
        let child = Command::new(exe)
            .args(["--exact", "job_object::tests::child_job_sleeper_helper"])
            .env("AIAGENT_JOB_HELPER_SLEEP", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut guard = ChildJobGuard::bind(child).unwrap();
        assert!(guard.id().is_some());
        let err = guard
            .wait_bounded(std::time::Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(err.code, "CHILD_TIMEOUT");
        assert!(guard.id().is_none());
    }

    #[test]
    fn cancelling_job_guard_terminates_child_quickly_with_zero_orphan() {
        let exe = std::env::current_exe().unwrap();
        let child = Command::new(exe)
            .args(["--exact", "job_object::tests::child_job_sleeper_helper"])
            .env("AIAGENT_JOB_HELPER_SLEEP", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut guard = ChildJobGuard::bind(child).unwrap();
        let pid = guard.id().expect("child pid must exist");
        let cancel = aiagent_device_exec::CancelToken::new();
        let cancel_bg = cancel.clone();
        let trigger_thread = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            cancel_bg.cancel();
        });
        let started = std::time::Instant::now();
        let err = guard
            .wait_bounded_cancellable(std::time::Duration::from_secs(10), Some(&cancel))
            .unwrap_err();
        let elapsed = started.elapsed();
        trigger_thread.join().unwrap();
        assert_eq!(err.code, "CHILD_CANCELLED");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "cancel latency too high: {elapsed:?}"
        );
        assert!(guard.id().is_none(), "child handle must be reaped");
        #[cfg(target_os = "linux")]
        {
            let proc_stat = std::path::PathBuf::from(format!("/proc/{pid}/stat"));
            assert!(
                !proc_stat.exists(),
                "orphan process {pid} still present in /proc"
            );
        }
        let _ = pid;
    }
}
