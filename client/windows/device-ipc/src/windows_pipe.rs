//! Windows Dedicated Secure Named Pipe IPC Transport (Overlapped I/O + `CancelIoEx`).
//!
//! # Security Boundary & Honest Threat Model
//!
//! This transport enforces OS-level isolation for local device IPC on Windows:
//! - Deterministic main pipe name scoped to the current OS user SID and interactive session ID:
//!   `\\.\pipe\aiagent-device-v1-<scope_hash>`.
//! - Dedicated out-of-band Emergency Stop pipe scoped to the current OS user SID:
//!   `\\.\pipe\aiagent-device-estop-v1-<sid_hash>` (`MAX_ESTOP_PIPE_INSTANCES = 4`).
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial bind to prevent pipe-squatting attacks.
//! - `FILE_FLAG_OVERLAPPED` + `CancelIoEx` + shared manual-reset `WindowsShutdownEvent` so
//!   `ConnectNamedPipe`, `ReadFile`, and `WriteFile` never deadlock on shutdown or stalled peers.
//! - `PIPE_REJECT_REMOTE_CLIENTS` to refuse all SMB/network clients.
//! - Explicit owner-SID protected DACL (`D:P(A;;GA;;;{owner_sid})`) via `SECURITY_ATTRIBUTES` +
//!   `SECURITY_DESCRIPTOR` with `bInheritHandle = 0`.
//! - Interactive desktop session verification (`ProcessIdToSessionId` + non-Session-0 check +
//!   `WTSGetActiveConsoleSessionId` sanity check) and peer PID + owner SID verification.
//! - Client-side `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` to prevent server token
//!   impersonation beyond identification.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, PeekNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
    ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::error::IpcError;
use crate::protocol::{
    decode_estop_frame, encode_estop_frame, validate_estop_ack, validate_estop_request,
    EmergencyStopAck, EmergencyStopRequest, FRAME_HEADER_BYTES, MAX_ESTOP_FRAME_BYTES,
    MAX_FRAME_BYTES,
};
use crate::security::derive_scoped_pipe_name;
pub use crate::security::estop_pipe_name_for_sid;
use crate::transport::IpcTransport;

const PIPE_BUFFER_BYTES: u32 = (MAX_FRAME_BYTES + FRAME_HEADER_BYTES) as u32;
const ESTOP_PIPE_BUFFER_BYTES: u32 = (MAX_ESTOP_FRAME_BYTES + FRAME_HEADER_BYTES) as u32;
const MAX_PIPE_INSTANCES: u32 = 8;
pub const MAX_ESTOP_PIPE_INSTANCES: u32 = 4;
const NO_ACTIVE_CONSOLE_SESSION: u32 = 0xFFFF_FFFF;

pub const CONNECT_TIMEOUT_MS: u32 = 2_000;
pub const FRAME_IO_TIMEOUT_MS: u32 = 5_000;
pub const ESTOP_IO_TIMEOUT_MS: u32 = 500;

struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel HANDLEs (events, pipes) can be safely transferred and shared across
// threads when synchronized by kernel object semantics and owned exclusively via `OwnedHandle`.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: Handle is exclusively owned and valid.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Cloneable manual-reset Win32 event shared across pipe listeners and streams to cancel
/// pending overlapped `ConnectNamedPipe`, `ReadFile`, and `WriteFile` operations cleanly.
#[derive(Clone)]
pub struct WindowsShutdownEvent {
    handle: Arc<OwnedHandle>,
}

impl WindowsShutdownEvent {
    pub fn new() -> Result<Self, IpcError> {
        // SAFETY: CreateEventW with manual-reset = 1, initial state = 0 (unsignaled).
        let h = unsafe { CreateEventW(null(), 1, 0, null()) };
        if h == 0 || h == INVALID_HANDLE_VALUE {
            return Err(IpcError::Io(io::Error::last_os_error()));
        }
        Ok(Self {
            handle: Arc::new(OwnedHandle(h)),
        })
    }

    pub fn signal(&self) {
        // SAFETY: Valid event handle.
        unsafe {
            SetEvent(self.handle.0);
        }
    }

    pub fn is_signaled(&self) -> bool {
        // SAFETY: Zero-timeout poll of valid event handle.
        unsafe { WaitForSingleObject(self.handle.0, 0) == WAIT_OBJECT_0 }
    }

    pub fn raw_handle(&self) -> HANDLE {
        self.handle.0
    }

    fn raw(&self) -> HANDLE {
        self.handle.0
    }
}

fn create_manual_reset_event() -> Result<OwnedHandle, IpcError> {
    let h = unsafe { CreateEventW(null(), 1, 0, null()) };
    if h == 0 || h == INVALID_HANDLE_VALUE {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    Ok(OwnedHandle(h))
}

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW; freed via LocalFree.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn query_token_user_sid_string(token_handle: HANDLE) -> Result<String, IpcError> {
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token_handle, TokenUser, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }

    let mut buffer = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }

    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_wide_ptr: *mut u16 = null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide_ptr) };
    if ok == 0 || sid_wide_ptr.is_null() {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }

    let sid_str = unsafe {
        let mut len = 0usize;
        while *sid_wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_wide_ptr, len);
        let os = OsString::from_wide(slice);
        LocalFree(sid_wide_ptr.cast());
        os.to_string_lossy().into_owned()
    };

    if sid_str.is_empty() {
        return Err(IpcError::InvalidScope(
            "failed to resolve OS user SID".to_string(),
        ));
    }
    Ok(sid_str)
}

/// Queries the current process token for the OS user SID string (e.g., `S-1-5-21-...`).
pub fn current_user_sid_string() -> Result<String, IpcError> {
    let mut token_handle: HANDLE = 0;
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
    if ok == 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    let _token = OwnedHandle(token_handle);
    query_token_user_sid_string(token_handle)
}

/// Queries the owner SID string of a peer process via `OpenProcess` + `OpenProcessToken` + `TokenUser`.
fn process_owner_sid_string(pid: u32) -> Result<String, IpcError> {
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle == 0 || proc_handle == INVALID_HANDLE_VALUE {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "OpenProcess failed while verifying peer owner SID for pid={pid}: {}",
                io::Error::last_os_error()
            ),
        });
    }
    let _proc = OwnedHandle(proc_handle);

    let mut token_handle: HANDLE = 0;
    let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token_handle) };
    if ok == 0 {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "OpenProcessToken failed while verifying peer owner SID for pid={pid}: {}",
                io::Error::last_os_error()
            ),
        });
    }
    let _token = OwnedHandle(token_handle);
    query_token_user_sid_string(token_handle)
}

/// Verifies that `pid` belongs to a non-Session-0 interactive Windows session and returns its session ID.
pub fn verify_interactive_session(pid: u32) -> Result<u32, IpcError> {
    let mut session_id: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut session_id) };
    if ok == 0 {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "ProcessIdToSessionId failed for pid={pid}: {}",
                io::Error::last_os_error()
            ),
        });
    }
    if session_id == 0 {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!("pid={pid} is running in non-interactive Session 0"),
        });
    }
    let active_console = unsafe { WTSGetActiveConsoleSessionId() };
    if active_console == NO_ACTIVE_CONSOLE_SESSION {
        return Err(IpcError::UnauthorizedPeer {
            reason: "no active interactive console session available".to_string(),
        });
    }
    Ok(session_id)
}

fn build_owner_only_security_descriptor(
    owner_sid: &str,
) -> Result<OwnedSecurityDescriptor, IpcError> {
    let sddl = format!("D:P(A;;GA;;;{owner_sid})");
    let wide = to_wide_null(&sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    Ok(OwnedSecurityDescriptor(sd))
}

/// Waits for an in-flight overlapped operation on `pipe_handle` with optional `shutdown` event
/// and `timeout_ms`. On timeout or shutdown, calls `CancelIoEx` and drains `GetOverlappedResult`
/// with `bWait = 1` so the caller's stack `OVERLAPPED` and I/O buffer are safe to drop.
unsafe fn wait_overlapped_result(
    pipe_handle: HANDLE,
    ov: &mut OVERLAPPED,
    io_event: HANDLE,
    shutdown: Option<&WindowsShutdownEvent>,
    timeout_ms: u32,
) -> Result<u32, IpcError> {
    let wait_res = if let Some(sd) = shutdown {
        let handles = [io_event, sd.raw()];
        WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms)
    } else {
        WaitForSingleObject(io_event, timeout_ms)
    };

    if wait_res == WAIT_OBJECT_0 {
        let mut transferred: u32 = 0;
        let ok = GetOverlappedResult(pipe_handle, ov, &mut transferred, 1);
        if ok == 0 {
            let err = GetLastError();
            if err == ERROR_BROKEN_PIPE {
                return Err(IpcError::Closed);
            }
            if err == ERROR_OPERATION_ABORTED {
                return Err(IpcError::Cancelled);
            }
            return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
        }
        return Ok(transferred);
    }

    // Shutdown signaled, timeout elapsed, or wait failed: cancel pending I/O and drain before
    // returning so the kernel never writes into freed stack memory.
    CancelIoEx(pipe_handle, ov);
    let mut dummy: u32 = 0;
    let _ = GetOverlappedResult(pipe_handle, ov, &mut dummy, 1);

    if shutdown.is_some() && wait_res == WAIT_OBJECT_0 + 1 {
        return Err(IpcError::Cancelled);
    }
    if wait_res == WAIT_TIMEOUT {
        return Err(IpcError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("named pipe overlapped I/O timed out after {timeout_ms}ms"),
        )));
    }
    Err(IpcError::Io(io::Error::last_os_error()))
}

/// Connected Windows Named Pipe stream implementing `IpcTransport` using `FILE_FLAG_OVERLAPPED`
/// with bounded read/write timeouts and `CancelIoEx` on shutdown.
pub struct WindowsPipeStream {
    handle: OwnedHandle,
    io_event: OwnedHandle,
    shutdown: Option<WindowsShutdownEvent>,
    peer_pid: u32,
    is_server_side: bool,
    io_timeout_ms: u32,
}

impl WindowsPipeStream {
    fn new(
        handle: OwnedHandle,
        peer_pid: u32,
        is_server_side: bool,
        shutdown: Option<WindowsShutdownEvent>,
        io_timeout_ms: u32,
    ) -> Result<Self, IpcError> {
        let io_event = create_manual_reset_event()?;
        Ok(Self {
            handle,
            io_event,
            shutdown,
            peer_pid,
            is_server_side,
            io_timeout_ms,
        })
    }

    fn read_exact_bytes_with_timeout(
        &self,
        buf: &mut [u8],
        first_byte_timeout_ms: u32,
        continuation_timeout_ms: u32,
    ) -> Result<(), IpcError> {
        let mut offset = 0usize;
        while offset < buf.len() {
            if let Some(sd) = &self.shutdown {
                if sd.is_signaled() {
                    return Err(IpcError::Cancelled);
                }
            }
            unsafe {
                ResetEvent(self.io_event.0);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = self.io_event.0;
            let mut bytes_read: u32 = 0;
            let remaining = (buf.len() - offset).min(u32::MAX as usize) as u32;
            let timeout = if offset == 0 {
                first_byte_timeout_ms
            } else {
                continuation_timeout_ms
            };

            let ok = unsafe {
                ReadFile(
                    self.handle.0,
                    buf[offset..].as_mut_ptr(),
                    remaining,
                    &mut bytes_read,
                    &mut ov,
                )
            };
            let transferred = if ok != 0 {
                bytes_read
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    match unsafe {
                        wait_overlapped_result(
                            self.handle.0,
                            &mut ov,
                            self.io_event.0,
                            self.shutdown.as_ref(),
                            timeout,
                        )
                    } {
                        Ok(n) => n,
                        Err(IpcError::Closed) => {
                            if offset == 0 {
                                return Err(IpcError::Closed);
                            }
                            return Err(IpcError::TruncatedFrame {
                                expected: buf.len(),
                                actual: offset,
                            });
                        }
                        Err(e) => return Err(e),
                    }
                } else if err == ERROR_BROKEN_PIPE {
                    if offset == 0 {
                        return Err(IpcError::Closed);
                    }
                    return Err(IpcError::TruncatedFrame {
                        expected: buf.len(),
                        actual: offset,
                    });
                } else if err == ERROR_OPERATION_ABORTED {
                    return Err(IpcError::Cancelled);
                } else {
                    return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
                }
            };

            if transferred == 0 {
                if offset == 0 {
                    return Err(IpcError::Closed);
                }
                return Err(IpcError::TruncatedFrame {
                    expected: buf.len(),
                    actual: offset,
                });
            }
            offset += transferred as usize;
        }
        Ok(())
    }

    fn write_all_bytes_with_timeout(&self, buf: &[u8], timeout_ms: u32) -> Result<(), IpcError> {
        let mut offset = 0usize;
        while offset < buf.len() {
            if let Some(sd) = &self.shutdown {
                if sd.is_signaled() {
                    return Err(IpcError::Cancelled);
                }
            }
            unsafe {
                ResetEvent(self.io_event.0);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = self.io_event.0;
            let mut bytes_written: u32 = 0;
            let remaining = (buf.len() - offset).min(u32::MAX as usize) as u32;
            let ok = unsafe {
                WriteFile(
                    self.handle.0,
                    buf[offset..].as_ptr(),
                    remaining,
                    &mut bytes_written,
                    &mut ov,
                )
            };
            let transferred = if ok != 0 {
                bytes_written
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    unsafe {
                        wait_overlapped_result(
                            self.handle.0,
                            &mut ov,
                            self.io_event.0,
                            self.shutdown.as_ref(),
                            timeout_ms,
                        )?
                    }
                } else if err == ERROR_BROKEN_PIPE {
                    return Err(IpcError::Closed);
                } else if err == ERROR_OPERATION_ABORTED {
                    return Err(IpcError::Cancelled);
                } else {
                    return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
                }
            };
            if transferred == 0 {
                return Err(IpcError::Closed);
            }
            offset += transferred as usize;
        }
        Ok(())
    }

    fn recv_raw_frame_bounded(
        &mut self,
        max_payload_bytes: usize,
        first_byte_timeout_ms: u32,
        body_timeout_ms: u32,
    ) -> Result<Vec<u8>, IpcError> {
        let mut header = [0u8; FRAME_HEADER_BYTES];
        self.read_exact_bytes_with_timeout(&mut header, first_byte_timeout_ms, body_timeout_ms)?;
        let payload_len = u32::from_le_bytes(header) as usize;
        if payload_len == 0 {
            return Err(IpcError::ZeroLengthFrame);
        }
        if payload_len > max_payload_bytes {
            return Err(IpcError::FrameTooLarge {
                len: payload_len,
                max: max_payload_bytes,
            });
        }
        let mut frame = vec![0u8; FRAME_HEADER_BYTES + payload_len];
        frame[..FRAME_HEADER_BYTES].copy_from_slice(&header);
        self.read_exact_bytes_with_timeout(
            &mut frame[FRAME_HEADER_BYTES..],
            body_timeout_ms,
            body_timeout_ms,
        )?;
        Ok(frame)
    }
}

impl IpcTransport for WindowsPipeStream {
    fn send_raw_frame(&mut self, frame: &[u8]) -> Result<(), IpcError> {
        if frame.len() < FRAME_HEADER_BYTES {
            return Err(IpcError::TruncatedFrame {
                expected: FRAME_HEADER_BYTES,
                actual: frame.len(),
            });
        }
        if frame.len() > MAX_FRAME_BYTES + FRAME_HEADER_BYTES {
            return Err(IpcError::FrameTooLarge {
                len: frame.len() - FRAME_HEADER_BYTES,
                max: MAX_FRAME_BYTES,
            });
        }
        self.write_all_bytes_with_timeout(frame, self.io_timeout_ms)
    }

    fn recv_raw_frame(&mut self) -> Result<Vec<u8>, IpcError> {
        // Server-side connections wait indefinitely for the next command (woken immediately by
        // `shutdown_event`), while once a frame starts arriving, body bytes must complete within
        // `io_timeout_ms`. Client-side reads are always bounded by `io_timeout_ms`.
        let first_timeout = if self.is_server_side {
            INFINITE
        } else {
            self.io_timeout_ms
        };
        self.recv_raw_frame_bounded(MAX_FRAME_BYTES, first_timeout, self.io_timeout_ms)
    }

    fn try_recv_raw_frame(&mut self) -> Result<Option<Vec<u8>>, IpcError> {
        let mut avail: u32 = 0;
        let ok = unsafe {
            PeekNamedPipe(
                self.handle.0,
                null_mut(),
                0,
                null_mut(),
                &mut avail,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE {
                return Err(IpcError::Closed);
            }
            return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
        }
        if (avail as usize) < FRAME_HEADER_BYTES {
            return Ok(None);
        }
        // Bounded overlapped read ensures a stalled peer that wrote only 4 header bytes times out
        // cleanly instead of deadlocking the caller.
        self.recv_raw_frame_bounded(MAX_FRAME_BYTES, self.io_timeout_ms, self.io_timeout_ms)
            .map(Some)
    }

    fn peer_pid(&self) -> Result<u32, IpcError> {
        Ok(self.peer_pid)
    }

    fn close(&mut self) -> Result<(), IpcError> {
        if self.is_server_side && self.handle.0 != 0 && self.handle.0 != INVALID_HANDLE_VALUE {
            unsafe {
                DisconnectNamedPipe(self.handle.0);
            }
        }
        if self.handle.0 != 0 && self.handle.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle.0);
            }
            self.handle.0 = 0;
        }
        Ok(())
    }
}

fn create_overlapped_pipe_instance(
    pipe_name: &str,
    user_sid: &str,
    first_instance: bool,
    max_instances: u32,
    buffer_bytes: u32,
) -> Result<OwnedHandle, IpcError> {
    let sd = build_owner_only_security_descriptor(user_sid)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let open_mode = if first_instance {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED
    } else {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
    };
    let wide_name = to_wide_null(pipe_name);
    let handle = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            buffer_bytes,
            buffer_bytes,
            CONNECT_TIMEOUT_MS,
            &sa,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle == 0 {
        let err = unsafe { GetLastError() };
        if first_instance && (err == ERROR_ACCESS_DENIED || err == ERROR_PIPE_BUSY) {
            return Err(IpcError::PipeAlreadyExists(pipe_name.to_owned()));
        }
        return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
    }
    Ok(OwnedHandle(handle))
}

fn accept_overlapped_instance(
    handle: &OwnedHandle,
    io_event: &OwnedHandle,
    shutdown: &WindowsShutdownEvent,
    expected_session_id: u32,
    expected_user_sid: &str,
) -> Result<u32, IpcError> {
    if shutdown.is_signaled() {
        return Err(IpcError::Cancelled);
    }
    unsafe {
        ResetEvent(io_event.0);
    }
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = io_event.0;
    let connected = unsafe { ConnectNamedPipe(handle.0, &mut ov) };
    if connected == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            let _ = unsafe {
                wait_overlapped_result(handle.0, &mut ov, io_event.0, Some(shutdown), INFINITE)?
            };
        } else if err != ERROR_PIPE_CONNECTED {
            if err == ERROR_OPERATION_ABORTED {
                return Err(IpcError::Cancelled);
            }
            return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
        }
    }

    let mut client_pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(handle.0, &mut client_pid) };
    if ok == 0 || client_pid == 0 {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "GetNamedPipeClientProcessId failed: {}",
                io::Error::last_os_error()
            ),
        });
    }

    let client_session_id = verify_interactive_session(client_pid)?;
    if client_session_id != expected_session_id {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "peer session mismatch: server_session={expected_session_id}, client_session={client_session_id}"
            ),
        });
    }

    let client_owner_sid = process_owner_sid_string(client_pid)?;
    if client_owner_sid != expected_user_sid {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!("peer owner SID mismatch for client pid={client_pid}"),
        });
    }
    Ok(client_pid)
}

/// Windows Named Pipe server bound exclusively to the current OS user SID and interactive session.
pub struct WindowsPipeServer {
    pipe_name: String,
    user_sid: String,
    server_session_id: u32,
    pending_handle: Option<OwnedHandle>,
    accept_event: OwnedHandle,
    shutdown: WindowsShutdownEvent,
}

impl WindowsPipeServer {
    /// Creates the first instance of the user- and session-scoped Named Pipe with an internal
    /// shutdown event.
    pub fn bind_current_user() -> Result<Self, IpcError> {
        let shutdown = WindowsShutdownEvent::new()?;
        Self::bind_current_user_with_shutdown(shutdown)
    }

    /// Creates the first instance of the user- and session-scoped Named Pipe wired to a shared
    /// `WindowsShutdownEvent` for immediate `CancelIoEx`-backed clean shutdown.
    pub fn bind_current_user_with_shutdown(
        shutdown: WindowsShutdownEvent,
    ) -> Result<Self, IpcError> {
        let current_pid = unsafe { GetCurrentProcessId() };
        let session_id = verify_interactive_session(current_pid)?;
        let user_sid = current_user_sid_string()?;
        let pipe_name = derive_scoped_pipe_name(&user_sid, session_id)?;
        let handle = create_overlapped_pipe_instance(
            &pipe_name,
            &user_sid,
            true,
            MAX_PIPE_INSTANCES,
            PIPE_BUFFER_BYTES,
        )?;
        let accept_event = create_manual_reset_event()?;

        Ok(Self {
            pipe_name,
            user_sid,
            server_session_id: session_id,
            pending_handle: Some(handle),
            accept_event,
            shutdown,
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Waits for a client connection (cancellable via `WindowsShutdownEvent`), immediately prepares
    /// the next listening instance, and verifies peer PID, interactive session, and owner SID.
    pub fn accept(&mut self) -> Result<WindowsPipeStream, IpcError> {
        let handle = match self.pending_handle.take() {
            Some(h) => h,
            None => create_overlapped_pipe_instance(
                &self.pipe_name,
                &self.user_sid,
                false,
                MAX_PIPE_INSTANCES,
                PIPE_BUFFER_BYTES,
            )?,
        };

        let client_pid = match accept_overlapped_instance(
            &handle,
            &self.accept_event,
            &self.shutdown,
            self.server_session_id,
            &self.user_sid,
        ) {
            Ok(pid) => pid,
            Err(IpcError::Cancelled) => return Err(IpcError::Cancelled),
            Err(err) => {
                if !self.shutdown.is_signaled() {
                    self.pending_handle = create_overlapped_pipe_instance(
                        &self.pipe_name,
                        &self.user_sid,
                        false,
                        MAX_PIPE_INSTANCES,
                        PIPE_BUFFER_BYTES,
                    )
                    .ok();
                }
                return Err(err);
            }
        };

        if !self.shutdown.is_signaled() {
            self.pending_handle = create_overlapped_pipe_instance(
                &self.pipe_name,
                &self.user_sid,
                false,
                MAX_PIPE_INSTANCES,
                PIPE_BUFFER_BYTES,
            )
            .ok();
        }

        WindowsPipeStream::new(
            handle,
            client_pid,
            true,
            Some(self.shutdown.clone()),
            FRAME_IO_TIMEOUT_MS,
        )
    }
}

/// Dedicated out-of-band Emergency Stop Named Pipe server (`\\.\pipe\aiagent-device-estop-v1-<sid_hash>`).
///
/// Uses an isolated instance pool (`MAX_ESTOP_PIPE_INSTANCES = 4`) and 500ms bounded overlapped I/O
/// so Emergency Stop can never be starved by stalled main-pipe clients or in-flight commands.
pub struct WindowsEstopPipeListener {
    pipe_name: String,
    user_sid: String,
    server_session_id: u32,
    pending_handle: Option<OwnedHandle>,
    accept_event: OwnedHandle,
    shutdown: WindowsShutdownEvent,
}

impl WindowsEstopPipeListener {
    pub fn bind_current_user_with_shutdown(
        shutdown: WindowsShutdownEvent,
    ) -> Result<Self, IpcError> {
        let current_pid = unsafe { GetCurrentProcessId() };
        let session_id = verify_interactive_session(current_pid)?;
        let user_sid = current_user_sid_string()?;
        let pipe_name = estop_pipe_name_for_sid(&user_sid);
        let handle = create_overlapped_pipe_instance(
            &pipe_name,
            &user_sid,
            true,
            MAX_ESTOP_PIPE_INSTANCES,
            ESTOP_PIPE_BUFFER_BYTES,
        )?;
        let accept_event = create_manual_reset_event()?;

        Ok(Self {
            pipe_name,
            user_sid,
            server_session_id: session_id,
            pending_handle: Some(handle),
            accept_event,
            shutdown,
        })
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Accepts a single authenticated Emergency Stop client connection and immediately
    /// creates the next listening instance so concurrent Estop requests are never starved.
    pub fn accept(&mut self) -> Result<WindowsPipeStream, IpcError> {
        let handle = match self.pending_handle.take() {
            Some(h) => h,
            None => create_overlapped_pipe_instance(
                &self.pipe_name,
                &self.user_sid,
                false,
                MAX_ESTOP_PIPE_INSTANCES,
                ESTOP_PIPE_BUFFER_BYTES,
            )?,
        };

        let client_pid = match accept_overlapped_instance(
            &handle,
            &self.accept_event,
            &self.shutdown,
            self.server_session_id,
            &self.user_sid,
        ) {
            Ok(pid) => pid,
            Err(IpcError::Cancelled) => return Err(IpcError::Cancelled),
            Err(err) => {
                if !self.shutdown.is_signaled() {
                    self.pending_handle = create_overlapped_pipe_instance(
                        &self.pipe_name,
                        &self.user_sid,
                        false,
                        MAX_ESTOP_PIPE_INSTANCES,
                        ESTOP_PIPE_BUFFER_BYTES,
                    )
                    .ok();
                }
                return Err(err);
            }
        };

        if !self.shutdown.is_signaled() {
            self.pending_handle = create_overlapped_pipe_instance(
                &self.pipe_name,
                &self.user_sid,
                false,
                MAX_ESTOP_PIPE_INSTANCES,
                ESTOP_PIPE_BUFFER_BYTES,
            )
            .ok();
        }

        WindowsPipeStream::new(
            handle,
            client_pid,
            true,
            Some(self.shutdown.clone()),
            ESTOP_IO_TIMEOUT_MS,
        )
    }

    /// Serves an already-accepted Emergency Stop stream (safe to run on a short-lived worker thread):
    /// reads the bounded `EmergencyStopRequest` (`<= 4096` bytes, `500ms` timeout), validates
    /// `protocol_version` and `client_pid`, invokes `handler`, and writes `EmergencyStopAck`.
    pub fn handle_estop_stream<F>(mut stream: WindowsPipeStream, handler: F) -> Result<(), IpcError>
    where
        F: FnOnce(EmergencyStopRequest, u32) -> EmergencyStopAck,
    {
        let client_pid = stream.peer_pid()?;
        let raw = stream.recv_raw_frame_bounded(
            MAX_ESTOP_FRAME_BYTES,
            ESTOP_IO_TIMEOUT_MS,
            ESTOP_IO_TIMEOUT_MS,
        )?;
        let (req, _) = decode_estop_frame::<EmergencyStopRequest>(&raw)?;
        if let Err(err) = validate_estop_request(&req, client_pid) {
            let _ = stream.close();
            return Err(err);
        }
        let ack = handler(req, client_pid);
        let ack_frame = encode_estop_frame(&ack)?;
        stream.write_all_bytes_with_timeout(&ack_frame, ESTOP_IO_TIMEOUT_MS)?;
        if stream.handle.0 != 0 && stream.handle.0 != INVALID_HANDLE_VALUE {
            // Ensure the client reads EmergencyStopAck before DisconnectNamedPipe discards unread bytes.
            unsafe {
                let _ = FlushFileBuffers(stream.handle.0);
            }
        }
        let _ = stream.close();
        Ok(())
    }

    /// Accepts a single Emergency Stop connection and handles it inline.
    pub fn accept_and_handle<F>(&mut self, handler: F) -> Result<(), IpcError>
    where
        F: FnOnce(EmergencyStopRequest, u32) -> EmergencyStopAck,
    {
        let stream = self.accept()?;
        Self::handle_estop_stream(stream, handler)
    }
}

fn connect_overlapped_pipe(
    pipe_name: &str,
    user_sid: &str,
    client_session_id: u32,
    connect_timeout_ms: u32,
    io_timeout_ms: u32,
) -> Result<WindowsPipeStream, IpcError> {
    let wide_name = to_wide_null(pipe_name);
    let deadline = Instant::now() + Duration::from_millis(u64::from(connect_timeout_ms));

    let handle = loop {
        let h = unsafe {
            CreateFileW(
                wide_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                0,
            )
        };
        if h != INVALID_HANDLE_VALUE && h != 0 {
            break h;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_BUSY {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(IpcError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for busy pipe {pipe_name}"),
                )));
            }
            let wait_ms = remaining.as_millis().min(u128::from(u32::MAX)) as u32;
            unsafe {
                WaitNamedPipeW(wide_name.as_ptr(), wait_ms.max(1));
            }
            continue;
        }
        return Err(IpcError::Io(io::Error::from_raw_os_error(err as i32)));
    };
    let owned = OwnedHandle(handle);

    let mut server_pid: u32 = 0;
    let ok = unsafe { GetNamedPipeServerProcessId(owned.0, &mut server_pid) };
    if ok == 0 || server_pid == 0 {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "GetNamedPipeServerProcessId failed: {}",
                io::Error::last_os_error()
            ),
        });
    }
    let server_session_id = verify_interactive_session(server_pid)?;
    if server_session_id != client_session_id {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "server session mismatch: client_session={client_session_id}, server_session={server_session_id}"
            ),
        });
    }
    let server_owner_sid = process_owner_sid_string(server_pid)?;
    if server_owner_sid != user_sid {
        return Err(IpcError::UnauthorizedPeer {
            reason: format!(
                "server owner SID mismatch: expected current user SID, got different owner for pid={server_pid}"
            ),
        });
    }

    WindowsPipeStream::new(owned, server_pid, false, None, io_timeout_ms)
}

/// Windows Named Pipe client connecting to the current user's scoped device IPC pipe.
pub struct WindowsPipeClient;

impl WindowsPipeClient {
    /// Connects to the current user's interactive-session Named Pipe with `FILE_FLAG_OVERLAPPED`,
    /// `SECURITY_IDENTIFICATION`, bounded connect/I/O timeouts, and mutual PID/session/SID checks.
    pub fn connect_current_user() -> Result<WindowsPipeStream, IpcError> {
        let current_pid = unsafe { GetCurrentProcessId() };
        let client_session_id = verify_interactive_session(current_pid)?;
        let user_sid = current_user_sid_string()?;
        let pipe_name = derive_scoped_pipe_name(&user_sid, client_session_id)?;
        connect_overlapped_pipe(
            &pipe_name,
            &user_sid,
            client_session_id,
            CONNECT_TIMEOUT_MS,
            FRAME_IO_TIMEOUT_MS,
        )
    }
}

/// Direct out-of-band Emergency Stop client bypassing the main IPC command queue.
pub struct WindowsEstopPipeClient;

impl WindowsEstopPipeClient {
    /// Sends an `EmergencyStopRequest` directly over `\\.\pipe\aiagent-device-estop-v1-<sid_hash>`
    /// with bounded overlapped connect/read/write timeouts.
    pub fn send_emergency_stop(
        request_id: String,
        reason: String,
        timeout: Duration,
    ) -> Result<EmergencyStopAck, IpcError> {
        let current_pid = unsafe { GetCurrentProcessId() };
        let client_session_id = verify_interactive_session(current_pid)?;
        let user_sid = current_user_sid_string()?;
        let pipe_name = estop_pipe_name_for_sid(&user_sid);
        let timeout_ms = timeout
            .as_millis()
            .clamp(50, u128::from(ESTOP_IO_TIMEOUT_MS)) as u32;

        let mut stream = connect_overlapped_pipe(
            &pipe_name,
            &user_sid,
            client_session_id,
            timeout_ms,
            timeout_ms,
        )?;
        let req = EmergencyStopRequest {
            protocol_version: crate::protocol::IPC_PROTOCOL_VERSION,
            client_pid: current_pid,
            request_id,
            reason,
        };
        let frame = encode_estop_frame(&req)?;
        stream.write_all_bytes_with_timeout(&frame, timeout_ms)?;
        let raw_ack =
            stream.recv_raw_frame_bounded(MAX_ESTOP_FRAME_BYTES, timeout_ms, timeout_ms)?;
        let (ack, _) = decode_estop_frame::<EmergencyStopAck>(&raw_ack)?;
        validate_estop_ack(&ack, &req.request_id, stream.peer_pid()?)?;
        let _ = stream.close();
        Ok(ack)
    }
}
