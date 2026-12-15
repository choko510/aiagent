//! Windows-only OS credential storage bridge using raw Win32 DPAPI (`CryptProtectData` /
//! `CryptUnprotectData`) and Windows Credential Manager (`CredReadW` / `CredWriteW` /
//! `CredDeleteW` / `CredEnumerateW` / `CredFree`).
//!
//! Strictly compiled under `#[cfg(target_os = "windows")]` inside `client-app-desktop` with
//! zero external crate dependencies so non-Windows targets never pull in Windows crates.
//! Never falls back to plaintext files or PowerShell.

#![allow(clippy::upper_case_acronyms, non_camel_case_types)]

use client_transport::{
    PlatformSecretBridge, SecretStore, SecretString, TransportError, WindowsCredentialStoreAdapter,
    WindowsCredentialStorePolicy,
};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};

type BOOL = i32;
type DWORD = u32;
type LPWSTR = *mut u16;
type LPCWSTR = *const u16;

const CRED_TYPE_GENERIC: DWORD = 1;
const CRED_PERSIST_LOCAL_MACHINE: DWORD = 2;
const CRYPTPROTECT_UI_FORBIDDEN: DWORD = 0x01;
const ERROR_NOT_FOUND: DWORD = 1168;

/// Zero-dependency RAII wrapper around sensitive plaintext byte buffers that guarantees
/// volatile zeroization on drop (including early error returns).
struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn zeroize_slice(buf: &mut [u8]) {
        for b in buf.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    /// Consumes the decrypted plaintext buffer directly into a [`SecretString`] without
    /// creating an extra unzeroed clone. On any validation error, `self` drops and zeroizes
    /// the plaintext bytes automatically.
    fn into_secret_string(mut self) -> Result<SecretString, TransportError> {
        let s_ref = std::str::from_utf8(&self.0).map_err(|_| {
            TransportError::SecretStoreError("decrypted secret is not valid UTF-8".to_string())
        })?;
        if s_ref.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(TransportError::Protocol(
                "secret header value contains unsafe control characters".to_string(),
            ));
        }
        let owned_bytes = std::mem::take(&mut self.0);
        // SAFETY: UTF-8 validity was just verified by `std::str::from_utf8` above.
        let owned = unsafe { String::from_utf8_unchecked(owned_bytes) };
        SecretString::new(owned)
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        Self::zeroize_slice(&mut self.0);
        self.0.clear();
    }
}

#[repr(C)]
struct FILETIME {
    dw_low_date_time: DWORD,
    dw_high_date_time: DWORD,
}

#[repr(C)]
struct CREDENTIALW {
    flags: DWORD,
    type_: DWORD,
    target_name: LPWSTR,
    comment: LPWSTR,
    last_written: FILETIME,
    credential_blob_size: DWORD,
    credential_blob: *mut u8,
    persist: DWORD,
    attribute_count: DWORD,
    attributes: *mut c_void,
    target_alias: LPWSTR,
    user_name: LPWSTR,
}

#[repr(C)]
struct DATA_BLOB {
    cb_data: DWORD,
    pb_data: *mut u8,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn CredReadW(
        target_name: LPCWSTR,
        type_: DWORD,
        flags: DWORD,
        credential: *mut *mut CREDENTIALW,
    ) -> BOOL;
    fn CredWriteW(credential: *const CREDENTIALW, flags: DWORD) -> BOOL;
    fn CredDeleteW(target_name: LPCWSTR, type_: DWORD, flags: DWORD) -> BOOL;
    fn CredEnumerateW(
        filter: LPCWSTR,
        flags: DWORD,
        count: *mut DWORD,
        credentials: *mut *mut *mut CREDENTIALW,
    ) -> BOOL;
    fn CredFree(buffer: *mut c_void);
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        p_data_in: *const DATA_BLOB,
        sz_data_descr: LPCWSTR,
        p_optional_entropy: *const DATA_BLOB,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: DWORD,
        p_data_out: *mut DATA_BLOB,
    ) -> BOOL;
    fn CryptUnprotectData(
        p_data_in: *const DATA_BLOB,
        ppsz_data_descr: *mut LPWSTR,
        p_optional_entropy: *const DATA_BLOB,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: DWORD,
        p_data_out: *mut DATA_BLOB,
    ) -> BOOL;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> DWORD;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn target_name(service: &str, key: &str) -> String {
    format!("{service}/{key}")
}

fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut input_copy = ZeroizingBytes::new(plaintext.to_vec());
    let in_blob = DATA_BLOB {
        cb_data: u32::try_from(input_copy.len()).map_err(|_| {
            TransportError::SecretStoreError("secret too large for DPAPI".to_string())
        })?,
        pb_data: input_copy.as_mut_ptr(),
    };
    let mut out_blob = DATA_BLOB {
        cb_data: 0,
        pb_data: null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            null(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    drop(input_copy);
    if ok == 0 || out_blob.pb_data.is_null() {
        let code = unsafe { GetLastError() };
        return Err(TransportError::SecretStoreError(format!(
            "CryptProtectData failed (win32 error {code})"
        )));
    }
    let protected =
        unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) }.to_vec();
    unsafe {
        LocalFree(out_blob.pb_data.cast());
    }
    Ok(protected)
}

fn dpapi_unprotect(ciphertext: &[u8]) -> Result<ZeroizingBytes, TransportError> {
    let mut cipher_copy = ciphertext.to_vec();
    let in_blob = DATA_BLOB {
        cb_data: u32::try_from(cipher_copy.len())
            .map_err(|_| TransportError::SecretStoreError("DPAPI blob too large".to_string()))?,
        pb_data: cipher_copy.as_mut_ptr(),
    };
    let mut out_blob = DATA_BLOB {
        cb_data: 0,
        pb_data: null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            null(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        let code = unsafe { GetLastError() };
        return Err(TransportError::SecretStoreError(format!(
            "CryptUnprotectData failed (win32 error {code})"
        )));
    }
    let slice =
        unsafe { std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize) };
    let plain = ZeroizingBytes::new(slice.to_vec());
    ZeroizingBytes::zeroize_slice(slice);
    unsafe {
        LocalFree(out_blob.pb_data.cast());
    }
    Ok(plain)
}

/// Native Win32 DPAPI + Windows Credential Manager implementation of [`PlatformSecretBridge`].
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsCredentialStoreBridge;

impl WindowsCredentialStoreBridge {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl PlatformSecretBridge for WindowsCredentialStoreBridge {
    fn read_secret(
        &self,
        service: &str,
        key: &str,
    ) -> Result<Option<SecretString>, TransportError> {
        let target = to_wide_null(&target_name(service, key));
        let mut cred_ptr: *mut CREDENTIALW = null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(TransportError::SecretStoreError(format!(
                "CredReadW failed (win32 error {code})"
            )));
        }
        if cred_ptr.is_null() {
            return Ok(None);
        }

        let blob = unsafe {
            let cred = &*cred_ptr;
            if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(cred.credential_blob, cred.credential_blob_size as usize)
                    .to_vec()
            }
        };
        unsafe { CredFree(cred_ptr.cast()) };

        if blob.is_empty() {
            return Ok(None);
        }
        let plain = dpapi_unprotect(&blob)?;
        Ok(Some(plain.into_secret_string()?))
    }

    fn write_secret(
        &self,
        service: &str,
        key: &str,
        value: &SecretString,
    ) -> Result<(), TransportError> {
        let mut protected = dpapi_protect(value.expose().as_bytes())?;
        let mut target = to_wide_null(&target_name(service, key));
        let mut user = to_wide_null(service);

        let cred = CREDENTIALW {
            flags: 0,
            type_: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: null_mut(),
            last_written: FILETIME {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            credential_blob_size: u32::try_from(protected.len()).map_err(|_| {
                TransportError::SecretStoreError("protected secret exceeds Win32 limit".to_string())
            })?,
            credential_blob: protected.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: null_mut(),
            target_alias: null_mut(),
            user_name: user.as_mut_ptr(),
        };

        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(TransportError::SecretStoreError(format!(
                "CredWriteW failed (win32 error {code})"
            )));
        }
        Ok(())
    }

    fn delete_secret(&self, service: &str, key: &str) -> Result<(), TransportError> {
        let target = to_wide_null(&target_name(service, key));
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                return Ok(());
            }
            return Err(TransportError::SecretStoreError(format!(
                "CredDeleteW failed (win32 error {code})"
            )));
        }
        Ok(())
    }

    fn purge_service(&self, service: &str) -> Result<(), TransportError> {
        let filter = to_wide_null(&format!("{service}/*"));
        let mut count: DWORD = 0;
        let mut creds_ptr: *mut *mut CREDENTIALW = null_mut();
        let ok = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut creds_ptr) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                return Ok(());
            }
            return Err(TransportError::SecretStoreError(format!(
                "CredEnumerateW failed (win32 error {code})"
            )));
        }

        let mut delete_err: Option<u32> = None;
        if !creds_ptr.is_null() {
            let slice = unsafe { std::slice::from_raw_parts(creds_ptr, count as usize) };
            for &cred in slice {
                if !cred.is_null() {
                    let target = unsafe { (*cred).target_name };
                    if !target.is_null() {
                        let del_ok = unsafe { CredDeleteW(target, CRED_TYPE_GENERIC, 0) };
                        if del_ok == 0 {
                            let code = unsafe { GetLastError() };
                            if code != ERROR_NOT_FOUND && delete_err.is_none() {
                                delete_err = Some(code);
                            }
                        }
                    }
                }
            }
            unsafe { CredFree(creds_ptr.cast()) };
        }
        if let Some(code) = delete_err {
            return Err(TransportError::SecretStoreError(format!(
                "CredDeleteW failed during purge_service (win32 error {code})"
            )));
        }
        Ok(())
    }
}

/// Constructs a fail-closed Windows DPAPI + Credential Manager [`SecretStore`].
pub fn create_windows_secret_store() -> Result<Arc<dyn SecretStore>, TransportError> {
    let adapter = WindowsCredentialStoreAdapter::with_bridge(
        WindowsCredentialStorePolicy::default(),
        Arc::new(WindowsCredentialStoreBridge::new()),
    )?;
    Ok(Arc::new(adapter))
}
