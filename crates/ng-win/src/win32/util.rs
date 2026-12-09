use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, HLOCAL, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES, TOKEN_QUERY,
};
use windows::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{WinError, WinResult};

/// Encodes a Rust `OsStr` into a null-terminated UTF-16 vector for Win32 `W` APIs.
pub fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Converts a null-terminated UTF-16 slice into a `String`.
pub fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn last_win32_error(api: &'static str) -> WinError {
    // SAFETY: GetLastError has no preconditions and reads the calling thread's error slot.
    let code = unsafe { GetLastError().0 };
    WinError::Api {
        api,
        code,
        message: windows::core::Error::from_thread().message(),
    }
}

pub fn map_windows_error(api: &'static str, err: windows::core::Error) -> WinError {
    WinError::Api {
        api,
        code: err.code().0 as u32,
        message: err.message(),
    }
}

/// RAII wrapper for Win32 `HANDLE`.
pub struct OwnedHandle(pub HANDLE);

// SAFETY: Win32 kernel HANDLEs (pipes, files, events, tokens) represent process-wide kernel
// objects and are safe to transfer exclusive ownership to another thread in the same process.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            // SAFETY: OwnedHandle exclusively owns the valid Win32 handle.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// RAII wrapper for SCM `SC_HANDLE`.
pub struct OwnedScHandle(pub SC_HANDLE);

impl OwnedScHandle {
    pub fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            // SAFETY: OwnedScHandle exclusively owns the valid SCM handle.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }
}

/// RAII wrapper for memory allocated by Win32 `LocalAlloc` (e.g., SDDL strings & SIDs).
pub struct OwnedLocalMem(pub *mut core::ffi::c_void);

impl Drop for OwnedLocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Pointer was allocated by a Win32 API documented to require LocalFree.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0))) };
        }
    }
}

/// Temporarily enables a specific token privilege (such as `SeRestorePrivilege` or
/// `SeBackupPrivilege`) for the duration of a single scoped operation and automatically
/// disables it when dropped (Least Privilege invariant).
pub struct ScopedPrivilege {
    token: OwnedHandle,
    luid: LUID,
    enabled: bool,
}

impl ScopedPrivilege {
    pub fn try_enable(privilege_name: &str) -> WinResult<Self> {
        let mut raw_token = HANDLE::default();
        // SAFETY: Opening current process token with adjust/query access into a stack HANDLE.
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut raw_token,
            )
        }
        .map_err(|e| map_windows_error("OpenProcessToken", e))?;
        let token = OwnedHandle(raw_token);

        let wide_name = to_wide_null(privilege_name);
        let mut luid = LUID::default();
        // SAFETY: wide_name is null-terminated UTF-16; luid is a valid mutable stack struct.
        unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(wide_name.as_ptr()), &mut luid) }
            .map_err(|e| map_windows_error("LookupPrivilegeValueW", e))?;

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        // SAFETY: tp points to a valid TOKEN_PRIVILEGES with PrivilegeCount = 1.
        unsafe { AdjustTokenPrivileges(token.raw(), false, Some(&tp), 0, None, None) }
            .map_err(|e| map_windows_error("AdjustTokenPrivileges", e))?;

        Ok(Self {
            token,
            luid,
            enabled: true,
        })
    }
}

impl Drop for ScopedPrivilege {
    fn drop(&mut self) {
        if self.enabled {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: self.luid,
                    Attributes: TOKEN_PRIVILEGES_ATTRIBUTES(0),
                }],
            };
            // SAFETY: Best-effort disable of privilege on scope exit using owned token handle.
            let _ =
                unsafe { AdjustTokenPrivileges(self.token.raw(), false, Some(&tp), 0, None, None) };
        }
    }
}
