use ng_protocol::types::CallerIdentity;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    CheckTokenMembership, GetTokenInformation, RevertToSelf, TokenElevation, TokenUser,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::win32::acl::sid_to_string;
use crate::win32::util::{
    from_wide_slice, map_windows_error, to_wide_null, OwnedHandle, OwnedLocalMem,
};
use crate::{WinError, WinResult};

/// Pipe DACL: SYSTEM & Administrators Full Control; Authenticated Users Read/Write locally.
/// Combined with `PIPE_REJECT_REMOTE_CLIENTS`, remote network connections are blocked by kernel.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
const BUILTIN_ADMINS_SID: &str = "S-1-5-32-544";

pub struct NamedPipeInstance {
    handle: OwnedHandle,
}

impl NamedPipeInstance {
    /// Creates a hardened local-only Named Pipe instance. Pass `first_instance = true` on the
    /// initial instance so `FILE_FLAG_FIRST_PIPE_INSTANCE` defeats pipe-squatting attacks.
    pub fn create_server(pipe_name: &str, first_instance: bool) -> WinResult<Self> {
        let name_w = to_wide_null(pipe_name);
        let pipe_sddl = match crate::win32::acl::lookup_service_virtual_account_sid() {
            Some(svc_sid) => format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{svc_sid})(A;;GRGW;;;AU)"),
            None => PIPE_SDDL.to_string(),
        };
        let sddl_w = to_wide_null(&pipe_sddl);
        let mut sd_ptr = PSECURITY_DESCRIPTOR::default();

        // SAFETY: Converting constant SDDL; freed by _sd_guard after CreateNamedPipeW returns.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd_ptr,
                None,
            )
        }
        .map_err(|e| {
            map_windows_error("ConvertStringSecurityDescriptorToSecurityDescriptorW", e)
        })?;
        let _sd_guard = OwnedLocalMem(sd_ptr.0);

        let sa = SECURITY_ATTRIBUTES {
            nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr.0,
            bInheritHandle: windows::core::BOOL(0),
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

        // SAFETY: Valid UTF-16 pipe name and SECURITY_ATTRIBUTES; wrapped immediately in OwnedHandle.
        let raw = unsafe {
            CreateNamedPipeW(
                PCWSTR(name_w.as_ptr()),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                65_536,
                65_536,
                5_000,
                Some(&sa),
            )
        };
        if raw.is_invalid() {
            return Err(crate::win32::util::last_win32_error("CreateNamedPipeW"));
        }

        Ok(Self {
            handle: OwnedHandle(raw),
        })
    }

    /// Blocks until a client connects to this pipe instance.
    pub fn accept(&self) -> WinResult<()> {
        // SAFETY: Valid owned server pipe handle.
        match unsafe { ConnectNamedPipe(self.handle.raw(), None) } {
            Ok(()) => Ok(()),
            Err(e) if e.code().0 as u32 == ERROR_PIPE_CONNECTED.0 => Ok(()),
            Err(e) => Err(map_windows_error("ConnectNamedPipe", e)),
        }
    }

    pub fn disconnect(&self) {
        // SAFETY: Valid owned server pipe handle.
        let _ = unsafe { DisconnectNamedPipe(self.handle.raw()) };
    }

    /// Reads exact byte count from the pipe handle.
    pub fn read_exact(&self, buf: &mut [u8]) -> WinResult<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let mut read = 0u32;
            // SAFETY: Valid owned pipe handle and writable slice slice[offset..].
            unsafe {
                ReadFile(
                    self.handle.raw(),
                    Some(&mut buf[offset..]),
                    Some(&mut read),
                    None,
                )
            }
            .map_err(|e| map_windows_error("ReadFile(pipe)", e))?;
            if read == 0 {
                return Err(WinError::InvalidArgument(
                    "Named pipe closed unexpectedly while reading".to_string(),
                ));
            }
            offset += read as usize;
        }
        Ok(())
    }

    /// Writes all bytes to the pipe handle.
    pub fn write_all(&self, buf: &[u8]) -> WinResult<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let mut written = 0u32;
            // SAFETY: Valid owned pipe handle and readable slice buf[offset..].
            unsafe {
                WriteFile(
                    self.handle.raw(),
                    Some(&buf[offset..]),
                    Some(&mut written),
                    None,
                )
            }
            .map_err(|e| map_windows_error("WriteFile(pipe)", e))?;
            if written == 0 {
                return Err(WinError::InvalidArgument(
                    "Named pipe closed unexpectedly while writing".to_string(),
                ));
            }
            offset += written as usize;
        }
        Ok(())
    }

    /// Derives the connected client's true Windows SID, elevation status, Administrator
    /// group membership, PID, and executable path directly from the kernel.
    /// MUST be called after at least 1 message/byte has been read from the pipe.
    pub fn identify_caller(&self) -> WinResult<CallerIdentity> {
        let mut pid = 0u32;
        // SAFETY: Valid server pipe handle and stack u32.
        unsafe { GetNamedPipeClientProcessId(self.handle.raw(), &mut pid) }
            .map_err(|e| map_windows_error("GetNamedPipeClientProcessId", e))?;

        let executable_path = query_process_exe_path(pid);

        // Impersonate at identification level only, extract token, then ALWAYS RevertToSelf via Drop guard.
        struct RevertGuard;
        impl Drop for RevertGuard {
            fn drop(&mut self) {
                // SAFETY: Always restores server thread security context.
                let _ = unsafe { RevertToSelf() };
            }
        }

        // SAFETY: ImpersonateNamedPipeClient requires at least one read on the pipe; _revert guarantees cleanup.
        unsafe { ImpersonateNamedPipeClient(self.handle.raw()) }
            .map_err(|e| map_windows_error("ImpersonateNamedPipeClient", e))?;
        let _revert = RevertGuard;

        let mut token_raw = HANDLE::default();
        // SAFETY: OpenAsSelf=true ensures token opening uses server thread credentials cleanly.
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token_raw) }
            .map_err(|e| map_windows_error("OpenThreadToken", e))?;
        let token = OwnedHandle(token_raw);
        drop(_revert);

        extract_identity_from_token(token.raw(), pid, executable_path)
    }

    /// Connects as a client using `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`
    /// and optionally verifies the server pipe owner SID to prevent pipe-squatting MITM.
    pub fn connect_client(pipe_name: &str, expected_owner_sid: Option<&str>) -> WinResult<Self> {
        let name_w = to_wide_null(pipe_name);
        let flags = FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0);
        // SAFETY: Opening named pipe client handle with identification-only SQOS.
        let raw = unsafe {
            CreateFileW(
                PCWSTR(name_w.as_ptr()),
                (GENERIC_READ | GENERIC_WRITE).0,
                windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }
        .map_err(|e| map_windows_error("CreateFileW(pipe_client)", e))?;
        let handle = OwnedHandle(raw);

        if let Some(expected_sid) = expected_owner_sid {
            let mut owner_sid = PSID::default();
            let mut sd_ptr = PSECURITY_DESCRIPTOR::default();
            // SAFETY: Querying kernel owner SID of the connected pipe object.
            let err = unsafe {
                GetSecurityInfo(
                    handle.raw(),
                    SE_KERNEL_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    Some(&mut owner_sid),
                    None,
                    None,
                    None,
                    Some(&mut sd_ptr),
                )
            };
            if err != windows::Win32::Foundation::ERROR_SUCCESS {
                return Err(WinError::Api {
                    api: "GetSecurityInfo(pipe_owner)",
                    code: err.0,
                    message: format!("Failed verifying pipe owner SID: {}", err.0),
                });
            }
            let _sd_guard = OwnedLocalMem(sd_ptr.0);
            let actual_sid = sid_to_string(owner_sid)?;
            if !actual_sid.eq_ignore_ascii_case(expected_sid) {
                return Err(WinError::InvalidArgument(format!(
                    "Pipe owner SID mismatch (possible MITM pipe squatting): expected {expected_sid}, got {actual_sid}"
                )));
            }
        }

        Ok(Self { handle })
    }
}

pub fn query_process_exe_path(pid: u32) -> Option<String> {
    // SAFETY: Least-privilege PROCESS_QUERY_LIMITED_INFORMATION open.
    let Ok(proc_raw) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
    else {
        return None;
    };
    let proc_handle = OwnedHandle(proc_raw);
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: Valid process handle and UTF-16 output buffer.
    if unsafe {
        QueryFullProcessImageNameW(
            proc_handle.raw(),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .is_ok()
    {
        Some(from_wide_slice(&buf[..len as usize]))
    } else {
        None
    }
}

pub fn current_process_caller_identity() -> WinResult<CallerIdentity> {
    let mut token_raw = HANDLE::default();
    // SAFETY: Opening current process token with TOKEN_QUERY.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) }
        .map_err(|e| map_windows_error("OpenProcessToken", e))?;
    let token = OwnedHandle(token_raw);
    let pid = std::process::id();
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string());
    extract_identity_from_token(token.raw(), pid, exe)
}

fn extract_identity_from_token(
    token: HANDLE,
    pid: u32,
    executable_path: Option<String>,
) -> WinResult<CallerIdentity> {
    // 1. TokenUser -> SID string
    let mut needed = 0u32;
    // SAFETY: Probing buffer length for TokenUser.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    let mut buf = vec![0u8; needed.max(64) as usize];
    // SAFETY: Buffer allocated to needed bytes.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            buf.len() as u32,
            &mut needed,
        )
    }
    .map_err(|e| map_windows_error("GetTokenInformation(TokenUser)", e))?;
    // SAFETY: Buffer starts with TOKEN_USER written by GetTokenInformation.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid = sid_to_string(token_user.User.Sid)?;

    // 2. TokenElevation
    let mut elev = TOKEN_ELEVATION::default();
    let mut elev_len = core::mem::size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: Querying TOKEN_ELEVATION into stack struct.
    let is_elevated = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elev as *mut TOKEN_ELEVATION).cast()),
            elev_len,
            &mut elev_len,
        )
    }
    .is_ok()
        && elev.TokenIsElevated != 0;

    // 3. CheckTokenMembership against BUILTIN\Administrators (S-1-5-32-544) or NT AUTHORITY\SYSTEM (S-1-5-18)
    let is_windows_admin = if sid.eq_ignore_ascii_case("S-1-5-18") {
        true
    } else {
        let admins_w = to_wide_null(BUILTIN_ADMINS_SID);
        let mut admins_sid = PSID::default();
        if unsafe { ConvertStringSidToSidW(PCWSTR(admins_w.as_ptr()), &mut admins_sid) }.is_ok() {
            let _sid_guard = OwnedLocalMem(admins_sid.0);
            let mut is_member = windows::core::BOOL(0);
            // SAFETY: CheckTokenMembership accepts an impersonation token or None; if token is primary it may fail, so fall back to elevation check.
            let ok = unsafe { CheckTokenMembership(Some(token), admins_sid, &mut is_member) };
            if ok.is_ok() {
                is_member.as_bool()
            } else {
                // For primary tokens, check against current process default only when pid == self
                let mut self_member = windows::core::BOOL(0);
                if pid == std::process::id()
                    && unsafe { CheckTokenMembership(None, admins_sid, &mut self_member) }.is_ok()
                {
                    self_member.as_bool()
                } else {
                    is_elevated
                }
            }
        } else {
            false
        }
    };

    Ok(CallerIdentity {
        sid,
        pid,
        executable_path,
        is_elevated,
        is_windows_admin,
    })
}
