use std::path::Path;
use std::sync::OnceLock;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows::Win32::Security::Authentication::Identity::{
    LsaAddAccountRights, LsaClose, LsaOpenPolicy, LSA_HANDLE, LSA_OBJECT_ATTRIBUTES,
    LSA_UNICODE_STRING, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    LookupAccountNameW, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceObjectSecurity,
    QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SetServiceObjectSecurity,
    SetServiceStatus, StartServiceCtrlDispatcherW, QUERY_SERVICE_CONFIGW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONFIG_SERVICE_SID_INFO,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
    SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING, SERVICE_SID_INFO,
    SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use crate::traits::ServiceHealthInfo;
use crate::win32::util::{
    from_wide_slice, map_windows_error, to_wide_null, OwnedLocalMem, OwnedScHandle,
};
use crate::{WinError, WinResult, SERVICE_DISPLAY_NAME, SERVICE_NAME, SERVICE_VIRTUAL_ACCOUNT};

/// Hardened Service DACL SDDL:
/// - SYSTEM (SY) & Administrators (BA): Full service control
/// - Interactive Users (IU), Service Logon (SU), Authenticated Users (AU), Users (BU):
///   ONLY query status/config/interrogate/read-control (`CCLCSWLOCRRC`).
///   Explicitly omits `WP` (SERVICE_STOP), `DC` (SERVICE_CHANGE_CONFIG), `SD` (DELETE),
///   `WD` (WRITE_DAC), and `WO` (WRITE_OWNER).
pub const HARDENED_SERVICE_SDDL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWLOCRRC;;;BU)";

/// Grants the minimal required LSA rights strictly to the isolated `NT SERVICE\NGService`
/// Virtual Account (never weakening `LocalService` or using `LocalSystem`).
fn grant_virtual_account_lsa_rights() -> WinResult<()> {
    let account_w = to_wide_null(SERVICE_VIRTUAL_ACCOUNT);
    let mut sid_len = 0u32;
    let mut dom_len = 0u32;
    let mut sid_use = SID_NAME_USE(0);
    // SAFETY: Probing buffer sizes for LookupAccountNameW.
    let _ = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account_w.as_ptr()),
            None,
            &mut sid_len,
            None,
            &mut dom_len,
            &mut sid_use,
        )
    };
    if sid_len == 0 {
        return Err(WinError::InvalidArgument(
            "Unable to resolve NT SERVICE\\NGService SID via LookupAccountNameW".to_string(),
        ));
    }
    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: Buffers sized to sid_len and dom_len returned by LookupAccountNameW.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(account_w.as_ptr()),
            Some(PSID(sid_buf.as_mut_ptr().cast())),
            &mut sid_len,
            Some(PWSTR(dom_buf.as_mut_ptr())),
            &mut dom_len,
            &mut sid_use,
        )
    }
    .map_err(|e| map_windows_error("LookupAccountNameW", e))?;

    let mut policy_handle = LSA_HANDLE::default();
    let obj_attrs = LSA_OBJECT_ATTRIBUTES::default();
    // SAFETY: Opening local LSA policy with lookup/create-account permissions.
    let open_status = unsafe {
        LsaOpenPolicy(
            None,
            &obj_attrs,
            (POLICY_LOOKUP_NAMES | POLICY_CREATE_ACCOUNT) as u32,
            &mut policy_handle,
        )
    };
    if open_status.0 != 0 {
        return Err(WinError::Api {
            api: "LsaOpenPolicy",
            code: open_status.0 as u32,
            message: format!("LsaOpenPolicy NTSTATUS=0x{:08X}", open_status.0 as u32),
        });
    }

    let rights_str = [
        "SeServiceLogonRight",
        "SeChangeNotifyPrivilege",
        "SeBackupPrivilege",
        "SeRestorePrivilege",
    ];
    let wide_rights: Vec<Vec<u16>> = rights_str
        .iter()
        .map(|s| s.encode_utf16().collect())
        .collect();
    let lsa_rights: Vec<LSA_UNICODE_STRING> = wide_rights
        .iter()
        .map(|w| LSA_UNICODE_STRING {
            Length: (w.len() * 2) as u16,
            MaximumLength: (w.len() * 2) as u16,
            Buffer: PWSTR(w.as_ptr() as *mut u16),
        })
        .collect();

    // SAFETY: sid_buf and wide_rights remain live for the duration of LsaAddAccountRights; handle closed immediately after.
    let add_status = unsafe {
        let st = LsaAddAccountRights(
            policy_handle,
            PSID(sid_buf.as_mut_ptr().cast()),
            &lsa_rights,
        );
        let _ = LsaClose(policy_handle);
        st
    };
    if add_status.0 != 0 {
        return Err(WinError::Api {
            api: "LsaAddAccountRights",
            code: add_status.0 as u32,
            message: format!("LsaAddAccountRights NTSTATUS=0x{:08X}", add_status.0 as u32),
        });
    }

    Ok(())
}

/// Installs `NGService` running under Virtual Account `NT SERVICE\NGService` and applies
/// full Windows Service Hardening (SID isolation, required privileges, failure recovery, DACL).
pub fn install_and_harden_service(binary_path: &Path) -> WinResult<()> {
    // SAFETY: Opening local SCM with SC_MANAGER_ALL_ACCESS (requires Administrator elevation).
    let scm_raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }
        .map_err(|e| map_windows_error("OpenSCManagerW", e))?;
    let scm = OwnedScHandle(scm_raw);

    let svc_name_w = to_wide_null(SERVICE_NAME);
    let disp_name_w = to_wide_null(SERVICE_DISPLAY_NAME);
    let bin_cmd = format!("\"{}\"", binary_path.display());
    let bin_w = to_wide_null(&bin_cmd);
    let acct_w = to_wide_null(SERVICE_VIRTUAL_ACCOUNT);

    // SAFETY: Trying to open existing service first for idempotent upgrade/repair; otherwise creating it.
    let svc =
        match unsafe { OpenServiceW(scm.raw(), PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS) } {
            Ok(existing) => {
                let handle = OwnedScHandle(existing);
                // Ensure binary path, display name, start type, and Virtual Account stay synchronized on upgrade/repair.
                // SAFETY: All wide strings remain valid for ChangeServiceConfigW.
                let _ = unsafe {
                    ChangeServiceConfigW(
                        handle.raw(),
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        PCWSTR(bin_w.as_ptr()),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR(acct_w.as_ptr()),
                        PCWSTR::null(),
                        PCWSTR(disp_name_w.as_ptr()),
                    )
                };
                handle
            }
            Err(_) => {
                // SAFETY: All wide strings are null-terminated UTF-16 valid across CreateServiceW.
                // Note: Virtual Accounts (`NT SERVICE\<ServiceName>`) require lpPassword = NULL.
                let created = unsafe {
                    CreateServiceW(
                        scm.raw(),
                        PCWSTR(svc_name_w.as_ptr()),
                        PCWSTR(disp_name_w.as_ptr()),
                        SERVICE_ALL_ACCESS,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        PCWSTR(bin_w.as_ptr()),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR(acct_w.as_ptr()),
                        PCWSTR::null(),
                    )
                }
                .map_err(|e| map_windows_error("CreateServiceW", e))?;
                OwnedScHandle(created)
            }
        };

    configure_service_hardening(svc.raw())?;
    grant_virtual_account_lsa_rights()?;
    Ok(())
}

pub fn harden_existing_service() -> WinResult<()> {
    // SAFETY: Opening local SCM to apply service hardening.
    let scm_raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| map_windows_error("OpenSCManagerW", e))?;
    let scm = OwnedScHandle(scm_raw);
    let svc_name_w = to_wide_null(SERVICE_NAME);
    // SAFETY: Opening NGService with SERVICE_ALL_ACCESS.
    let svc_raw =
        unsafe { OpenServiceW(scm.raw(), PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS) }
            .map_err(|e| map_windows_error("OpenServiceW", e))?;
    let svc = OwnedScHandle(svc_raw);
    configure_service_hardening(svc.raw())?;
    let _ = grant_virtual_account_lsa_rights();
    Ok(())
}

fn configure_service_hardening(svc: SC_HANDLE) -> WinResult<()> {
    // 1. Service description
    let mut desc_w = to_wide_null(
        "NEXUS GUARD 1.0 local-first protection service (FileGuard, ProcessGuard, TamperGuard).",
    );
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(desc_w.as_mut_ptr()),
    };
    // SAFETY: desc points to live SERVICE_DESCRIPTIONW.
    unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            Some((&desc as *const SERVICE_DESCRIPTIONW).cast()),
        )
    }
    .map_err(|e| map_windows_error("ChangeServiceConfig2W(DESCRIPTION)", e))?;

    // 2. Service SID isolation: SERVICE_SID_TYPE_UNRESTRICTED
    let sid_info = SERVICE_SID_INFO {
        dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
    };
    // SAFETY: sid_info points to live SERVICE_SID_INFO.
    unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            Some((&sid_info as *const SERVICE_SID_INFO).cast()),
        )
    }
    .map_err(|e| map_windows_error("ChangeServiceConfig2W(SERVICE_SID_INFO)", e))?;

    // 3. Required privileges whitelist (SCM strips everything else on startup)
    let mut privs_w: Vec<u16> =
        "SeChangeNotifyPrivilege\0SeBackupPrivilege\0SeRestorePrivilege\0\0"
            .encode_utf16()
            .collect();
    let priv_info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
        pmszRequiredPrivileges: PWSTR(privs_w.as_mut_ptr()),
    };
    // SAFETY: privs_w is double-null-terminated UTF-16 multi-string valid during call.
    unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
            Some((&priv_info as *const SERVICE_REQUIRED_PRIVILEGES_INFOW).cast()),
        )
    }
    .map_err(|e| map_windows_error("ChangeServiceConfig2W(REQUIRED_PRIVILEGES)", e))?;

    // 4. Automatic SCM crash recovery (restart after 1s, 5s, 15s; reset after 24h)
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 1_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 15_000,
        },
    ];
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: actions array outlives ChangeServiceConfig2W.
    unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some((&failure_actions as *const SERVICE_FAILURE_ACTIONSW).cast()),
        )
    }
    .map_err(|e| map_windows_error("ChangeServiceConfig2W(FAILURE_ACTIONS)", e))?;

    let failure_flag = SERVICE_FAILURE_ACTIONS_FLAG {
        fFailureActionsOnNonCrashFailures: windows::core::BOOL(1),
    };
    // SAFETY: failure_flag is a valid stack struct.
    unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            Some((&failure_flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast()),
        )
    }
    .map_err(|e| map_windows_error("ChangeServiceConfig2W(FAILURE_ACTIONS_FLAG)", e))?;

    // 5. Service Object DACL hardening (blocks Standard Users from STOP / CHANGE_CONFIG / DELETE)
    let sddl_w = to_wide_null(HARDENED_SERVICE_SDDL);
    let mut sd_ptr = PSECURITY_DESCRIPTOR::default();
    // SAFETY: Converting constant SDDL; sd_ptr freed by _sd_guard.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd_ptr,
            None,
        )
    }
    .map_err(|e| map_windows_error("ConvertStringSecurityDescriptorToSecurityDescriptorW", e))?;
    let _sd_guard = OwnedLocalMem(sd_ptr.0);

    // SAFETY: sd_ptr is valid and owned by _sd_guard.
    unsafe { SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd_ptr) }
        .map_err(|e| map_windows_error("SetServiceObjectSecurity", e))?;

    Ok(())
}

pub fn uninstall_service() -> WinResult<()> {
    // SAFETY: Opening local SCM.
    let scm_raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| map_windows_error("OpenSCManagerW", e))?;
    let scm = OwnedScHandle(scm_raw);
    let svc_name_w = to_wide_null(SERVICE_NAME);
    // SAFETY: Opening NGService with SERVICE_ALL_ACCESS.
    let svc_raw =
        match unsafe { OpenServiceW(scm.raw(), PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS) } {
            Ok(h) => h,
            Err(_) => return Ok(()),
        };
    let svc = OwnedScHandle(svc_raw);

    let mut status = SERVICE_STATUS::default();
    // SAFETY: Best-effort stop before deleting service.
    let _ = unsafe { ControlService(svc.raw(), SERVICE_CONTROL_STOP, &mut status) };

    // Wait up to 5 seconds for service stop
    for _ in 0..25 {
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        let slice = unsafe {
            core::slice::from_raw_parts_mut(
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                core::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        if unsafe {
            QueryServiceStatusEx(svc.raw(), SC_STATUS_PROCESS_INFO, Some(slice), &mut needed)
        }
        .is_ok()
            && ssp.dwCurrentState == SERVICE_STOPPED
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    // SAFETY: Deleting NGService registration from SCM.
    unsafe { DeleteService(svc.raw()) }.map_err(|e| map_windows_error("DeleteService", e))?;
    Ok(())
}

pub fn query_service_health() -> WinResult<ServiceHealthInfo> {
    // SAFETY: Connecting read-only to local SCM.
    let scm_raw = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| map_windows_error("OpenSCManagerW", e))?;
    let scm = OwnedScHandle(scm_raw);
    let svc_name_w = to_wide_null(SERVICE_NAME);

    let read_control = windows::Win32::Storage::FileSystem::READ_CONTROL.0;
    // SAFETY: Opening NGService with least-privilege query rights.
    let Ok(svc_raw) = (unsafe {
        OpenServiceW(
            scm.raw(),
            PCWSTR(svc_name_w.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | read_control,
        )
    }) else {
        return Ok(ServiceHealthInfo {
            exists: false,
            state: "NotInstalled".to_string(),
            start_type: "N/A".to_string(),
            service_account: SERVICE_VIRTUAL_ACCOUNT.to_string(),
            binary_path: String::new(),
            dacl_sddl: None,
        });
    };
    let svc = OwnedScHandle(svc_raw);

    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: Stack SERVICE_STATUS_PROCESS buffer.
    let ssp_slice = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            core::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    // SAFETY: Querying process status from valid handle.
    unsafe {
        QueryServiceStatusEx(
            svc.raw(),
            SC_STATUS_PROCESS_INFO,
            Some(ssp_slice),
            &mut needed,
        )
    }
    .map_err(|e| map_windows_error("QueryServiceStatusEx", e))?;

    let state = match ssp.dwCurrentState {
        SERVICE_RUNNING => "Running",
        SERVICE_STOPPED => "Stopped",
        SERVICE_START_PENDING => "StartPending",
        SERVICE_STOP_PENDING => "StopPending",
        _ => "Other",
    }
    .to_string();

    // Query config (binary path, service account, start type)
    let mut cfg_needed = 0u32;
    // SAFETY: First call probes buffer size.
    let _ = unsafe { QueryServiceConfigW(svc.raw(), None, 0, &mut cfg_needed) };
    let mut binary_path = String::new();
    let mut service_account = SERVICE_VIRTUAL_ACCOUNT.to_string();
    let mut start_type = "Unknown".to_string();
    if cfg_needed > 0 {
        let mut cfg_buf = vec![0u8; cfg_needed as usize];
        // SAFETY: Buffer sized to cfg_needed bytes.
        if unsafe {
            QueryServiceConfigW(
                svc.raw(),
                Some(cfg_buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                cfg_needed,
                &mut cfg_needed,
            )
        }
        .is_ok()
        {
            // SAFETY: Buffer was initialized by QueryServiceConfigW.
            let cfg = unsafe { &*(cfg_buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
            if !cfg.lpBinaryPathName.is_null() {
                binary_path = unsafe { cfg.lpBinaryPathName.to_string() }.unwrap_or_default();
            }
            if !cfg.lpServiceStartName.is_null() {
                service_account = unsafe { cfg.lpServiceStartName.to_string() }.unwrap_or_default();
            }
            start_type = format!("{:?}", cfg.dwStartType);
        }
    }

    // Query Service DACL SDDL
    let mut sd_needed = 0u32;
    // SAFETY: Probe DACL size.
    let _ = unsafe {
        QueryServiceObjectSecurity(
            svc.raw(),
            DACL_SECURITY_INFORMATION.0,
            None,
            0,
            &mut sd_needed,
        )
    };
    let mut dacl_sddl = None;
    if sd_needed > 0 {
        let mut sd_buf = vec![0u8; sd_needed as usize];
        // SAFETY: Buffer sized to sd_needed.
        if unsafe {
            QueryServiceObjectSecurity(
                svc.raw(),
                DACL_SECURITY_INFORMATION.0,
                Some(PSECURITY_DESCRIPTOR(sd_buf.as_mut_ptr().cast())),
                sd_needed,
                &mut sd_needed,
            )
        }
        .is_ok()
        {
            let mut sddl_pwstr = PWSTR::null();
            // SAFETY: sd_buf holds a valid security descriptor; sddl_pwstr freed by _guard.
            if unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    PSECURITY_DESCRIPTOR(sd_buf.as_mut_ptr().cast()),
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut sddl_pwstr,
                    None,
                )
            }
            .is_ok()
            {
                let _guard = OwnedLocalMem(sddl_pwstr.0.cast());
                dacl_sddl = unsafe { sddl_pwstr.to_string() }.ok();
            }
        }
    }

    let _ = (ERROR_INSUFFICIENT_BUFFER, from_wide_slice);
    Ok(ServiceHealthInfo {
        exists: true,
        state,
        start_type,
        service_account,
        binary_path,
        dacl_sddl,
    })
}

// ---------------------------------------------------------------------------
// SCM Service Dispatcher Runner (`StartServiceCtrlDispatcherW`)
// ---------------------------------------------------------------------------

type ServiceRunnerFn = Box<dyn FnOnce(std::sync::mpsc::Receiver<()>) + Send + 'static>;

static RUNNER_CELL: OnceLock<std::sync::Mutex<Option<ServiceRunnerFn>>> = OnceLock::new();
static STOP_TX_CELL: OnceLock<std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>> =
    OnceLock::new();
static STATUS_HANDLE_CELL: OnceLock<std::sync::Mutex<isize>> = OnceLock::new();

fn report_scm_status(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32, wait_hint_ms: u32) {
    let raw_handle = STATUS_HANDLE_CELL
        .get()
        .and_then(|m| m.lock().ok())
        .map(|g| *g)
        .unwrap_or(0);
    if raw_handle == 0 {
        return;
    }
    let controls_accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    // SAFETY: raw_handle was returned by RegisterServiceCtrlHandlerExW in this process.
    let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(raw_handle as *mut _), &status) };
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            report_scm_status(SERVICE_STOP_PENDING, 0, 5_000);
            if let Some(m) = STOP_TX_CELL.get() {
                if let Ok(mut guard) = m.lock() {
                    if let Some(tx) = guard.take() {
                        let _ = tx.send(());
                    }
                }
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let svc_name_w = to_wide_null(SERVICE_NAME);
    // SAFETY: Registering our control handler with SCM.
    let Ok(handle) = (unsafe {
        RegisterServiceCtrlHandlerExW(
            PCWSTR(svc_name_w.as_ptr()),
            Some(service_ctrl_handler),
            None,
        )
    }) else {
        return;
    };

    let cell = STATUS_HANDLE_CELL.get_or_init(|| std::sync::Mutex::new(0));
    if let Ok(mut guard) = cell.lock() {
        *guard = handle.0 as isize;
    }

    report_scm_status(SERVICE_START_PENDING, 0, 5_000);

    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    let tx_cell = STOP_TX_CELL.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = tx_cell.lock() {
        *guard = Some(stop_tx);
    }

    report_scm_status(SERVICE_RUNNING, 0, 0);

    if let Some(runner_cell) = RUNNER_CELL.get() {
        if let Ok(mut guard) = runner_cell.lock() {
            if let Some(runner) = guard.take() {
                runner(stop_rx);
            }
        }
    }

    report_scm_status(SERVICE_STOPPED, 0, 0);
}

/// Runs `NGService` under the Windows Service Control Manager.
pub fn run_windows_service<F>(runner: F) -> WinResult<()>
where
    F: FnOnce(std::sync::mpsc::Receiver<()>) + Send + 'static,
{
    let cell = RUNNER_CELL.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(Box::new(runner));
    }

    let mut svc_name_w = to_wide_null(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(svc_name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    // SAFETY: Null-terminated SERVICE_TABLE_ENTRYW array pointing to valid static service_main.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|e| map_windows_error("StartServiceCtrlDispatcherW", e))
}
