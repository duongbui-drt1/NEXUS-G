use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::traits::RunningProcessInfo;
use crate::win32::pipe::query_process_exe_path;
use crate::win32::util::{map_windows_error, OwnedHandle};
use crate::WinResult;

const STILL_ACTIVE: u32 = 259;

/// Lists currently running Windows processes with canonical executable paths
/// using least-privilege `PROCESS_QUERY_LIMITED_INFORMATION`.
pub fn list_running_processes() -> WinResult<Vec<RunningProcessInfo>> {
    // SAFETY: Creating process snapshot handle; immediately wrapped in OwnedHandle.
    let snap_raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| map_windows_error("CreateToolhelp32Snapshot", e))?;
    let snap = OwnedHandle(snap_raw);

    let mut entry = PROCESSENTRY32W {
        dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut out = Vec::new();
    // SAFETY: Valid snapshot handle and properly sized PROCESSENTRY32W.
    if unsafe { Process32FirstW(snap.raw(), &mut entry) }.is_ok() {
        loop {
            let pid = entry.th32ProcessID;
            if pid > 4 {
                if let Some(exe_path) = query_process_exe_path(pid) {
                    out.push(RunningProcessInfo {
                        pid,
                        exe_path,
                        sha256: None,
                    });
                }
            }
            // SAFETY: Advancing snapshot iterator.
            if unsafe { Process32NextW(snap.raw(), &mut entry) }.is_err() {
                break;
            }
        }
    }

    Ok(out)
}

/// Returns `Ok(None)` if process is still running, or `Ok(Some(exit_code))` if terminated.
pub fn check_process_exit_code(pid: u32) -> WinResult<Option<u32>> {
    // SAFETY: Least-privilege query open.
    let Ok(proc_raw) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
    else {
        // Process already exited and handle table reclaimed
        return Ok(Some(u32::MAX));
    };
    let handle = OwnedHandle(proc_raw);
    let mut exit_code = 0u32;
    // SAFETY: Valid process handle and stack u32.
    unsafe { GetExitCodeProcess(handle.raw(), &mut exit_code) }
        .map_err(|e| map_windows_error("GetExitCodeProcess", e))?;
    if exit_code == STILL_ACTIVE {
        Ok(None)
    } else {
        Ok(Some(exit_code))
    }
}

pub fn compute_sha256_file(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}
