use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::JoinHandle;

use windows::core::PCWSTR;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY,
    FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY,
    REG_NOTIFY_CHANGE_ATTRIBUTES, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_NOTIFY_CHANGE_SECURITY,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

use crate::win32::util::{to_wide_null, OwnedHandle};

#[derive(Debug, Clone)]
pub struct TamperSignal {
    pub source: String,
    pub target: String,
    pub detail: String,
}

/// Spawns an event-driven `ReadDirectoryChangesW` watcher thread (zero busy-polling)
/// that emits `TamperSignal` whenever files or ACLs change inside a protected directory.
pub fn spawn_directory_watcher(
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    tx: Sender<TamperSignal>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let dir_w = to_wide_null(dir.as_os_str());
        let flags =
            FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OVERLAPPED.0);
        // SAFETY: Opening directory handle for overlapped change notification.
        let Ok(raw_dir) = (unsafe {
            CreateFileW(
                PCWSTR(dir_w.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }) else {
            return;
        };
        let dir_handle = OwnedHandle(raw_dir);

        // SAFETY: Creating manual-reset event for overlapped I/O.
        let Ok(raw_ev) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
            return;
        };
        let ev_handle = OwnedHandle(raw_ev);

        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_SIZE
            | FILE_NOTIFY_CHANGE_ATTRIBUTES
            | FILE_NOTIFY_CHANGE_SECURITY;

        let mut buf = vec![0u8; 4096];
        while !stop.load(Ordering::Relaxed) {
            // SAFETY: Resetting event before overlapped ReadDirectoryChangesW.
            let _ = unsafe { ResetEvent(ev_handle.raw()) };
            let mut overlapped = OVERLAPPED {
                hEvent: ev_handle.raw(),
                ..Default::default()
            };

            // SAFETY: buf and overlapped remain pinned on this thread while waiting on ev_handle.
            let issued = unsafe {
                ReadDirectoryChangesW(
                    dir_handle.raw(),
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    true,
                    filter,
                    None,
                    Some(&mut overlapped),
                    None,
                )
            };
            if issued.is_err() {
                std::thread::sleep(std::time::Duration::from_secs(2));
                continue;
            }

            // Event-driven wait with 500ms wakeup slice solely to check graceful stop flag
            loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                // SAFETY: Valid owned event handle.
                let wait = unsafe { WaitForSingleObject(ev_handle.raw(), 500) };
                if wait == WAIT_OBJECT_0 {
                    let mut transferred = 0u32;
                    // SAFETY: Retrieving overlapped result for completed wait.
                    if unsafe {
                        GetOverlappedResult(dir_handle.raw(), &overlapped, &mut transferred, false)
                    }
                    .is_ok()
                        && transferred > 0
                    {
                        let _ = tx.send(TamperSignal {
                            source: "ReadDirectoryChangesW".to_string(),
                            target: dir.display().to_string(),
                            detail: format!(
                                "Filesystem or ACL modification detected ({transferred} bytes notification)"
                            ),
                        });
                    }
                    break;
                }
            }
        }
    })
}

/// Spawns an event-driven `RegNotifyChangeKeyValue` watcher thread monitoring
/// `HKLM\SYSTEM\CurrentControlSet\Services\NGService` for unauthorized config/ACL tampering.
pub fn spawn_service_registry_watcher(
    stop: Arc<AtomicBool>,
    tx: Sender<TamperSignal>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let subkey_w = to_wide_null(r"SYSTEM\CurrentControlSet\Services\NGService");
        let mut hkey = HKEY::default();
        // SAFETY: Opening NGService registry key read/notify only.
        let open = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey_w.as_ptr()),
                Some(0),
                KEY_NOTIFY,
                &mut hkey,
            )
        };
        if open.0 != 0 {
            return;
        }

        struct OwnedRegKey(HKEY);
        impl Drop for OwnedRegKey {
            fn drop(&mut self) {
                // SAFETY: Closing valid registry key handle.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
        let reg_key = OwnedRegKey(hkey);

        // SAFETY: Creating auto-reset event for RegNotifyChangeKeyValue.
        let Ok(raw_ev) = (unsafe { CreateEventW(None, false, false, PCWSTR::null()) }) else {
            return;
        };
        let ev_handle = OwnedHandle(raw_ev);

        let filter = REG_NOTIFY_CHANGE_NAME
            | REG_NOTIFY_CHANGE_ATTRIBUTES
            | REG_NOTIFY_CHANGE_LAST_SET
            | REG_NOTIFY_CHANGE_SECURITY;

        while !stop.load(Ordering::Relaxed) {
            // SAFETY: Arming asynchronous event-driven registry notification.
            let st = unsafe {
                RegNotifyChangeKeyValue(reg_key.0, true, filter, Some(ev_handle.raw()), true)
            };
            if st.0 != 0 {
                return;
            }
            loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                // SAFETY: Valid owned event handle.
                let wait = unsafe { WaitForSingleObject(ev_handle.raw(), 500) };
                if wait == WAIT_OBJECT_0 {
                    let _ = tx.send(TamperSignal {
                        source: "RegNotifyChangeKeyValue".to_string(),
                        target: r"HKLM\SYSTEM\CurrentControlSet\Services\NGService".to_string(),
                        detail: "Service registry configuration or security descriptor modified"
                            .to_string(),
                    });
                    break;
                }
            }
        }
    })
}
