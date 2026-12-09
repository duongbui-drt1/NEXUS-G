use std::path::{Path, PathBuf};

use ng_protocol::types::TargetKind;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SetEntriesInAclW, SetSecurityInfo, DENY_ACCESS, EXPLICIT_ACCESS_W, SDDL_REVISION_1,
    SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, IsValidSid, ACL,
    CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};

use crate::traits::AclSnapshot;
use crate::win32::util::{
    from_wide_slice, map_windows_error, to_wide_null, OwnedHandle, OwnedLocalMem, ScopedPrivilege,
};
use crate::{WinError, WinResult};

const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
const ACCESS_FILE_DELETE_CHILD: u32 = 0x0000_0040;
const BUILTIN_USERS_SID: &str = "S-1-5-32-545";

/// Opens a file or directory handle strictly WITHOUT following symbolic links/junctions
/// (`FILE_FLAG_OPEN_REPARSE_POINT`), rejects reparse points, and validates NTFS volume support.
fn open_verified_ntfs_handle(
    path: &str,
    desired_access: u32,
) -> WinResult<(OwnedHandle, TargetKind, String, String)> {
    let wide_path = to_wide_null(path);
    let flags =
        FILE_FLAGS_AND_ATTRIBUTES(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0);

    // SAFETY: wide_path is null-terminated UTF-16; handle is wrapped in OwnedHandle immediately.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }
    .map_err(|e| map_windows_error("CreateFileW", e))?;
    let handle = OwnedHandle(raw);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: Valid owned handle and stack BY_HANDLE_FILE_INFORMATION.
    unsafe { GetFileInformationByHandle(handle.raw(), &mut info) }
        .map_err(|e| map_windows_error("GetFileInformationByHandle", e))?;

    // Reject symbolic links, directory junctions, and mount points to defeat TOCTOU attacks.
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Err(WinError::InvalidArgument(format!(
            "Target `{path}` is a symbolic link or reparse point; FileGuard refuses to modify reparse points."
        )));
    }

    let target_kind = if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        TargetKind::Directory
    } else {
        TargetKind::File
    };

    // Verify underlying filesystem is NTFS with persistent ACL support
    let mut fs_name = [0u16; 64];
    let mut fs_flags = 0u32;
    // SAFETY: Querying volume info directly via the verified object handle.
    unsafe {
        GetVolumeInformationByHandleW(
            handle.raw(),
            None,
            None,
            None,
            Some(&mut fs_flags),
            Some(&mut fs_name),
        )
    }
    .map_err(|e| map_windows_error("GetVolumeInformationByHandleW", e))?;
    let filesystem = from_wide_slice(&fs_name);
    if !filesystem.eq_ignore_ascii_case("NTFS") || (fs_flags & FILE_PERSISTENT_ACLS) == 0 {
        return Err(WinError::InvalidArgument(format!(
            "Target `{path}` resides on `{filesystem}` which does not support NTFS persistent ACLs."
        )));
    }

    // Resolve canonical normalized path directly from handle
    let mut path_buf = vec![0u16; 1024];
    // SAFETY: Valid handle and mutable UTF-16 buffer.
    let len =
        unsafe { GetFinalPathNameByHandleW(handle.raw(), &mut path_buf, FILE_NAME_NORMALIZED) };
    let canonical = if len > 0 && (len as usize) < path_buf.len() {
        let raw_s = from_wide_slice(&path_buf[..len as usize]);
        raw_s.strip_prefix(r"\\?\").unwrap_or(&raw_s).to_string()
    } else {
        path.to_string()
    };

    Ok((handle, target_kind, filesystem, canonical))
}

fn capture_snapshot_from_handle(
    handle: HANDLE,
    canonical_path: String,
    target_kind: TargetKind,
    filesystem: String,
    is_parent_dir: bool,
) -> WinResult<AclSnapshot> {
    let mut owner_sid_ptr = PSID::default();
    let mut sd_ptr = PSECURITY_DESCRIPTOR::default();

    // SAFETY: GetSecurityInfo allocates sd_ptr via LocalAlloc; freed by _sd_guard.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner_sid_ptr),
            None,
            None,
            None,
            Some(&mut sd_ptr),
        )
    };
    if err != ERROR_SUCCESS {
        return Err(WinError::Api {
            api: "GetSecurityInfo",
            code: err.0,
            message: format!("GetSecurityInfo failed with error {}", err.0),
        });
    }
    let _sd_guard = OwnedLocalMem(sd_ptr.0);

    // Check SE_DACL_PROTECTED flag
    let mut control: u16 = 0;
    let mut revision = 0u32;
    // SAFETY: sd_ptr is valid and owned by _sd_guard.
    unsafe { GetSecurityDescriptorControl(sd_ptr, &mut control, &mut revision) }
        .map_err(|e| map_windows_error("GetSecurityDescriptorControl", e))?;
    let dacl_protected = (control & SE_DACL_PROTECTED.0) != 0;

    // Extract owner SID string
    let owner_sid = sid_to_string(owner_sid_ptr)?;

    // Convert DACL to SDDL string for lossless backup & rollback
    let mut sddl_pwstr = PWSTR::null();
    // SAFETY: sd_ptr is valid; ConvertSecurityDescriptorToStringSecurityDescriptorW allocates sddl_pwstr via LocalAlloc.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd_ptr,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_pwstr,
            None,
        )
    }
    .map_err(|e| map_windows_error("ConvertSecurityDescriptorToStringSecurityDescriptorW", e))?;
    let _sddl_guard = OwnedLocalMem(sddl_pwstr.0.cast());
    // SAFETY: sddl_pwstr is a valid null-terminated UTF-16 string allocated by Windows.
    let dacl_sddl = unsafe { sddl_pwstr.to_string() }
        .map_err(|e| WinError::InvalidArgument(format!("invalid SDDL UTF-16: {e}")))?;

    Ok(AclSnapshot {
        canonical_path,
        target_kind,
        filesystem,
        is_parent_dir,
        owner_sid,
        dacl_sddl,
        dacl_protected,
    })
}

pub fn sid_to_string(sid: PSID) -> WinResult<String> {
    if sid.0.is_null() {
        return Ok(String::new());
    }
    let mut sid_pwstr = PWSTR::null();
    // SAFETY: sid is checked non-null; ConvertSidToStringSidW allocates sid_pwstr via LocalAlloc.
    unsafe { windows::Win32::Security::Authorization::ConvertSidToStringSidW(sid, &mut sid_pwstr) }
        .map_err(|e| map_windows_error("ConvertSidToStringSidW", e))?;
    let _guard = OwnedLocalMem(sid_pwstr.0.cast());
    // SAFETY: sid_pwstr is null-terminated UTF-16 allocated by ConvertSidToStringSidW.
    unsafe { sid_pwstr.to_string() }
        .map_err(|e| WinError::InvalidArgument(format!("invalid SID UTF-16: {e}")))
}

/// Inspects a file/directory security descriptor strictly via a non-reparse handle.
pub fn inspect_path_acl(path: &str) -> WinResult<AclSnapshot> {
    let _backup_priv = ScopedPrivilege::try_enable("SeBackupPrivilege").ok();
    let (handle, kind, fs, canonical) = open_verified_ntfs_handle(path, READ_CONTROL.0)?;
    capture_snapshot_from_handle(handle.raw(), canonical, kind, fs, false)
}

fn apply_single_handle_deny(
    path: &str,
    deny_mask: u32,
    inherit_children: bool,
    is_parent_dir: bool,
) -> WinResult<AclSnapshot> {
    let (handle, kind, fs, canonical) =
        open_verified_ntfs_handle(path, READ_CONTROL.0 | WRITE_DAC.0)?;
    let snapshot = capture_snapshot_from_handle(handle.raw(), canonical, kind, fs, is_parent_dir)?;

    let mut existing_dacl: *mut ACL = core::ptr::null_mut();
    let mut sd_ptr = PSECURITY_DESCRIPTOR::default();
    // SAFETY: Querying current DACL on verified handle; sd_ptr freed by _sd_guard.
    let err = unsafe {
        GetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut existing_dacl),
            None,
            Some(&mut sd_ptr),
        )
    };
    if err != ERROR_SUCCESS {
        return Err(WinError::Api {
            api: "GetSecurityInfo",
            code: err.0,
            message: format!("GetSecurityInfo failed: {}", err.0),
        });
    }
    let _sd_guard = OwnedLocalMem(sd_ptr.0);

    // Resolve BUILTIN\Users (S-1-5-32-545) SID so SYSTEM, NGService, and Administrators keep full access
    let users_sid_w = to_wide_null(BUILTIN_USERS_SID);
    let mut users_sid = PSID::default();
    // SAFETY: users_sid_w is null-terminated UTF-16; allocated SID freed by _sid_guard.
    unsafe { ConvertStringSidToSidW(PCWSTR(users_sid_w.as_ptr()), &mut users_sid) }
        .map_err(|e| map_windows_error("ConvertStringSidToSidW", e))?;
    let _sid_guard = OwnedLocalMem(users_sid.0);

    // SAFETY: users_sid was validated by ConvertStringSidToSidW.
    if !unsafe { IsValidSid(users_sid).as_bool() } {
        return Err(WinError::InvalidArgument(
            "Invalid BUILTIN\\Users SID".to_string(),
        ));
    }

    let inheritance = if kind == TargetKind::Directory && inherit_children {
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
    } else {
        windows::Win32::Security::ACE_FLAGS(0)
    };

    let ea = [EXPLICIT_ACCESS_W {
        grfAccessPermissions: deny_mask,
        grfAccessMode: DENY_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: core::ptr::null_mut(),
            MultipleTrusteeOperation: windows::Win32::Security::Authorization::NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: PWSTR(users_sid.0.cast::<u16>()),
        },
    }];

    let mut new_dacl: *mut ACL = core::ptr::null_mut();
    // SAFETY: ea is valid for length 1; existing_dacl stays valid until _sd_guard drops; new_dacl freed by _dacl_guard.
    let acl_err = unsafe {
        SetEntriesInAclW(
            Some(&ea),
            if existing_dacl.is_null() {
                None
            } else {
                Some(existing_dacl.cast_const())
            },
            &mut new_dacl,
        )
    };
    if acl_err != ERROR_SUCCESS {
        return Err(WinError::Api {
            api: "SetEntriesInAclW",
            code: acl_err.0,
            message: format!("SetEntriesInAclW failed: {}", acl_err.0),
        });
    }
    let _dacl_guard = OwnedLocalMem(new_dacl.cast());

    // SAFETY: Applying updated DACL directly to verified non-reparse handle (zero TOCTOU).
    let set_err = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_dacl.cast_const()),
            None,
        )
    };
    if set_err != ERROR_SUCCESS {
        return Err(WinError::Api {
            api: "SetSecurityInfo",
            code: set_err.0,
            message: format!("SetSecurityInfo failed: {}", set_err.0),
        });
    }

    Ok(snapshot)
}

/// Applies Deny ACL safely with transient `SeBackupPrivilege`/`SeRestorePrivilege`,
/// optional parent `FILE_DELETE_CHILD` hardening, and automatic rollback if any step fails.
pub fn apply_deny_acl(
    path: &str,
    deny_mask: u32,
    recursive: bool,
    protect_parent_delete_child: bool,
) -> WinResult<Vec<AclSnapshot>> {
    let _backup_priv = ScopedPrivilege::try_enable("SeBackupPrivilege").ok();
    let _restore_priv = ScopedPrivilege::try_enable("SeRestorePrivilege").ok();

    let mut applied_snapshots = Vec::new();
    let root_snap = apply_single_handle_deny(path, deny_mask, recursive, false)?;
    let root_kind = root_snap.target_kind;
    let root_canonical = root_snap.canonical_path.clone();
    applied_snapshots.push(root_snap);

    // Optionally protect parent directory's FILE_DELETE_CHILD when protecting an individual file
    if protect_parent_delete_child && root_kind == TargetKind::File {
        if let Some(parent) = Path::new(&root_canonical).parent() {
            let parent_str = parent.to_string_lossy().to_string();
            if parent_str.len() > 3 {
                match apply_single_handle_deny(&parent_str, ACCESS_FILE_DELETE_CHILD, false, true) {
                    Ok(snap) => applied_snapshots.push(snap),
                    Err(err) => {
                        for s in applied_snapshots.iter().rev() {
                            let _ = restore_acl_snapshot(s);
                        }
                        return Err(err);
                    }
                }
            }
        }
    }

    // For recursive directories, also harden immediate & nested existing children without following symlinks
    if recursive && root_kind == TargetKind::Directory {
        let mut stack = vec![PathBuf::from(&root_canonical)];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let child_path = entry.path();
                let child_str = child_path.to_string_lossy().to_string();
                match apply_single_handle_deny(&child_str, deny_mask, meta.is_dir(), false) {
                    Ok(snap) => {
                        applied_snapshots.push(snap);
                        if meta.is_dir() {
                            stack.push(child_path);
                        }
                    }
                    Err(err) => {
                        for s in applied_snapshots.iter().rev() {
                            let _ = restore_acl_snapshot(s);
                        }
                        return Err(err);
                    }
                }
            }
        }
    }

    Ok(applied_snapshots)
}

/// Restores an exact original DACL snapshot captured prior to FileGuard modification.
pub fn restore_acl_snapshot(snapshot: &AclSnapshot) -> WinResult<()> {
    let _backup_priv = ScopedPrivilege::try_enable("SeBackupPrivilege").ok();
    let _restore_priv = ScopedPrivilege::try_enable("SeRestorePrivilege").ok();

    let (handle, _, _, _) =
        open_verified_ntfs_handle(&snapshot.canonical_path, READ_CONTROL.0 | WRITE_DAC.0)?;

    let sddl_w = to_wide_null(&snapshot.dacl_sddl);
    let mut sd_ptr = PSECURITY_DESCRIPTOR::default();
    // SAFETY: sddl_w is null-terminated UTF-16; sd_ptr freed by _sd_guard.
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

    let mut dacl_present = windows::core::BOOL(0);
    let mut dacl_ptr: *mut ACL = core::ptr::null_mut();
    let mut dacl_defaulted = windows::core::BOOL(0);
    // SAFETY: sd_ptr is valid and owned by _sd_guard.
    unsafe {
        GetSecurityDescriptorDacl(
            sd_ptr,
            &mut dacl_present,
            &mut dacl_ptr,
            &mut dacl_defaulted,
        )
    }
    .map_err(|e| map_windows_error("GetSecurityDescriptorDacl", e))?;

    let mut info_flags = DACL_SECURITY_INFORMATION;
    if snapshot.dacl_protected {
        info_flags |= PROTECTED_DACL_SECURITY_INFORMATION;
    } else {
        info_flags |= UNPROTECTED_DACL_SECURITY_INFORMATION;
    }

    // SAFETY: Restoring original DACL directly onto the verified non-reparse handle.
    let err = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            info_flags,
            None,
            None,
            if dacl_present.as_bool() {
                Some(dacl_ptr.cast_const())
            } else {
                None
            },
            None,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(WinError::Api {
            api: "SetSecurityInfo(restore)",
            code: err.0,
            message: format!("Restore SetSecurityInfo failed: {}", err.0),
        });
    }

    Ok(())
}

/// Resolves the local Virtual Account SID (`S-1-5-80-...`) for `NT SERVICE\NGService` if registered.
pub fn lookup_service_virtual_account_sid() -> Option<String> {
    use windows::Win32::Security::{LookupAccountNameW, SID_NAME_USE};
    let account_w = to_wide_null(crate::SERVICE_VIRTUAL_ACCOUNT);
    let mut sid_len = 0u32;
    let mut dom_len = 0u32;
    let mut sid_use = SID_NAME_USE(0);
    // SAFETY: Probing buffer lengths for LookupAccountNameW.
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
        return None;
    }
    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: Buffers sized to sid_len / dom_len returned by LookupAccountNameW.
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
    .ok()?;
    sid_to_string(PSID(sid_buf.as_mut_ptr().cast())).ok()
}

/// Locks a NEXUS GUARD internal directory (e.g. `C:\ProgramData\NEXUS Guard\` and `secrets\`)
/// with a protected DACL granting full control only to `SYSTEM`, `BUILTIN\Administrators`,
/// and `NT SERVICE\NGService` (excluding Standard Users completely).
pub fn lock_directory_for_service(dir: &Path) -> WinResult<()> {
    std::fs::create_dir_all(dir).map_err(|e| {
        WinError::InvalidArgument(format!("failed creating {}: {e}", dir.display()))
    })?;

    let _restore_priv = ScopedPrivilege::try_enable("SeRestorePrivilege").ok();
    let dir_str = dir.to_string_lossy().to_string();
    let (handle, _, _, _) = open_verified_ntfs_handle(&dir_str, READ_CONTROL.0 | WRITE_DAC.0)?;

    // Protected DACL: Full Access only to SYSTEM (SY), Administrators (BA), and NT SERVICE\NGService SID.
    let sddl = match lookup_service_virtual_account_sid() {
        Some(svc_sid) => format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{svc_sid})"),
        None => "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".to_string(),
    };
    let sddl_w = to_wide_null(&sddl);
    let mut sd_ptr = PSECURITY_DESCRIPTOR::default();
    // SAFETY: Converting constant SDDL string into security descriptor; freed via _sd_guard.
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

    let mut dacl_present = windows::core::BOOL(0);
    let mut dacl_ptr: *mut ACL = core::ptr::null_mut();
    let mut dacl_defaulted = windows::core::BOOL(0);
    // SAFETY: sd_ptr is valid and owned by _sd_guard.
    unsafe {
        GetSecurityDescriptorDacl(
            sd_ptr,
            &mut dacl_present,
            &mut dacl_ptr,
            &mut dacl_defaulted,
        )
    }
    .map_err(|e| map_windows_error("GetSecurityDescriptorDacl", e))?;

    // SAFETY: Setting protected DACL directly on verified directory handle.
    let err = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl_ptr.cast_const()),
            None,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(WinError::Api {
            api: "SetSecurityInfo(lock_dir)",
            code: err.0,
            message: format!("Failed locking service directory: {}", err.0),
        });
    }
    Ok(())
}
