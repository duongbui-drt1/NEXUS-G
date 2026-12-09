use ng_protocol::types::{ProtectionMode, TargetKind};

use crate::error::{CoreError, CoreResult};

/// Win32 NTFS access masks mapped explicitly from Microsoft Learn specs.
pub const ACCESS_DELETE: u32 = 0x0001_0000;
pub const ACCESS_WRITE_DAC: u32 = 0x0004_0000;
pub const ACCESS_WRITE_OWNER: u32 = 0x0008_0000;
pub const ACCESS_FILE_WRITE_DATA: u32 = 0x0000_0002;
pub const ACCESS_FILE_APPEND_DATA: u32 = 0x0000_0004;
pub const ACCESS_FILE_WRITE_EA: u32 = 0x0000_0010;
pub const ACCESS_FILE_EXECUTE: u32 = 0x0000_0020;
pub const ACCESS_FILE_DELETE_CHILD: u32 = 0x0000_0040;
pub const ACCESS_FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;

/// Returns the NTFS Deny ACCESS_MASK applied to Standard Users (`BUILTIN\Users`) for a protection mode.
pub fn deny_access_mask(mode: ProtectionMode, target_kind: TargetKind) -> u32 {
    let modify_mask = ACCESS_FILE_WRITE_DATA
        | ACCESS_FILE_APPEND_DATA
        | ACCESS_FILE_WRITE_EA
        | ACCESS_FILE_WRITE_ATTRIBUTES;
    let acl_mask = ACCESS_WRITE_DAC | ACCESS_WRITE_OWNER;
    let delete_mask = match target_kind {
        TargetKind::File => ACCESS_DELETE,
        TargetKind::Directory => ACCESS_DELETE | ACCESS_FILE_DELETE_CHILD,
    };

    match mode {
        ProtectionMode::ProtectDeleteRename => delete_mask,
        ProtectionMode::ProtectModify => modify_mask,
        ProtectionMode::ProtectAcl => acl_mask,
        ProtectionMode::FullProtection => delete_mask | modify_mask | acl_mask,
        ProtectionMode::BlockExecute => ACCESS_FILE_EXECUTE,
    }
}

/// Normalizes a Windows path for denylist and uniqueness checks.
pub fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .replace('/', "\\");
    let mut cleaned = stripped;
    while cleaned.len() > 3 && cleaned.ends_with('\\') {
        cleaned.pop();
    }
    cleaned
}

/// Enforces the non-overridable critical Windows system-path denylist so FileGuard
/// can never destabilize Windows or lock out OS services.
pub fn validate_target_path(raw_path: &str) -> CoreResult<String> {
    let path = normalize_windows_path(raw_path);
    if path.is_empty() {
        return Err(CoreError::PathForbidden(
            "Target path is empty.".to_string(),
        ));
    }
    if path.starts_with(r"\\") {
        return Err(CoreError::PathForbidden(
            "Network UNC paths and device namespaces are not supported by FileGuard.".to_string(),
        ));
    }

    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(CoreError::PathForbidden(format!(
            "Path `{path}` must be an absolute local Windows drive path (e.g. C:\\Data\\Folder)."
        )));
    }

    // Reject drive roots (e.g., C:\, D:\)
    if path.len() == 3 {
        return Err(CoreError::PathForbidden(format!(
            "Protecting entire drive root `{path}` is strictly forbidden."
        )));
    }

    let lower = path.to_ascii_lowercase();
    let after_drive = &lower[3..];

    // Exact critical top-level roots
    const FORBIDDEN_EXACT: &[&str] = &[
        "program files",
        "program files (x86)",
        "programdata",
        "users",
        "perflogs",
    ];
    if FORBIDDEN_EXACT.contains(&after_drive) {
        return Err(CoreError::PathForbidden(format!(
            "Protecting top-level Windows directory `{path}` is strictly forbidden."
        )));
    }

    // Critical OS prefixes (entire subtree forbidden)
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "windows",
        "recovery",
        "system volume information",
        "$recycle.bin",
        "boot",
        "efi",
        "msocache",
        "programdata\\microsoft",
        "programdata\\nexus guard",
        "program files\\nexus guard",
        "program files\\windowsapps",
        "program files\\common files\\microsoft shared",
    ];

    for prefix in FORBIDDEN_PREFIXES {
        if after_drive == *prefix || after_drive.starts_with(&format!("{prefix}\\")) {
            return Err(CoreError::PathForbidden(format!(
                "Path `{path}` resides inside a protected Windows/NEXUS system area and cannot be modified by user FileGuard policies."
            )));
        }
    }

    // Reject direct protection of a user's root profile directory (e.g., C:\Users\Alice)
    // while allowing subfolders like C:\Users\Alice\Documents\Private
    if let Some(rest) = after_drive.strip_prefix("users\\") {
        if !rest.contains('\\') {
            return Err(CoreError::PathForbidden(format!(
                "Protecting an entire Windows user profile root `{path}` can break sign-in; select a specific subfolder instead."
            )));
        }
        if rest.contains("\\appdata\\") || rest.ends_with("\\appdata") {
            return Err(CoreError::PathForbidden(format!(
                "Protecting Windows AppData `{path}` is restricted to avoid breaking user applications."
            )));
        }
    }

    Ok(path)
}

/// Builds honest NTFS operational warnings shown in Dry-Run & Policy Preview.
pub fn build_policy_warnings(
    canonical_path: &str,
    target_kind: TargetKind,
    mode: ProtectionMode,
    protect_parent_delete_child: bool,
) -> Vec<String> {
    let mut warnings = Vec::new();

    if matches!(
        mode,
        ProtectionMode::ProtectDeleteRename | ProtectionMode::FullProtection
    ) {
        warnings.push(
            "NTFS couples Delete and Rename on the same DELETE / FILE_DELETE_CHILD access rights; both deletion and renaming will be blocked for Standard Users.".to_string(),
        );
        if target_kind == TargetKind::File && !protect_parent_delete_child {
            warnings.push(
                "Note: If Standard Users hold FILE_DELETE_CHILD on the parent directory, Windows allows file deletion unless parent FILE_DELETE_CHILD protection is also enabled.".to_string(),
            );
        }
        let lower = canonical_path.to_ascii_lowercase();
        let looks_like_office = [".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt"]
            .iter()
            .any(|ext| lower.ends_with(ext));
        if looks_like_office || target_kind == TargetKind::Directory {
            warnings.push(
                "Compatibility Advisory: Applications such as Microsoft Word/Excel save via temporary file replacement (rename/delete); blocking DELETE may prevent in-place saves.".to_string(),
            );
        }
    }

    if matches!(
        mode,
        ProtectionMode::ProtectAcl | ProtectionMode::FullProtection
    ) {
        warnings.push(
            "NTFS object owners implicitly hold WRITE_DAC. NEXUS GUARD preserves SYSTEM, NGService, and Administrators full control and backs up original ownership & SDDL for lossless rollback.".to_string(),
        );
    }

    warnings
}
