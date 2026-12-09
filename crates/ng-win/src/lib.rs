//! NEXUS GUARD 1.0 isolated Windows API boundary.
//!
//! All `unsafe` Win32 FFI calls are confined to `src/win32/` with explicit
//! `// SAFETY:` justifications and safe cross-platform trait abstractions.

pub mod stub;
pub mod traits;

#[cfg(windows)]
pub mod win32;

use std::sync::Arc;
use thiserror::Error;

pub const SERVICE_NAME: &str = "NGService";
pub const SERVICE_DISPLAY_NAME: &str = "NEXUS GUARD Protection Service";
pub const SERVICE_VIRTUAL_ACCOUNT: &str = r"NT SERVICE\NGService";

#[derive(Debug, Error)]
pub enum WinError {
    #[error("Win32 API `{api}` failed with code 0x{code:08X}: {message}")]
    Api {
        api: &'static str,
        code: u32,
        message: String,
    },
    #[error("operation `{0}` is only supported on Windows")]
    UnsupportedPlatform(&'static str),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

pub type WinResult<T> = Result<T, WinError>;

/// Reports whether the binary was compiled for Windows.
pub fn is_windows_build() -> bool {
    cfg!(windows)
}

/// Constructs the active OS platform implementation.
pub fn default_platform() -> Arc<dyn traits::WinPlatform> {
    #[cfg(windows)]
    {
        Arc::new(win32::Win32Platform::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(stub::StubPlatform::new())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn service_identity_constants_match_spec() {
        assert_eq!(SERVICE_NAME, "NGService");
        assert_eq!(SERVICE_VIRTUAL_ACCOUNT, r"NT SERVICE\NGService");
    }

    #[test]
    fn dpapi_or_local_secret_roundtrip_works() {
        let dir = std::env::temp_dir().join(format!("ng_win_dpapi_{}", std::process::id()));
        let entropy = dir.join("entropy.key");
        let platform = default_platform();
        let secret = b"NEXUS_GUARD_32_BYTE_MASTER_KEY!!";
        let protected = platform
            .protect_secret_blob(secret, &entropy)
            .expect("protect");
        assert_ne!(protected.as_slice(), secret);
        let recovered = platform
            .unprotect_secret_blob(&protected, &entropy)
            .expect("unprotect");
        assert_eq!(recovered.as_slice(), secret);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_compatibility_and_offline_signature_probe_work() {
        let platform = default_platform();
        let compat = platform.get_system_compatibility().expect("compat");
        assert!(compat.build_number >= 19045);
        assert!(!compat.volumes.is_empty());

        let kernel32 = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
        let sig = platform
            .verify_file_signature_offline(kernel32)
            .expect("verify kernel32");
        assert!(!sig.status.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn windows_ntfs_acl_apply_verify_and_rollback_works() {
        let dir = std::env::temp_dir().join(format!("ng_win_acl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("protected.txt");
        std::fs::write(&file, b"sensitive data").expect("write");

        let platform = default_platform();
        let path_str = file.to_string_lossy().to_string();
        let before = platform
            .inspect_path_acl(&path_str)
            .expect("inspect before");
        assert!(before.filesystem.eq_ignore_ascii_case("NTFS"));

        // Apply Deny DELETE (0x00010000) for BUILTIN\Users
        let snaps = platform
            .apply_deny_acl(&path_str, 0x0001_0000, false, false)
            .expect("apply deny");
        assert_eq!(snaps.len(), 1);
        let during = platform
            .inspect_path_acl(&path_str)
            .expect("inspect during");
        assert_ne!(during.dacl_sddl, before.dacl_sddl);

        // Rollback exact original SDDL (Windows may normalize D: -> D:AI on unprotected DACLs)
        platform
            .restore_acl_snapshot(&snaps[0])
            .expect("restore acl");
        let after = platform.inspect_path_acl(&path_str).expect("inspect after");
        let norm = |s: &str| s.replace("D:AI(", "D:(");
        assert_eq!(norm(&after.dacl_sddl), norm(&before.dacl_sddl));
        assert!(
            !after.dacl_sddl.contains("(D;"),
            "Deny ACE must be completely removed after rollback: {}",
            after.dacl_sddl
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_reparse_point_junction_is_rejected_to_prevent_toctou() {
        let base = std::env::temp_dir().join(format!("ng_win_reparse_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real_dir = base.join("real_target");
        let junction_dir = base.join("evil_junction");
        std::fs::create_dir_all(&real_dir).expect("create real_dir");

        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &real_dir.to_string_lossy(),
            ])
            .status()
            .expect("mklink /J");
        assert!(status.success(), "mklink /J failed");

        let platform = default_platform();
        let j_str = junction_dir.to_string_lossy().to_string();
        assert!(
            platform.inspect_path_acl(&j_str).is_err(),
            "inspect_path_acl must reject directory junction reparse points"
        );
        assert!(
            platform
                .apply_deny_acl(&j_str, 0x0001_0000, false, false)
                .is_err(),
            "apply_deny_acl must reject directory junction reparse points"
        );

        let _ = std::process::Command::new("cmd")
            .args(["/C", "rmdir", &j_str])
            .status();
        let _ = std::fs::remove_dir_all(&base);
    }
}
