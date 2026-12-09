use std::path::Path;

use ng_protocol::types::{CallerIdentity, SystemCompatibilityDto, TargetKind};
use serde::{Deserialize, Serialize};

use crate::WinResult;

/// Captured NTFS security descriptor snapshot prior to applying FileGuard rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclSnapshot {
    pub canonical_path: String,
    pub target_kind: TargetKind,
    pub filesystem: String,
    pub is_parent_dir: bool,
    pub owner_sid: String,
    pub dacl_sddl: String,
    pub dacl_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureReport {
    pub status: String,
    pub valid: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub exe_path: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceHealthInfo {
    pub exists: bool,
    pub state: String,
    pub start_type: String,
    pub service_account: String,
    pub binary_path: String,
    pub dacl_sddl: Option<String>,
}

/// Safe cross-platform abstraction over all Windows system security operations.
/// Implemented by `Win32Platform` on Windows and by mockable/stub platforms in unit tests.
pub trait WinPlatform: Send + Sync {
    fn get_system_compatibility(&self) -> WinResult<SystemCompatibilityDto>;

    fn protect_secret_blob(&self, plaintext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>>;
    fn unprotect_secret_blob(&self, ciphertext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>>;

    fn verify_file_signature_offline(&self, path: &Path) -> WinResult<SignatureReport>;

    fn inspect_path_acl(&self, path: &str) -> WinResult<AclSnapshot>;
    fn apply_deny_acl(
        &self,
        path: &str,
        deny_mask: u32,
        recursive: bool,
        protect_parent_delete_child: bool,
    ) -> WinResult<Vec<AclSnapshot>>;
    fn restore_acl_snapshot(&self, snapshot: &AclSnapshot) -> WinResult<()>;

    fn lock_directory_for_service(&self, dir: &Path) -> WinResult<()>;

    fn query_service_health(&self) -> WinResult<ServiceHealthInfo>;
    fn install_and_harden_service(&self, binary_path: &Path) -> WinResult<()>;
    fn harden_service_security(&self) -> WinResult<()>;
    fn uninstall_service(&self) -> WinResult<()>;

    fn list_running_processes(&self) -> WinResult<Vec<RunningProcessInfo>>;
    fn check_process_exit_code(&self, pid: u32) -> WinResult<Option<u32>>;
    fn current_caller_identity(&self) -> WinResult<CallerIdentity>;
}
