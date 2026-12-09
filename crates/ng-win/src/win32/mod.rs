pub mod acl;
pub mod compat;
pub mod dpapi;
pub mod pipe;
pub mod process;
pub mod service;
pub mod tamper;
pub mod trust;
pub mod util;

use std::path::Path;

use ng_protocol::types::{CallerIdentity, SystemCompatibilityDto};

use crate::traits::{
    AclSnapshot, RunningProcessInfo, ServiceHealthInfo, SignatureReport, WinPlatform,
};
use crate::WinResult;

/// Production Windows Win32 platform implementation.
pub struct Win32Platform;

impl Win32Platform {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Win32Platform {
    fn default() -> Self {
        Self::new()
    }
}

impl WinPlatform for Win32Platform {
    fn get_system_compatibility(&self) -> WinResult<SystemCompatibilityDto> {
        compat::detect_compatibility()
    }

    fn protect_secret_blob(&self, plaintext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>> {
        dpapi::dpapi_protect(plaintext, entropy_path)
    }

    fn unprotect_secret_blob(&self, ciphertext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>> {
        dpapi::dpapi_unprotect(ciphertext, entropy_path)
    }

    fn verify_file_signature_offline(&self, path: &Path) -> WinResult<SignatureReport> {
        trust::verify_authenticode_offline(path)
    }

    fn inspect_path_acl(&self, path: &str) -> WinResult<AclSnapshot> {
        acl::inspect_path_acl(path)
    }

    fn apply_deny_acl(
        &self,
        path: &str,
        deny_mask: u32,
        recursive: bool,
        protect_parent_delete_child: bool,
    ) -> WinResult<Vec<AclSnapshot>> {
        acl::apply_deny_acl(path, deny_mask, recursive, protect_parent_delete_child)
    }

    fn restore_acl_snapshot(&self, snapshot: &AclSnapshot) -> WinResult<()> {
        acl::restore_acl_snapshot(snapshot)
    }

    fn lock_directory_for_service(&self, dir: &Path) -> WinResult<()> {
        acl::lock_directory_for_service(dir)
    }

    fn query_service_health(&self) -> WinResult<ServiceHealthInfo> {
        service::query_service_health()
    }

    fn install_and_harden_service(&self, binary_path: &Path) -> WinResult<()> {
        service::install_and_harden_service(binary_path)
    }

    fn harden_service_security(&self) -> WinResult<()> {
        service::harden_existing_service()
    }

    fn uninstall_service(&self) -> WinResult<()> {
        service::uninstall_service()
    }

    fn list_running_processes(&self) -> WinResult<Vec<RunningProcessInfo>> {
        process::list_running_processes()
    }

    fn check_process_exit_code(&self, pid: u32) -> WinResult<Option<u32>> {
        process::check_process_exit_code(pid)
    }

    fn current_caller_identity(&self) -> WinResult<CallerIdentity> {
        pipe::current_process_caller_identity()
    }
}
