use std::fs::File;
use std::io::Read;
use std::path::Path;

use ng_protocol::types::{CallerIdentity, SystemCompatibilityDto, VolumeInfoDto};
use sha2::{Digest, Sha256};

use crate::traits::{
    AclSnapshot, RunningProcessInfo, ServiceHealthInfo, SignatureReport, WinPlatform,
};
use crate::{WinError, WinResult, SERVICE_VIRTUAL_ACCOUNT};

/// Non-Windows platform stub used exclusively when running cross-platform unit tests
/// on macOS/Linux hosts. Never claims Win32 enforcement works outside Windows.
pub struct StubPlatform;

impl StubPlatform {
    pub fn new() -> Self {
        Self
    }
}

impl Default for StubPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl WinPlatform for StubPlatform {
    fn get_system_compatibility(&self) -> WinResult<SystemCompatibilityDto> {
        Ok(SystemCompatibilityDto {
            os_name: std::env::consts::OS.to_string(),
            version: "non-windows".to_string(),
            build_number: 0,
            ubr: 0,
            edition: "Development Host".to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            is_supported: false,
            is_windows_10_eos: false,
            volumes: vec![VolumeInfoDto {
                root_path: "/".to_string(),
                filesystem: "POSIX".to_string(),
                supports_ntfs_acls: false,
            }],
            secure_boot_status: "Unavailable (non-Windows host)".to_string(),
            bitlocker_status: "Unavailable (non-Windows host)".to_string(),
            warnings: vec![
                "Running on a non-Windows host; Windows enforcement features require Windows 10 22H2+ or Windows 11 x64.".to_string(),
            ],
            recommendations: vec![
                "Deploy and test on Windows 10 22H2 x64 or Windows 11 x64.".to_string(),
            ],
        })
    }

    fn protect_secret_blob(&self, plaintext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>> {
        // Non-Windows test fallback: XOR with persisted local entropy file ONLY for local non-Windows tests.
        let entropy = load_or_create_entropy_file(entropy_path)?;
        let out: Vec<u8> = plaintext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ entropy[i % entropy.len()])
            .collect();
        Ok(out)
    }

    fn unprotect_secret_blob(&self, ciphertext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>> {
        let entropy = load_or_create_entropy_file(entropy_path)?;
        let out: Vec<u8> = ciphertext
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ entropy[i % entropy.len()])
            .collect();
        Ok(out)
    }

    fn verify_file_signature_offline(&self, path: &Path) -> WinResult<SignatureReport> {
        let mut f = File::open(path).map_err(|e| {
            WinError::InvalidArgument(format!("failed opening {}: {e}", path.display()))
        })?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| WinError::InvalidArgument(format!("read failed: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hex::encode(hasher.finalize());
        Ok(SignatureReport {
            status: "non_windows_unverified".to_string(),
            valid: false,
            detail: format!("Authenticode requires Windows (SHA-256={digest})"),
        })
    }

    fn inspect_path_acl(&self, _path: &str) -> WinResult<AclSnapshot> {
        Err(WinError::UnsupportedPlatform("inspect_path_acl"))
    }

    fn apply_deny_acl(
        &self,
        _path: &str,
        _deny_mask: u32,
        _recursive: bool,
        _protect_parent_delete_child: bool,
    ) -> WinResult<Vec<AclSnapshot>> {
        Err(WinError::UnsupportedPlatform("apply_deny_acl"))
    }

    fn restore_acl_snapshot(&self, _snapshot: &AclSnapshot) -> WinResult<()> {
        Err(WinError::UnsupportedPlatform("restore_acl_snapshot"))
    }

    fn lock_directory_for_service(&self, dir: &Path) -> WinResult<()> {
        std::fs::create_dir_all(dir)
            .map_err(|e| WinError::InvalidArgument(format!("mkdir failed: {e}")))
    }

    fn query_service_health(&self) -> WinResult<ServiceHealthInfo> {
        Ok(ServiceHealthInfo {
            exists: false,
            state: "NonWindowsHost".to_string(),
            start_type: "N/A".to_string(),
            service_account: SERVICE_VIRTUAL_ACCOUNT.to_string(),
            binary_path: String::new(),
            dacl_sddl: None,
        })
    }

    fn install_and_harden_service(&self, _binary_path: &Path) -> WinResult<()> {
        Err(WinError::UnsupportedPlatform("install_and_harden_service"))
    }

    fn harden_service_security(&self) -> WinResult<()> {
        Err(WinError::UnsupportedPlatform("harden_service_security"))
    }

    fn uninstall_service(&self) -> WinResult<()> {
        Err(WinError::UnsupportedPlatform("uninstall_service"))
    }

    fn list_running_processes(&self) -> WinResult<Vec<RunningProcessInfo>> {
        Ok(Vec::new())
    }

    fn check_process_exit_code(&self, _pid: u32) -> WinResult<Option<u32>> {
        Ok(None)
    }

    fn current_caller_identity(&self) -> WinResult<CallerIdentity> {
        Ok(CallerIdentity {
            sid: "S-1-5-21-0-0-0-1000".to_string(),
            pid: std::process::id(),
            executable_path: std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string()),
            is_elevated: false,
            is_windows_admin: false,
        })
    }
}

pub fn load_or_create_entropy_file(path: &Path) -> WinResult<[u8; 32]> {
    if path.exists() {
        let data = std::fs::read(path)
            .map_err(|e| WinError::InvalidArgument(format!("read entropy failed: {e}")))?;
        if data.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&data);
            return Ok(out);
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| WinError::InvalidArgument(format!("mkdir entropy dir failed: {e}")))?;
    }
    let mut key = [0u8; 32];
    rand::fill(&mut key);
    std::fs::write(path, key)
        .map_err(|e| WinError::InvalidArgument(format!("write entropy failed: {e}")))?;
    Ok(key)
}
