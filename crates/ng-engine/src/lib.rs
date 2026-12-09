#![forbid(unsafe_code)]

//! NEXUS GUARD 1.0 guard orchestration engine (FileGuard, ProcessGuard, TamperGuard).

pub mod engine;

use ng_core::APP_VERSION;

pub fn engine_banner() -> String {
    format!("NEXUS GUARD Engine v{APP_VERSION}")
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use ng_core::auth::Argon2Config;
    use ng_protocol::types::{
        AppPolicyMode, CallerIdentity, ErrorCode, IpcCommand, IpcRequest, IpcResponseData,
        OperationScope, ProtectionMode, SecretString, SystemCompatibilityDto, TargetKind,
    };
    use ng_win::traits::{
        AclSnapshot, RunningProcessInfo, ServiceHealthInfo, SignatureReport, WinPlatform,
    };
    use ng_win::{WinError, WinResult};
    use uuid::Uuid;

    use crate::engine::{EnginePaths, GuardEngine};

    use super::*;

    /// Deterministic mock platform strictly for cross-platform unit tests of GuardEngine state machines.
    struct MockWinPlatform {
        acls: Mutex<HashMap<String, AclSnapshot>>,
        processes: Mutex<Vec<RunningProcessInfo>>,
        exit_codes: Mutex<HashMap<u32, u32>>,
    }

    impl MockWinPlatform {
        fn new() -> Self {
            let mut acls = HashMap::new();
            acls.insert(
                r"C:\Work\Secret.docx".to_string(),
                AclSnapshot {
                    canonical_path: r"C:\Work\Secret.docx".to_string(),
                    target_kind: TargetKind::File,
                    filesystem: "NTFS".to_string(),
                    is_parent_dir: false,
                    owner_sid: "S-1-5-21-1001".to_string(),
                    dacl_sddl: "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)".to_string(),
                    dacl_protected: false,
                },
            );
            acls.insert(
                r"C:\Tools\BlockedApp.exe".to_string(),
                AclSnapshot {
                    canonical_path: r"C:\Tools\BlockedApp.exe".to_string(),
                    target_kind: TargetKind::File,
                    filesystem: "NTFS".to_string(),
                    is_parent_dir: false,
                    owner_sid: "S-1-5-21-1001".to_string(),
                    dacl_sddl: "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;RX;;;BU)".to_string(),
                    dacl_protected: false,
                },
            );
            Self {
                acls: Mutex::new(acls),
                processes: Mutex::new(Vec::new()),
                exit_codes: Mutex::new(HashMap::new()),
            }
        }
    }

    impl WinPlatform for MockWinPlatform {
        fn get_system_compatibility(&self) -> WinResult<SystemCompatibilityDto> {
            Ok(SystemCompatibilityDto {
                os_name: "Windows 11 Pro".to_string(),
                version: "10.0.26100.0".to_string(),
                build_number: 26100,
                ubr: 0,
                edition: "Pro".to_string(),
                architecture: "x64".to_string(),
                is_supported: true,
                is_windows_10_eos: false,
                volumes: Vec::new(),
                secure_boot_status: "Enabled".to_string(),
                bitlocker_status: "Enabled".to_string(),
                warnings: Vec::new(),
                recommendations: Vec::new(),
            })
        }

        fn protect_secret_blob(
            &self,
            plaintext: &[u8],
            _entropy_path: &Path,
        ) -> WinResult<Vec<u8>> {
            Ok(plaintext.iter().map(|b| b ^ 0xA5).collect())
        }

        fn unprotect_secret_blob(
            &self,
            ciphertext: &[u8],
            _entropy_path: &Path,
        ) -> WinResult<Vec<u8>> {
            Ok(ciphertext.iter().map(|b| b ^ 0xA5).collect())
        }

        fn verify_file_signature_offline(&self, _path: &Path) -> WinResult<SignatureReport> {
            Ok(SignatureReport {
                status: "trusted".to_string(),
                valid: true,
                detail: "mock trusted".to_string(),
            })
        }

        fn inspect_path_acl(&self, path: &str) -> WinResult<AclSnapshot> {
            self.acls
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| WinError::InvalidArgument(format!("path not found: {path}")))
        }

        fn apply_deny_acl(
            &self,
            path: &str,
            deny_mask: u32,
            _recursive: bool,
            _protect_parent_delete_child: bool,
        ) -> WinResult<Vec<AclSnapshot>> {
            let mut guard = self.acls.lock().unwrap();
            let orig = guard
                .get(path)
                .cloned()
                .ok_or_else(|| WinError::InvalidArgument(format!("missing: {path}")))?;
            let mut updated = orig.clone();
            updated.dacl_sddl = format!("D:(D;;0x{deny_mask:08X};;;BU){}", orig.dacl_sddl);
            guard.insert(path.to_string(), updated);
            Ok(vec![orig])
        }

        fn restore_acl_snapshot(&self, snapshot: &AclSnapshot) -> WinResult<()> {
            self.acls
                .lock()
                .unwrap()
                .insert(snapshot.canonical_path.clone(), snapshot.clone());
            Ok(())
        }

        fn lock_directory_for_service(&self, _dir: &Path) -> WinResult<()> {
            Ok(())
        }

        fn query_service_health(&self) -> WinResult<ServiceHealthInfo> {
            Ok(ServiceHealthInfo {
                exists: true,
                state: "Running".to_string(),
                start_type: "Auto".to_string(),
                service_account: r"NT SERVICE\NGService".to_string(),
                binary_path: r"C:\Program Files\NEXUS Guard\NGService.exe".to_string(),
                dacl_sddl: Some("D:...".to_string()),
            })
        }

        fn install_and_harden_service(&self, _binary_path: &Path) -> WinResult<()> {
            Ok(())
        }

        fn harden_service_security(&self) -> WinResult<()> {
            Ok(())
        }

        fn uninstall_service(&self) -> WinResult<()> {
            Ok(())
        }

        fn list_running_processes(&self) -> WinResult<Vec<RunningProcessInfo>> {
            Ok(self.processes.lock().unwrap().clone())
        }

        fn check_process_exit_code(&self, pid: u32) -> WinResult<Option<u32>> {
            Ok(self.exit_codes.lock().unwrap().get(&pid).copied())
        }

        fn current_caller_identity(&self) -> WinResult<CallerIdentity> {
            Ok(CallerIdentity {
                sid: "S-1-5-21-500".to_string(),
                pid: 1000,
                executable_path: None,
                is_elevated: true,
                is_windows_admin: true,
            })
        }
    }

    fn standard_caller() -> CallerIdentity {
        CallerIdentity {
            sid: "S-1-5-21-1001".to_string(),
            pid: 5555,
            executable_path: Some(r"C:\Program Files\NEXUS Guard\NGTray.exe".to_string()),
            is_elevated: false,
            is_windows_admin: false,
        }
    }

    fn elevated_admin_caller() -> CallerIdentity {
        CallerIdentity {
            sid: "S-1-5-21-500".to_string(),
            pid: 7777,
            executable_path: Some(r"C:\Program Files\NEXUS Guard\ngctl.exe".to_string()),
            is_elevated: true,
            is_windows_admin: true,
        }
    }

    #[test]
    fn banner_contains_version() {
        assert!(engine_banner().contains("1.0.0"));
    }

    #[test]
    fn full_ipc_security_lifecycle_fileguard_processguard_and_uninstall_dual_auth() {
        let tmp = std::env::temp_dir().join(format!("ng_engine_ephemeral_{}", Uuid::new_v4()));
        let mock = Arc::new(MockWinPlatform::new());
        let engine = GuardEngine::open(
            mock.clone(),
            EnginePaths::from_data_dir(&tmp, &tmp),
            Argon2Config::fast_for_tests(),
        )
        .expect("open engine");

        let std_user = standard_caller();
        let admin = elevated_admin_caller();

        // 1. Initialize Admin password
        let init_resp = engine.dispatch(
            &admin,
            IpcRequest {
                request_id: "1".to_string(),
                auth_token: None,
                command: IpcCommand::InitializeAdmin {
                    password: SecretString::new("NexusAdmin!2026"),
                },
            },
        );
        assert!(init_resp.ok);

        // 2. Unauthorized FileGuard apply is REJECTED
        let unauth = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "2".to_string(),
                auth_token: None,
                command: IpcCommand::ApplyFilePolicy {
                    path: r"C:\Work\Secret.docx".to_string(),
                    mode: ProtectionMode::FullProtection,
                    recursive: false,
                    protect_parent_delete_child: false,
                },
            },
        );
        assert!(!unauth.ok);
        assert_eq!(unauth.error.unwrap().code, ErrorCode::ErrUnauthorized);

        // 3. Invalid password rejected
        let bad_auth = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "3".to_string(),
                auth_token: None,
                command: IpcCommand::RequestGrant {
                    password: Some(SecretString::new("WrongPass!0000")),
                    recovery_key: None,
                    scope: OperationScope::FileProtectApply,
                },
            },
        );
        assert!(!bad_auth.ok);
        assert_eq!(
            bad_auth.error.unwrap().code,
            ErrorCode::ErrInvalidCredentials
        );

        // 4. Valid auth grants ONLY FileProtectApply
        let grant_resp = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "4".to_string(),
                auth_token: None,
                command: IpcCommand::RequestGrant {
                    password: Some(SecretString::new("NexusAdmin!2026")),
                    recovery_key: None,
                    scope: OperationScope::FileProtectApply,
                },
            },
        );
        let apply_token = match grant_resp.data {
            Some(IpcResponseData::AuthGrant(g)) => g.token,
            other => panic!("expected AuthGrant, got {other:?}"),
        };

        // Reusing FileProtectApply token for FileProtectRemove must FAIL with ErrScopeMismatch
        let wrong_scope = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "5".to_string(),
                auth_token: Some(apply_token.clone()),
                command: IpcCommand::RemoveFilePolicy {
                    policy_id: "any".to_string(),
                    restore_original_acl: true,
                },
            },
        );
        assert!(!wrong_scope.ok);
        assert_eq!(wrong_scope.error.unwrap().code, ErrorCode::ErrScopeMismatch);

        // 5. Dry-Run Preview shows honest Office & NTFS Delete+Rename warnings
        let prev = engine.preview_file_policy(
            r"C:\Work\Secret.docx",
            ProtectionMode::FullProtection,
            false,
            false,
        );
        assert!(prev.eligible);
        assert!(prev.warnings.iter().any(|w| w.contains("Word/Excel")));

        // 6. Apply FileGuard policy -> verify ACL modified and signed backup file written
        let apply_resp = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "6".to_string(),
                auth_token: Some(apply_token),
                command: IpcCommand::ApplyFilePolicy {
                    path: r"C:\Work\Secret.docx".to_string(),
                    mode: ProtectionMode::FullProtection,
                    recursive: false,
                    protect_parent_delete_child: false,
                },
            },
        );
        assert!(apply_resp.ok);
        let modified_acl = mock.inspect_path_acl(r"C:\Work\Secret.docx").unwrap();
        assert!(modified_acl.dacl_sddl.starts_with("D:(D;;"));

        // 7. ProcessGuard crash detection
        let pg_grant = engine.dispatch(
            &admin,
            IpcRequest {
                request_id: "7".to_string(),
                auth_token: None,
                command: IpcCommand::RequestGrant {
                    password: Some(SecretString::new("NexusAdmin!2026")),
                    recovery_key: None,
                    scope: OperationScope::ProcessPolicyWrite,
                },
            },
        );
        let pg_tok = match pg_grant.data {
            Some(IpcResponseData::AuthGrant(g)) => g.token,
            _ => panic!("expected grant"),
        };
        let app_resp = engine.dispatch(
            &admin,
            IpcRequest {
                request_id: "8".to_string(),
                auth_token: Some(pg_tok),
                command: IpcCommand::UpsertProtectedApp {
                    display_name: "Critical App".to_string(),
                    exe_path: r"C:\Tools\BlockedApp.exe".to_string(),
                    policy_mode: AppPolicyMode::AlertOnExit,
                    require_valid_signature: false,
                },
            },
        );
        assert!(app_resp.ok);

        mock.processes.lock().unwrap().push(RunningProcessInfo {
            pid: 9001,
            exe_path: r"C:\Tools\BlockedApp.exe".to_string(),
            sha256: None,
        });
        engine.poll_tracked_processes_once();
        mock.processes.lock().unwrap().clear();
        mock.exit_codes.lock().unwrap().insert(9001, 0xC000_0005); // Access violation crash
        engine.poll_tracked_processes_once();

        let ev_resp = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "9".to_string(),
                auth_token: None,
                command: IpcCommand::ListProcessEvents { limit: 10 },
            },
        );
        let evs = match ev_resp.data {
            Some(IpcResponseData::ProcessEvents(v)) => v,
            _ => panic!("expected process events"),
        };
        assert_eq!(evs[0].event_kind, "unexpected_exit_or_crash");
        assert_eq!(evs[0].exit_code, Some(0xC000_0005));

        // 8. Dual-Auth Uninstall: Standard User with valid NEXUS GUARD password MUST STILL BE REJECTED (not elevated Windows Admin)
        let std_uninst_grant = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "10".to_string(),
                auth_token: None,
                command: IpcCommand::RequestGrant {
                    password: Some(SecretString::new("NexusAdmin!2026")),
                    recovery_key: None,
                    scope: OperationScope::UninstallAuthorize,
                },
            },
        );
        let std_uninst_tok = match std_uninst_grant.data {
            Some(IpcResponseData::AuthGrant(g)) => g.token,
            _ => panic!("expected grant"),
        };
        let denied_uninst = engine.dispatch(
            &std_user,
            IpcRequest {
                request_id: "11".to_string(),
                auth_token: Some(std_uninst_tok),
                command: IpcCommand::AuthorizeUninstall,
            },
        );
        assert!(!denied_uninst.ok);
        assert_eq!(
            denied_uninst.error.unwrap().code,
            ErrorCode::ErrElevationRequired
        );

        // Elevated Admin WITHOUT NEXUS GUARD token is also rejected
        let admin_no_tok = engine.dispatch(
            &admin,
            IpcRequest {
                request_id: "12".to_string(),
                auth_token: None,
                command: IpcCommand::AuthorizeUninstall,
            },
        );
        assert!(!admin_no_tok.ok);

        // Elevated Admin WITH valid NEXUS GUARD UninstallAuthorize token SUCCEEDS
        let admin_uninst_grant = engine.dispatch(
            &admin,
            IpcRequest {
                request_id: "13".to_string(),
                auth_token: None,
                command: IpcCommand::RequestGrant {
                    password: Some(SecretString::new("NexusAdmin!2026")),
                    recovery_key: None,
                    scope: OperationScope::UninstallAuthorize,
                },
            },
        );
        let admin_uninst_tok = match admin_uninst_grant.data {
            Some(IpcResponseData::AuthGrant(g)) => g.token,
            _ => panic!("expected grant"),
        };
        let ok_uninst = engine.dispatch(
            &admin,
            IpcRequest {
                request_id: "14".to_string(),
                auth_token: Some(admin_uninst_tok),
                command: IpcCommand::AuthorizeUninstall,
            },
        );
        assert!(ok_uninst.ok);

        // 9. Offline Recovery from signed backup files restores original SDDL 100%
        let (restored, errs) = engine
            .recover_all_from_backup_files("S-1-5-21-500")
            .expect("recover");
        assert_eq!(restored, 1);
        assert!(errs.is_empty());
        let restored_acl = mock.inspect_path_acl(r"C:\Work\Secret.docx").unwrap();
        assert_eq!(
            restored_acl.dacl_sddl,
            "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)"
        );

        // 10. Full Integrity Check & Audit Chain pass
        let ic = engine.run_integrity_check(&admin);
        assert!(ic.all_ok);
        assert!(ic.db_integrity_ok);
        assert!(ic.audit_chain_ok);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
