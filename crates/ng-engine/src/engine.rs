use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use ng_core::audit::AuditInput;
use ng_core::auth::{Argon2Config, ScopedTokenManager};
use ng_core::db::{NewAclBackup, NewProtectedApp, NewProtectedPath, StateStore};
use ng_core::error::{CoreError, CoreResult};
use ng_core::fileguard_policy::{build_policy_warnings, deny_access_mask, validate_target_path};
use ng_core::hmac_util::{sha256_file_hex, sha256_hex, MasterKey};
use ng_core::APP_VERSION;
use ng_protocol::types::{
    AppPolicyMode, AuditResult, AuditSeverity, CallerIdentity, ErrorCode, FileGuardPreviewDto,
    IntegrityCheckDto, IntegrityFindingDto, IpcCommand, IpcError, IpcRequest, IpcResponse,
    IpcResponseData, ModuleHealthDto, OperationScope, PolicyStatus, PreviewItemDto,
    ProcessEventDto, ProtectionMode, ServiceStatusDto, TargetKind, UninstallAuthorizationDto,
};
use ng_win::traits::{AclSnapshot, WinPlatform};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const MAX_RECENT_PROCESS_EVENTS: usize = 200;

#[derive(Debug, Clone)]
pub struct EnginePaths {
    pub data_dir: PathBuf,
    pub install_dir: PathBuf,
}

impl EnginePaths {
    pub fn production_default() -> Self {
        Self {
            data_dir: PathBuf::from(r"C:\ProgramData\NEXUS Guard"),
            install_dir: PathBuf::from(r"C:\Program Files\NEXUS Guard"),
        }
    }

    pub fn from_data_dir(data_dir: impl Into<PathBuf>, install_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            install_dir: install_dir.into(),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("state.db")
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.data_dir.join("logs").join("audit.log")
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.data_dir.join("secrets")
    }

    pub fn entropy_path(&self) -> PathBuf {
        self.secrets_dir().join("entropy.key")
    }

    pub fn master_key_blob_path(&self) -> PathBuf {
        self.secrets_dir().join("master.dpapi")
    }

    pub fn acl_backups_dir(&self) -> PathBuf {
        self.data_dir.join("acl-backups")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBackupFile {
    pub backup_id: String,
    pub policy_id: String,
    pub snapshot: AclSnapshot,
    pub captured_at_utc: DateTime<Utc>,
    pub hmac_hex: String,
}

#[derive(Debug, Clone)]
struct TrackedProcess {
    pid: u32,
    app_name: String,
    exe_path: String,
    sha256: Option<String>,
    signature_status: String,
}

/// Core orchestrator for FileGuard, ProcessGuard, TamperGuard, Auth, Audit, and Recovery.
pub struct GuardEngine {
    platform: Arc<dyn WinPlatform>,
    store: Arc<StateStore>,
    master_key: MasterKey,
    tokens: ScopedTokenManager,
    paths: EnginePaths,
    started_at: Instant,
    tamper_alert: AtomicBool,
    last_integrity: Mutex<Option<IntegrityCheckDto>>,
    tracked_processes: Mutex<HashMap<u32, TrackedProcess>>,
    process_events: Mutex<VecDeque<ProcessEventDto>>,
    uninstall_tickets: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl GuardEngine {
    pub fn open(
        platform: Arc<dyn WinPlatform>,
        paths: EnginePaths,
        argon2_config: Argon2Config,
    ) -> CoreResult<Self> {
        fs::create_dir_all(&paths.data_dir)?;
        fs::create_dir_all(paths.acl_backups_dir())?;
        fs::create_dir_all(paths.secrets_dir())?;

        // Best-effort directory ACL lockdown on Windows (non-fatal in non-elevated dev tests)
        let _ = platform.lock_directory_for_service(&paths.secrets_dir());

        let master_key = load_or_create_master_key(platform.as_ref(), &paths)?;
        let store = Arc::new(StateStore::open_fail_safe(
            paths.db_path(),
            paths.audit_log_path(),
            master_key.clone(),
            argon2_config,
        )?);
        let degraded = store.is_degraded();

        let engine = Self {
            platform,
            store,
            master_key,
            tokens: ScopedTokenManager::new(),
            paths,
            started_at: Instant::now(),
            tamper_alert: AtomicBool::new(degraded),
            last_integrity: Mutex::new(None),
            tracked_processes: Mutex::new(HashMap::new()),
            process_events: Mutex::new(VecDeque::new()),
            uninstall_tickets: Mutex::new(HashMap::new()),
        };

        engine.register_self_baseline();
        Ok(engine)
    }

    pub fn store(&self) -> &Arc<StateStore> {
        &self.store
    }

    pub fn paths(&self) -> &EnginePaths {
        &self.paths
    }

    pub fn platform(&self) -> &Arc<dyn WinPlatform> {
        &self.platform
    }

    pub fn is_initialized(&self) -> bool {
        self.store.is_admin_initialized().unwrap_or(true)
    }

    fn register_self_baseline(&self) {
        if self.store.is_degraded() {
            return;
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Ok(hash) = sha256_file_hex(&exe) {
                let sig_ok = self
                    .platform
                    .verify_file_signature_offline(&exe)
                    .map(|r| r.valid)
                    .unwrap_or(false);
                let comp_name = exe
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "NGService.exe".to_string());
                let _ = self.store.upsert_integrity_baseline(
                    &comp_name,
                    &exe.display().to_string(),
                    &hash,
                    sig_ok,
                );
            }
        }
    }

    /// Central authenticated IPC command dispatcher.
    pub fn dispatch(&self, caller: &CallerIdentity, req: IpcRequest) -> IpcResponse {
        let req_id = req.request_id.clone();
        match self.dispatch_inner(caller, req) {
            Ok(data) => IpcResponse::ok(req_id, data),
            Err(err) => IpcResponse::err(req_id, err),
        }
    }

    fn dispatch_inner(
        &self,
        caller: &CallerIdentity,
        req: IpcRequest,
    ) -> Result<IpcResponseData, IpcError> {
        match req.command {
            IpcCommand::GetStatus => Ok(IpcResponseData::Status(self.build_status())),

            IpcCommand::GetCompatibility => {
                let compat = self
                    .platform
                    .get_system_compatibility()
                    .map_err(|e| IpcError::new(ErrorCode::ErrWin32Api, e.to_string()))?;
                Ok(IpcResponseData::Compatibility(compat))
            }

            IpcCommand::InitializeAdmin { password } => {
                let res = self.store.initialize_admin(password.expose());
                match res {
                    Ok((recovery_key, initialized_at_utc)) => {
                        let _ = self.store.record_audit(&AuditInput {
                            event_type: "auth.initialize".to_string(),
                            severity: AuditSeverity::High,
                            actor_sid: caller.sid.clone(),
                            actor_pid: Some(caller.pid),
                            target: "admin_credentials".to_string(),
                            action: "initialize_admin".to_string(),
                            result: AuditResult::Success,
                            error_code: None,
                            details: None,
                        });
                        Ok(IpcResponseData::InitAdmin(
                            ng_protocol::types::InitAdminResultDto {
                                recovery_key,
                                initialized_at_utc,
                            },
                        ))
                    }
                    Err(e) => {
                        let ipc = e.to_ipc_error();
                        let _ = self.store.record_audit(&AuditInput {
                            event_type: "auth.initialize".to_string(),
                            severity: AuditSeverity::Warning,
                            actor_sid: caller.sid.clone(),
                            actor_pid: Some(caller.pid),
                            target: "admin_credentials".to_string(),
                            action: "initialize_admin".to_string(),
                            result: AuditResult::Failed,
                            error_code: Some(format!("{:?}", ipc.code)),
                            details: None,
                        });
                        Err(ipc)
                    }
                }
            }

            IpcCommand::RequestGrant {
                password,
                recovery_key,
                scope,
            } => {
                let now = Utc::now();
                let verified = self.store.verify_admin_credentials(
                    password.as_ref().map(|s| s.expose()),
                    recovery_key.as_ref().map(|s| s.expose()),
                    now,
                );
                match verified {
                    Ok(()) => {
                        let grant = self
                            .tokens
                            .issue(caller, scope, now)
                            .map_err(|e| e.to_ipc_error())?;
                        let _ = self.store.record_audit(&AuditInput {
                            event_type: "auth.grant".to_string(),
                            severity: AuditSeverity::Info,
                            actor_sid: caller.sid.clone(),
                            actor_pid: Some(caller.pid),
                            target: scope.as_str().to_string(),
                            action: "request_grant".to_string(),
                            result: AuditResult::Success,
                            error_code: None,
                            details: Some(serde_json::json!({
                                "scope": scope.as_str(),
                                "single_use": grant.single_use,
                                "via_recovery_key": recovery_key.is_some(),
                            })),
                        });
                        Ok(IpcResponseData::AuthGrant(grant))
                    }
                    Err(e) => {
                        let ipc = e.to_ipc_error();
                        let _ = self.store.record_audit(&AuditInput {
                            event_type: "auth.grant".to_string(),
                            severity: AuditSeverity::High,
                            actor_sid: caller.sid.clone(),
                            actor_pid: Some(caller.pid),
                            target: scope.as_str().to_string(),
                            action: "request_grant".to_string(),
                            result: AuditResult::Denied,
                            error_code: Some(format!("{:?}", ipc.code)),
                            details: None,
                        });
                        Err(ipc)
                    }
                }
            }

            IpcCommand::RevokeGrant { token } => {
                let revoked = self
                    .tokens
                    .revoke(&token, caller)
                    .map_err(|e| e.to_ipc_error())?;
                Ok(IpcResponseData::Ack {
                    message: if revoked {
                        "Authorization session revoked.".to_string()
                    } else {
                        "No active session matched.".to_string()
                    },
                })
            }

            IpcCommand::ChangePassword {
                current_password,
                recovery_key,
                new_password,
            } => {
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::ChangePassword,
                )?;
                self.store
                    .change_admin_password(
                        current_password.as_ref().map(|s| s.expose()),
                        recovery_key.as_ref().map(|s| s.expose()),
                        new_password.expose(),
                        Utc::now(),
                    )
                    .map_err(|e| e.to_ipc_error())?;
                let _ = self.tokens.revoke_all();
                let _ = self.store.record_audit(&AuditInput {
                    event_type: "auth.change_password".to_string(),
                    severity: AuditSeverity::High,
                    actor_sid: caller.sid.clone(),
                    actor_pid: Some(caller.pid),
                    target: "admin_credentials".to_string(),
                    action: "change_password".to_string(),
                    result: AuditResult::Success,
                    error_code: None,
                    details: Some(serde_json::json!({
                        "via_recovery_key": recovery_key.is_some()
                    })),
                });
                Ok(IpcResponseData::Ack {
                    message: "Administrator password updated and active sessions invalidated."
                        .to_string(),
                })
            }

            IpcCommand::ListProtectedPaths => {
                let list = self
                    .store
                    .list_protected_paths()
                    .map_err(|e| e.to_ipc_error())?;
                Ok(IpcResponseData::ProtectedPaths(list))
            }

            IpcCommand::PreviewFilePolicy {
                path,
                mode,
                recursive,
                protect_parent_delete_child,
            } => {
                let preview =
                    self.preview_file_policy(&path, mode, recursive, protect_parent_delete_child);
                Ok(IpcResponseData::FilePolicyPreview(preview))
            }

            IpcCommand::ApplyFilePolicy {
                path,
                mode,
                recursive,
                protect_parent_delete_child,
            } => {
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::FileProtectApply,
                )?;
                let dto = self.apply_file_policy(
                    caller,
                    &path,
                    mode,
                    recursive,
                    protect_parent_delete_child,
                )?;
                Ok(IpcResponseData::ProtectedPath(dto))
            }

            IpcCommand::RemoveFilePolicy {
                policy_id,
                restore_original_acl,
            } => {
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::FileProtectRemove,
                )?;
                self.remove_file_policy(caller, &policy_id, restore_original_acl)?;
                Ok(IpcResponseData::Ack {
                    message: format!("Policy `{policy_id}` removed and permissions handled."),
                })
            }

            IpcCommand::ListAclBackups { policy_id } => {
                let list = self
                    .store
                    .list_acl_backups(policy_id.as_deref())
                    .map_err(|e| e.to_ipc_error())?;
                Ok(IpcResponseData::AclBackups(list))
            }

            IpcCommand::RollbackAclBackup { backup_id } => {
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::RecoveryExecute,
                )?;
                self.rollback_acl_backup(caller, &backup_id)?;
                Ok(IpcResponseData::Ack {
                    message: format!("ACL backup `{backup_id}` restored."),
                })
            }

            IpcCommand::ListProtectedApps => {
                let list = self
                    .store
                    .list_protected_apps()
                    .map_err(|e| e.to_ipc_error())?;
                Ok(IpcResponseData::ProtectedApps(list))
            }

            IpcCommand::UpsertProtectedApp {
                display_name,
                exe_path,
                policy_mode,
                require_valid_signature,
            } => {
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::ProcessPolicyWrite,
                )?;
                let app = self.upsert_protected_app(
                    caller,
                    &display_name,
                    &exe_path,
                    policy_mode,
                    require_valid_signature,
                )?;
                Ok(IpcResponseData::ProtectedApp(app))
            }

            IpcCommand::RemoveProtectedApp { app_id } => {
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::ProcessPolicyWrite,
                )?;
                let removed = self
                    .store
                    .remove_protected_app(&app_id)
                    .map_err(|e| e.to_ipc_error())?;
                let _ = self.store.record_audit(&AuditInput {
                    event_type: "processguard.remove_app".to_string(),
                    severity: AuditSeverity::Info,
                    actor_sid: caller.sid.clone(),
                    actor_pid: Some(caller.pid),
                    target: removed
                        .map(|a| a.canonical_exe_path)
                        .unwrap_or_else(|| app_id.clone()),
                    action: "remove_protected_app".to_string(),
                    result: AuditResult::Success,
                    error_code: None,
                    details: None,
                });
                Ok(IpcResponseData::Ack {
                    message: format!("Application policy `{app_id}` removed."),
                })
            }

            IpcCommand::ListProcessEvents { limit } => {
                let max = (limit as usize).clamp(1, MAX_RECENT_PROCESS_EVENTS);
                let events = self
                    .process_events
                    .lock()
                    .map(|q| q.iter().take(max).cloned().collect())
                    .unwrap_or_default();
                Ok(IpcResponseData::ProcessEvents(events))
            }

            IpcCommand::ListAuditEvents { limit, severity } => {
                let events = self
                    .store
                    .list_audit_events(limit, severity)
                    .map_err(|e| e.to_ipc_error())?;
                Ok(IpcResponseData::AuditEvents(events))
            }

            IpcCommand::VerifyAuditChain => {
                let res = self
                    .store
                    .verify_audit_chain()
                    .map_err(|e| e.to_ipc_error())?;
                Ok(IpcResponseData::AuditVerify(res))
            }

            IpcCommand::RunIntegrityCheck => {
                let report = self.run_integrity_check(caller);
                Ok(IpcResponseData::IntegrityCheck(report))
            }

            IpcCommand::GetSettings => {
                let s = self.store.get_settings().map_err(|e| e.to_ipc_error())?;
                Ok(IpcResponseData::Settings(s))
            }

            IpcCommand::UpdateSettings { settings } => {
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::SettingsWrite,
                )?;
                self.store
                    .update_settings(&settings)
                    .map_err(|e| e.to_ipc_error())?;
                let _ = self.store.record_audit(&AuditInput {
                    event_type: "settings.update".to_string(),
                    severity: AuditSeverity::Info,
                    actor_sid: caller.sid.clone(),
                    actor_pid: Some(caller.pid),
                    target: "app_settings".to_string(),
                    action: "update_settings".to_string(),
                    result: AuditResult::Success,
                    error_code: None,
                    details: Some(serde_json::json!({
                        "theme": settings.theme,
                        "integrity_interval_secs": settings.integrity_check_interval_secs
                    })),
                });
                Ok(IpcResponseData::Settings(settings))
            }

            IpcCommand::AuthorizeUninstall => {
                // Dual Authorization: BOTH Windows Administrator elevation AND valid NEXUS GUARD UninstallAuthorize grant
                if !caller.is_elevated || !caller.is_windows_admin {
                    let _ = self.store.record_audit(&AuditInput {
                        event_type: "service.uninstall_auth".to_string(),
                        severity: AuditSeverity::Critical,
                        actor_sid: caller.sid.clone(),
                        actor_pid: Some(caller.pid),
                        target: "NGService".to_string(),
                        action: "authorize_uninstall".to_string(),
                        result: AuditResult::Denied,
                        error_code: Some("ERR_ELEVATION_REQUIRED".to_string()),
                        details: None,
                    });
                    return Err(IpcError::new(
                        ErrorCode::ErrElevationRequired,
                        "Uninstall requires BOTH elevated Windows Administrator privileges and NEXUS GUARD authorization.",
                    ));
                }
                self.require_scope(
                    caller,
                    req.auth_token.as_deref(),
                    OperationScope::UninstallAuthorize,
                )?;

                let ticket = Uuid::new_v4().to_string();
                let expires_at = Utc::now() + Duration::seconds(120);
                if let Ok(mut guard) = self.uninstall_tickets.lock() {
                    guard.insert(ticket.clone(), expires_at);
                }

                let _ = self.store.record_audit(&AuditInput {
                    event_type: "service.uninstall_auth".to_string(),
                    severity: AuditSeverity::Critical,
                    actor_sid: caller.sid.clone(),
                    actor_pid: Some(caller.pid),
                    target: "NGService".to_string(),
                    action: "authorize_uninstall".to_string(),
                    result: AuditResult::Success,
                    error_code: None,
                    details: Some(serde_json::json!({
                        "expires_at_utc": expires_at.to_rfc3339()
                    })),
                });

                Ok(IpcResponseData::UninstallAuthorization(
                    UninstallAuthorizationDto {
                        authorized: true,
                        authorization_ticket: ticket,
                        expires_at_utc: expires_at,
                    },
                ))
            }
        }
    }

    fn require_scope(
        &self,
        caller: &CallerIdentity,
        auth_token: Option<&str>,
        required_scope: OperationScope,
    ) -> Result<(), IpcError> {
        let Some(tok) = auth_token else {
            let _ = self.store.record_audit(&AuditInput {
                event_type: "ipc.auth_missing".to_string(),
                severity: AuditSeverity::Warning,
                actor_sid: caller.sid.clone(),
                actor_pid: Some(caller.pid),
                target: required_scope.as_str().to_string(),
                action: "authorize_request".to_string(),
                result: AuditResult::Denied,
                error_code: Some("ERR_UNAUTHORIZED".to_string()),
                details: None,
            });
            return Err(IpcError::new(
                ErrorCode::ErrUnauthorized,
                format!(
                    "Operation requires NEXUS GUARD authorization scope `{}`.",
                    required_scope.as_str()
                ),
            ));
        };

        if let Err(err) = self
            .tokens
            .authorize(tok, caller, required_scope, Utc::now())
        {
            let ipc = err.to_ipc_error();
            let _ = self.store.record_audit(&AuditInput {
                event_type: "ipc.auth_rejected".to_string(),
                severity: AuditSeverity::High,
                actor_sid: caller.sid.clone(),
                actor_pid: Some(caller.pid),
                target: required_scope.as_str().to_string(),
                action: "authorize_request".to_string(),
                result: AuditResult::Denied,
                error_code: Some(format!("{:?}", ipc.code)),
                details: None,
            });
            return Err(ipc);
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // FileGuard
    // -----------------------------------------------------------------------

    pub fn preview_file_policy(
        &self,
        raw_path: &str,
        mode: ProtectionMode,
        recursive: bool,
        protect_parent_delete_child: bool,
    ) -> FileGuardPreviewDto {
        let mut blocking_errors = Vec::new();
        let canonical = match validate_target_path(raw_path) {
            Ok(p) => p,
            Err(err) => {
                blocking_errors.push(err.to_string());
                return FileGuardPreviewDto {
                    canonical_path: raw_path.to_string(),
                    target_kind: TargetKind::File,
                    mode,
                    filesystem: "Unknown".to_string(),
                    eligible: false,
                    affected_count: 0,
                    warnings: Vec::new(),
                    blocking_errors,
                    sample_items: Vec::new(),
                };
            }
        };

        match self.platform.inspect_path_acl(&canonical) {
            Ok(snap) => {
                let warnings = build_policy_warnings(
                    &snap.canonical_path,
                    snap.target_kind,
                    mode,
                    protect_parent_delete_child,
                );
                let action = format!(
                    "Deny mask 0x{:08X} ({}) for BUILTIN\\Users (recursive={recursive})",
                    deny_access_mask(mode, snap.target_kind),
                    mode.as_str()
                );
                FileGuardPreviewDto {
                    canonical_path: snap.canonical_path.clone(),
                    target_kind: snap.target_kind,
                    mode,
                    filesystem: snap.filesystem,
                    eligible: true,
                    affected_count: 1,
                    warnings,
                    blocking_errors,
                    sample_items: vec![PreviewItemDto {
                        path: snap.canonical_path,
                        target_kind: snap.target_kind,
                        current_owner_sid: snap.owner_sid,
                        current_dacl_sddl: snap.dacl_sddl,
                        proposed_action: action,
                    }],
                }
            }
            Err(err) => {
                blocking_errors.push(err.to_string());
                FileGuardPreviewDto {
                    canonical_path: canonical,
                    target_kind: TargetKind::File,
                    mode,
                    filesystem: "Unknown".to_string(),
                    eligible: false,
                    affected_count: 0,
                    warnings: Vec::new(),
                    blocking_errors,
                    sample_items: Vec::new(),
                }
            }
        }
    }

    fn apply_file_policy(
        &self,
        caller: &CallerIdentity,
        raw_path: &str,
        mode: ProtectionMode,
        recursive: bool,
        protect_parent_delete_child: bool,
    ) -> Result<ng_protocol::types::ProtectedPathDto, IpcError> {
        let canonical = validate_target_path(raw_path).map_err(|e| e.to_ipc_error())?;
        let pre = self
            .platform
            .inspect_path_acl(&canonical)
            .map_err(|e| IpcError::new(ErrorCode::ErrWin32Api, e.to_string()))?;

        let mask = deny_access_mask(mode, pre.target_kind);
        let snapshots = self
            .platform
            .apply_deny_acl(
                &pre.canonical_path,
                mask,
                recursive,
                protect_parent_delete_child,
            )
            .map_err(|e| IpcError::new(ErrorCode::ErrWin32Api, e.to_string()))?;

        let post_sddl_hash = self
            .platform
            .inspect_path_acl(&pre.canonical_path)
            .ok()
            .map(|s| sha256_hex(s.dacl_sddl.as_bytes()));

        let policy = match self.store.upsert_protected_path(&NewProtectedPath {
            canonical_path: pre.canonical_path.clone(),
            display_path: raw_path.to_string(),
            target_kind: pre.target_kind,
            mode,
            recursive,
            protect_parent_delete_child,
            applied_sddl_sha256: post_sddl_hash,
            created_by_sid: caller.sid.clone(),
        }) {
            Ok(p) => p,
            Err(err) => {
                // Atomic rollback of all applied NTFS ACLs if SQLite persistence failed
                for snap in snapshots.iter().rev() {
                    let _ = self.platform.restore_acl_snapshot(snap);
                }
                return Err(err.to_ipc_error());
            }
        };

        for snap in &snapshots {
            let backup_file = self.write_signed_backup_file(&policy.id, snap).ok();
            let _ = self.store.insert_acl_backup(&NewAclBackup {
                policy_id: policy.id.clone(),
                object_path: snap.canonical_path.clone(),
                is_parent_dir: snap.is_parent_dir,
                original_owner_sid: snap.owner_sid.clone(),
                original_dacl_sddl: snap.dacl_sddl.clone(),
                dacl_protected: snap.dacl_protected,
                backup_file_path: backup_file.map(|p| p.display().to_string()),
            });
        }

        let _ = self.store.record_audit(&AuditInput {
            event_type: "fileguard.apply".to_string(),
            severity: AuditSeverity::High,
            actor_sid: caller.sid.clone(),
            actor_pid: Some(caller.pid),
            target: policy.canonical_path.clone(),
            action: format!("apply_{}", mode.as_str()),
            result: AuditResult::Success,
            error_code: None,
            details: Some(serde_json::json!({
                "policy_id": policy.id,
                "backed_up_objects": snapshots.len(),
                "recursive": recursive,
            })),
        });

        Ok(policy)
    }

    fn remove_file_policy(
        &self,
        caller: &CallerIdentity,
        policy_id: &str,
        restore_original_acl: bool,
    ) -> Result<(), IpcError> {
        let policy = self
            .store
            .get_protected_path(policy_id)
            .map_err(|e| e.to_ipc_error())?
            .ok_or_else(|| {
                IpcError::new(
                    ErrorCode::ErrNotFound,
                    format!("Policy {policy_id} not found"),
                )
            })?;

        if restore_original_acl {
            let backups = self
                .store
                .list_acl_backups(Some(policy_id))
                .map_err(|e| e.to_ipc_error())?;
            for b in backups.into_iter().filter(|b| b.restored_at_utc.is_none()) {
                let snap = AclSnapshot {
                    canonical_path: b.object_path.clone(),
                    target_kind: policy.target_kind,
                    filesystem: "NTFS".to_string(),
                    is_parent_dir: b.is_parent_dir,
                    owner_sid: b.original_owner_sid.clone(),
                    dacl_sddl: b.original_dacl_sddl.clone(),
                    dacl_protected: b.dacl_protected,
                };
                self.platform
                    .restore_acl_snapshot(&snap)
                    .map_err(|e| IpcError::new(ErrorCode::ErrWin32Api, e.to_string()))?;
                let _ = self.store.mark_acl_backup_restored(&b.id);
            }
        }

        self.store
            .mark_protected_path_status(policy_id, PolicyStatus::RolledBack)
            .map_err(|e| e.to_ipc_error())?;

        let _ = self.store.record_audit(&AuditInput {
            event_type: "fileguard.remove".to_string(),
            severity: AuditSeverity::High,
            actor_sid: caller.sid.clone(),
            actor_pid: Some(caller.pid),
            target: policy.canonical_path,
            action: "remove_policy".to_string(),
            result: AuditResult::Success,
            error_code: None,
            details: Some(serde_json::json!({
                "policy_id": policy_id,
                "restored_original_acl": restore_original_acl
            })),
        });

        Ok(())
    }

    fn rollback_acl_backup(
        &self,
        caller: &CallerIdentity,
        backup_id: &str,
    ) -> Result<(), IpcError> {
        let b = self
            .store
            .get_acl_backup(backup_id)
            .map_err(|e| e.to_ipc_error())?
            .ok_or_else(|| {
                IpcError::new(
                    ErrorCode::ErrNotFound,
                    format!("ACL backup {backup_id} not found"),
                )
            })?;
        let snap = AclSnapshot {
            canonical_path: b.object_path.clone(),
            target_kind: TargetKind::File,
            filesystem: "NTFS".to_string(),
            is_parent_dir: b.is_parent_dir,
            owner_sid: b.original_owner_sid.clone(),
            dacl_sddl: b.original_dacl_sddl.clone(),
            dacl_protected: b.dacl_protected,
        };
        self.platform
            .restore_acl_snapshot(&snap)
            .map_err(|e| IpcError::new(ErrorCode::ErrWin32Api, e.to_string()))?;
        let _ = self.store.mark_acl_backup_restored(&b.id);
        let _ = self.store.record_audit(&AuditInput {
            event_type: "fileguard.rollback".to_string(),
            severity: AuditSeverity::High,
            actor_sid: caller.sid.clone(),
            actor_pid: Some(caller.pid),
            target: b.object_path,
            action: "rollback_acl_backup".to_string(),
            result: AuditResult::Success,
            error_code: None,
            details: Some(serde_json::json!({ "backup_id": backup_id })),
        });
        Ok(())
    }

    fn write_signed_backup_file(&self, policy_id: &str, snap: &AclSnapshot) -> CoreResult<PathBuf> {
        fs::create_dir_all(self.paths.acl_backups_dir())?;
        let backup_id = Uuid::new_v4().to_string();
        let captured_at_utc = Utc::now();
        let payload = format!(
            "{backup_id}|{policy_id}|{}|{}|{}|{}",
            snap.canonical_path, snap.owner_sid, snap.dacl_sddl, snap.dacl_protected
        );
        let hmac_hex = self
            .master_key
            .hmac_hex("NG_BACKUP_FILE_V1", payload.as_bytes())?;
        let file_obj = SignedBackupFile {
            backup_id: backup_id.clone(),
            policy_id: policy_id.to_string(),
            snapshot: snap.clone(),
            captured_at_utc,
            hmac_hex,
        };
        let path = self
            .paths
            .acl_backups_dir()
            .join(format!("{backup_id}.json"));
        fs::write(&path, serde_json::to_vec_pretty(&file_obj)?)?;
        Ok(path)
    }

    /// Emergency offline recovery: restores every signed SDDL backup file from `acl-backups/`.
    /// Works even when SQLite is corrupted or NGService is stopped in Safe Mode.
    pub fn recover_all_from_backup_files(
        &self,
        actor_sid: &str,
    ) -> CoreResult<(usize, Vec<String>)> {
        let mut restored = 0usize;
        let mut errors = Vec::new();
        let dir = self.paths.acl_backups_dir();
        if !dir.exists() {
            return Ok((0, errors));
        }

        let mut files: Vec<SignedBackupFile> = Vec::new();
        for entry in fs::read_dir(&dir)?.flatten() {
            if entry.path().extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match fs::read(entry.path())
                .ok()
                .and_then(|b| serde_json::from_slice::<SignedBackupFile>(&b).ok())
            {
                Some(bf) => {
                    let payload = format!(
                        "{}|{}|{}|{}|{}|{}",
                        bf.backup_id,
                        bf.policy_id,
                        bf.snapshot.canonical_path,
                        bf.snapshot.owner_sid,
                        bf.snapshot.dacl_sddl,
                        bf.snapshot.dacl_protected
                    );
                    if self.master_key.verify_hmac_hex(
                        "NG_BACKUP_FILE_V1",
                        payload.as_bytes(),
                        &bf.hmac_hex,
                    ) {
                        files.push(bf);
                    } else {
                        errors.push(format!(
                            "Backup file {} failed HMAC verification; skipped",
                            entry.path().display()
                        ));
                    }
                }
                None => {
                    errors.push(format!(
                        "Backup file {} is malformed JSON; skipped",
                        entry.path().display()
                    ));
                }
            }
        }

        // Restore in reverse chronological order so parent directories restore cleanly
        files.sort_by_key(|a| std::cmp::Reverse(a.captured_at_utc));
        for bf in files {
            match self.platform.restore_acl_snapshot(&bf.snapshot) {
                Ok(()) => restored += 1,
                Err(err) => errors.push(format!(
                    "Failed restoring {}: {err}",
                    bf.snapshot.canonical_path
                )),
            }
        }

        let _ = self.store.record_audit(&AuditInput {
            event_type: "recovery.offline_restore".to_string(),
            severity: AuditSeverity::Critical,
            actor_sid: actor_sid.to_string(),
            actor_pid: Some(std::process::id()),
            target: dir.display().to_string(),
            action: "recover_all_acls".to_string(),
            result: if errors.is_empty() {
                AuditResult::Success
            } else {
                AuditResult::Alert
            },
            error_code: None,
            details: Some(serde_json::json!({
                "restored_count": restored,
                "error_count": errors.len()
            })),
        });

        Ok((restored, errors))
    }

    // -----------------------------------------------------------------------
    // ProcessGuard
    // -----------------------------------------------------------------------

    fn upsert_protected_app(
        &self,
        caller: &CallerIdentity,
        display_name: &str,
        exe_path: &str,
        policy_mode: AppPolicyMode,
        require_valid_signature: bool,
    ) -> Result<ng_protocol::types::ProtectedAppDto, IpcError> {
        let canonical = validate_target_path(exe_path).map_err(|e| e.to_ipc_error())?;
        let sha256 = sha256_file_hex(Path::new(&canonical)).ok();

        if policy_mode == AppPolicyMode::BlockExecute {
            // Apply NTFS FILE_EXECUTE Deny ACL for Standard Users with full backup/rollback support
            let _ = self.apply_file_policy(
                caller,
                &canonical,
                ProtectionMode::BlockExecute,
                false,
                false,
            )?;
        }

        let dto = self
            .store
            .upsert_protected_app(&NewProtectedApp {
                display_name: display_name.trim().to_string(),
                canonical_exe_path: canonical.clone(),
                expected_sha256: sha256,
                require_valid_signature,
                policy_mode,
                created_by_sid: caller.sid.clone(),
            })
            .map_err(|e| e.to_ipc_error())?;

        let _ = self.store.record_audit(&AuditInput {
            event_type: "processguard.upsert_app".to_string(),
            severity: AuditSeverity::Info,
            actor_sid: caller.sid.clone(),
            actor_pid: Some(caller.pid),
            target: canonical,
            action: format!("policy_{}", policy_mode.as_str()),
            result: AuditResult::Success,
            error_code: None,
            details: Some(serde_json::json!({ "display_name": display_name })),
        });

        Ok(dto)
    }

    /// Low-overhead ProcessGuard monitoring tick (runs at calm 5-second cadence, never auto-restarts apps).
    pub fn poll_tracked_processes_once(&self) {
        let Ok(apps) = self.store.list_protected_apps() else {
            return;
        };
        if apps.is_empty() {
            return;
        }
        let Ok(running) = self.platform.list_running_processes() else {
            return;
        };

        let mut running_map: HashMap<u32, String> = HashMap::new();
        for p in running {
            running_map.insert(p.pid, p.exe_path);
        }

        let Ok(mut tracked) = self.tracked_processes.lock() else {
            return;
        };

        // 1. Register newly observed protected app processes
        for app in &apps {
            if app.policy_mode == AppPolicyMode::BlockExecute {
                continue;
            }
            for (&pid, exe_path) in &running_map {
                if exe_path.eq_ignore_ascii_case(&app.canonical_exe_path)
                    && !tracked.contains_key(&pid)
                {
                    let sha = sha256_file_hex(Path::new(exe_path)).ok();
                    let sig = self
                        .platform
                        .verify_file_signature_offline(Path::new(exe_path))
                        .map(|r| r.status)
                        .unwrap_or_else(|_| "unknown".to_string());

                    let hash_mismatch = match (&app.expected_sha256, &sha) {
                        (Some(exp), Some(act)) => !exp.eq_ignore_ascii_case(act),
                        _ => false,
                    };
                    if hash_mismatch {
                        let _ = self.store.record_audit(&AuditInput {
                            event_type: "processguard.hash_mismatch".to_string(),
                            severity: AuditSeverity::Critical,
                            actor_sid: "NT SERVICE\\NGService".to_string(),
                            actor_pid: Some(pid),
                            target: exe_path.clone(),
                            action: "verify_process_identity".to_string(),
                            result: AuditResult::Alert,
                            error_code: None,
                            details: Some(serde_json::json!({ "app_name": app.display_name })),
                        });
                    }

                    tracked.insert(
                        pid,
                        TrackedProcess {
                            pid,
                            app_name: app.display_name.clone(),
                            exe_path: exe_path.clone(),
                            sha256: sha.clone(),
                            signature_status: sig.clone(),
                        },
                    );
                    self.push_process_event(ProcessEventDto {
                        timestamp_utc: Utc::now(),
                        pid,
                        exe_path: exe_path.clone(),
                        sha256: sha,
                        signature_status: sig,
                        event_kind: "started".to_string(),
                        exit_code: None,
                        detail: format!(
                            "Protected application `{}` observed running.",
                            app.display_name
                        ),
                    });
                }
            }
        }

        // 2. Detect terminated or crashed tracked processes (never creates restart loops)
        let vanished: Vec<u32> = tracked
            .keys()
            .copied()
            .filter(|pid| !running_map.contains_key(pid))
            .collect();

        for pid in vanished {
            if let Some(tp) = tracked.remove(&pid) {
                let exit_code = self.platform.check_process_exit_code(pid).ok().flatten();
                let is_crash_or_unexpected = exit_code.map(|c| c != 0).unwrap_or(true);
                let event_kind = if is_crash_or_unexpected {
                    "unexpected_exit_or_crash"
                } else {
                    "normal_exit"
                };

                self.push_process_event(ProcessEventDto {
                    timestamp_utc: Utc::now(),
                    pid: tp.pid,
                    exe_path: tp.exe_path.clone(),
                    sha256: tp.sha256.clone(),
                    signature_status: tp.signature_status.clone(),
                    event_kind: event_kind.to_string(),
                    exit_code,
                    detail: format!(
                        "Protected application `{}` exited (code={:?}).",
                        tp.app_name, exit_code
                    ),
                });

                let _ = self.store.record_audit(&AuditInput {
                    event_type: format!("processguard.{event_kind}"),
                    severity: if is_crash_or_unexpected {
                        AuditSeverity::High
                    } else {
                        AuditSeverity::Info
                    },
                    actor_sid: "NT SERVICE\\NGService".to_string(),
                    actor_pid: Some(tp.pid),
                    target: tp.exe_path,
                    action: event_kind.to_string(),
                    result: if is_crash_or_unexpected {
                        AuditResult::Alert
                    } else {
                        AuditResult::Success
                    },
                    error_code: exit_code.map(|c| format!("0x{c:08X}")),
                    details: Some(serde_json::json!({ "app_name": tp.app_name })),
                });
            }
        }
    }

    fn push_process_event(&self, event: ProcessEventDto) {
        if let Ok(mut q) = self.process_events.lock() {
            q.push_front(event);
            while q.len() > MAX_RECENT_PROCESS_EVENTS {
                q.pop_back();
            }
        }
    }

    // -----------------------------------------------------------------------
    // TamperGuard & Status
    // -----------------------------------------------------------------------

    pub fn handle_tamper_signal(&self, source: &str, target: &str, detail: &str) {
        self.tamper_alert.store(true, Ordering::SeqCst);
        let _ = self.store.record_audit(&AuditInput {
            event_type: "tamperguard.signal".to_string(),
            severity: AuditSeverity::Critical,
            actor_sid: "NT SERVICE\\NGService".to_string(),
            actor_pid: None,
            target: target.to_string(),
            action: source.to_string(),
            result: AuditResult::Alert,
            error_code: None,
            details: Some(serde_json::json!({ "detail": detail })),
        });
    }

    pub fn run_integrity_check(&self, caller: &CallerIdentity) -> IntegrityCheckDto {
        let mut findings = Vec::new();
        let db_report = self.store.verify_integrity();

        findings.push(IntegrityFindingDto {
            component: "sqlite_database".to_string(),
            ok: db_report.sqlite_integrity_ok && db_report.hmac_integrity_ok,
            detail: if db_report.sqlite_integrity_ok && db_report.hmac_integrity_ok {
                "SQLite PRAGMA integrity_check and row HMACs verified.".to_string()
            } else {
                db_report.issues.join("; ")
            },
        });

        findings.push(IntegrityFindingDto {
            component: "audit_hash_chain".to_string(),
            ok: db_report.audit_chain.valid,
            detail: db_report.audit_chain.message.clone(),
        });

        if let Ok(baselines) = self.store.list_integrity_baselines() {
            for b in baselines {
                let actual = sha256_file_hex(Path::new(&b.canonical_path));
                let ok = actual
                    .as_ref()
                    .map(|h| h.eq_ignore_ascii_case(&b.expected_sha256))
                    .unwrap_or(false);
                findings.push(IntegrityFindingDto {
                    component: format!("binary:{}", b.component_name),
                    ok,
                    detail: if ok {
                        format!("SHA-256 baseline verified ({})", b.canonical_path)
                    } else {
                        format!("Binary hash mismatch or unreadable: {}", b.canonical_path)
                    },
                });
            }
        }

        if let Ok(svc) = self.platform.query_service_health() {
            findings.push(IntegrityFindingDto {
                component: "windows_service".to_string(),
                ok: !svc.exists || svc.state == "Running" || svc.state == "NonWindowsHost",
                detail: format!(
                    "Service exists={}, state={}, account={}",
                    svc.exists, svc.state, svc.service_account
                ),
            });
        }

        let all_ok = findings.iter().all(|f| f.ok);
        if !all_ok {
            self.tamper_alert.store(true, Ordering::SeqCst);
        }

        let dto = IntegrityCheckDto {
            checked_at_utc: Utc::now(),
            all_ok,
            db_integrity_ok: db_report.sqlite_integrity_ok && db_report.hmac_integrity_ok,
            audit_chain_ok: db_report.audit_chain.valid,
            findings,
        };

        if let Ok(mut guard) = self.last_integrity.lock() {
            *guard = Some(dto.clone());
        }

        let _ = self.store.record_audit(&AuditInput {
            event_type: "tamperguard.integrity_check".to_string(),
            severity: if all_ok {
                AuditSeverity::Info
            } else {
                AuditSeverity::Critical
            },
            actor_sid: caller.sid.clone(),
            actor_pid: Some(caller.pid),
            target: "system_integrity".to_string(),
            action: "run_integrity_check".to_string(),
            result: if all_ok {
                AuditResult::Success
            } else {
                AuditResult::Alert
            },
            error_code: None,
            details: Some(serde_json::json!({ "all_ok": all_ok })),
        });

        dto
    }

    pub fn build_status(&self) -> ServiceStatusDto {
        let degraded = self.store.is_degraded();
        let tamper_alert = self.tamper_alert.load(Ordering::SeqCst);
        let protected_path_count = self
            .store
            .list_protected_paths()
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        let protected_app_count = self
            .store
            .list_protected_apps()
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        let security_event_count = self.store.count_security_events().unwrap_or(0);
        let (last_integrity_check_utc, last_integrity_ok) = self
            .last_integrity
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|i| (Some(i.checked_at_utc), Some(i.all_ok))))
            .unwrap_or((None, None));

        ServiceStatusDto {
            version: APP_VERSION.to_string(),
            initialized: self.is_initialized(),
            service_state: if degraded {
                "Degraded".to_string()
            } else {
                "Running".to_string()
            },
            degraded,
            tamper_alert,
            uptime_secs: self.started_at.elapsed().as_secs(),
            file_guard: ModuleHealthDto {
                name: "NG FileGuard".to_string(),
                state: if degraded {
                    "FailSafe".to_string()
                } else {
                    "Active".to_string()
                },
                detail: format!("{protected_path_count} active path policies"),
            },
            process_guard: ModuleHealthDto {
                name: "NG ProcessGuard".to_string(),
                state: "Active".to_string(),
                detail: format!("{protected_app_count} application policies tracked"),
            },
            tamper_guard: ModuleHealthDto {
                name: "NG TamperGuard".to_string(),
                state: if tamper_alert {
                    "Alert".to_string()
                } else {
                    "Active".to_string()
                },
                detail: if tamper_alert {
                    "Tamper or integrity anomaly detected — inspect Audit Logs".to_string()
                } else {
                    "Event-driven monitoring nominal".to_string()
                },
            },
            protected_path_count,
            protected_app_count,
            security_event_count,
            last_integrity_check_utc,
            last_integrity_ok,
        }
    }
}

fn load_or_create_master_key(
    platform: &dyn WinPlatform,
    paths: &EnginePaths,
) -> CoreResult<MasterKey> {
    let blob_path = paths.master_key_blob_path();
    let entropy_path = paths.entropy_path();
    if blob_path.exists() {
        let encrypted = fs::read(&blob_path)?;
        let plain = platform
            .unprotect_secret_blob(&encrypted, &entropy_path)
            .map_err(|e| CoreError::Crypto(format!("DPAPI unprotect master key failed: {e}")))?;
        if plain.len() != 32 {
            return Err(CoreError::Crypto(
                "Recovered master key has invalid byte length".to_string(),
            ));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&plain);
        return Ok(MasterKey::from_bytes(bytes));
    }

    let key = MasterKey::generate();
    let encrypted = platform
        .protect_secret_blob(key.as_bytes(), &entropy_path)
        .map_err(|e| CoreError::Crypto(format!("DPAPI protect master key failed: {e}")))?;
    fs::write(&blob_path, encrypted)?;
    Ok(key)
}
