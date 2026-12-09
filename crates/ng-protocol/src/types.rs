use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Operation scopes enforced on administrative IPC tokens.
/// Each authorization grant is cryptographically bound to a single scope,
/// caller SID, caller PID, and expiration timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationScope {
    FileProtectApply,
    FileProtectRemove,
    ProcessPolicyWrite,
    ChangePassword,
    SettingsWrite,
    RecoveryExecute,
    UninstallAuthorize,
}

impl OperationScope {
    /// Returns true if grants for this scope must be single-use (consumed on first valid request).
    pub fn is_single_use(self) -> bool {
        matches!(
            self,
            Self::FileProtectRemove
                | Self::ChangePassword
                | Self::RecoveryExecute
                | Self::UninstallAuthorize
        )
    }

    /// Default time-to-live in seconds for a granted token.
    pub fn default_ttl_secs(self) -> i64 {
        match self {
            Self::FileProtectApply | Self::ProcessPolicyWrite | Self::SettingsWrite => 300,
            Self::UninstallAuthorize => 120,
            Self::FileProtectRemove | Self::ChangePassword | Self::RecoveryExecute => 60,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FileProtectApply => "file_protect_apply",
            Self::FileProtectRemove => "file_protect_remove",
            Self::ProcessPolicyWrite => "process_policy_write",
            Self::ChangePassword => "change_password",
            Self::SettingsWrite => "settings_write",
            Self::RecoveryExecute => "recovery_execute",
            Self::UninstallAuthorize => "uninstall_authorize",
        }
    }
}

/// Standardized protocol error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ErrUnauthorized,
    ErrScopeMismatch,
    ErrInvalidCredentials,
    ErrRateLimited,
    ErrElevationRequired,
    ErrPathForbidden,
    ErrDbDegraded,
    ErrWin32Api,
    ErrNotInitialized,
    ErrAlreadyInitialized,
    ErrInvalidRequest,
    ErrNotFound,
    ErrInternal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win32_code: Option<u32>,
}

impl IpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retry_after_secs: None,
            win32_code: None,
        }
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self {
            code: ErrorCode::ErrRateLimited,
            message: format!(
                "Authentication temporarily locked. Retry after {retry_after_secs} seconds."
            ),
            retry_after_secs: Some(retry_after_secs),
            win32_code: None,
        }
    }
}

/// FileGuard NTFS protection modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionMode {
    /// Denies DELETE (and optionally parent FILE_DELETE_CHILD). Note: NTFS couples Delete & Rename.
    ProtectDeleteRename,
    /// Denies data/attribute writes while allowing read/execute.
    ProtectModify,
    /// Denies WRITE_DAC and WRITE_OWNER for non-admin principals.
    ProtectAcl,
    /// Combines Delete/Rename, Modify, and ACL change protections.
    FullProtection,
    /// Denies FILE_EXECUTE for Standard Users on selected executable targets.
    BlockExecute,
}

impl ProtectionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProtectDeleteRename => "protect_delete_rename",
            Self::ProtectModify => "protect_modify",
            Self::ProtectAcl => "protect_acl",
            Self::FullProtection => "full_protection",
            Self::BlockExecute => "block_execute",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "protect_delete_rename" => Some(Self::ProtectDeleteRename),
            "protect_modify" => Some(Self::ProtectModify),
            "protect_acl" => Some(Self::ProtectAcl),
            "full_protection" => Some(Self::FullProtection),
            "block_execute" => Some(Self::BlockExecute),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    File,
    Directory,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "file" => Some(Self::File),
            "directory" => Some(Self::Directory),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyStatus {
    Active,
    Degraded,
    RolledBack,
    Error,
}

impl PolicyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded => "degraded",
            Self::RolledBack => "rolled_back",
            Self::Error => "error",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "degraded" => Some(Self::Degraded),
            "rolled_back" => Some(Self::RolledBack),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppPolicyMode {
    MonitorOnly,
    AlertOnExit,
    BlockExecute,
}

impl AppPolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MonitorOnly => "monitor_only",
            Self::AlertOnExit => "alert_on_exit",
            Self::BlockExecute => "block_execute",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "monitor_only" => Some(Self::MonitorOnly),
            "alert_on_exit" => Some(Self::AlertOnExit),
            "block_execute" => Some(Self::BlockExecute),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Info,
    Warning,
    High,
    Critical,
}

impl AuditSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    Success,
    Denied,
    Failed,
    Alert,
}

impl AuditResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failed => "failed",
            Self::Alert => "alert",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "success" => Some(Self::Success),
            "denied" => Some(Self::Denied),
            "failed" => Some(Self::Failed),
            "alert" => Some(Self::Alert),
            _ => None,
        }
    }
}

/// Kernel-verified caller identity derived by `NGService` from the Named Pipe handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerIdentity {
    pub sid: String,
    pub pid: u32,
    pub executable_path: Option<String>,
    pub is_elevated: bool,
    pub is_windows_admin: bool,
}

/// Zeroizing wrapper for secret strings transported over the encrypted IPC channel.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(pub String);

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    pub command: IpcCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum IpcCommand {
    GetStatus,
    GetCompatibility,
    InitializeAdmin {
        password: SecretString,
    },
    RequestGrant {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<SecretString>,
        #[serde(skip_serializing_if = "Option::is_none")]
        recovery_key: Option<SecretString>,
        scope: OperationScope,
    },
    RevokeGrant {
        token: String,
    },
    ChangePassword {
        #[serde(skip_serializing_if = "Option::is_none")]
        current_password: Option<SecretString>,
        #[serde(skip_serializing_if = "Option::is_none")]
        recovery_key: Option<SecretString>,
        new_password: SecretString,
    },
    ListProtectedPaths,
    PreviewFilePolicy {
        path: String,
        mode: ProtectionMode,
        recursive: bool,
        protect_parent_delete_child: bool,
    },
    ApplyFilePolicy {
        path: String,
        mode: ProtectionMode,
        recursive: bool,
        protect_parent_delete_child: bool,
    },
    RemoveFilePolicy {
        policy_id: String,
        restore_original_acl: bool,
    },
    ListAclBackups {
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_id: Option<String>,
    },
    RollbackAclBackup {
        backup_id: String,
    },
    ListProtectedApps,
    UpsertProtectedApp {
        display_name: String,
        exe_path: String,
        policy_mode: AppPolicyMode,
        require_valid_signature: bool,
    },
    RemoveProtectedApp {
        app_id: String,
    },
    ListProcessEvents {
        limit: u32,
    },
    ListAuditEvents {
        limit: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        severity: Option<AuditSeverity>,
    },
    VerifyAuditChain,
    RunIntegrityCheck,
    GetSettings,
    UpdateSettings {
        settings: SettingsDto,
    },
    AuthorizeUninstall,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub request_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<IpcResponseData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcError>,
}

impl IpcResponse {
    pub fn ok(request_id: impl Into<String>, data: IpcResponseData) -> Self {
        Self {
            request_id: request_id.into(),
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(request_id: impl Into<String>, error: IpcError) -> Self {
        Self {
            request_id: request_id.into(),
            ok: false,
            data: None,
            error: Some(error),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum IpcResponseData {
    Status(ServiceStatusDto),
    Compatibility(SystemCompatibilityDto),
    InitAdmin(InitAdminResultDto),
    AuthGrant(AuthGrantDto),
    Ack { message: String },
    ProtectedPaths(Vec<ProtectedPathDto>),
    FilePolicyPreview(FileGuardPreviewDto),
    ProtectedPath(ProtectedPathDto),
    AclBackups(Vec<AclBackupDto>),
    ProtectedApps(Vec<ProtectedAppDto>),
    ProtectedApp(ProtectedAppDto),
    ProcessEvents(Vec<ProcessEventDto>),
    AuditEvents(Vec<AuditEventDto>),
    AuditVerify(AuditVerifyDto),
    IntegrityCheck(IntegrityCheckDto),
    Settings(SettingsDto),
    UninstallAuthorization(UninstallAuthorizationDto),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleHealthDto {
    pub name: String,
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusDto {
    pub version: String,
    pub initialized: bool,
    pub service_state: String,
    pub degraded: bool,
    pub tamper_alert: bool,
    pub uptime_secs: u64,
    pub file_guard: ModuleHealthDto,
    pub process_guard: ModuleHealthDto,
    pub tamper_guard: ModuleHealthDto,
    pub protected_path_count: u64,
    pub protected_app_count: u64,
    pub security_event_count: u64,
    pub last_integrity_check_utc: Option<DateTime<Utc>>,
    pub last_integrity_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfoDto {
    pub root_path: String,
    pub filesystem: String,
    pub supports_ntfs_acls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemCompatibilityDto {
    pub os_name: String,
    pub version: String,
    pub build_number: u32,
    pub ubr: u32,
    pub edition: String,
    pub architecture: String,
    pub is_supported: bool,
    pub is_windows_10_eos: bool,
    pub volumes: Vec<VolumeInfoDto>,
    pub secure_boot_status: String,
    pub bitlocker_status: String,
    pub warnings: Vec<String>,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitAdminResultDto {
    pub recovery_key: String,
    pub initialized_at_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthGrantDto {
    pub token: String,
    pub scope: OperationScope,
    pub single_use: bool,
    pub expires_at_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedPathDto {
    pub id: String,
    pub canonical_path: String,
    pub display_path: String,
    pub target_kind: TargetKind,
    pub mode: ProtectionMode,
    pub recursive: bool,
    pub protect_parent_delete_child: bool,
    pub enabled: bool,
    pub status: PolicyStatus,
    pub created_by_sid: String,
    pub created_at_utc: DateTime<Utc>,
    pub updated_at_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewItemDto {
    pub path: String,
    pub target_kind: TargetKind,
    pub current_owner_sid: String,
    pub current_dacl_sddl: String,
    pub proposed_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileGuardPreviewDto {
    pub canonical_path: String,
    pub target_kind: TargetKind,
    pub mode: ProtectionMode,
    pub filesystem: String,
    pub eligible: bool,
    pub affected_count: usize,
    pub warnings: Vec<String>,
    pub blocking_errors: Vec<String>,
    pub sample_items: Vec<PreviewItemDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclBackupDto {
    pub id: String,
    pub policy_id: String,
    pub object_path: String,
    pub is_parent_dir: bool,
    pub original_owner_sid: String,
    pub original_dacl_sddl: String,
    pub dacl_protected: bool,
    pub snapshot_sha256: String,
    pub captured_at_utc: DateTime<Utc>,
    pub restored_at_utc: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedAppDto {
    pub id: String,
    pub display_name: String,
    pub canonical_exe_path: String,
    pub expected_sha256: Option<String>,
    pub require_valid_signature: bool,
    pub policy_mode: AppPolicyMode,
    pub enabled: bool,
    pub created_at_utc: DateTime<Utc>,
    pub updated_at_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEventDto {
    pub timestamp_utc: DateTime<Utc>,
    pub pid: u32,
    pub exe_path: String,
    pub sha256: Option<String>,
    pub signature_status: String,
    pub event_kind: String,
    pub exit_code: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventDto {
    pub seq_no: i64,
    pub event_id: String,
    pub timestamp_utc: DateTime<Utc>,
    pub event_type: String,
    pub severity: AuditSeverity,
    pub actor_sid: String,
    pub actor_pid: Option<u32>,
    pub target: String,
    pub action: String,
    pub result: AuditResult,
    pub error_code: Option<String>,
    pub details_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyDto {
    pub valid: bool,
    pub checked_events: u64,
    pub first_broken_seq: Option<i64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityFindingDto {
    pub component: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityCheckDto {
    pub checked_at_utc: DateTime<Utc>,
    pub all_ok: bool,
    pub db_integrity_ok: bool,
    pub audit_chain_ok: bool,
    pub findings: Vec<IntegrityFindingDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsDto {
    pub theme: String,
    pub integrity_check_interval_secs: u64,
    pub process_exit_alerts_enabled: bool,
    pub audit_retention_max_rows: u64,
}

impl Default for SettingsDto {
    fn default() -> Self {
        Self {
            theme: "system".to_string(),
            integrity_check_interval_secs: 900,
            process_exit_alerts_enabled: true,
            audit_retention_max_rows: 50_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallAuthorizationDto {
    pub authorized: bool,
    pub authorization_ticket: String,
    pub expires_at_utc: DateTime<Utc>,
}
