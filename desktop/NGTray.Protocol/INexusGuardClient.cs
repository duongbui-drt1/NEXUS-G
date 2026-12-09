namespace NexusGuard.Protocol;

public interface INexusGuardClient
{
    Task<ServiceStatusDto> GetStatusAsync(CancellationToken ct = default);
    Task<SystemCompatibilityDto> GetCompatibilityAsync(CancellationToken ct = default);
    Task<InitAdminResultDto> InitializeAdminAsync(SecretBuffer password, CancellationToken ct = default);
    Task<AuthGrantDto> RequestGrantAsync(string scope, SecretBuffer? password, SecretBuffer? recoveryKey, CancellationToken ct = default);
    Task<string> RevokeGrantAsync(string token, CancellationToken ct = default);
    Task<string> ChangePasswordAsync(string authToken, SecretBuffer? currentPassword, SecretBuffer? recoveryKey, SecretBuffer newPassword, CancellationToken ct = default);
    Task<List<ProtectedPathDto>> ListProtectedPathsAsync(CancellationToken ct = default);
    Task<FileGuardPreviewDto> PreviewFilePolicyAsync(string path, string mode, bool recursive, bool protectParentDeleteChild, CancellationToken ct = default);
    Task<ProtectedPathDto> ApplyFilePolicyAsync(string authToken, string path, string mode, bool recursive, bool protectParentDeleteChild, CancellationToken ct = default);
    Task<string> RemoveFilePolicyAsync(string authToken, string policyId, bool restoreOriginalAcl, CancellationToken ct = default);
    Task<List<AclBackupDto>> ListAclBackupsAsync(string? policyId = null, CancellationToken ct = default);
    Task<string> RollbackAclBackupAsync(string authToken, string backupId, CancellationToken ct = default);
    Task<List<ProtectedAppDto>> ListProtectedAppsAsync(CancellationToken ct = default);
    Task<ProtectedAppDto> UpsertProtectedAppAsync(string authToken, string displayName, string exePath, string policyMode, bool requireValidSignature, CancellationToken ct = default);
    Task<string> RemoveProtectedAppAsync(string authToken, string appId, CancellationToken ct = default);
    Task<List<ProcessEventDto>> ListProcessEventsAsync(uint limit = 50, CancellationToken ct = default);
    Task<List<AuditEventDto>> ListAuditEventsAsync(uint limit = 100, string? severity = null, CancellationToken ct = default);
    Task<AuditVerifyDto> VerifyAuditChainAsync(CancellationToken ct = default);
    Task<IntegrityCheckDto> RunIntegrityCheckAsync(CancellationToken ct = default);
    Task<SettingsDto> GetSettingsAsync(CancellationToken ct = default);
    Task<SettingsDto> UpdateSettingsAsync(string authToken, SettingsDto settings, CancellationToken ct = default);
    Task<UninstallAuthorizationDto> AuthorizeUninstallAsync(string authToken, CancellationToken ct = default);
}
