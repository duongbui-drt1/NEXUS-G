using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NexusGuard.Protocol;

public static class ProtocolJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = true
    };
}

/// <summary>
/// Holds sensitive UTF-8 credential bytes and wipes them from memory via
/// CryptographicOperations.ZeroMemory immediately upon disposal.
/// </summary>
public sealed class SecretBuffer : IDisposable
{
    private byte[] _bytes;
    private bool _disposed;

    public SecretBuffer(ReadOnlySpan<char> chars)
    {
        int len = Encoding.UTF8.GetByteCount(chars);
        _bytes = new byte[len];
        Encoding.UTF8.GetBytes(chars, _bytes);
    }

    public ReadOnlySpan<byte> AsSpan()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _bytes;
    }

    public string ExposeTemporaryUtf8()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return Encoding.UTF8.GetString(_bytes);
    }

    public bool IsEmpty => _disposed || _bytes.Length == 0;

    public void Dispose()
    {
        if (!_disposed)
        {
            CryptographicOperations.ZeroMemory(_bytes);
            _bytes = Array.Empty<byte>();
            _disposed = true;
        }
    }
}

public static class OperationScopes
{
    public const string FileProtectApply = "file_protect_apply";
    public const string FileProtectRemove = "file_protect_remove";
    public const string ProcessPolicyWrite = "process_policy_write";
    public const string ChangePassword = "change_password";
    public const string SettingsWrite = "settings_write";
    public const string RecoveryExecute = "recovery_execute";
    public const string UninstallAuthorize = "uninstall_authorize";

    public static readonly string[] All =
    [
        FileProtectApply,
        FileProtectRemove,
        ProcessPolicyWrite,
        ChangePassword,
        SettingsWrite,
        RecoveryExecute,
        UninstallAuthorize
    ];
}

public static class ProtectionModes
{
    public const string ProtectDeleteRename = "protect_delete_rename";
    public const string ProtectModify = "protect_modify";
    public const string ProtectAcl = "protect_acl";
    public const string FullProtection = "full_protection";
    public const string BlockExecute = "block_execute";

    public static readonly string[] FileGuardModes =
    [
        FullProtection,
        ProtectDeleteRename,
        ProtectModify,
        ProtectAcl,
        BlockExecute
    ];
}

public static class AppPolicyModes
{
    public const string MonitorOnly = "monitor_only";
    public const string AlertOnExit = "alert_on_exit";
    public const string BlockExecute = "block_execute";

    public static readonly string[] All =
    [
        AlertOnExit,
        MonitorOnly,
        BlockExecute
    ];
}

public sealed record ClientHello(
    [property: JsonPropertyName("protocol_version")] uint ProtocolVersion,
    [property: JsonPropertyName("client_ephemeral_pub_spki_b64")] string ClientEphemeralPubSpkiB64,
    [property: JsonPropertyName("client_nonce_b64")] string ClientNonceB64);

public sealed record ServerHello(
    [property: JsonPropertyName("protocol_version")] uint ProtocolVersion,
    [property: JsonPropertyName("server_ephemeral_pub_spki_b64")] string ServerEphemeralPubSpkiB64,
    [property: JsonPropertyName("server_nonce_b64")] string ServerNonceB64,
    [property: JsonPropertyName("channel_id")] string ChannelId,
    [property: JsonPropertyName("initialized")] bool Initialized);

public sealed record EncryptedEnvelope(
    [property: JsonPropertyName("seq")] ulong Seq,
    [property: JsonPropertyName("ciphertext_b64")] string CiphertextB64);

public sealed record IpcError(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("retry_after_secs")] ulong? RetryAfterSecs,
    [property: JsonPropertyName("win32_code")] uint? Win32Code);

public sealed record IpcRequestEnvelope(
    [property: JsonPropertyName("request_id")] string RequestId,
    [property: JsonPropertyName("auth_token")] string? AuthToken,
    [property: JsonPropertyName("command")] object Command);

public sealed record IpcResponseEnvelope(
    [property: JsonPropertyName("request_id")] string RequestId,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("data")] IpcResponseDataEnvelope? Data,
    [property: JsonPropertyName("error")] IpcError? Error);

public sealed record IpcResponseDataEnvelope(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("value")] JsonElement Value);

public sealed record ModuleHealthDto(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("detail")] string Detail);

public sealed record ServiceStatusDto(
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("initialized")] bool Initialized,
    [property: JsonPropertyName("service_state")] string ServiceState,
    [property: JsonPropertyName("degraded")] bool Degraded,
    [property: JsonPropertyName("tamper_alert")] bool TamperAlert,
    [property: JsonPropertyName("uptime_secs")] ulong UptimeSecs,
    [property: JsonPropertyName("file_guard")] ModuleHealthDto FileGuard,
    [property: JsonPropertyName("process_guard")] ModuleHealthDto ProcessGuard,
    [property: JsonPropertyName("tamper_guard")] ModuleHealthDto TamperGuard,
    [property: JsonPropertyName("protected_path_count")] ulong ProtectedPathCount,
    [property: JsonPropertyName("protected_app_count")] ulong ProtectedAppCount,
    [property: JsonPropertyName("security_event_count")] ulong SecurityEventCount,
    [property: JsonPropertyName("last_integrity_check_utc")] DateTimeOffset? LastIntegrityCheckUtc,
    [property: JsonPropertyName("last_integrity_ok")] bool? LastIntegrityOk);

public sealed record VolumeInfoDto(
    [property: JsonPropertyName("root_path")] string RootPath,
    [property: JsonPropertyName("filesystem")] string Filesystem,
    [property: JsonPropertyName("supports_ntfs_acls")] bool SupportsNtfsAcls);

public sealed record SystemCompatibilityDto(
    [property: JsonPropertyName("os_name")] string OsName,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("build_number")] uint BuildNumber,
    [property: JsonPropertyName("ubr")] uint Ubr,
    [property: JsonPropertyName("edition")] string Edition,
    [property: JsonPropertyName("architecture")] string Architecture,
    [property: JsonPropertyName("is_supported")] bool IsSupported,
    [property: JsonPropertyName("is_windows_10_eos")] bool IsWindows10Eos,
    [property: JsonPropertyName("volumes")] List<VolumeInfoDto> Volumes,
    [property: JsonPropertyName("secure_boot_status")] string SecureBootStatus,
    [property: JsonPropertyName("bitlocker_status")] string BitlockerStatus,
    [property: JsonPropertyName("warnings")] List<string> Warnings,
    [property: JsonPropertyName("recommendations")] List<string> Recommendations);

public sealed record InitAdminResultDto(
    [property: JsonPropertyName("recovery_key")] string RecoveryKey,
    [property: JsonPropertyName("initialized_at_utc")] DateTimeOffset InitializedAtUtc);

public sealed record AuthGrantDto(
    [property: JsonPropertyName("token")] string Token,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("single_use")] bool SingleUse,
    [property: JsonPropertyName("expires_at_utc")] DateTimeOffset ExpiresAtUtc);

public sealed record ProtectedPathDto(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("canonical_path")] string CanonicalPath,
    [property: JsonPropertyName("display_path")] string DisplayPath,
    [property: JsonPropertyName("target_kind")] string TargetKind,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("recursive")] bool Recursive,
    [property: JsonPropertyName("protect_parent_delete_child")] bool ProtectParentDeleteChild,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("created_by_sid")] string CreatedBySid,
    [property: JsonPropertyName("created_at_utc")] DateTimeOffset CreatedAtUtc,
    [property: JsonPropertyName("updated_at_utc")] DateTimeOffset UpdatedAtUtc);

public sealed record PreviewItemDto(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("target_kind")] string TargetKind,
    [property: JsonPropertyName("current_owner_sid")] string CurrentOwnerSid,
    [property: JsonPropertyName("current_dacl_sddl")] string CurrentDaclSddl,
    [property: JsonPropertyName("proposed_action")] string ProposedAction);

public sealed record FileGuardPreviewDto(
    [property: JsonPropertyName("canonical_path")] string CanonicalPath,
    [property: JsonPropertyName("target_kind")] string TargetKind,
    [property: JsonPropertyName("mode")] string Mode,
    [property: JsonPropertyName("filesystem")] string Filesystem,
    [property: JsonPropertyName("eligible")] bool Eligible,
    [property: JsonPropertyName("affected_count")] int AffectedCount,
    [property: JsonPropertyName("warnings")] List<string> Warnings,
    [property: JsonPropertyName("blocking_errors")] List<string> BlockingErrors,
    [property: JsonPropertyName("sample_items")] List<PreviewItemDto> SampleItems);

public sealed record AclBackupDto(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("policy_id")] string PolicyId,
    [property: JsonPropertyName("object_path")] string ObjectPath,
    [property: JsonPropertyName("is_parent_dir")] bool IsParentDir,
    [property: JsonPropertyName("original_owner_sid")] string OriginalOwnerSid,
    [property: JsonPropertyName("original_dacl_sddl")] string OriginalDaclSddl,
    [property: JsonPropertyName("dacl_protected")] bool DaclProtected,
    [property: JsonPropertyName("snapshot_sha256")] string SnapshotSha256,
    [property: JsonPropertyName("captured_at_utc")] DateTimeOffset CapturedAtUtc,
    [property: JsonPropertyName("restored_at_utc")] DateTimeOffset? RestoredAtUtc);

public sealed record ProtectedAppDto(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("display_name")] string DisplayName,
    [property: JsonPropertyName("canonical_exe_path")] string CanonicalExePath,
    [property: JsonPropertyName("expected_sha256")] string? ExpectedSha256,
    [property: JsonPropertyName("require_valid_signature")] bool RequireValidSignature,
    [property: JsonPropertyName("policy_mode")] string PolicyMode,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("created_at_utc")] DateTimeOffset CreatedAtUtc,
    [property: JsonPropertyName("updated_at_utc")] DateTimeOffset UpdatedAtUtc);

public sealed record ProcessEventDto(
    [property: JsonPropertyName("timestamp_utc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("pid")] uint Pid,
    [property: JsonPropertyName("exe_path")] string ExePath,
    [property: JsonPropertyName("sha256")] string? Sha256,
    [property: JsonPropertyName("signature_status")] string SignatureStatus,
    [property: JsonPropertyName("event_kind")] string EventKind,
    [property: JsonPropertyName("exit_code")] uint? ExitCode,
    [property: JsonPropertyName("detail")] string Detail);

public sealed record AuditEventDto(
    [property: JsonPropertyName("seq_no")] long SeqNo,
    [property: JsonPropertyName("event_id")] string EventId,
    [property: JsonPropertyName("timestamp_utc")] DateTimeOffset TimestampUtc,
    [property: JsonPropertyName("event_type")] string EventType,
    [property: JsonPropertyName("severity")] string Severity,
    [property: JsonPropertyName("actor_sid")] string ActorSid,
    [property: JsonPropertyName("actor_pid")] uint? ActorPid,
    [property: JsonPropertyName("target")] string Target,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("result")] string Result,
    [property: JsonPropertyName("error_code")] string? ErrorCode,
    [property: JsonPropertyName("details_json")] string? DetailsJson);

public sealed record AuditVerifyDto(
    [property: JsonPropertyName("valid")] bool Valid,
    [property: JsonPropertyName("checked_events")] ulong CheckedEvents,
    [property: JsonPropertyName("first_broken_seq")] long? FirstBrokenSeq,
    [property: JsonPropertyName("message")] string Message);

public sealed record IntegrityFindingDto(
    [property: JsonPropertyName("component")] string Component,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("detail")] string Detail);

public sealed record IntegrityCheckDto(
    [property: JsonPropertyName("checked_at_utc")] DateTimeOffset CheckedAtUtc,
    [property: JsonPropertyName("all_ok")] bool AllOk,
    [property: JsonPropertyName("db_integrity_ok")] bool DbIntegrityOk,
    [property: JsonPropertyName("audit_chain_ok")] bool AuditChainOk,
    [property: JsonPropertyName("findings")] List<IntegrityFindingDto> Findings);

public sealed record SettingsDto(
    [property: JsonPropertyName("theme")] string Theme,
    [property: JsonPropertyName("integrity_check_interval_secs")] ulong IntegrityCheckIntervalSecs,
    [property: JsonPropertyName("process_exit_alerts_enabled")] bool ProcessExitAlertsEnabled,
    [property: JsonPropertyName("audit_retention_max_rows")] ulong AuditRetentionMaxRows);

public sealed record UninstallAuthorizationDto(
    [property: JsonPropertyName("authorized")] bool Authorized,
    [property: JsonPropertyName("authorization_ticket")] string AuthorizationTicket,
    [property: JsonPropertyName("expires_at_utc")] DateTimeOffset ExpiresAtUtc);

public sealed class NexusGuardRpcException(string errorCode, string message, ulong? retryAfterSecs = null)
    : Exception(message)
{
    public string ErrorCode { get; } = errorCode;
    public ulong? RetryAfterSecs { get; } = retryAfterSecs;
}
