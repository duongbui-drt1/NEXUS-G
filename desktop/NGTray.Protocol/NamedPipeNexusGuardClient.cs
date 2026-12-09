using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;

namespace NexusGuard.Protocol;

/// <summary>
/// Local Named Pipe IPC client with kernel identification SQOS, server owner SID check
/// (defeats pipe-squatting MITM), and ECDH P-256 + AES-256-GCM encryption.
/// </summary>
public sealed class NamedPipeNexusGuardClient : INexusGuardClient
{
    private readonly string _pipeName;
    private readonly int _connectTimeoutMs;
    private readonly string? _expectedServerOwnerAccount;

    public NamedPipeNexusGuardClient(
        string pipeName = ProtocolConstants.DefaultPipeName,
        int connectTimeoutMs = 3000,
        string? expectedServerOwnerAccount = null)
    {
        _pipeName = pipeName;
        _connectTimeoutMs = connectTimeoutMs;
        _expectedServerOwnerAccount = expectedServerOwnerAccount;
    }

    public Task<ServiceStatusDto> GetStatusAsync(CancellationToken ct = default) =>
        SendAsync<ServiceStatusDto>(null, new { method = "get_status" }, ct);

    public Task<SystemCompatibilityDto> GetCompatibilityAsync(CancellationToken ct = default) =>
        SendAsync<SystemCompatibilityDto>(null, new { method = "get_compatibility" }, ct);

    public Task<InitAdminResultDto> InitializeAdminAsync(SecretBuffer password, CancellationToken ct = default) =>
        SendAsync<InitAdminResultDto>(
            null,
            new { method = "initialize_admin", @params = new { password = password.ExposeTemporaryUtf8() } },
            ct);

    public Task<AuthGrantDto> RequestGrantAsync(
        string scope,
        SecretBuffer? password,
        SecretBuffer? recoveryKey,
        CancellationToken ct = default) =>
        SendAsync<AuthGrantDto>(
            null,
            new
            {
                method = "request_grant",
                @params = new
                {
                    password = password?.ExposeTemporaryUtf8(),
                    recovery_key = recoveryKey?.ExposeTemporaryUtf8(),
                    scope
                }
            },
            ct);

    public async Task<string> RevokeGrantAsync(string token, CancellationToken ct = default)
    {
        var ack = await SendAsync<JsonElement>(null, new { method = "revoke_grant", @params = new { token } }, ct);
        return ack.TryGetProperty("message", out var msg) ? msg.GetString() ?? "OK" : "OK";
    }

    public async Task<string> ChangePasswordAsync(
        string authToken,
        SecretBuffer? currentPassword,
        SecretBuffer? recoveryKey,
        SecretBuffer newPassword,
        CancellationToken ct = default)
    {
        var ack = await SendAsync<JsonElement>(
            authToken,
            new
            {
                method = "change_password",
                @params = new
                {
                    current_password = currentPassword?.ExposeTemporaryUtf8(),
                    recovery_key = recoveryKey?.ExposeTemporaryUtf8(),
                    new_password = newPassword.ExposeTemporaryUtf8()
                }
            },
            ct);
        return ack.TryGetProperty("message", out var msg) ? msg.GetString() ?? "OK" : "OK";
    }

    public Task<List<ProtectedPathDto>> ListProtectedPathsAsync(CancellationToken ct = default) =>
        SendAsync<List<ProtectedPathDto>>(null, new { method = "list_protected_paths" }, ct);

    public Task<FileGuardPreviewDto> PreviewFilePolicyAsync(
        string path,
        string mode,
        bool recursive,
        bool protectParentDeleteChild,
        CancellationToken ct = default) =>
        SendAsync<FileGuardPreviewDto>(
            null,
            new
            {
                method = "preview_file_policy",
                @params = new
                {
                    path,
                    mode,
                    recursive,
                    protect_parent_delete_child = protectParentDeleteChild
                }
            },
            ct);

    public Task<ProtectedPathDto> ApplyFilePolicyAsync(
        string authToken,
        string path,
        string mode,
        bool recursive,
        bool protectParentDeleteChild,
        CancellationToken ct = default) =>
        SendAsync<ProtectedPathDto>(
            authToken,
            new
            {
                method = "apply_file_policy",
                @params = new
                {
                    path,
                    mode,
                    recursive,
                    protect_parent_delete_child = protectParentDeleteChild
                }
            },
            ct);

    public async Task<string> RemoveFilePolicyAsync(
        string authToken,
        string policyId,
        bool restoreOriginalAcl,
        CancellationToken ct = default)
    {
        var ack = await SendAsync<JsonElement>(
            authToken,
            new
            {
                method = "remove_file_policy",
                @params = new
                {
                    policy_id = policyId,
                    restore_original_acl = restoreOriginalAcl
                }
            },
            ct);
        return ack.TryGetProperty("message", out var msg) ? msg.GetString() ?? "OK" : "OK";
    }

    public Task<List<AclBackupDto>> ListAclBackupsAsync(string? policyId = null, CancellationToken ct = default) =>
        SendAsync<List<AclBackupDto>>(
            null,
            new { method = "list_acl_backups", @params = new { policy_id = policyId } },
            ct);

    public async Task<string> RollbackAclBackupAsync(string authToken, string backupId, CancellationToken ct = default)
    {
        var ack = await SendAsync<JsonElement>(
            authToken,
            new { method = "rollback_acl_backup", @params = new { backup_id = backupId } },
            ct);
        return ack.TryGetProperty("message", out var msg) ? msg.GetString() ?? "OK" : "OK";
    }

    public Task<List<ProtectedAppDto>> ListProtectedAppsAsync(CancellationToken ct = default) =>
        SendAsync<List<ProtectedAppDto>>(null, new { method = "list_protected_apps" }, ct);

    public Task<ProtectedAppDto> UpsertProtectedAppAsync(
        string authToken,
        string displayName,
        string exePath,
        string policyMode,
        bool requireValidSignature,
        CancellationToken ct = default) =>
        SendAsync<ProtectedAppDto>(
            authToken,
            new
            {
                method = "upsert_protected_app",
                @params = new
                {
                    display_name = displayName,
                    exe_path = exePath,
                    policy_mode = policyMode,
                    require_valid_signature = requireValidSignature
                }
            },
            ct);

    public async Task<string> RemoveProtectedAppAsync(string authToken, string appId, CancellationToken ct = default)
    {
        var ack = await SendAsync<JsonElement>(
            authToken,
            new { method = "remove_protected_app", @params = new { app_id = appId } },
            ct);
        return ack.TryGetProperty("message", out var msg) ? msg.GetString() ?? "OK" : "OK";
    }

    public Task<List<ProcessEventDto>> ListProcessEventsAsync(uint limit = 50, CancellationToken ct = default) =>
        SendAsync<List<ProcessEventDto>>(
            null,
            new { method = "list_process_events", @params = new { limit } },
            ct);

    public Task<List<AuditEventDto>> ListAuditEventsAsync(
        uint limit = 100,
        string? severity = null,
        CancellationToken ct = default) =>
        SendAsync<List<AuditEventDto>>(
            null,
            new { method = "list_audit_events", @params = new { limit, severity } },
            ct);

    public Task<AuditVerifyDto> VerifyAuditChainAsync(CancellationToken ct = default) =>
        SendAsync<AuditVerifyDto>(null, new { method = "verify_audit_chain" }, ct);

    public Task<IntegrityCheckDto> RunIntegrityCheckAsync(CancellationToken ct = default) =>
        SendAsync<IntegrityCheckDto>(null, new { method = "run_integrity_check" }, ct);

    public Task<SettingsDto> GetSettingsAsync(CancellationToken ct = default) =>
        SendAsync<SettingsDto>(null, new { method = "get_settings" }, ct);

    public Task<SettingsDto> UpdateSettingsAsync(string authToken, SettingsDto settings, CancellationToken ct = default) =>
        SendAsync<SettingsDto>(
            authToken,
            new { method = "update_settings", @params = new { settings } },
            ct);

    public Task<UninstallAuthorizationDto> AuthorizeUninstallAsync(string authToken, CancellationToken ct = default) =>
        SendAsync<UninstallAuthorizationDto>(authToken, new { method = "authorize_uninstall" }, ct);

    private async Task<T> SendAsync<T>(string? authToken, object command, CancellationToken ct)
    {
        using var pipe = new NamedPipeClientStream(
            ".",
            _pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        await pipe.ConnectAsync(_connectTimeoutMs, ct).ConfigureAwait(false);
        VerifyPipeServerOwnerIfConfigured(pipe);

        using var handshake = ClientHandshake.Initiate();
        byte[] helloJson = JsonSerializer.SerializeToUtf8Bytes(handshake.Hello, ProtocolJson.Options);
        await WriteFrameAsync(pipe, helloJson, ct).ConfigureAwait(false);

        byte[] serverHelloRaw = await ReadFrameAsync(pipe, ct).ConfigureAwait(false);
        var serverHello = JsonSerializer.Deserialize<ServerHello>(serverHelloRaw, ProtocolJson.Options)
            ?? throw new InvalidDataException("Invalid ServerHello frame.");

        using var channel = handshake.Complete(serverHello);

        var req = new IpcRequestEnvelope(Guid.NewGuid().ToString("D"), authToken, command);
        var reqEnv = channel.SealJson(req);
        byte[] reqEnvRaw = JsonSerializer.SerializeToUtf8Bytes(reqEnv, ProtocolJson.Options);
        await WriteFrameAsync(pipe, reqEnvRaw, ct).ConfigureAwait(false);

        byte[] respEnvRaw = await ReadFrameAsync(pipe, ct).ConfigureAwait(false);
        var respEnv = JsonSerializer.Deserialize<EncryptedEnvelope>(respEnvRaw, ProtocolJson.Options)
            ?? throw new InvalidDataException("Invalid EncryptedEnvelope response.");

        var response = channel.OpenJson<IpcResponseEnvelope>(respEnv);
        if (!response.Ok)
        {
            var err = response.Error;
            throw new NexusGuardRpcException(
                err?.Code ?? "ERR_INTERNAL",
                err?.Message ?? "Unknown IPC failure.",
                err?.RetryAfterSecs);
        }

        if (response.Data is null)
        {
            throw new InvalidDataException("IPC response succeeded without data payload.");
        }

        if (typeof(T) == typeof(JsonElement))
        {
            return (T)(object)response.Data.Value.Clone();
        }

        return response.Data.Value.Deserialize<T>(ProtocolJson.Options)
            ?? throw new InvalidDataException($"Unable to deserialize {typeof(T).Name}.");
    }

    private void VerifyPipeServerOwnerIfConfigured(NamedPipeClientStream pipe)
    {
        if (string.IsNullOrWhiteSpace(_expectedServerOwnerAccount) || !OperatingSystem.IsWindows())
        {
            return;
        }

        var security = pipe.GetAccessControl();
        var owner = security.GetOwner(typeof(NTAccount))?.Value;
        var ownerSid = security.GetOwner(typeof(SecurityIdentifier))?.Value;
        if (!string.Equals(owner, _expectedServerOwnerAccount, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(ownerSid, _expectedServerOwnerAccount, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException(
                $"Pipe owner mismatch (possible MITM pipe squatting): expected '{_expectedServerOwnerAccount}', actual '{owner ?? ownerSid ?? "unknown"}'.");
        }
    }

    private static async Task WriteFrameAsync(Stream stream, byte[] payload, CancellationToken ct)
    {
        byte[] frame = SecureChannel.EncodeFrame(payload);
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken ct)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        int len = SecureChannel.DecodeFrameLength(header);
        byte[] payload = new byte[len];
        await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
        return payload;
    }
}
