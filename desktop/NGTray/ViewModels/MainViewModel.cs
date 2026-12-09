using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NexusGuard.Protocol;

namespace NexusGuard.Tray.ViewModels;

public enum NavSection
{
    Welcome,
    AdminInit,
    Dashboard,
    FileProtection,
    AppProtection,
    SecurityPolicies,
    Authentication,
    AuditLogs,
    Compatibility,
    Recovery,
    Settings
}

public partial class MainViewModel : ObservableObject
{
    private readonly INexusGuardClient _client;
    private readonly Action<string> _applyTheme;

    [ObservableProperty] private NavSection _activeSection = NavSection.Dashboard;
    [ObservableProperty] private bool _isConnected;
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _bannerMessage = "Connecting to NGService...";
    [ObservableProperty] private bool _bannerIsError;

    // Dashboard & Status
    [ObservableProperty] private ServiceStatusDto? _status;
    [ObservableProperty] private SystemCompatibilityDto? _compatibility;
    [ObservableProperty] private IntegrityCheckDto? _lastIntegrityReport;

    // Admin Init
    [ObservableProperty] private string _generatedRecoveryKey = string.Empty;

    // Active Scoped Auth Grant
    [ObservableProperty] private AuthGrantDto? _activeGrant;
    [ObservableProperty] private string _selectedAuthScope = OperationScopes.FileProtectApply;

    // File Protection
    [ObservableProperty] private string _newFilePath = string.Empty;
    [ObservableProperty] private string _selectedFileMode = ProtectionModes.FullProtection;
    [ObservableProperty] private bool _fileRecursive = true;
    [ObservableProperty] private bool _fileProtectParentDeleteChild;
    [ObservableProperty] private FileGuardPreviewDto? _filePreview;
    [ObservableProperty] private ProtectedPathDto? _selectedProtectedPath;

    // Application Protection
    [ObservableProperty] private string _newAppName = string.Empty;
    [ObservableProperty] private string _newAppExePath = string.Empty;
    [ObservableProperty] private string _selectedAppMode = AppPolicyModes.AlertOnExit;
    [ObservableProperty] private bool _appRequireSignature;
    [ObservableProperty] private ProtectedAppDto? _selectedProtectedApp;

    // Audit Logs
    [ObservableProperty] private string _selectedSeverityFilter = "all";
    [ObservableProperty] private AuditVerifyDto? _auditVerification;

    // Recovery
    [ObservableProperty] private AclBackupDto? _selectedAclBackup;

    // Settings
    [ObservableProperty] private string _selectedTheme = "system";
    [ObservableProperty] private ulong _integrityIntervalSecs = 900;
    [ObservableProperty] private bool _processExitAlertsEnabled = true;
    [ObservableProperty] private ulong _auditRetentionMaxRows = 50_000;

    public ObservableCollection<ProtectedPathDto> ProtectedPaths { get; } = [];
    public ObservableCollection<AclBackupDto> AclBackups { get; } = [];
    public ObservableCollection<ProtectedAppDto> ProtectedApps { get; } = [];
    public ObservableCollection<ProcessEventDto> ProcessEvents { get; } = [];
    public ObservableCollection<AuditEventDto> AuditEvents { get; } = [];

    public IReadOnlyList<string> AvailableScopes => OperationScopes.All;
    public IReadOnlyList<string> AvailableFileModes => ProtectionModes.FileGuardModes;
    public IReadOnlyList<string> AvailableAppModes => AppPolicyModes.All;
    public IReadOnlyList<string> AvailableThemes { get; } = ["system", "light", "dark"];
    public IReadOnlyList<string> AvailableSeverities { get; } = ["all", "info", "warning", "high", "critical"];

    public string ActiveGrantSummary =>
        ActiveGrant is null
            ? "Locked (No active administrative grant)"
            : $"Authorized: {ActiveGrant.Scope} (expires {ActiveGrant.ExpiresAtUtc.ToLocalTime():HH:mm:ss})";

    public MainViewModel(INexusGuardClient client, Action<string> applyTheme)
    {
        _client = client;
        _applyTheme = applyTheme;
    }

    partial void OnActiveGrantChanged(AuthGrantDto? value)
    {
        OnPropertyChanged(nameof(ActiveGrantSummary));
    }

    [RelayCommand]
    public void Navigate(NavSection section)
    {
        ActiveSection = section;
    }

    [RelayCommand]
    public async Task RefreshAllAsync()
    {
        await RunSafeAsync(async () =>
        {
            Status = await _client.GetStatusAsync();
            IsConnected = true;

            if (!Status.Initialized)
            {
                ActiveSection = NavSection.Welcome;
            }

            Compatibility = await _client.GetCompatibilityAsync();
            var settings = await _client.GetSettingsAsync();
            SelectedTheme = settings.Theme;
            IntegrityIntervalSecs = settings.IntegrityCheckIntervalSecs;
            ProcessExitAlertsEnabled = settings.ProcessExitAlertsEnabled;
            AuditRetentionMaxRows = settings.AuditRetentionMaxRows;
            _applyTheme(SelectedTheme);

            await ReloadCollectionsAsync();
            SetInfo($"Connected to NGService v{Status.Version} ({Status.ServiceState}).");
        });
    }

    private async Task ReloadCollectionsAsync()
    {
        var paths = await _client.ListProtectedPathsAsync();
        ProtectedPaths.Clear();
        foreach (var p in paths) ProtectedPaths.Add(p);

        var backups = await _client.ListAclBackupsAsync();
        AclBackups.Clear();
        foreach (var b in backups) AclBackups.Add(b);

        var apps = await _client.ListProtectedAppsAsync();
        ProtectedApps.Clear();
        foreach (var a in apps) ProtectedApps.Add(a);

        var pEvents = await _client.ListProcessEventsAsync(50);
        ProcessEvents.Clear();
        foreach (var pe in pEvents) ProcessEvents.Add(pe);

        string? sev = SelectedSeverityFilter == "all" ? null : SelectedSeverityFilter;
        var audits = await _client.ListAuditEventsAsync(100, sev);
        AuditEvents.Clear();
        foreach (var ae in audits) AuditEvents.Add(ae);
    }

    public async Task InitializeAdminAsync(SecretBuffer password)
    {
        await RunSafeAsync(async () =>
        {
            var result = await _client.InitializeAdminAsync(password);
            GeneratedRecoveryKey = result.RecoveryKey;
            Status = await _client.GetStatusAsync();
            SetInfo("Administrator credentials initialized. Save your 256-bit Recovery Key offline now.");
        });
    }

    public async Task AuthenticateScopeAsync(string scope, SecretBuffer? password, SecretBuffer? recoveryKey)
    {
        await RunSafeAsync(async () =>
        {
            ActiveGrant = await _client.RequestGrantAsync(scope, password, recoveryKey);
            SetInfo($"Authorization granted for scope '{ActiveGrant.Scope}' until {ActiveGrant.ExpiresAtUtc.ToLocalTime():HH:mm:ss}.");
        });
    }

    [RelayCommand]
    public async Task LockSessionAsync()
    {
        if (ActiveGrant is null) return;
        await RunSafeAsync(async () =>
        {
            var msg = await _client.RevokeGrantAsync(ActiveGrant.Token);
            ActiveGrant = null;
            SetInfo(msg);
        });
    }

    [RelayCommand]
    public async Task PreviewFileProtectionAsync()
    {
        if (string.IsNullOrWhiteSpace(NewFilePath))
        {
            SetError("Enter or browse a target file or folder path first.");
            return;
        }

        await RunSafeAsync(async () =>
        {
            FilePreview = await _client.PreviewFilePolicyAsync(
                NewFilePath,
                SelectedFileMode,
                FileRecursive,
                FileProtectParentDeleteChild);
            SetInfo(FilePreview.Eligible
                ? $"Dry-run preview complete: {FilePreview.AffectedCount} object(s) eligible."
                : $"Target blocked: {string.Join("; ", FilePreview.BlockingErrors)}");
        });
    }

    [RelayCommand]
    public async Task ApplyFileProtectionAsync()
    {
        if (!RequireActiveToken(OperationScopes.FileProtectApply, out var token)) return;
        if (string.IsNullOrWhiteSpace(NewFilePath))
        {
            SetError("Select a file or folder path first.");
            return;
        }

        await RunSafeAsync(async () =>
        {
            var created = await _client.ApplyFilePolicyAsync(
                token,
                NewFilePath,
                SelectedFileMode,
                FileRecursive,
                FileProtectParentDeleteChild);
            if (ActiveGrant?.SingleUse == true) ActiveGrant = null;
            NewFilePath = string.Empty;
            FilePreview = null;
            await ReloadCollectionsAsync();
            Status = await _client.GetStatusAsync();
            SetInfo($"Protection applied to '{created.CanonicalPath}' ({created.Mode}). Original SDDL backed up.");
        });
    }

    [RelayCommand]
    public async Task RemoveSelectedFilePolicyAsync()
    {
        if (SelectedProtectedPath is null)
        {
            SetError("Select a protected path policy to remove.");
            return;
        }
        if (!RequireActiveToken(OperationScopes.FileProtectRemove, out var token)) return;

        await RunSafeAsync(async () =>
        {
            var msg = await _client.RemoveFilePolicyAsync(token, SelectedProtectedPath.Id, restoreOriginalAcl: true);
            ActiveGrant = null; // single-use scope
            await ReloadCollectionsAsync();
            Status = await _client.GetStatusAsync();
            SetInfo(msg);
        });
    }

    [RelayCommand]
    public async Task UpsertProtectedAppAsync()
    {
        if (!RequireActiveToken(OperationScopes.ProcessPolicyWrite, out var token)) return;
        if (string.IsNullOrWhiteSpace(NewAppName) || string.IsNullOrWhiteSpace(NewAppExePath))
        {
            SetError("Enter both Application Name and Executable Path.");
            return;
        }

        await RunSafeAsync(async () =>
        {
            var app = await _client.UpsertProtectedAppAsync(
                token,
                NewAppName,
                NewAppExePath,
                SelectedAppMode,
                AppRequireSignature);
            NewAppName = string.Empty;
            NewAppExePath = string.Empty;
            await ReloadCollectionsAsync();
            Status = await _client.GetStatusAsync();
            SetInfo($"Application policy saved for '{app.DisplayName}' ({app.PolicyMode}).");
        });
    }

    [RelayCommand]
    public async Task RemoveSelectedAppAsync()
    {
        if (SelectedProtectedApp is null)
        {
            SetError("Select a protected application entry to remove.");
            return;
        }
        if (!RequireActiveToken(OperationScopes.ProcessPolicyWrite, out var token)) return;

        await RunSafeAsync(async () =>
        {
            var msg = await _client.RemoveProtectedAppAsync(token, SelectedProtectedApp.Id);
            await ReloadCollectionsAsync();
            Status = await _client.GetStatusAsync();
            SetInfo(msg);
        });
    }

    [RelayCommand]
    public async Task RunIntegrityCheckAsync()
    {
        await RunSafeAsync(async () =>
        {
            LastIntegrityReport = await _client.RunIntegrityCheckAsync();
            Status = await _client.GetStatusAsync();
            await ReloadCollectionsAsync();
            if (LastIntegrityReport.AllOk)
            {
                SetInfo("Integrity verification passed: database, audit chain, baselines, and service nominal.");
            }
            else
            {
                SetError("Integrity anomalies detected — review findings and Audit Logs immediately.");
            }
        });
    }

    [RelayCommand]
    public async Task RefreshAuditLogsAsync()
    {
        await RunSafeAsync(async () =>
        {
            string? sev = SelectedSeverityFilter == "all" ? null : SelectedSeverityFilter;
            var audits = await _client.ListAuditEventsAsync(150, sev);
            AuditEvents.Clear();
            foreach (var ae in audits) AuditEvents.Add(ae);
            SetInfo($"Loaded {AuditEvents.Count} audit events.");
        });
    }

    [RelayCommand]
    public async Task VerifyAuditChainAsync()
    {
        await RunSafeAsync(async () =>
        {
            AuditVerification = await _client.VerifyAuditChainAsync();
            if (AuditVerification.Valid)
            {
                SetInfo(AuditVerification.Message);
            }
            else
            {
                SetError(AuditVerification.Message);
            }
        });
    }

    public async Task ChangePasswordAsync(SecretBuffer? currentPassword, SecretBuffer? recoveryKey, SecretBuffer newPassword)
    {
        if (!RequireActiveToken(OperationScopes.ChangePassword, out var token)) return;

        await RunSafeAsync(async () =>
        {
            var msg = await _client.ChangePasswordAsync(token, currentPassword, recoveryKey, newPassword);
            ActiveGrant = null;
            SetInfo(msg);
        });
    }

    [RelayCommand]
    public async Task RollbackSelectedAclBackupAsync()
    {
        if (SelectedAclBackup is null)
        {
            SetError("Select an ACL backup snapshot to restore.");
            return;
        }
        if (!RequireActiveToken(OperationScopes.RecoveryExecute, out var token)) return;

        await RunSafeAsync(async () =>
        {
            var msg = await _client.RollbackAclBackupAsync(token, SelectedAclBackup.Id);
            ActiveGrant = null;
            await ReloadCollectionsAsync();
            SetInfo(msg);
        });
    }

    [RelayCommand]
    public async Task SaveSettingsAsync()
    {
        _applyTheme(SelectedTheme);
        if (!RequireActiveToken(OperationScopes.SettingsWrite, out var token)) return;

        await RunSafeAsync(async () =>
        {
            var updated = await _client.UpdateSettingsAsync(
                token,
                new SettingsDto(
                    SelectedTheme,
                    IntegrityIntervalSecs,
                    ProcessExitAlertsEnabled,
                    AuditRetentionMaxRows));
            SelectedTheme = updated.Theme;
            _applyTheme(updated.Theme);
            SetInfo("Settings saved and audited.");
        });
    }

    private bool RequireActiveToken(string requiredScope, out string token)
    {
        if (ActiveGrant is null ||
            ActiveGrant.ExpiresAtUtc <= DateTimeOffset.UtcNow ||
            !string.Equals(ActiveGrant.Scope, requiredScope, StringComparison.Ordinal))
        {
            SelectedAuthScope = requiredScope;
            ActiveSection = NavSection.Authentication;
            SetError($"Authorize scope '{requiredScope}' on the Authentication screen before continuing.");
            token = string.Empty;
            return false;
        }

        token = ActiveGrant.Token;
        return true;
    }

    private async Task RunSafeAsync(Func<Task> action)
    {
        if (IsBusy) return;
        IsBusy = true;
        try
        {
            await action();
        }
        catch (NexusGuardRpcException rpcEx)
        {
            SetError($"{rpcEx.ErrorCode}: {rpcEx.Message}");
        }
        catch (Exception ex)
        {
            IsConnected = false;
            SetError($"NGService communication error: {ex.Message}");
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void SetInfo(string message)
    {
        BannerIsError = false;
        BannerMessage = message;
    }

    private void SetError(string message)
    {
        BannerIsError = true;
        BannerMessage = message;
    }
}
