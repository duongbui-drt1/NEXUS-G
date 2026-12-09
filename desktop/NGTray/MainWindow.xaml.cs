using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using NexusGuard.Protocol;
using NexusGuard.Tray.ViewModels;

namespace NexusGuard.Tray;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private bool _explicitExit;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _vm = viewModel;
        DataContext = _vm;
        _vm.PropertyChanged += OnViewModelPropertyChanged;
        UpdateVisibleSection(_vm.ActiveSection);
    }

    private async void Window_Loaded(object sender, RoutedEventArgs e)
    {
        await _vm.RefreshAllAsync();
    }

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (!_explicitExit)
        {
            // Closing NGTray window minimizes to tray and NEVER stops NGService
            e.Cancel = true;
            Hide();
        }
        else
        {
            TrayIcon.Dispose();
        }
    }

    private void TrayIcon_Open_Click(object sender, RoutedEventArgs e)
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private void TrayIcon_Exit_Click(object sender, RoutedEventArgs e)
    {
        _explicitExit = true;
        Close();
        Application.Current.Shutdown();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.ActiveSection))
        {
            UpdateVisibleSection(_vm.ActiveSection);
        }
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement fe && fe.Tag is string tag && Enum.TryParse<NavSection>(tag, out var section))
        {
            _vm.Navigate(section);
        }
    }

    private void UpdateVisibleSection(NavSection section)
    {
        ViewWelcome.Visibility = section == NavSection.Welcome ? Visibility.Visible : Visibility.Collapsed;
        ViewAdminInit.Visibility = section == NavSection.AdminInit ? Visibility.Visible : Visibility.Collapsed;
        ViewDashboard.Visibility = section == NavSection.Dashboard ? Visibility.Visible : Visibility.Collapsed;
        ViewFileProtection.Visibility = section == NavSection.FileProtection ? Visibility.Visible : Visibility.Collapsed;
        ViewAppProtection.Visibility = section == NavSection.AppProtection ? Visibility.Visible : Visibility.Collapsed;
        ViewSecurityPolicies.Visibility = section == NavSection.SecurityPolicies ? Visibility.Visible : Visibility.Collapsed;
        ViewAuthentication.Visibility = section == NavSection.Authentication ? Visibility.Visible : Visibility.Collapsed;
        ViewAuditLogs.Visibility = section == NavSection.AuditLogs ? Visibility.Visible : Visibility.Collapsed;
        ViewCompatibility.Visibility = section == NavSection.Compatibility ? Visibility.Visible : Visibility.Collapsed;
        ViewRecovery.Visibility = section == NavSection.Recovery ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = section == NavSection.Settings ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void InitAdmin_Click(object sender, RoutedEventArgs e)
    {
        if (!string.Equals(InitPasswordBox.Password, InitPasswordConfirmBox.Password, StringComparison.Ordinal))
        {
            MessageBox.Show(this, "Passwords do not match.", "NEXUS GUARD", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        using var pw = new SecretBuffer(InitPasswordBox.Password.AsSpan());
        InitPasswordBox.Clear();
        InitPasswordConfirmBox.Clear();
        await _vm.InitializeAdminAsync(pw);
    }

    private void CopyRecoveryKey_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(_vm.GeneratedRecoveryKey))
        {
            Clipboard.SetText(_vm.GeneratedRecoveryKey);
        }
    }

    private async void AuthenticateScope_Click(object sender, RoutedEventArgs e)
    {
        using var pw = string.IsNullOrEmpty(AuthPasswordBox.Password) ? null : new SecretBuffer(AuthPasswordBox.Password.AsSpan());
        using var rk = string.IsNullOrEmpty(AuthRecoveryKeyBox.Password) ? null : new SecretBuffer(AuthRecoveryKeyBox.Password.AsSpan());
        AuthPasswordBox.Clear();
        AuthRecoveryKeyBox.Clear();
        await _vm.AuthenticateScopeAsync(_vm.SelectedAuthScope, pw, rk);
    }

    private async void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        using var cur = string.IsNullOrEmpty(ResetCurrentPasswordBox.Password) ? null : new SecretBuffer(ResetCurrentPasswordBox.Password.AsSpan());
        using var rk = string.IsNullOrEmpty(ResetRecoveryKeyBox.Password) ? null : new SecretBuffer(ResetRecoveryKeyBox.Password.AsSpan());
        using var next = new SecretBuffer(ResetNewPasswordBox.Password.AsSpan());
        ResetCurrentPasswordBox.Clear();
        ResetRecoveryKeyBox.Clear();
        ResetNewPasswordBox.Clear();
        await _vm.ChangePasswordAsync(cur, rk, next);
    }

    private void BrowseProtectedFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select File to Protect with NG FileGuard",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.NewFilePath = dlg.FileName;
        }
    }

    private void BrowseAppExe_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select Application Executable",
            Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.NewAppExePath = dlg.FileName;
            if (string.IsNullOrWhiteSpace(_vm.NewAppName))
            {
                _vm.NewAppName = System.IO.Path.GetFileNameWithoutExtension(dlg.FileName);
            }
        }
    }
}
