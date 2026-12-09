using System.Windows;
using Microsoft.Extensions.DependencyInjection;
using NexusGuard.Protocol;
using NexusGuard.Tray.ViewModels;

namespace NexusGuard.Tray;

public partial class App : Application
{
    private ServiceProvider? _services;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var services = new ServiceCollection();
        services.AddSingleton<INexusGuardClient>(_ => new NamedPipeNexusGuardClient());
        services.AddSingleton(sp => new MainViewModel(
            sp.GetRequiredService<INexusGuardClient>(),
            ApplyThemeMode));
        services.AddSingleton<MainWindow>();

        _services = services.BuildServiceProvider();
        _mainWindow = _services.GetRequiredService<MainWindow>();
        MainWindow = _mainWindow;
        _mainWindow.Show();
    }

    public static void ApplyThemeMode(string theme)
    {
#pragma warning disable WPF0001
        Current.ThemeMode = theme.ToLowerInvariant() switch
        {
            "light" => ThemeMode.Light,
            "dark" => ThemeMode.Dark,
            _ => ThemeMode.System
        };
#pragma warning restore WPF0001
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _services?.Dispose();
        base.OnExit(e);
    }
}
