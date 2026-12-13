using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Styling;
using Avalonia.Threading;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;
using Sandvisor.App.Views;
using Sandvisor.Core.Localization;

namespace Sandvisor.App;

public enum AppThemeMode
{
    System = 0,
    Light = 1,
    Dark = 2,
}

public sealed partial class App : Application, IDisposable
{
    private static readonly FontFamily s_defaultFontFamily = new(
        "avares://Avalonia.Fonts.Inter/Assets#Inter, Microsoft YaHei UI, Microsoft JhengHei UI, Yu Gothic UI, Segoe UI");
    private static readonly FontFamily s_traditionalChineseFontFamily = new(
        "avares://Avalonia.Fonts.Inter/Assets#Inter, Microsoft JhengHei UI, Microsoft YaHei UI, Segoe UI");
    private static readonly FontFamily s_japaneseFontFamily = new(
        "avares://Avalonia.Fonts.Inter/Assets#Inter, Yu Gothic UI, Meiryo UI, Segoe UI");

    private static SingleInstanceActivationServer? s_activationServer;

    private readonly ISandvisorBackendClient? _injectedBackend;
    private readonly IRailSessionController? _injectedRailController;
    private readonly bool _enableBackgroundPolling;

    private IClassicDesktopStyleApplicationLifetime? _desktopLifetime;
    private MainWindow? _mainWindow;
    private Win32TrayIcon? _trayIcon;
    private TrayMenuWindow? _trayMenuWindow;
    private WinRtToastNotificationService? _nativeNotificationService;
    private nint _mainWindowHwnd;
    private volatile bool _isMainWindowVisible;
    private volatile bool _isMainWindowFocused;
    private bool _activationHandlerAttached;
    private bool _languageHandlerAttached;

    public static Func<ISandvisorBackendClient>? BackendClientFactory { get; set; }

    public static Func<IRailSessionController>? RailControllerFactory { get; set; }

    public static MainViewModel? CurrentMainViewModel { get; private set; }

    public App()
        : this(backendClient: null, railController: null, enableBackgroundPolling: true)
    {
    }

    public App(
        ISandvisorBackendClient? backendClient,
        IRailSessionController? railController = null,
        bool enableBackgroundPolling = true)
    {
        _injectedBackend = backendClient;
        _injectedRailController = railController;
        _enableBackgroundPolling = enableBackgroundPolling;
    }

    public static void AttachActivationServer(SingleInstanceActivationServer server)
    {
        s_activationServer = server;
        if (Current is App app && app._mainWindow is not null && !app._activationHandlerAttached)
        {
            app._activationHandlerAttached = true;
            server.AttachHandler(app.OnExternalActivationReceived);
        }
    }

    public static void DetachActivationServer(SingleInstanceActivationServer server)
    {
        if (Current is App app && app._activationHandlerAttached)
        {
            app._activationHandlerAttached = false;
            server.DetachHandler(app.OnExternalActivationReceived);
        }

        if (ReferenceEquals(s_activationServer, server))
        {
            s_activationServer = null;
        }
    }

    public static void ApplyThemeMode(AppThemeMode mode)
    {
        if (Current is App app)
        {
            app.RequestedThemeVariant = mode switch
            {
                AppThemeMode.Light => ThemeVariant.Light,
                AppThemeMode.Dark => ThemeVariant.Dark,
                _ => ThemeVariant.Default,
            };
        }
    }

    public static void ApplyLocaleFontFamily()
    {
        if (Current is not App app)
        {
            return;
        }

        FontFamily target = ResolveFontFamilyForLanguage(SandvisorLocalizer.EffectiveLanguage);

        void Apply()
        {
            app.Resources["AppFontFamily"] = target;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            Apply();
        }
        else
        {
            Dispatcher.UIThread.Post(Apply);
        }
    }

    internal static FontFamily ResolveFontFamilyForLanguage(string? languageCode)
    {
        if (string.Equals(languageCode, SandvisorLocalizer.TraditionalChineseLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return s_traditionalChineseFontFamily;
        }

        if (string.Equals(languageCode, SandvisorLocalizer.JapaneseLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return s_japaneseFontFamily;
        }

        return s_defaultFontFamily;
    }

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
        ApplyLocaleFontFamily();

        if (!_languageHandlerAttached)
        {
            _languageHandlerAttached = true;
            SandvisorLocalizer.LanguageChanged += OnLocalizerLanguageChanged;
        }
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            _desktopLifetime = desktop;
            desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;

            ISandvisorBackendClient? backend = _injectedBackend ?? BackendClientFactory?.Invoke();
            IRailSessionController? rail = _injectedRailController ?? RailControllerFactory?.Invoke();
            OutOfProcessRailController? ownedRailController = null;
            if (rail is null)
            {
                ownedRailController = new OutOfProcessRailController();
                rail = ownedRailController;
            }

            OutOfProcessRailController? activeRailProcessTracker = rail as OutOfProcessRailController;
            _nativeNotificationService = new WinRtToastNotificationService(
                IsMainWindowCurrentlyFocused,
                OnNativeNotificationActivated,
                isRailWindowFocusedProvider: () => IsRailWorkerWindowCurrentlyFocused(activeRailProcessTracker));
            var mainViewModel = new MainViewModel(backend, rail, _nativeNotificationService);
            CurrentMainViewModel = mainViewModel;
            mainViewModel.RequestRestoreWindow += OnRequestRestoreWindow;

            IReadOnlyList<string> args = desktop.Args is { Length: > 0 } ? desktop.Args : [];
            _mainWindow = new MainWindow(
                mainViewModel,
                args,
                ownsViewModel: true,
                enableBackgroundPolling: _enableBackgroundPolling)
            {
                HideToTrayOnClose = true,
            };
            _mainWindow.PropertyChanged += OnMainWindowPropertyChanged;
            _mainWindow.Opened += OnMainWindowOpened;
            _mainWindow.Activated += OnMainWindowActivated;
            _mainWindow.Deactivated += OnMainWindowDeactivated;
            UpdateCachedMainWindowFocusState();

            InitializeTrayIcon();

            if (ShouldStartSilentlyInTray(args))
            {
                _ = _mainWindow.InitializeAsync();
            }
            else
            {
                desktop.MainWindow = _mainWindow;
            }

            if (s_activationServer is not null && !_activationHandlerAttached)
            {
                _activationHandlerAttached = true;
                s_activationServer.AttachHandler(OnExternalActivationReceived);
            }

            desktop.Exit += (_, _) =>
            {
                mainViewModel.RequestRestoreWindow -= OnRequestRestoreWindow;

                if (_languageHandlerAttached)
                {
                    _languageHandlerAttached = false;
                    SandvisorLocalizer.LanguageChanged -= OnLocalizerLanguageChanged;
                }

                if (s_activationServer is not null && _activationHandlerAttached)
                {
                    _activationHandlerAttached = false;
                    s_activationServer.DetachHandler(OnExternalActivationReceived);
                }

                DisposeNativeNotifications();
                DisposeTrayIcon();
                if (_mainWindow is not null)
                {
                    _mainWindow.PropertyChanged -= OnMainWindowPropertyChanged;
                    _mainWindow.Opened -= OnMainWindowOpened;
                    _mainWindow.Activated -= OnMainWindowActivated;
                    _mainWindow.Deactivated -= OnMainWindowDeactivated;
                    Volatile.Write(ref _mainWindowHwnd, nint.Zero);
                    _mainWindow.CleanupOnShutdown();
                }

                ownedRailController?.Dispose();

                if (ReferenceEquals(CurrentMainViewModel, mainViewModel))
                {
                    CurrentMainViewModel = null;
                }

                _mainWindow = null;
                _desktopLifetime = null;
            };
        }

        base.OnFrameworkInitializationCompleted();
    }

    public void Dispose()
    {
        if (_languageHandlerAttached)
        {
            _languageHandlerAttached = false;
            SandvisorLocalizer.LanguageChanged -= OnLocalizerLanguageChanged;
        }

        DisposeNativeNotifications();
        DisposeTrayIcon();
    }

    private static void OnLocalizerLanguageChanged()
    {
        ApplyLocaleFontFamily();
    }

    internal static bool ShouldStartSilentlyInTray(IReadOnlyList<string> args)
    {
        if (IsBackgroundContextMenuActivation(args))
        {
            return true;
        }

        bool hasTrayFlag = false;
        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--tray", StringComparison.OrdinalIgnoreCase))
            {
                hasTrayFlag = true;
            }
            else if (string.Equals(arg, "--choose", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--attach", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--toast-activated", StringComparison.OrdinalIgnoreCase)
                || arg.StartsWith("--run-", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return hasTrayFlag;
    }

    internal static bool IsBackgroundContextMenuActivation(IReadOnlyList<string> args)
    {
        if (args.Count == 0)
        {
            return false;
        }

        bool hasBackgroundRun = false;
        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--choose", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--attach", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (string.Equals(arg, "--run-ephemeral", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--run-persistent", StringComparison.OrdinalIgnoreCase))
            {
                hasBackgroundRun = true;
                while (i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    i++;
                }
            }
        }

        return hasBackgroundRun;
    }

    private void InitializeTrayIcon()
    {
        _trayIcon = new Win32TrayIcon(
            "Sandvisor",
            () => AssetLoader.Open(new Uri("avares://Sandvisor.App/Assets/sandvisor.ico")));
        _trayIcon.LeftClicked += OnTrayIconLeftClicked;
        _trayIcon.RightClicked += OnTrayIconRightClicked;
    }

    private void DisposeNativeNotifications()
    {
        _nativeNotificationService?.Dispose();
        _nativeNotificationService = null;
    }

    private void DisposeTrayIcon()
    {
        if (_trayIcon is not null)
        {
            _trayIcon.LeftClicked -= OnTrayIconLeftClicked;
            _trayIcon.RightClicked -= OnTrayIconRightClicked;
            _trayIcon.Dispose();
            _trayIcon = null;
        }

        if (_trayMenuWindow is not null)
        {
            _trayMenuWindow.OpenRequested -= OnTrayOpenRequested;
            _trayMenuWindow.ExitRequested -= OnTrayExitRequested;
            _trayMenuWindow.AllowClose = true;
            _trayMenuWindow.Close();
            _trayMenuWindow = null;
        }
    }

    private void RestoreMainWindow()
    {
        if (_mainWindow is null)
        {
            return;
        }

        if (_trayMenuWindow is { IsVisible: true })
        {
            _trayMenuWindow.Hide();
        }

        if (_desktopLifetime is not null && _desktopLifetime.MainWindow is null)
        {
            _desktopLifetime.MainWindow = _mainWindow;
        }

        _mainWindow.RestoreFromTray();
    }

    private void OnRequestRestoreWindow()
    {
        if (_mainWindow is null)
        {
            return;
        }

        if (!_mainWindow.IsVisible || _mainWindow.WindowState == WindowState.Minimized)
        {
            RestoreMainWindow();
        }
        else
        {
            _mainWindow.Activate();
        }
    }

    private void OnTrayIconLeftClicked()
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            RestoreMainWindow();
        }
        else
        {
            Dispatcher.UIThread.Post(RestoreMainWindow);
        }
    }

    private void OnNativeNotificationActivated(string? sandboxId)
    {
        Dispatcher.UIThread.Post(() => _ = HandleNativeNotificationActivatedAsync(sandboxId));
    }

    private async Task HandleNativeNotificationActivatedAsync(string? sandboxId)
    {
        RestoreMainWindow();
        if (!string.IsNullOrWhiteSpace(sandboxId) && _mainWindow is not null)
        {
            await _mainWindow.WaitForStateReadyAsync();
            _mainWindow.ViewModel.OpenSandboxById(sandboxId);
        }
    }

    private void OnMainWindowOpened(object? sender, EventArgs e)
    {
        CaptureMainWindowHandle();
        UpdateCachedMainWindowFocusState();
    }

    private void OnMainWindowActivated(object? sender, EventArgs e)
    {
        CaptureMainWindowHandle();
        UpdateCachedMainWindowFocusState(activeOverride: true);
    }

    private void OnMainWindowDeactivated(object? sender, EventArgs e)
    {
        UpdateCachedMainWindowFocusState(activeOverride: false);
    }

    private void OnMainWindowPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Visual.IsVisibleProperty || e.Property == Window.WindowStateProperty)
        {
            UpdateCachedMainWindowFocusState();
        }
    }

    private void CaptureMainWindowHandle()
    {
        if (_mainWindow is null)
        {
            return;
        }

        nint handle = _mainWindow.TryGetPlatformHandle()?.Handle ?? nint.Zero;
        if (handle != nint.Zero)
        {
            Volatile.Write(ref _mainWindowHwnd, handle);
        }
    }

    private void UpdateCachedMainWindowFocusState(bool? activeOverride = null)
    {
        bool visible = _mainWindow is { IsVisible: true, WindowState: not WindowState.Minimized };
        _isMainWindowVisible = visible;
        _isMainWindowFocused = visible && (activeOverride ?? (_mainWindow?.IsActive == true));
    }

    private bool IsMainWindowCurrentlyFocused()
    {
        bool visible = Dispatcher.UIThread.CheckAccess()
            ? _mainWindow is { IsVisible: true, WindowState: not WindowState.Minimized }
            : _isMainWindowVisible;
        if (!visible)
        {
            return false;
        }

        nint hwnd = Volatile.Read(ref _mainWindowHwnd);
        if (hwnd == nint.Zero && Dispatcher.UIThread.CheckAccess())
        {
            CaptureMainWindowHandle();
            hwnd = Volatile.Read(ref _mainWindowHwnd);
        }

        if (hwnd != nint.Zero)
        {
            return WinRtNotificationInterop.GetForegroundWindow() == hwnd;
        }

        return Dispatcher.UIThread.CheckAccess()
            ? _mainWindow?.IsActive == true
            : _isMainWindowFocused;
    }

    private static bool IsRailWorkerWindowCurrentlyFocused(OutOfProcessRailController? railController)
    {
        if (railController is null)
        {
            return false;
        }

        nint foregroundHwnd = WinRtNotificationInterop.GetForegroundWindow();
        if (foregroundHwnd == nint.Zero)
        {
            return false;
        }

        _ = WinRtNotificationInterop.GetWindowThreadProcessId(foregroundHwnd, out uint processId);
        return processId > 0 && railController.IsWorkerProcess(unchecked((int)processId));
    }

    private void OnTrayIconRightClicked(int screenX, int screenY)
    {
        void ShowMenu()
        {
            if (_trayMenuWindow is null)
            {
                _trayMenuWindow = new TrayMenuWindow();
                _trayMenuWindow.OpenRequested += OnTrayOpenRequested;
                _trayMenuWindow.ExitRequested += OnTrayExitRequested;
            }

            _trayMenuWindow.ShowAt(screenX, screenY);
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            ShowMenu();
        }
        else
        {
            Dispatcher.UIThread.Post(ShowMenu);
        }
    }

    private void OnTrayOpenRequested()
    {
        RestoreMainWindow();
    }

    private void OnTrayExitRequested()
    {
        if (_mainWindow is not null)
        {
            _mainWindow.AllowExit = true;
        }

        DisposeTrayIcon();
        _desktopLifetime?.Shutdown();
    }

    private void OnExternalActivationReceived(IReadOnlyList<string> args)
    {
        Dispatcher.UIThread.Post(() => _ = HandleExternalActivationAsync(args));
    }

    private async Task HandleExternalActivationAsync(IReadOnlyList<string> args)
    {
        if (_mainWindow is null)
        {
            return;
        }

        if (IsBackgroundContextMenuActivation(args))
        {
            await _mainWindow.WaitForStateReadyAsync();
            await _mainWindow.ViewModel.HandleStartupArgumentsAsync(args);
            return;
        }

        if (ShouldStartSilentlyInTray(args))
        {
            return;
        }

        RestoreMainWindow();

        if (args.Count > 0)
        {
            await _mainWindow.WaitForStateReadyAsync();
            await _mainWindow.ViewModel.HandleStartupArgumentsAsync(args);
        }
    }
}
