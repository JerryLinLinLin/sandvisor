using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.App.ViewModels;
using Sandvisor.App.Views;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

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

    private readonly ISandvisorBackendClient? _injectedBackend;
    private readonly IRailSessionController? _injectedRailController;
    private readonly IUpdateClientService? _injectedUpdateService;
    private readonly bool _enableBackgroundPolling;

    private IClassicDesktopStyleApplicationLifetime? _desktopLifetime;
    private MainWindow? _mainWindow;
    private TrayHostBridgeClient? _trayBridgeClient;
    private WinRtToastNotificationService? _standaloneToastService;
    private volatile bool _isMainWindowVisible;
    private volatile bool _isMainWindowFocused;
    private nint _mainWindowHwnd;
    private bool _languageHandlerAttached;

    public static Func<ISandvisorBackendClient>? BackendClientFactory { get; set; }

    public static Func<IRailSessionController>? RailControllerFactory { get; set; }

    public static Func<IUpdateClientService>? UpdateServiceFactory { get; set; }

    public static HostPrerequisiteItem? UnsupportedOsCheckOverride { get; set; }

    public static MainViewModel? CurrentMainViewModel { get; private set; }

    public App()
        : this(backendClient: null, railController: null, enableBackgroundPolling: true, updateService: null)
    {
    }

    public App(
        ISandvisorBackendClient? backendClient,
        IRailSessionController? railController = null,
        bool enableBackgroundPolling = true,
        IUpdateClientService? updateService = null)
    {
        _injectedBackend = backendClient;
        _injectedRailController = railController;
        _injectedUpdateService = updateService;
        _enableBackgroundPolling = enableBackgroundPolling;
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

            if (UnsupportedOsCheckOverride is { } unsupportedOsCheck)
            {
                desktop.ShutdownMode = ShutdownMode.OnMainWindowClose;
                desktop.MainWindow = new UnsupportedOsWindow(unsupportedOsCheck);
                desktop.Exit += (_, _) =>
                {
                    UnsupportedOsCheckOverride = null;
                    if (_languageHandlerAttached)
                    {
                        _languageHandlerAttached = false;
                        SandvisorLocalizer.LanguageChanged -= OnLocalizerLanguageChanged;
                    }

                    _desktopLifetime = null;
                };
                base.OnFrameworkInitializationCompleted();
                return;
            }

            IReadOnlyList<string> rawArgs = desktop.Args is { Length: > 0 } ? desktop.Args : [];

            ISandvisorBackendClient? backend = _injectedBackend ?? BackendClientFactory?.Invoke();
            IRailSessionController? rail = _injectedRailController ?? RailControllerFactory?.Invoke();
            IDisposable? ownedRailDisposable = null;
            TrayHostBridgeClient? bridgeClient = null;
            TrayBridgeRailController? bridgeRail = null;
            bool isManagedByTrayHost = false;

            if (rail is null
                && TrayDaemonHost.TryExtractTrayBridgePipeName(rawArgs, out string? bridgePipeName)
                && !string.IsNullOrWhiteSpace(bridgePipeName))
            {
                var candidateBridge = new TrayHostBridgeClient(bridgePipeName);
                if (candidateBridge.TryConnect(startReceiving: false))
                {
                    bridgeClient = candidateBridge;
                    _trayBridgeClient = candidateBridge;
                    bridgeRail = new TrayBridgeRailController(candidateBridge);
                    rail = bridgeRail;
                    ownedRailDisposable = bridgeRail;
                    isManagedByTrayHost = true;
                }
                else
                {
                    candidateBridge.Dispose();
                }
            }

            if (rail is null)
            {
                var directRail = new OutOfProcessRailController();
                rail = directRail;
                ownedRailDisposable = directRail;
            }

            desktop.ShutdownMode = ShutdownMode.OnMainWindowClose;

            IReadOnlyList<string> effectiveArgs = TrayDaemonHost.StripInternalUiFlags(rawArgs, out string? openSandboxId);
            IUpdateClientService? updateService = _injectedUpdateService ?? UpdateServiceFactory?.Invoke();
            bool ownsUpdateService = false;
            if (updateService is null && isManagedByTrayHost && bridgeClient is not null)
            {
                string currentVer = SettingsViewModel.ResolveCurrentVersionNumber();
                updateService = new TrayBridgeUpdateClientService(bridgeClient, currentVer);
                ownsUpdateService = true;
            }

            INativeNotificationService notificationService;
            if (isManagedByTrayHost && bridgeClient is not null && bridgeRail is not null)
            {
                notificationService = new TrayBridgeNotificationService(this, bridgeClient, bridgeRail);
            }
            else
            {
                OutOfProcessRailController? directTracker = rail as OutOfProcessRailController;
                _standaloneToastService = new WinRtToastNotificationService(
                    IsMainWindowCurrentlyFocused,
                    OnStandaloneNotificationActivated,
                    onActionActivated: OnStandaloneActionActivated,
                    isSandboxRailWindowFocusedProvider: sandboxId => IsRailWorkerWindowCurrentlyFocused(directTracker, sandboxId));
                notificationService = _standaloneToastService;
            }

            var mainViewModel = new MainViewModel(
                backend,
                rail,
                notificationService,
                updateService: updateService,
                ownsUpdateService: ownsUpdateService,
                shellLanguageService: new ShellLanguagePreferenceService());
            CurrentMainViewModel = mainViewModel;
            mainViewModel.RequestRestoreWindow += OnRequestRestoreWindow;

            _mainWindow = new MainWindow(
                mainViewModel,
                effectiveArgs,
                ownsViewModel: true,
                enableBackgroundPolling: _enableBackgroundPolling)
            {
                HideToTrayOnClose = false,
                ExitProcessOnCloseToTray = isManagedByTrayHost,
            };

            if (isManagedByTrayHost && bridgeClient is not null)
            {
                _mainWindow.SaveStateBeforeExitAsync = state => SaveWindowStateToTrayHostAsync(bridgeClient, mainViewModel, state);
                bridgeClient.ActivateWindowRequested += OnTrayBridgeActivateWindowRequested;
                bridgeClient.ShutdownRequested += OnTrayBridgeShutdownRequested;
                mainViewModel.Settings.ThemeModeChanged += OnSettingsChangedSyncTrayHost;
                mainViewModel.Settings.DebugLoggingChanged += OnDebugChangedSyncTrayHost;
                mainViewModel.Settings.SettingsPersisted += OnSettingsPersistedSyncTrayHost;
                SandvisorLocalizer.LanguageChanged += OnLanguageChangedSyncTrayHost;

                // Start the bridge read loop strictly AFTER all event handlers are subscribed
                // so queued startup activations (e.g. >32 paths from Explorer) are never dropped.
                bridgeClient.StartReceiving();

                _ = InitializeTrayHostSyncAsync(bridgeClient, bridgeRail!, _mainWindow, mainViewModel, openSandboxId);
            }
            else if (!string.IsNullOrWhiteSpace(openSandboxId))
            {
                _ = OpenSandboxAfterStateReadyAsync(_mainWindow, openSandboxId);
            }

            _mainWindow.PropertyChanged += OnMainWindowPropertyChanged;
            _mainWindow.Opened += OnMainWindowOpened;
            _mainWindow.Activated += OnMainWindowActivated;
            _mainWindow.Deactivated += OnMainWindowDeactivated;
            UpdateCachedMainWindowFocusState();
            desktop.MainWindow = _mainWindow;

            desktop.Exit += (_, _) =>
            {
                mainViewModel.RequestRestoreWindow -= OnRequestRestoreWindow;

                if (isManagedByTrayHost && bridgeClient is not null)
                {
                    bridgeClient.ActivateWindowRequested -= OnTrayBridgeActivateWindowRequested;
                    bridgeClient.ShutdownRequested -= OnTrayBridgeShutdownRequested;
                    mainViewModel.Settings.ThemeModeChanged -= OnSettingsChangedSyncTrayHost;
                    mainViewModel.Settings.DebugLoggingChanged -= OnDebugChangedSyncTrayHost;
                    mainViewModel.Settings.SettingsPersisted -= OnSettingsPersistedSyncTrayHost;
                    SandvisorLocalizer.LanguageChanged -= OnLanguageChangedSyncTrayHost;
                }

                if (_languageHandlerAttached)
                {
                    _languageHandlerAttached = false;
                    SandvisorLocalizer.LanguageChanged -= OnLocalizerLanguageChanged;
                }

                _standaloneToastService?.Dispose();
                _standaloneToastService = null;

                if (_mainWindow is not null)
                {
                    _mainWindow.PropertyChanged -= OnMainWindowPropertyChanged;
                    _mainWindow.Opened -= OnMainWindowOpened;
                    _mainWindow.Activated -= OnMainWindowActivated;
                    _mainWindow.Deactivated -= OnMainWindowDeactivated;
                    Volatile.Write(ref _mainWindowHwnd, nint.Zero);
                    _mainWindow.CleanupOnShutdown();
                }

                ownedRailDisposable?.Dispose();
                bridgeClient?.Dispose();
                _trayBridgeClient = null;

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

        _standaloneToastService?.Dispose();
        _standaloneToastService = null;
        _trayBridgeClient?.Dispose();
        _trayBridgeClient = null;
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
                || string.Equals(arg, "--map-ro", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--copy-ephemeral", StringComparison.OrdinalIgnoreCase)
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
                || string.Equals(arg, "--run-persistent", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--map-ro", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--copy-ephemeral", StringComparison.OrdinalIgnoreCase))
            {
                hasBackgroundRun = true;
                while (i + 1 < args.Count)
                {
                    if (string.Equals(args[i + 1], "--paths-file", StringComparison.OrdinalIgnoreCase) && i + 2 < args.Count)
                    {
                        i += 2;
                        continue;
                    }

                    if (args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        break;
                    }

                    i++;
                }
            }
        }

        return hasBackgroundRun;
    }

    internal static TrayBridgeRequest BuildSaveWindowStateRequest(
        MainViewModel viewModel,
        TrayUiWindowState windowState)
    {
        bool synced = viewModel.Settings.HasSyncedSettings;
        return new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.SaveUiWindowState,
            WindowState: windowState,
            IsClosingToTray: true,
            UiTheme: synced ? FormatThemeMode(viewModel.Settings.SelectedThemeMode) : null,
            UiLanguage: synced ? SandvisorLocalizer.ConfiguredLanguage : null,
            DebugLoggingEnabled: synced ? viewModel.Settings.IsLogLevelDebug : null,
            GracePeriodSeconds: synced ? (int)Math.Round(viewModel.Settings.ProcessExitGracePeriodSeconds) : null);
    }

    internal static TrayBridgeRequest? TryBuildSyncPreferencesRequest(MainViewModel viewModel)
    {
        if (!viewModel.Settings.HasSyncedSettings)
        {
            return null;
        }

        return new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.SyncPreferences,
            UiTheme: FormatThemeMode(viewModel.Settings.SelectedThemeMode),
            UiLanguage: SandvisorLocalizer.ConfiguredLanguage,
            DebugLoggingEnabled: viewModel.Settings.IsLogLevelDebug,
            GracePeriodSeconds: (int)Math.Round(viewModel.Settings.ProcessExitGracePeriodSeconds));
    }

    private static void OnLocalizerLanguageChanged()
    {
        ApplyLocaleFontFamily();
    }

    private static async Task InitializeTrayHostSyncAsync(
        TrayHostBridgeClient bridgeClient,
        TrayBridgeRailController bridgeRail,
        MainWindow window,
        MainViewModel viewModel,
        string? openSandboxId)
    {
        try
        {
            await bridgeRail.SyncInitialWindowCountsAsync();
            await viewModel.SyncInitialUpdateStatusAsync();

            TrayBridgeResponse stateResp = await bridgeClient.SendRequestAsync(
                new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.GetSavedUiWindowState));

            if (stateResp.Success && stateResp.WindowState is { } saved)
            {
                Dispatcher.UIThread.Post(() => window.ApplySavedWindowState(saved));
            }

            if (!string.IsNullOrWhiteSpace(openSandboxId))
            {
                await window.WaitForStateReadyAsync();
                Dispatcher.UIThread.Post(() => viewModel.OpenSandboxById(openSandboxId));
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayBridge", $"Initial tray bridge sync failed: {ex.Message}");
        }
    }

    private static async Task OpenSandboxAfterStateReadyAsync(MainWindow window, string sandboxId)
    {
        await window.WaitForStateReadyAsync();
        Dispatcher.UIThread.Post(() => window.ViewModel.OpenSandboxById(sandboxId));
    }

    private static async Task SaveWindowStateToTrayHostAsync(
        TrayHostBridgeClient bridgeClient,
        MainViewModel viewModel,
        TrayUiWindowState windowState)
    {
        if (!bridgeClient.IsConnected)
        {
            return;
        }

        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1200));
        try
        {
            _ = await bridgeClient.SendRequestAsync(
                BuildSaveWindowStateRequest(viewModel, windowState),
                timeoutCts.Token);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void OnSettingsChangedSyncTrayHost() => PushPreferencesToTrayHost();

    private void OnDebugChangedSyncTrayHost(bool _) => PushPreferencesToTrayHost();

    private void OnSettingsPersistedSyncTrayHost(SandvisorGlobalSettings _) => PushPreferencesToTrayHost();

    private void OnLanguageChangedSyncTrayHost() => PushPreferencesToTrayHost();

    private void PushPreferencesToTrayHost()
    {
        TrayHostBridgeClient? bridge = _trayBridgeClient;
        MainViewModel? vm = CurrentMainViewModel;
        if (bridge is null || vm is null || !bridge.IsConnected)
        {
            return;
        }

        TrayBridgeRequest? request = TryBuildSyncPreferencesRequest(vm);
        if (request is null)
        {
            return;
        }

        _ = bridge.SendRequestAsync(request);
    }

    private static string FormatThemeMode(AppThemeMode mode) => mode switch
    {
        AppThemeMode.Light => "light",
        AppThemeMode.Dark => "dark",
        _ => "system",
    };

    private void OnStandaloneNotificationActivated(string? sandboxId)
    {
        Dispatcher.UIThread.Post(() => _ = HandleTrayBridgeActivationAsync([], sandboxId));
    }

    private void OnStandaloneActionActivated(Sandvisor.Core.Models.ToastActivationPayload payload)
    {
        if (string.Equals(payload.Action, ToastXmlBuilder.ActionCancelOp, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(payload.OperationId))
        {
            if (CurrentMainViewModel is { } vm)
            {
                _ = vm.CancelLaunchOperationByIdAsync(payload.OperationId);
            }

            return;
        }

        if (string.Equals(payload.Action, ToastXmlBuilder.ActionOpenUpdates, StringComparison.OrdinalIgnoreCase))
        {
            Dispatcher.UIThread.Post(() => _ = HandleTrayBridgeActivationAsync(["--open-updates"], null));
            return;
        }

        Dispatcher.UIThread.Post(() => _ = HandleTrayBridgeActivationAsync([], payload.SandboxId));
    }

    private void OnTrayBridgeActivateWindowRequested(IReadOnlyList<string> args, string? openSandboxId)
    {
        Dispatcher.UIThread.Post(() => _ = HandleTrayBridgeActivationAsync(args, openSandboxId));
    }

    private async Task HandleTrayBridgeActivationAsync(IReadOnlyList<string> args, string? openSandboxId)
    {
        if (_mainWindow is null)
        {
            return;
        }

        // If the window was mid-close when reactivated, abort the pending process shutdown cleanly.
        bool abortedClose = _mainWindow.TryAbortExitToTrayHost();

        if (IsBackgroundContextMenuActivation(args) && !abortedClose)
        {
            await _mainWindow.WaitForStateReadyAsync();
            await _mainWindow.ViewModel.HandleStartupArgumentsAsync(args);
            return;
        }

        if (!_mainWindow.IsVisible || _mainWindow.WindowState == WindowState.Minimized)
        {
            _mainWindow.RestoreFromTray();
        }
        else
        {
            _mainWindow.BringToForeground();
        }

        if (!string.IsNullOrWhiteSpace(openSandboxId))
        {
            await _mainWindow.WaitForStateReadyAsync();
            _mainWindow.ViewModel.OpenSandboxById(openSandboxId);
        }
        else if (args.Count > 0)
        {
            await _mainWindow.WaitForStateReadyAsync();
            await _mainWindow.ViewModel.HandleStartupArgumentsAsync(args);
        }
    }

    private void OnTrayBridgeShutdownRequested()
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_mainWindow is not null)
            {
                _mainWindow.AllowExit = true;
                _mainWindow.Close();
            }

            _desktopLifetime?.Shutdown();
        });
    }

    private void OnRequestRestoreWindow()
    {
        if (_mainWindow is null)
        {
            return;
        }

        if (!_mainWindow.IsVisible || _mainWindow.WindowState == WindowState.Minimized)
        {
            _mainWindow.RestoreFromTray();
        }
        else
        {
            _mainWindow.BringToForeground();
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

    private static bool IsRailWorkerWindowCurrentlyFocused(OutOfProcessRailController? railController, string sandboxId)
    {
        if (railController is null || string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        nint foregroundHwnd = WinRtNotificationInterop.GetForegroundWindow();
        if (foregroundHwnd == nint.Zero)
        {
            return false;
        }

        _ = WinRtNotificationInterop.GetWindowThreadProcessId(foregroundHwnd, out uint processId);
        return processId > 0 && railController.IsWorkerProcessForSandbox(sandboxId, unchecked((int)processId));
    }

    private static bool IsBridgeRailWorkerWindowCurrentlyFocused(TrayBridgeRailController bridgeRail, string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        nint foregroundHwnd = WinRtNotificationInterop.GetForegroundWindow();
        if (foregroundHwnd == nint.Zero)
        {
            return false;
        }

        _ = WinRtNotificationInterop.GetWindowThreadProcessId(foregroundHwnd, out uint processId);
        return processId > 0 && bridgeRail.IsWorkerProcessForSandbox(sandboxId, unchecked((int)processId));
    }

    private sealed class TrayBridgeNotificationService(
        App app,
        TrayHostBridgeClient bridgeClient,
        TrayBridgeRailController bridgeRail)
        : INativeNotificationService
    {
        public bool IsMainWindowFocused => app.IsMainWindowCurrentlyFocused();

        public bool IsRailWindowFocusedForSandbox(string sandboxId) =>
            IsBridgeRailWorkerWindowCurrentlyFocused(bridgeRail, sandboxId);

        public void Show(
            string title,
            string message,
            NativeNotificationSeverity severity = NativeNotificationSeverity.Info,
            string? sandboxIdToOpen = null,
            string? tag = null,
            string? group = null)
        {
            if (!bridgeClient.IsConnected)
            {
                return;
            }

            _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.ShowNotification,
                NotificationTitle: title,
                NotificationMessage: message,
                NotificationSeverity: (int)severity,
                NotificationSandboxId: string.IsNullOrWhiteSpace(sandboxIdToOpen) ? null : sandboxIdToOpen,
                NotificationTag: tag,
                NotificationGroup: group));
        }

        public void ShowProgress(
            string tag,
            string group,
            string title,
            string targetLabel,
            string statusText,
            double progressValue,
            string? valueStringOverride = null,
            bool isIndeterminate = false,
            string? sandboxIdToOpen = null,
            string? cancelActionLabel = null,
            string? cancelOperationId = null)
        {
            if (!bridgeClient.IsConnected)
            {
                return;
            }

            _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.ShowProgressNotification,
                NotificationTag: tag,
                NotificationGroup: group,
                NotificationTitle: title,
                NotificationTargetLabel: targetLabel,
                NotificationStatusText: statusText,
                NotificationProgressValue: progressValue,
                NotificationValueStringOverride: valueStringOverride,
                NotificationIsIndeterminate: isIndeterminate,
                NotificationSandboxId: string.IsNullOrWhiteSpace(sandboxIdToOpen) ? null : sandboxIdToOpen,
                NotificationCancelLabel: cancelActionLabel,
                NotificationCancelOperationId: cancelOperationId));
        }

        public void UpdateProgress(
            string tag,
            string group,
            uint sequenceNumber,
            string statusText,
            double progressValue,
            string? valueStringOverride = null,
            bool isIndeterminate = false)
        {
            if (!bridgeClient.IsConnected)
            {
                return;
            }

            _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.UpdateProgressNotification,
                NotificationTag: tag,
                NotificationGroup: group,
                NotificationSequenceNumber: sequenceNumber,
                NotificationStatusText: statusText,
                NotificationProgressValue: progressValue,
                NotificationValueStringOverride: valueStringOverride,
                NotificationIsIndeterminate: isIndeterminate));
        }

        public void Remove(string tag, string group)
        {
            if (!bridgeClient.IsConnected)
            {
                return;
            }

            _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: TrayBridgeCommands.RemoveNotification,
                NotificationTag: tag,
                NotificationGroup: group));
        }
    }
}
