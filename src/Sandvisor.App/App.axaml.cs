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
    private MainViewModel? _mainViewModel;
    private MainWindow? _mainWindow;
    private TrayHostBridgeClient? _trayBridgeClient;
    private WinRtToastNotificationService? _standaloneToastService;
    private CancellationTokenSource? _startupHydrationCts;
    private List<(IReadOnlyList<string> Args, string? OpenSandboxId)>? _pendingPreShowActivations;
    private bool _isMainWindowShown;
    private bool _shutdownRequestedBeforeInitialShow;
    private bool _trayPreferencesSubscribed;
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

            if (isManagedByTrayHost && bridgeClient is not null && bridgeRail is not null)
            {
                // Keep the process alive briefly without assigning desktop.MainWindow so we can pre-hydrate
                // language, theme, Mica, saved bounds, and live/cached state before calling MainWindow.Show().
                desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                _isMainWindowShown = false;
                _shutdownRequestedBeforeInitialShow = false;
                _startupHydrationCts = new CancellationTokenSource();

                bridgeClient.ActivateWindowRequested += OnTrayBridgeActivateWindowRequested;
                bridgeClient.ShutdownRequested += OnTrayBridgeShutdownRequested;

                // Start the bridge read loop strictly AFTER bridge handlers & TrayBridgeUpdateClientService
                // are subscribed so early queued activations and UpdateStateChanged pushes are never dropped.
                bridgeClient.StartReceiving();

                // Post startup hydration onto the UI dispatcher so it runs inside Dispatcher.MainLoop
                // (after Avalonia creates its lifetime shutdown token) and never blocks OnFrameworkInitializationCompleted.
                Dispatcher.UIThread.Post(() =>
                    _ = InitializeAndShowTrayManagedMainWindowAsync(
                        desktop,
                        backend,
                        bridgeClient,
                        bridgeRail,
                        notificationService,
                        updateService,
                        ownsUpdateService,
                        effectiveArgs,
                        openSandboxId));
            }
            else
            {
                desktop.ShutdownMode = ShutdownMode.OnMainWindowClose;
                _isMainWindowShown = true;

                var mainViewModel = new MainViewModel(
                    backend,
                    rail,
                    notificationService,
                    updateService: updateService,
                    ownsUpdateService: ownsUpdateService,
                    shellLanguageService: new ShellLanguagePreferenceService());
                _mainViewModel = mainViewModel;
                CurrentMainViewModel = mainViewModel;
                mainViewModel.RequestRestoreWindow += OnRequestRestoreWindow;

                _mainWindow = new MainWindow(
                    mainViewModel,
                    effectiveArgs,
                    ownsViewModel: true,
                    enableBackgroundPolling: _enableBackgroundPolling)
                {
                    HideToTrayOnClose = false,
                    ExitProcessOnCloseToTray = false,
                };

                if (!string.IsNullOrWhiteSpace(openSandboxId))
                {
                    _ = OpenSandboxAfterStateReadyAsync(_mainWindow, openSandboxId);
                }

                _mainWindow.PropertyChanged += OnMainWindowPropertyChanged;
                _mainWindow.Opened += OnMainWindowOpened;
                _mainWindow.Activated += OnMainWindowActivated;
                _mainWindow.Deactivated += OnMainWindowDeactivated;
                UpdateCachedMainWindowFocusState();
                desktop.MainWindow = _mainWindow;
            }

            desktop.Exit += (_, _) =>
            {
                _shutdownRequestedBeforeInitialShow = true;
                try
                {
                    _startupHydrationCts?.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }

                _startupHydrationCts?.Dispose();
                _startupHydrationCts = null;

                MainViewModel? activeViewModel = _mainViewModel;
                if (activeViewModel is not null)
                {
                    activeViewModel.RequestRestoreWindow -= OnRequestRestoreWindow;
                }

                if (isManagedByTrayHost && bridgeClient is not null)
                {
                    bridgeClient.ActivateWindowRequested -= OnTrayBridgeActivateWindowRequested;
                    bridgeClient.ShutdownRequested -= OnTrayBridgeShutdownRequested;
                    if (_trayPreferencesSubscribed && activeViewModel is not null)
                    {
                        _trayPreferencesSubscribed = false;
                        activeViewModel.Settings.ThemeModeChanged -= OnSettingsChangedSyncTrayHost;
                        activeViewModel.Settings.DebugLoggingChanged -= OnDebugChangedSyncTrayHost;
                        activeViewModel.Settings.SettingsPersisted -= OnSettingsPersistedSyncTrayHost;
                        SandvisorLocalizer.LanguageChanged -= OnLanguageChangedSyncTrayHost;
                    }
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
                else if (activeViewModel is not null)
                {
                    activeViewModel.Dispose();
                }
                else if (ownsUpdateService)
                {
                    updateService?.Dispose();
                }

                ownedRailDisposable?.Dispose();
                bridgeClient?.Dispose();
                _trayBridgeClient = null;

                if (activeViewModel is not null && ReferenceEquals(CurrentMainViewModel, activeViewModel))
                {
                    CurrentMainViewModel = null;
                }

                _mainViewModel = null;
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
            EnableSidebarMica: synced ? viewModel.Settings.EnableSidebarMica : null,
            EnableAnimations: synced ? viewModel.Settings.EnableAnimations : null,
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
            EnableSidebarMica: viewModel.Settings.EnableSidebarMica,
            EnableAnimations: viewModel.Settings.EnableAnimations,
            DebugLoggingEnabled: viewModel.Settings.IsLogLevelDebug,
            GracePeriodSeconds: (int)Math.Round(viewModel.Settings.ProcessExitGracePeriodSeconds));
    }

    private static void OnLocalizerLanguageChanged()
    {
        ApplyLocaleFontFamily();
    }

    private async Task InitializeAndShowTrayManagedMainWindowAsync(
        IClassicDesktopStyleApplicationLifetime desktop,
        ISandvisorBackendClient? backend,
        TrayHostBridgeClient bridgeClient,
        TrayBridgeRailController bridgeRail,
        INativeNotificationService notificationService,
        IUpdateClientService? updateService,
        bool ownsUpdateService,
        IReadOnlyList<string> effectiveArgs,
        string? openSandboxId)
    {
        const int StartupSnapshotTimeoutMs = 300;
        const int LivePreloadBudgetMs = 150;

        try
        {
            TrayUiStartupSnapshot? snapshot = null;
            CancellationToken shutdownToken = _startupHydrationCts?.Token ?? CancellationToken.None;
            if (bridgeClient.IsConnected && !shutdownToken.IsCancellationRequested)
            {
                using var snapshotCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
                snapshotCts.CancelAfter(StartupSnapshotTimeoutMs);
                try
                {
                    TrayBridgeResponse snapshotResp = await bridgeClient.SendRequestAsync(
                        new TrayBridgeRequest(Guid.NewGuid().ToString("N"), TrayBridgeCommands.GetStartupSnapshot),
                        snapshotCts.Token);
                    if (snapshotResp.Success)
                    {
                        snapshot = snapshotResp.StartupSnapshot;
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    AppDiagnostics.Debug("TrayBridge", $"Startup snapshot fetch skipped: {ex.Message}");
                }
            }

            if (IsPreShowShutdownRequested())
            {
                return;
            }

            // Apply authoritative language, font, and theme BEFORE constructing MainViewModel/MainWindow
            // so initial XAML resource lookup and localized strings resolve with zero post-show redraw.
            string? startupLanguage = !string.IsNullOrWhiteSpace(snapshot?.UiLanguage)
                ? snapshot.UiLanguage
                : snapshot?.CachedState?.Settings.UiLanguage;
            if (!string.IsNullOrWhiteSpace(startupLanguage))
            {
                SandvisorLocalizer.SetLanguage(startupLanguage);
                ApplyLocaleFontFamily();
            }

            string? startupTheme = !string.IsNullOrWhiteSpace(snapshot?.UiTheme)
                ? snapshot.UiTheme
                : snapshot?.CachedState?.Settings.UiTheme;
            if (!string.IsNullOrWhiteSpace(startupTheme))
            {
                ApplyThemeMode(ParseThemeMode(startupTheme));
            }

            if (snapshot is not null)
            {
                bridgeRail.ApplyInitialSnapshot(
                    snapshot.TrackedWindowCounts,
                    snapshot.WorkerProcessIdsBySandbox,
                    snapshot.WorkerProcessIdsVersion);

                if (updateService is TrayBridgeUpdateClientService bridgeUpdateService)
                {
                    bridgeUpdateService.TrySeedSnapshot(snapshot.UpdateState);
                }
            }

            var mainViewModel = new MainViewModel(
                backend,
                bridgeRail,
                notificationService,
                updateService: updateService,
                ownsUpdateService: ownsUpdateService,
                shellLanguageService: new ShellLanguagePreferenceService());
            _mainViewModel = mainViewModel;
            CurrentMainViewModel = mainViewModel;
            mainViewModel.RequestRestoreWindow += OnRequestRestoreWindow;

            if (snapshot is not null)
            {
                mainViewModel.HydrateFromCachedTraySnapshot(snapshot);
            }

            bool suppressSectionRestore = !string.IsNullOrWhiteSpace(openSandboxId)
                || ContainsNavigationOverrideFlag(effectiveArgs);
            if (_pendingPreShowActivations is { Count: > 0 } bufferedBeforePreload)
            {
                for (int i = 0; i < bufferedBeforePreload.Count; i++)
                {
                    (IReadOnlyList<string> queuedArgs, string? queuedSandboxId) = bufferedBeforePreload[i];
                    if (queuedArgs.Count > 0)
                    {
                        mainViewModel.NotifyStartupActivationArgs(queuedArgs);
                    }

                    if (!string.IsNullOrWhiteSpace(queuedSandboxId) || ContainsNavigationOverrideFlag(queuedArgs))
                    {
                        suppressSectionRestore = true;
                    }
                }
            }

            _mainWindow = new MainWindow(
                mainViewModel,
                effectiveArgs,
                ownsViewModel: true,
                enableBackgroundPolling: _enableBackgroundPolling)
            {
                HideToTrayOnClose = false,
                ExitProcessOnCloseToTray = true,
            };

            _mainWindow.SaveStateBeforeExitAsync = state => SaveWindowStateToTrayHostAsync(bridgeClient, mainViewModel, state);
            mainViewModel.Settings.ThemeModeChanged += OnSettingsChangedSyncTrayHost;
            mainViewModel.Settings.DebugLoggingChanged += OnDebugChangedSyncTrayHost;
            mainViewModel.Settings.SettingsPersisted += OnSettingsPersistedSyncTrayHost;
            SandvisorLocalizer.LanguageChanged += OnLanguageChangedSyncTrayHost;
            _trayPreferencesSubscribed = true;

            _mainWindow.PropertyChanged += OnMainWindowPropertyChanged;
            _mainWindow.Opened += OnMainWindowOpened;
            _mainWindow.Activated += OnMainWindowActivated;
            _mainWindow.Deactivated += OnMainWindowDeactivated;

            if (snapshot?.WindowState is { } savedWindowState)
            {
                _mainWindow.ApplySavedWindowState(
                    savedWindowState,
                    isPreShow: true,
                    suppressSectionRestore: suppressSectionRestore);
            }

            // Race live service GetStatus against a tight budget so the 99% fast path opens with live data
            // on Frame 1, while slow/offline service still reveals immediately with the cached tray snapshot.
            Task preloadTask = _mainWindow.PreloadStateAsync();
            if (!preloadTask.IsCompleted && !shutdownToken.IsCancellationRequested)
            {
                try
                {
                    _ = await Task.WhenAny(preloadTask, Task.Delay(LivePreloadBudgetMs, shutdownToken));
                }
                catch (OperationCanceledException)
                {
                }
            }

            if (IsPreShowShutdownRequested())
            {
                return;
            }

            bool openSandboxApplied = false;
            if (!string.IsNullOrWhiteSpace(openSandboxId) && preloadTask.IsCompleted)
            {
                mainViewModel.OpenSandboxById(openSandboxId);
                openSandboxApplied = true;
            }

            // Reconcile any activation that arrived over the bridge during the 150ms preload window
            // so Frame 1 opens directly on the target section/sandbox instead of flashing a restored tab.
            if (_pendingPreShowActivations is { Count: > 0 } bufferedBeforeShow)
            {
                for (int i = 0; i < bufferedBeforeShow.Count; i++)
                {
                    (IReadOnlyList<string> queuedArgs, string? queuedSandboxId) = bufferedBeforeShow[i];
                    if (!string.IsNullOrWhiteSpace(queuedSandboxId) && preloadTask.IsCompleted)
                    {
                        mainViewModel.OpenSandboxById(queuedSandboxId);
                    }
                    else if (!mainViewModel.IsOnboardingActive
                        && TryGetNavigationOverrideSection(queuedArgs, out NavigationSection targetSection))
                    {
                        mainViewModel.CurrentSection = targetSection;
                    }
                }
            }

            _isMainWindowShown = true;
            UpdateCachedMainWindowFocusState();
            desktop.MainWindow = _mainWindow;
            desktop.ShutdownMode = ShutdownMode.OnMainWindowClose;
            _mainWindow.Show();
            _mainWindow.BringToForeground();

            // If GetStartupSnapshot timed out (e.g. cold Authenticode verification on first launch),
            // backfill RAIL window counts and worker PIDs asynchronously without blocking Frame 1.
            if (snapshot is null && bridgeClient.IsConnected && !IsPreShowShutdownRequested())
            {
                _ = SyncFallbackInitialRailStateAsync(bridgeRail, shutdownToken);
            }

            List<(IReadOnlyList<string> Args, string? OpenSandboxId)>? queuedToReplay = _pendingPreShowActivations;
            _pendingPreShowActivations = null;

            if (!openSandboxApplied && !string.IsNullOrWhiteSpace(openSandboxId))
            {
                await _mainWindow.WaitForStateReadyAsync();
                if (!IsPreShowShutdownRequested() && _mainWindow is not null)
                {
                    mainViewModel.OpenSandboxById(openSandboxId);
                }
            }

            if (queuedToReplay is { Count: > 0 })
            {
                for (int i = 0; i < queuedToReplay.Count; i++)
                {
                    if (IsPreShowShutdownRequested() || _mainWindow is null)
                    {
                        break;
                    }

                    await HandleTrayBridgeActivationAsync(queuedToReplay[i].Args, queuedToReplay[i].OpenSandboxId);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("Startup", "Tray-managed UI startup failed before showing MainWindow.", ex);
            if (!_isMainWindowShown)
            {
                desktop.Shutdown();
            }
        }
    }

    private bool IsPreShowShutdownRequested()
    {
        return _shutdownRequestedBeforeInitialShow
            || _desktopLifetime is null
            || (_startupHydrationCts?.IsCancellationRequested ?? false);
    }

    private static async Task SyncFallbackInitialRailStateAsync(
        TrayBridgeRailController bridgeRail,
        CancellationToken cancellationToken)
    {
        try
        {
            await bridgeRail.SyncInitialWindowCountsAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayBridge", $"Fallback initial RAIL window count sync failed: {ex.Message}");
        }
    }

    private static AppThemeMode ParseThemeMode(string? raw)
    {
        if (string.Equals(raw, "light", StringComparison.OrdinalIgnoreCase))
        {
            return AppThemeMode.Light;
        }

        if (string.Equals(raw, "dark", StringComparison.OrdinalIgnoreCase))
        {
            return AppThemeMode.Dark;
        }

        return AppThemeMode.System;
    }

    internal static bool ContainsNavigationOverrideFlag(IReadOnlyList<string> args)
    {
        return TryGetNavigationOverrideSection(args, out _);
    }

    private static bool TryGetNavigationOverrideSection(
        IReadOnlyList<string> args,
        out NavigationSection targetSection)
    {
        for (int i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], "--open-updates", StringComparison.OrdinalIgnoreCase)
                || string.Equals(args[i], "--apply-update", StringComparison.OrdinalIgnoreCase))
            {
                targetSection = NavigationSection.Settings;
                return true;
            }

            if (string.Equals(args[i], "--open-software-job", StringComparison.OrdinalIgnoreCase))
            {
                targetSection = NavigationSection.Templates;
                return true;
            }

            if (string.Equals(args[i], "--choose", StringComparison.OrdinalIgnoreCase))
            {
                targetSection = NavigationSection.Home;
                return true;
            }
        }

        targetSection = NavigationSection.Home;
        return false;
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
        if (!_isMainWindowShown)
        {
            // Buffer non-empty activations until the initial pre-hydrated Show() finishes so
            // ActivateWindow pushed right on bridge connect never reveals an unhydrated window.
            if (args.Count > 0 || !string.IsNullOrWhiteSpace(openSandboxId))
            {
                if (args.Count > 0)
                {
                    _mainViewModel?.NotifyStartupActivationArgs(args);
                }

                _pendingPreShowActivations ??= [];
                _pendingPreShowActivations.Add((args, openSandboxId));
            }

            return;
        }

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
            _shutdownRequestedBeforeInitialShow = true;
            try
            {
                _startupHydrationCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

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
        if (!_isMainWindowShown || _mainWindow is null)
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
