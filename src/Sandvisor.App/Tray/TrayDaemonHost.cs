using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Updates;

namespace Sandvisor.App.Tray;

/// <summary>
/// Ultra-lightweight pure Win32 system tray host (<c>Sandvisor.App.exe --tray</c> / default single-instance owner).
/// Loads ZERO Avalonia, Skia, ANGLE, or Direct3D assemblies, keeping tray-resident memory near ~10 MB,
/// GPU memory at 0 MB, and idle CPU at 0.00%. Owns the tray icon, native Win11 rounded popup menu,
/// single-instance activation pipe, and <see cref="OutOfProcessRailController"/>, spawning the Avalonia
/// <c>--ui</c> child process strictly on demand and letting it exit completely when the user closes the window.
/// </summary>
internal sealed partial class TrayDaemonHost : IDisposable
{
    public const string UiProcessFlag = "--ui";
    public const string TrayBridgeFlag = "--tray-bridge";
    public const string OpenSandboxFlag = "--open-sandbox";
    public const string DebugFlag = "--debug";

    private const int ActivationBatchDelayMs = 180;
    private static readonly TimeSpan s_backgroundWatchdogInterval = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan s_flyoutRefreshInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_uiGracefulShutdownTimeout = TimeSpan.FromSeconds(2);

    private sealed class PendingBackgroundBatch(LifecycleMode lifecycle, FileDeliveryMode deliveryMode)
    {
        public LifecycleMode Lifecycle { get; } = lifecycle;

        public FileDeliveryMode DeliveryMode { get; } = deliveryMode;

        public List<string> Paths { get; } = [];

        public HashSet<string> SeenPaths { get; } = new(StringComparer.OrdinalIgnoreCase);

        public CancellationTokenSource DelayCts { get; set; } = new();

        public bool Sealed { get; set; }
    }

    private readonly SecurityIdentifier _currentUserSid;
    private readonly SingleInstanceActivationServer _activationServer;
    private readonly NamedPipeBackendClient _backend;
    private readonly OutOfProcessRailController _railController;
    private readonly TrayHostBridgeServer _bridgeServer;
    private readonly Win32TrayIcon _trayIcon;
    private readonly Win32TrayPopupMenu _popupMenu;
    private readonly Win32TrayStatusFlyout _statusFlyout;
    private readonly WinRtToastNotificationService _toastNotifications;
    private readonly UpdateCoordinator _updateCoordinator;
    private readonly Timer _watchdogTimer;
    private readonly Timer _flyoutRefreshTimer;
    private readonly Lock _uiProcessLock = new();
    private readonly Lock _batchLock = new();
    private readonly Lock _watchdogLock = new();
    private readonly Lock _flyoutRefreshTimerLock = new();
    private readonly Lock _flyoutStateLock = new();
    private readonly Lock _readinessTrackingLock = new();
    private readonly Lock _workerPidSnapshotLock = new();
    private readonly Dictionary<string, int> _activeBackgroundReadinessSandboxCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, TraySandboxBusyKind> _flyoutBusyBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private long _workerPidSnapshotVersion;
    private readonly Queue<(IReadOnlyList<string> Args, string? OpenSandboxId)> _pendingUiActivations = new();
    private readonly HashSet<string> _notifiedUnresponsiveSandboxIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _shutdownCts = new();

    private Process? _uiProcess;
    private bool _uiProcessClosing;
    private bool _pendingUiForegroundActivation;
    private TrayUiWindowState? _savedWindowState;
    private PendingBackgroundBatch? _pendingBackgroundBatch;
    private SandvisorStateDocument? _lastKnownState;
    private IReadOnlyList<RunningSandboxInfo> _lastKnownRunningSandboxes = [];
    private IReadOnlyList<HostGpuDeviceInfo> _lastKnownHostGpus = [];
    private WarmStandbyStatus? _lastKnownStandbyStatus;
    private bool _hasServiceSnapshot;
    private bool _lastKnownServiceConnected;
    private bool _lastKnownHostEnvironmentReady = true;
    private int _activeBackgroundLaunches;
    private int _lastKnownRunningCount;
    private int _hasActiveSoftwareJob;
    private string? _lastObservedRunningSoftwareJobOpId;
    private string? _notifiedSoftwareJobOpId;
    private int _gracePeriodSeconds = 30;
    private volatile string _currentUiTheme = "system";
    private string? _currentUiLanguage;
    private bool? _enableSidebarMica;
    private bool? _enableAnimations;
    private bool _watchdogArmed;
    private bool _flyoutRefreshTimerDisposed;
    private int _watchdogPollInFlight;
    private int _flyoutRefreshInFlight;
    private int _trayQuickLaunchInFlight;
    private bool _exiting;
    private bool _disposed;

    private TrayDaemonHost(
        SingleInstanceActivationServer activationServer,
        SecurityIdentifier currentUserSid)
    {
        _activationServer = activationServer;
        _currentUserSid = currentUserSid;
        _backend = new NamedPipeBackendClient();
        _railController = new OutOfProcessRailController();

        string bridgePipeName = TrayHostBridgeServer.BuildRandomPipeName();
        _bridgeServer = new TrayHostBridgeServer(
            bridgePipeName,
            currentUserSid,
            HandleBridgeRequestAsync,
            expectedClientPidProvider: GetExpectedUiProcessId);
        _bridgeServer.UiConnectionChanged += OnUiBridgeConnectionChanged;

        _railController.WindowCountChanged += OnRailWindowCountChanged;
        _railController.SessionError += OnRailSessionError;
        _railController.SessionDisconnected += OnRailSessionDisconnected;

        _trayIcon = new Win32TrayIcon("Sandvisor", iconStreamFactory: null);
        _trayIcon.Hovered += OnTrayHovered;
        _trayIcon.LeftClickedWithAnchor += OnTrayLeftClickedWithAnchor;
        _trayIcon.LeftDoubleClicked += OnTrayLeftDoubleClicked;
        _trayIcon.RightClicked += OnTrayRightClicked;
        _trayIcon.SessionEnding += OnSessionEnding;
        _trayIcon.SystemResumed += OnSystemResumed;

        _toastNotifications = new WinRtToastNotificationService(
            isMainWindowFocusedProvider: static () => false,
            onNotificationActivated: OnToastNotificationActivated,
            onActionActivated: OnToastActionActivated);

        _popupMenu = new Win32TrayPopupMenu();
        _popupMenu.UpdateRequested += OnMenuUpdateRequested;
        _popupMenu.OpenRequested += OnMenuOpenRequested;
        _popupMenu.ExitRequested += OnMenuExitRequested;

        _statusFlyout = new Win32TrayStatusFlyout();
        _statusFlyout.VisibilityChanged += OnFlyoutVisibilityChanged;
        _statusFlyout.UpdateRequested += OnMenuUpdateRequested;
        _statusFlyout.OpenAppRequested += OnMenuOpenRequested;
        _statusFlyout.QuickLaunchRequested += OnFlyoutQuickLaunchRequested;
        _statusFlyout.ExitRequested += OnMenuExitRequested;
        _statusFlyout.SandboxActionRequested += OnFlyoutSandboxActionRequested;

        _trayIcon.SetHoverSuppression(() => _popupMenu.IsVisible || _statusFlyout.IsVisible);

        _updateCoordinator = new UpdateCoordinator(
            currentVersion: ResolveCurrentAppVersion(),
            stagePackageAsync: StageUpdatePackageViaServiceAsync,
            isServiceConnected: () => _backend.IsServiceConnected,
            probeServiceConnectedAsync: ProbeServiceConnectedAsync,
            diagnosticSink: AppDiagnostics.Sink);
        _updateCoordinator.StateChanged += OnUpdateStateChanged;
        _updateCoordinator.BackgroundUpdateNotifiable += OnBackgroundUpdateNotifiable;
        SyncTrayMenuWithUpdateSnapshot(_updateCoordinator.CurrentSnapshot);

        _watchdogTimer = new Timer(
            OnBackgroundWatchdogTick,
            state: null,
            dueTime: Timeout.InfiniteTimeSpan,
            period: Timeout.InfiniteTimeSpan);

        _flyoutRefreshTimer = new Timer(
            OnFlyoutRefreshTick,
            state: null,
            dueTime: Timeout.InfiniteTimeSpan,
            period: Timeout.InfiniteTimeSpan);
    }

    public static int Run(
        string[] initialArgs,
        SingleInstanceActivationServer activationServer,
        SecurityIdentifier currentUserSid)
    {
        using var daemon = new TrayDaemonHost(activationServer, currentUserSid);
        return daemon.RunMessageLoop(initialArgs);
    }

    public static bool HasDebugFlag(IReadOnlyList<string> args)
    {
        for (int i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], DebugFlag, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsUiProcessCommandLine(IReadOnlyList<string> args)
    {
        for (int i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], UiProcessFlag, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool TryExtractTrayBridgePipeName(IReadOnlyList<string> args, out string? pipeName)
    {
        pipeName = null;
        for (int i = 0; i < args.Count - 1; i++)
        {
            if (string.Equals(args[i], TrayBridgeFlag, StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(args[i + 1]))
            {
                pipeName = args[i + 1].Trim();
                return true;
            }
        }

        return false;
    }

    public static IReadOnlyList<string> StripInternalUiFlags(
        IReadOnlyList<string> args,
        out string? openSandboxId)
    {
        openSandboxId = null;
        if (args.Count == 0)
        {
            return [];
        }

        List<string> cleaned = new(args.Count);
        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, UiProcessFlag, StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, DebugFlag, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (string.Equals(arg, TrayBridgeFlag, StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 < args.Count)
                {
                    i++;
                }

                continue;
            }

            if (string.Equals(arg, OpenSandboxFlag, StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 < args.Count)
                {
                    openSandboxId = args[++i];
                }

                continue;
            }

            cleaned.Add(arg);
        }

        return cleaned;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _exiting = true;
        _shutdownCts.Cancel();

        _activationServer.DetachHandler(OnExternalActivationReceived);

        lock (_watchdogLock)
        {
            _watchdogArmed = false;
            _watchdogTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }

        _watchdogTimer.Dispose();

        lock (_flyoutRefreshTimerLock)
        {
            _flyoutRefreshTimerDisposed = true;
            _flyoutRefreshTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            _flyoutRefreshTimer.Dispose();
        }

        lock (_batchLock)
        {
            if (_pendingBackgroundBatch is { Sealed: false } pending)
            {
                pending.Sealed = true;
                pending.DelayCts.Cancel();
                pending.DelayCts.Dispose();
                _pendingBackgroundBatch = null;
            }
        }

        ShutdownUiProcessBestEffort();

        _bridgeServer.UiConnectionChanged -= OnUiBridgeConnectionChanged;
        _bridgeServer.Dispose();

        _railController.WindowCountChanged -= OnRailWindowCountChanged;
        _railController.SessionError -= OnRailSessionError;
        _railController.SessionDisconnected -= OnRailSessionDisconnected;
        _railController.Dispose();

        _updateCoordinator.StateChanged -= OnUpdateStateChanged;
        _updateCoordinator.BackgroundUpdateNotifiable -= OnBackgroundUpdateNotifiable;
        _updateCoordinator.Dispose();

        _statusFlyout.VisibilityChanged -= OnFlyoutVisibilityChanged;
        _statusFlyout.UpdateRequested -= OnMenuUpdateRequested;
        _statusFlyout.OpenAppRequested -= OnMenuOpenRequested;
        _statusFlyout.QuickLaunchRequested -= OnFlyoutQuickLaunchRequested;
        _statusFlyout.ExitRequested -= OnMenuExitRequested;
        _statusFlyout.SandboxActionRequested -= OnFlyoutSandboxActionRequested;
        _statusFlyout.Dispose();

        _popupMenu.UpdateRequested -= OnMenuUpdateRequested;
        _popupMenu.OpenRequested -= OnMenuOpenRequested;
        _popupMenu.ExitRequested -= OnMenuExitRequested;
        _popupMenu.Dispose();

        _toastNotifications.Dispose();

        _trayIcon.SetHoverSuppression(null);
        _trayIcon.Hovered -= OnTrayHovered;
        _trayIcon.LeftClickedWithAnchor -= OnTrayLeftClickedWithAnchor;
        _trayIcon.LeftDoubleClicked -= OnTrayLeftDoubleClicked;
        _trayIcon.RightClicked -= OnTrayRightClicked;
        _trayIcon.SessionEnding -= OnSessionEnding;
        _trayIcon.SystemResumed -= OnSystemResumed;
        _trayIcon.Dispose();

        _backend.Dispose();
        _shutdownCts.Dispose();
    }

    private int RunMessageLoop(string[] initialArgs)
    {
        AppDiagnostics.Info("TrayHost", $"Thin Win32 tray host running (pid={Environment.ProcessId}, args={initialArgs.Length}).");
        _activationServer.AttachHandler(OnExternalActivationReceived);

        // Best-effort initial sync of language/theme/running state without blocking startup.
        _ = Task.Run(() => SyncInitialServicePreferencesAsync(_shutdownCts.Token));

        HandleActivationArguments(initialArgs, isInitialLaunch: true);

        while (GetMessageW(out Win32Msg msg, nint.Zero, 0, 0) > 0)
        {
            _ = TranslateMessage(in msg);
            _ = DispatchMessageW(in msg);
        }

        AppDiagnostics.Info("TrayHost", "Thin Win32 tray host message loop exited cleanly.");
        return 0;
    }

    private async Task SyncInitialServicePreferencesAsync(CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                cancellationToken).ConfigureAwait(false);

            if (!response.Success)
            {
                UpdateCachedServiceSnapshot(connected: false, state: null, running: null, standby: null);
                return;
            }

            if (response.State?.Settings is { } settings)
            {
                ApplyPreferences(
                    settings.UiTheme,
                    settings.UiLanguage,
                    DiagnosticLogPaths.IsDebugLogLevel(settings.LogLevel),
                    settings.ProcessExitGracePeriodSeconds,
                    settings.EnableSidebarMica,
                    settings.EnableAnimations);
            }

            UpdateCachedServiceSnapshot(
                connected: true,
                state: response.State,
                running: response.RunningSandboxes,
                standby: response.StandbyStatus,
                hostEnvironmentReady: response.IsHostEnvironmentReady,
                hostGpus: response.HostGpus);

            int runningCount = response.RunningSandboxes?.Count ?? 0;
            Volatile.Write(ref _lastKnownRunningCount, runningCount);
            UpdateBackgroundWatchdogSchedule();
            if (runningCount == 0 && !_bridgeServer.IsUiConnected && !_statusFlyout.IsVisible)
            {
                _backend.CloseIdleConnections();
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayHost", $"Initial service preference sync skipped: {ex.Message}");
        }
    }

    private void ApplyPreferences(
        string? uiTheme,
        string? uiLanguage,
        bool? debugLogging,
        int? gracePeriodSeconds,
        bool? enableSidebarMica = null,
        bool? enableAnimations = null)
    {
        bool visualsChanged = false;
        string? normalizedLanguage = !string.IsNullOrWhiteSpace(uiLanguage)
            ? SandvisorConfigStore.NormalizeUiLanguage(uiLanguage)
            : null;
        string? normalizedTheme = !string.IsNullOrWhiteSpace(uiTheme)
            ? SandvisorConfigStore.NormalizeUiTheme(uiTheme)
            : null;

        lock (_flyoutStateLock)
        {
            if (normalizedLanguage is not null)
            {
                _currentUiLanguage = normalizedLanguage;
            }

            if (normalizedTheme is not null)
            {
                _currentUiTheme = normalizedTheme;
            }

            if (enableSidebarMica.HasValue)
            {
                _enableSidebarMica = enableSidebarMica.Value;
            }

            if (enableAnimations.HasValue)
            {
                _enableAnimations = enableAnimations.Value;
            }
        }

        if (normalizedLanguage is not null)
        {
            SandvisorLocalizer.SetLanguage(normalizedLanguage);
            ShellLanguageRegistryHelper.WriteConfiguredLanguage(normalizedLanguage);
            visualsChanged = true;
        }

        if (normalizedTheme is not null)
        {
            _popupMenu.SetThemePreference(normalizedTheme);
            _statusFlyout.SetThemePreference(normalizedTheme);
            visualsChanged = true;
        }

        if (visualsChanged && _statusFlyout.IsVisible)
        {
            PostFlyoutSnapshotRefresh();
        }

        if (debugLogging.HasValue)
        {
            AppDiagnostics.SetDebugEnabled(debugLogging.Value);
            _railController.SetDebugLoggingEnabled(debugLogging.Value);
        }

        if (gracePeriodSeconds.HasValue)
        {
            Volatile.Write(ref _gracePeriodSeconds, Math.Clamp(gracePeriodSeconds.Value, 10, 300));
        }
    }

    private void OnExternalActivationReceived(IReadOnlyList<string> args)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        HandleActivationArguments(args, isInitialLaunch: false);
    }

    private void HandleActivationArguments(IReadOnlyList<string> args, bool isInitialLaunch)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        // Pure --tray startup stays silent with zero UI process spawned.
        if (IsPureTrayFlagOnly(args))
        {
            if (isInitialLaunch && _updateCoordinator.CurrentSnapshot.JustUpdatedFromVersion is not null)
            {
                string currentVer = $"v{_updateCoordinator.CurrentSnapshot.CurrentVersion}";
                _updateCoordinator.ClearJustUpdatedFlag();
                _toastNotifications.ShowActionToast(
                    AppStrings.Format("Update.ToastUpdatedTitleFormat", currentVer),
                    AppStrings.Get("Update.ToastUpdatedBody"),
                    ToastXmlBuilder.BuildOpenUpdatesArguments(),
                    NativeNotificationSeverity.Info,
                    tag: "update-complete",
                    group: "sandvisor-updates");
            }

            return;
        }

        // Consume --paths-file strictly once at ingress so neither tray nor --ui re-reads a deleted temp file.
        if (!TryExpandPathsFileArguments(args, out IReadOnlyList<string> expandedArgs, out string? pathsFileError))
        {
            AppDiagnostics.Warning("TrayHost", $"Rejected --paths-file activation: {pathsFileError}");
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                pathsFileError ?? SandvisorLocalizer.Get("Common.Error"),
                NativeNotificationSeverity.Error);
            return;
        }

        // Background Explorer context menu runs (--run-ephemeral / --run-persistent / --map-ro / --copy-ephemeral).
        if (TryExtractBackgroundRunCommand(expandedArgs, out LifecycleMode lifecycle, out FileDeliveryMode deliveryMode, out List<string> paths))
        {
            bool uiActiveAndNotClosing;
            lock (_uiProcessLock)
            {
                uiActiveAndNotClosing = _bridgeServer.IsUiConnected && !_uiProcessClosing;
            }

            if (uiActiveAndNotClosing)
            {
                // UI is already open: let UI handle the drop with live progress checklist while tray owns RAIL.
                OpenOrActivateUi(expandedArgs, openSandboxId: null);
            }
            else
            {
                EnqueueBackgroundRunBatch(lifecycle, deliveryMode, paths);
            }

            return;
        }

        // Normal launch (no args), --choose, --attach, etc. -> open or focus on-demand --ui process.
        if (isInitialLaunch || expandedArgs.Count == 0 || !IsPureTrayFlagOnly(expandedArgs))
        {
            OpenOrActivateUi(expandedArgs, openSandboxId: null);
        }
    }

    private void OnTrayHovered(int iconLeft, int iconTop, int iconRight, int iconBottom)
    {
        if (_disposed || _exiting || _popupMenu.IsVisible || _statusFlyout.IsVisible)
        {
            return;
        }

        _statusFlyout.UpdateSnapshot(BuildFlyoutSnapshot());
        _statusFlyout.ShowHover(iconLeft, iconTop, iconRight, iconBottom);
        TriggerFlyoutStatusRefresh();
    }

    private void OnTrayLeftClickedWithAnchor(int iconLeft, int iconTop, int iconRight, int iconBottom)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        _popupMenu.HideMenu();

        if (_statusFlyout.WasJustDismissedByTrayClick())
        {
            _trayIcon.SuppressHoverUntilCursorExitsIcon();
            return;
        }

        if (_statusFlyout.IsPinned)
        {
            _statusFlyout.HideFlyout();
            _trayIcon.SuppressHoverUntilCursorExitsIcon();
            return;
        }

        if (_statusFlyout.IsHoverOpen)
        {
            _statusFlyout.PromoteToPinned();
            TriggerFlyoutStatusRefresh();
            return;
        }

        _statusFlyout.UpdateSnapshot(BuildFlyoutSnapshot());
        _statusFlyout.ShowPinned(iconLeft, iconTop, iconRight, iconBottom);
        TriggerFlyoutStatusRefresh();
    }

    private void OnTrayLeftDoubleClicked()
    {
        if (_disposed || _exiting)
        {
            return;
        }

        _popupMenu.HideMenu();
        _statusFlyout.HideFlyout();
        OpenOrActivateUi([], openSandboxId: null);
    }

    private void OnTrayRightClicked(int screenX, int screenY)
    {
        _statusFlyout.HideFlyout();
        _popupMenu.ShowAt(screenX, screenY);
    }

    private void OnFlyoutVisibilityChanged(bool isVisible)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        lock (_flyoutRefreshTimerLock)
        {
            if (_disposed || _exiting || _flyoutRefreshTimerDisposed)
            {
                return;
            }

            if (isVisible)
            {
                _flyoutRefreshTimer.Change(s_flyoutRefreshInterval, s_flyoutRefreshInterval);
            }
            else
            {
                _flyoutRefreshTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
        }

        if (!isVisible && Volatile.Read(ref _lastKnownRunningCount) == 0 && !_bridgeServer.IsUiConnected)
        {
            _backend.CloseIdleConnections();
        }
    }

    private void OnFlyoutRefreshTick(object? state)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        if (!_statusFlyout.IsVisible)
        {
            lock (_flyoutRefreshTimerLock)
            {
                if (!_disposed && !_exiting && !_flyoutRefreshTimerDisposed && !_statusFlyout.IsVisible)
                {
                    _flyoutRefreshTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
                }
            }

            return;
        }

        TriggerFlyoutStatusRefresh();
    }

    private void TriggerFlyoutStatusRefresh()
    {
        if (_disposed || _exiting)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _flyoutRefreshInFlight, 1, 0) != 0)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await RefreshFlyoutStatusCoreAsync(_shutdownCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Debug("TrayFlyout", $"Status refresh failed: {ex.Message}");
            }
            finally
            {
                Interlocked.Exchange(ref _flyoutRefreshInFlight, 0);
            }
        });
    }

    private async Task RefreshFlyoutStatusCoreAsync(CancellationToken cancellationToken)
    {
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            UpdateCachedServiceSnapshot(connected: false, state: null, running: null, standby: null);
            PostFlyoutSnapshotRefresh();
            return;
        }

        if (response.State?.Settings is { } settings)
        {
            ApplyPreferences(
                settings.UiTheme,
                settings.UiLanguage,
                DiagnosticLogPaths.IsDebugLogLevel(settings.LogLevel),
                settings.ProcessExitGracePeriodSeconds,
                settings.EnableSidebarMica,
                settings.EnableAnimations);
        }

        UpdateCachedServiceSnapshot(
            connected: true,
            state: response.State,
            running: response.RunningSandboxes,
            standby: response.StandbyStatus,
            hostEnvironmentReady: response.IsHostEnvironmentReady,
            hostGpus: response.HostGpus);

        int runningCount = response.RunningSandboxes?.Count ?? 0;
        Volatile.Write(ref _lastKnownRunningCount, runningCount);
        UpdateBackgroundWatchdogSchedule();
        PostFlyoutSnapshotRefresh();
    }

    private void UpdateCachedServiceSnapshot(
        bool connected,
        SandvisorStateDocument? state,
        IReadOnlyList<RunningSandboxInfo>? running,
        WarmStandbyStatus? standby,
        bool hostEnvironmentReady = true,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = null)
    {
        lock (_flyoutStateLock)
        {
            _hasServiceSnapshot = true;
            _lastKnownServiceConnected = connected;
            if (connected)
            {
                _lastKnownHostEnvironmentReady = hostEnvironmentReady;
                if (state is not null)
                {
                    _lastKnownState = state;
                }

                _lastKnownRunningSandboxes = running ?? [];
                _lastKnownStandbyStatus = standby;
                if (hostGpus is not null)
                {
                    _lastKnownHostGpus = hostGpus;
                }
            }
            else
            {
                _lastKnownRunningSandboxes = [];
                _lastKnownStandbyStatus = null;
            }
        }
    }

    private void PostFlyoutSnapshotRefresh()
    {
        if (_disposed || _exiting)
        {
            return;
        }

        TrayFlyoutSnapshot snapshot = BuildFlyoutSnapshot();
        _ = _trayIcon.PostToTrayThread(() =>
        {
            if (!_disposed && !_exiting)
            {
                _statusFlyout.UpdateSnapshot(snapshot);
            }
        });
    }

    private TrayUiStartupSnapshot BuildStartupSnapshot()
    {
        TrayUiWindowState? windowState;
        string? uiTheme;
        string? uiLanguage;
        bool? enableSidebarMica;
        bool? enableAnimations;
        bool hasServiceSnapshot;
        bool serviceConnected;
        bool hostEnvironmentReady;
        SandvisorStateDocument? cachedState;
        IReadOnlyList<RunningSandboxInfo> cachedRunning;
        WarmStandbyStatus? cachedStandby;
        IReadOnlyList<HostGpuDeviceInfo> cachedHostGpus;

        lock (_flyoutStateLock)
        {
            windowState = _savedWindowState;
            uiTheme = _currentUiTheme;
            uiLanguage = _currentUiLanguage;
            enableSidebarMica = _enableSidebarMica;
            enableAnimations = _enableAnimations;
            hasServiceSnapshot = _hasServiceSnapshot;
            serviceConnected = _lastKnownServiceConnected;
            hostEnvironmentReady = _lastKnownHostEnvironmentReady;
            cachedState = _lastKnownState;
            cachedRunning = _lastKnownRunningSandboxes;
            cachedStandby = _lastKnownStandbyStatus;
            cachedHostGpus = _lastKnownHostGpus;
        }

        Dictionary<string, int> trackedWindowCounts = _railController.GetTrackedWindowCountsSnapshot();
        (Dictionary<string, int> workerPidsBySandbox, long workerPidsVersion) = CaptureWorkerProcessIdsSnapshot();
        UpdateStateSnapshot updateState = _updateCoordinator.CurrentSnapshot;

        return new TrayUiStartupSnapshot(
            WindowState: windowState,
            UiTheme: uiTheme,
            UiLanguage: uiLanguage,
            EnableSidebarMica: enableSidebarMica,
            EnableAnimations: enableAnimations,
            TrackedWindowCounts: trackedWindowCounts,
            WorkerProcessIdsBySandbox: workerPidsBySandbox,
            WorkerProcessIdsVersion: workerPidsVersion,
            UpdateState: updateState,
            HasServiceSnapshot: hasServiceSnapshot,
            ServiceConnected: serviceConnected,
            HostEnvironmentReady: hostEnvironmentReady,
            CachedState: cachedState,
            CachedRunningSandboxes: cachedRunning,
            CachedStandbyStatus: cachedStandby,
            CachedHostGpus: cachedHostGpus);
    }

    private TrayFlyoutSnapshot BuildFlyoutSnapshot()
    {
        bool connected;
        bool hostEnvironmentReady;
        SandvisorStateDocument? state;
        IReadOnlyList<RunningSandboxInfo> running;
        WarmStandbyStatus? standby;

        lock (_flyoutStateLock)
        {
            // Keep the tray flyout optimistic until the first live status probe resolves.
            connected = !_hasServiceSnapshot || _lastKnownServiceConnected;
            hostEnvironmentReady = _lastKnownHostEnvironmentReady;
            state = _lastKnownState;
            running = _lastKnownRunningSandboxes;
            standby = _lastKnownStandbyStatus;
        }

        Dictionary<string, int> trackedWindowCounts = _railController.GetTrackedWindowCountsSnapshot();
        var items = new List<TrayFlyoutSandboxItem>(running.Count);
        for (int i = 0; i < running.Count; i++)
        {
            RunningSandboxInfo info = running[i];
            if (info.State is SandboxInstanceState.Maintenance or SandboxInstanceState.WarmStandby)
            {
                continue;
            }

            trackedWindowCounts.TryGetValue(info.SandboxId, out int trackedWindows);
            int windowCount = Math.Max(info.ActiveWindowCount, trackedWindows);
            _flyoutBusyBySandboxId.TryGetValue(info.SandboxId, out TraySandboxBusyKind localBusy);

            items.Add(new TrayFlyoutSandboxItem(
                SandboxId: info.SandboxId,
                Name: info.Name,
                LifecycleMode: info.LifecycleMode,
                State: info.State,
                NetworkMode: info.EffectiveNetwork?.Mode ?? info.NetworkMode,
                ActiveWindowCount: windowCount,
                CanSaveState: info.CanSaveState,
                HasGpuPv: info.HasGpuPv,
                HasPlan9Device: info.HasPlan9Device,
                HasPendingHardwareRestart: info.HasPendingHardwareRestart,
                AgentHealth: info.AgentHealth,
                LocalBusyKind: localBusy));
        }

        TrayQuickLaunchStatus quickStatus = !connected
            ? TrayQuickLaunchStatus.Offline
            : standby is { Enabled: true, Ready: true }
                ? TrayQuickLaunchStatus.Ready
                : standby is { Enabled: true, IsPreparing: true }
                    ? TrayQuickLaunchStatus.Preparing
                    : TrayQuickLaunchStatus.StandingBy;

        bool canQuickLaunchNew = connected
            && hostEnvironmentReady
            && state is not null
            && GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(state);

        UpdateStateSnapshot updateSnap = _updateCoordinator.CurrentSnapshot;
        string? readyUpdateVersion = updateSnap.Phase == UpdatePhase.ReadyToRestart
            ? updateSnap.TargetVersion
            : null;

        return new TrayFlyoutSnapshot(
            IsServiceConnected: connected,
            QuickLaunchStatus: quickStatus,
            CanQuickLaunchNew: canQuickLaunchNew,
            IsLaunchingNewSandbox: Volatile.Read(ref _trayQuickLaunchInFlight) != 0,
            ReadyUpdateVersion: readyUpdateVersion,
            RunningSandboxes: items,
            IsHostEnvironmentReady: hostEnvironmentReady);
    }

    private void OnFlyoutSandboxActionRequested(string sandboxId, TraySandboxActionKind action)
    {
        if (_disposed || _exiting || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        if (action == TraySandboxActionKind.OpenDetail)
        {
            OpenOrActivateUi([], openSandboxId: sandboxId);
            return;
        }

        _ = Task.Run(() => ExecuteFlyoutSandboxActionAsync(sandboxId, action, _shutdownCts.Token));
    }

    private async Task ExecuteFlyoutSandboxActionAsync(
        string sandboxId,
        TraySandboxActionKind action,
        CancellationToken cancellationToken)
    {
        TraySandboxBusyKind busyKind = action switch
        {
            TraySandboxActionKind.OpenNewWindow => TraySandboxBusyKind.OpeningWindow,
            TraySandboxActionKind.Hibernate => TraySandboxBusyKind.SavingState,
            TraySandboxActionKind.Restart => TraySandboxBusyKind.Restarting,
            TraySandboxActionKind.Stop => TraySandboxBusyKind.Stopping,
            _ => TraySandboxBusyKind.None,
        };

        if (busyKind == TraySandboxBusyKind.None || !_flyoutBusyBySandboxId.TryAdd(sandboxId, busyKind))
        {
            return;
        }

        RunningSandboxInfo? cachedRunning = FindCachedRunningSandbox(sandboxId);
        string sandboxName = cachedRunning?.Name ?? sandboxId;

        PostFlyoutSnapshotRefresh();
        try
        {
            switch (action)
            {
                case TraySandboxActionKind.OpenNewWindow:
                    await ExecuteFlyoutOpenNewWindowAsync(sandboxId, sandboxName, cachedRunning, cancellationToken).ConfigureAwait(false);
                    break;

                case TraySandboxActionKind.Hibernate:
                    await ExecuteFlyoutHibernateAsync(sandboxId, sandboxName, cancellationToken).ConfigureAwait(false);
                    break;

                case TraySandboxActionKind.Restart:
                    await ExecuteFlyoutRestartAsync(sandboxId, sandboxName, cancellationToken).ConfigureAwait(false);
                    break;

                case TraySandboxActionKind.Stop:
                    await ExecuteFlyoutStopAsync(sandboxId, sandboxName, cancellationToken).ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("TrayFlyout", $"Tray action '{action}' failed for sandbox '{sandboxId}'.", ex);
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                ex.Message,
                NativeNotificationSeverity.Error,
                sandboxIdToOpen: sandboxId);
        }
        finally
        {
            _flyoutBusyBySandboxId.TryRemove(sandboxId, out _);
            try
            {
                await RefreshFlyoutStatusCoreAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Debug("TrayFlyout", $"Post-action status refresh skipped: {ex.Message}");
                PostFlyoutSnapshotRefresh();
            }
        }
    }

    private async Task ExecuteFlyoutOpenNewWindowAsync(
        string sandboxId,
        string sandboxName,
        RunningSandboxInfo? cachedRunning,
        CancellationToken cancellationToken)
    {
        LifecycleMode lifecycle = cachedRunning?.LifecycleMode ?? LifecycleMode.Persistent;
        var launchReq = new LaunchSandboxRequest(
            TargetPath: null,
            Arguments: null,
            LifecycleMode: lifecycle,
            SandboxId: sandboxId,
            TemplateId: cachedRunning?.TemplateId,
            NetworkOverride: null);

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchReq),
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || response.LaunchedSandbox is null)
        {
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                response.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"),
                NativeNotificationSeverity.Error,
                sandboxIdToOpen: sandboxId);
            return;
        }

        RunningSandboxInfo launched = response.LaunchedSandbox;
        if (launched.LocalRdpTunnelPort > 0)
        {
            DeviceRedirectionSettings redirection = ResolveRedirectionForSandbox(launched);
            GuestLaunchDescriptor? cmd = launched.LaunchCommand;
            int graceSeconds = Volatile.Read(ref _gracePeriodSeconds);

            await _railController.ConnectAndLaunchAsync(
                launched,
                redirection,
                guestExecutablePath: cmd?.ExecutablePath,
                guestFilePath: cmd?.FilePath,
                guestWorkingDirectory: cmd?.WorkingDirectory,
                arguments: cmd?.Arguments,
                gracePeriodSeconds: graceSeconds,
                cancellationToken: cancellationToken).ConfigureAwait(false);
            PushWorkerProcessIdsToUi();
        }

        if (!string.IsNullOrWhiteSpace(response.WarningMessage))
        {
            ShowTrayNotification(
                AppStrings.Get("Network.VpnWarningTitle"),
                response.WarningMessage,
                NativeNotificationSeverity.Warning,
                sandboxIdToOpen: sandboxId);
        }

        AppDiagnostics.Info("TrayFlyout", $"Opened new window in sandbox '{sandboxId}' ({sandboxName}).");
    }

    private async Task ExecuteFlyoutHibernateAsync(
        string sandboxId,
        string sandboxName,
        CancellationToken cancellationToken)
    {
        await _railController.DisconnectSandboxAsync(sandboxId).ConfigureAwait(false);
        PushWorkerProcessIdsToUi();

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandboxState, SandboxId: sandboxId),
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                response.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"),
                NativeNotificationSeverity.Error,
                sandboxIdToOpen: sandboxId);
            return;
        }

        if (!_statusFlyout.IsVisible)
        {
            ShowTrayNotification(
                sandboxName,
                AppStrings.Format("Sandboxes.HibernatedStatus", sandboxName),
                NativeNotificationSeverity.Info,
                sandboxIdToOpen: sandboxId);
        }
    }

    private async Task ExecuteFlyoutRestartAsync(
        string sandboxId,
        string sandboxName,
        CancellationToken cancellationToken)
    {
        await _railController.DisconnectSandboxAsync(sandboxId).ConfigureAwait(false);
        PushWorkerProcessIdsToUi();

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.RestartSandbox, SandboxId: sandboxId),
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                response.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"),
                NativeNotificationSeverity.Error,
                sandboxIdToOpen: sandboxId);
            return;
        }

        if (response.LaunchedSandbox is { LocalRdpTunnelPort: > 0 } restarted)
        {
            DeviceRedirectionSettings redirection = ResolveRedirectionForSandbox(restarted);
            GuestLaunchDescriptor? cmd = restarted.LaunchCommand;
            int graceSeconds = Volatile.Read(ref _gracePeriodSeconds);

            await _railController.ConnectAndLaunchAsync(
                restarted,
                redirection,
                guestExecutablePath: cmd?.ExecutablePath,
                guestFilePath: cmd?.FilePath,
                guestWorkingDirectory: cmd?.WorkingDirectory,
                arguments: cmd?.Arguments,
                gracePeriodSeconds: graceSeconds,
                cancellationToken: cancellationToken).ConfigureAwait(false);
            PushWorkerProcessIdsToUi();
        }

        if (!string.IsNullOrWhiteSpace(response.WarningMessage))
        {
            ShowTrayNotification(
                AppStrings.Get("Network.VpnWarningTitle"),
                response.WarningMessage,
                NativeNotificationSeverity.Warning,
                sandboxIdToOpen: sandboxId);
        }
        else if (!_statusFlyout.IsVisible)
        {
            ShowTrayNotification(
                sandboxName,
                AppStrings.Format("Sandboxes.RestartedStatus", sandboxName),
                NativeNotificationSeverity.Info,
                sandboxIdToOpen: sandboxId);
        }
    }

    private async Task ExecuteFlyoutStopAsync(
        string sandboxId,
        string sandboxName,
        CancellationToken cancellationToken)
    {
        await _railController.DisconnectSandboxAsync(sandboxId).ConfigureAwait(false);
        PushWorkerProcessIdsToUi();

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.StopSandbox, SandboxId: sandboxId),
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                response.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"),
                NativeNotificationSeverity.Error,
                sandboxIdToOpen: sandboxId);
            return;
        }

        if (!_statusFlyout.IsVisible)
        {
            ShowTrayNotification(
                sandboxName,
                AppStrings.Format("Sandboxes.StoppedStatus", sandboxName),
                NativeNotificationSeverity.Info);
        }
    }

    private void OnFlyoutQuickLaunchRequested()
    {
        if (_disposed || _exiting)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _trayQuickLaunchInFlight, 1, 0) != 0)
        {
            return;
        }

        PostFlyoutSnapshotRefresh();
        _ = Task.Run(() => ExecuteFlyoutQuickLaunchAsync(_shutdownCts.Token));
    }

    private async Task ExecuteFlyoutQuickLaunchAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _activeBackgroundLaunches);
        UpdateBackgroundWatchdogSchedule();
        try
        {
            IpcResponse statusResp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                cancellationToken).ConfigureAwait(false);

            if (!statusResp.Success || statusResp.State is not SandvisorStateDocument state)
            {
                ShowTrayNotification(
                    AppStrings.Get("Notify.FailedTitle"),
                    statusResp.ErrorMessage ?? AppStrings.Get("Service.OfflineOperationBlocked"),
                    NativeNotificationSeverity.Error);
                return;
            }

            ApplyPreferences(
                state.Settings.UiTheme,
                state.Settings.UiLanguage,
                DiagnosticLogPaths.IsDebugLogLevel(state.Settings.LogLevel),
                state.Settings.ProcessExitGracePeriodSeconds,
                state.Settings.EnableSidebarMica,
                state.Settings.EnableAnimations);

            UpdateCachedServiceSnapshot(
                connected: true,
                state: state,
                running: statusResp.RunningSandboxes,
                standby: statusResp.StandbyStatus,
                hostEnvironmentReady: statusResp.IsHostEnvironmentReady,
                hostGpus: statusResp.HostGpus);

            if (!statusResp.IsHostEnvironmentReady
                || (state.BaseImages.Count == 0 && !state.Settings.OnboardingCompleted)
                || !GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(state))
            {
                _ = _trayIcon.PostToTrayThread(_statusFlyout.HideFlyout);
                OpenOrActivateUi([], openSandboxId: null);
                return;
            }

            IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates =
                GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
            string? templateId = ResolveDefaultTemplateId(state.Settings.DefaultTemplateId, compatibleTemplates);
            NetworkIsolationMode networkMode = state.Settings.DefaultNetworkMode;
            NetworkProfileConfig? customNet = networkMode is NetworkIsolationMode.StandardNat
                or NetworkIsolationMode.Transparent
                or NetworkIsolationMode.VpnTunnel
                ? (state.Settings.DefaultCustomNetworkProfile is { } saved && saved.Mode == networkMode
                    ? saved
                    : new NetworkProfileConfig(networkMode))
                : null;

            var launchRequest = new LaunchSandboxRequest(
                TargetPath: null,
                Arguments: null,
                LifecycleMode: LifecycleMode.Ephemeral,
                SandboxId: null,
                TemplateId: templateId,
                NetworkOverride: networkMode,
                ForceHostInstalledRun: false,
                CustomNetworkProfile: customNet);

            IpcResponse launchResp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                cancellationToken).ConfigureAwait(false);

            if (!launchResp.Success || launchResp.LaunchedSandbox is null)
            {
                ShowTrayNotification(
                    AppStrings.Get("Notify.FailedTitle"),
                    launchResp.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"),
                    NativeNotificationSeverity.Error);
                return;
            }

            RunningSandboxInfo launched = launchResp.LaunchedSandbox;
            Volatile.Write(ref _lastKnownRunningCount, Math.Max(1, Volatile.Read(ref _lastKnownRunningCount)));

            if (launched.LocalRdpTunnelPort > 0)
            {
                DeviceRedirectionSettings redirection = launched.EffectiveRedirection
                    ?? new DeviceRedirectionSettings(Clipboard: state.Settings.DefaultClipboardMode);
                GuestLaunchDescriptor? cmd = launched.LaunchCommand;
                int graceSeconds = Math.Clamp(state.Settings.ProcessExitGracePeriodSeconds, 10, 300);

                await _railController.ConnectAndLaunchAsync(
                    launched,
                    redirection,
                    guestExecutablePath: cmd?.ExecutablePath,
                    guestFilePath: cmd?.FilePath,
                    guestWorkingDirectory: cmd?.WorkingDirectory,
                    arguments: cmd?.Arguments,
                    gracePeriodSeconds: graceSeconds,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                PushWorkerProcessIdsToUi();
            }

            if (!string.IsNullOrWhiteSpace(launchResp.WarningMessage))
            {
                ShowTrayNotification(
                    AppStrings.Get("Network.VpnWarningTitle"),
                    launchResp.WarningMessage,
                    NativeNotificationSeverity.Warning,
                    sandboxIdToOpen: launched.SandboxId);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("TrayFlyout", "Quick launch from tray flyout failed.", ex);
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                ex.Message,
                NativeNotificationSeverity.Error);
        }
        finally
        {
            Interlocked.Exchange(ref _trayQuickLaunchInFlight, 0);
            Interlocked.Decrement(ref _activeBackgroundLaunches);
            UpdateBackgroundWatchdogSchedule();
            try
            {
                await RefreshFlyoutStatusCoreAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Debug("TrayFlyout", $"Post-quick-launch refresh skipped: {ex.Message}");
                PostFlyoutSnapshotRefresh();
            }
        }
    }

    private RunningSandboxInfo? FindCachedRunningSandbox(string sandboxId)
    {
        lock (_flyoutStateLock)
        {
            for (int i = 0; i < _lastKnownRunningSandboxes.Count; i++)
            {
                if (string.Equals(_lastKnownRunningSandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    return _lastKnownRunningSandboxes[i];
                }
            }
        }

        return null;
    }

    private DeviceRedirectionSettings ResolveRedirectionForSandbox(RunningSandboxInfo sandbox)
    {
        if (sandbox.EffectiveRedirection is not null)
        {
            return sandbox.EffectiveRedirection;
        }

        lock (_flyoutStateLock)
        {
            if (_lastKnownState is { } state)
            {
                for (int i = 0; i < state.Sandboxes.Count; i++)
                {
                    if (string.Equals(state.Sandboxes[i].Id, sandbox.SandboxId, StringComparison.OrdinalIgnoreCase))
                    {
                        return state.Sandboxes[i].Redirection ?? new DeviceRedirectionSettings();
                    }
                }

                return new DeviceRedirectionSettings(Clipboard: state.Settings.DefaultClipboardMode);
            }
        }

        return new DeviceRedirectionSettings();
    }

    private void OnToastNotificationActivated(string? sandboxId)
    {
        OpenOrActivateUi([], openSandboxId: sandboxId);
    }

    private void OnToastActionActivated(ToastActivationPayload payload)
    {
        if (string.Equals(payload.Action, ToastXmlBuilder.ActionCancelOp, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(payload.OperationId))
        {
            string opId = payload.OperationId;
            _ = Task.Run(() => CancelBackgroundOperationAsync(opId), CancellationToken.None);
            return;
        }

        if (string.Equals(payload.Action, ToastXmlBuilder.ActionOpenUpdates, StringComparison.OrdinalIgnoreCase))
        {
            OpenOrActivateUi(["--open-updates"], openSandboxId: null);
            return;
        }

        if (string.Equals(payload.Action, ToastXmlBuilder.ActionOpenSoftwareJob, StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(payload.OperationId))
        {
            OpenOrActivateUi(["--open-software-job", payload.OperationId], openSandboxId: null);
            return;
        }

        OpenOrActivateUi([], openSandboxId: payload.SandboxId);
    }

    private async Task CancelBackgroundOperationAsync(string operationId)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            _ = await _backend.CancelLaunchOperationAsync(operationId, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("TrayHost", $"CancelLaunchOperation failed for '{operationId}': {ex.Message}", ex);
        }
    }

    private void OnSystemResumed()
    {
        _updateCoordinator.NotifySystemResumedOrReconnected();
    }

    private void OnMenuUpdateRequested()
    {
        _ = Task.Run(() => HandleTrayMenuUpdateRequestedAsync(_shutdownCts.Token));
    }

    private async Task HandleTrayMenuUpdateRequestedAsync(CancellationToken cancellationToken)
    {
        UpdateStateSnapshot snap = _updateCoordinator.CurrentSnapshot;
        if (snap.Phase != UpdatePhase.ReadyToRestart)
        {
            OpenOrActivateUi(["--open-updates"], openSandboxId: null);
            return;
        }

        // Enforce all safety gates before applying silently from the tray:
        // any running sandbox (own or other user), template maintenance, active build, offline service,
        // or Tier B template/base-image impact escalates to --ui --apply-update for explicit confirmation.
        bool needsInteractiveConfirmation = true;
        try
        {
            IpcResponse status = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                cancellationToken).ConfigureAwait(false);

            if (status.Success && status.State is SandvisorStateDocument state)
            {
                bool hasRunning = (status.RunningSandboxes?.Count ?? 0) > 0
                    || status.HasOtherUsersRunningSandboxes
                    || status.HasActiveTemplateMaintenance;
                bool hasActiveBuild = (status.BuildProgress is { IsCompleted: false })
                    || (status.TemplateBuildProgress is { IsCompleted: false })
                    || (status.TemplateSoftwareJob is { IsRunning: true })
                    || status.IsHostRemediationInProgress;
                bool hasTierBImpact = HasTierBImpactOnInstalledResources(state, snap);
                needsInteractiveConfirmation = hasRunning || hasActiveBuild || hasTierBImpact;
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Updater", "Status probe before tray-initiated update failed; escalating to UI.", ex);
        }

        if (needsInteractiveConfirmation)
        {
            OpenOrActivateUi(["--apply-update"], openSandboxId: null);
            return;
        }

        UpdateApplyLaunchResult result = await _updateCoordinator.TryLaunchStagedUpdateAsync(
            waitForPid: Environment.ProcessId,
            language: SandvisorConfigStore.NormalizeUiLanguage(SandvisorLocalizer.ConfiguredLanguage),
            theme: SandvisorConfigStore.NormalizeUiTheme(_currentUiTheme),
            relaunchUi: _bridgeServer.IsUiConnected,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (result.Status == UpdateApplyLaunchStatus.Launched)
        {
            RequestExit();
        }
        else if (result.Status != UpdateApplyLaunchStatus.UserCancelled)
        {
            OpenOrActivateUi(["--open-updates"], openSandboxId: null);
        }
    }

    internal static bool HasTierBImpactOnInstalledResources(SandvisorStateDocument state, UpdateStateSnapshot snap)
    {
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            if (state.BaseImages[i].GuestEnvironmentVersion < snap.MinimumSupportedBaseImageFormatVersion)
            {
                return true;
            }
        }

        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (state.Templates[i].TemplateEnvironmentVersion < snap.MinimumSupportedTemplateEnvironmentVersion)
            {
                return true;
            }
        }

        return false;
    }

    private void OnUpdateStateChanged(UpdateStateSnapshot snapshot)
    {
        SyncTrayMenuWithUpdateSnapshot(snapshot);
        if (_bridgeServer.IsUiConnected && !_uiProcessClosing)
        {
            _ = _bridgeServer.TryPushEventAsync(
                new TrayBridgeEvent(
                    Kind: TrayBridgeEvents.UpdateStateChanged,
                    UpdateState: snapshot),
                _shutdownCts.Token);
        }
    }

    private void SyncTrayMenuWithUpdateSnapshot(UpdateStateSnapshot snapshot)
    {
        string? readyVer = snapshot.Phase == UpdatePhase.ReadyToRestart ? snapshot.TargetVersion : null;
        _popupMenu.SetReadyUpdateVersion(readyVer);
        if (_statusFlyout.IsVisible)
        {
            PostFlyoutSnapshotRefresh();
        }
    }

    private void OnBackgroundUpdateNotifiable(UpdateStateSnapshot snapshot)
    {
        if (_disposed || _exiting || _bridgeServer.IsUiConnected || string.IsNullOrWhiteSpace(snapshot.TargetVersion))
        {
            return;
        }

        string verDisplay = $"v{snapshot.TargetVersion}";
        if (snapshot.Phase == UpdatePhase.ReadyToRestart)
        {
            _toastNotifications.ShowActionToast(
                AppStrings.Format("Update.ToastReadyTitleFormat", verDisplay),
                AppStrings.Get("Update.ToastReadyBody"),
                ToastXmlBuilder.BuildOpenUpdatesArguments(),
                NativeNotificationSeverity.Info,
                tag: "update-ready",
                group: "sandvisor-updates");
        }
        else if (snapshot.Phase == UpdatePhase.Available)
        {
            _toastNotifications.ShowActionToast(
                AppStrings.Format("Update.ToastAvailableTitleFormat", verDisplay),
                AppStrings.Get("Update.ToastAvailableBody"),
                ToastXmlBuilder.BuildOpenUpdatesArguments(),
                NativeNotificationSeverity.Info,
                tag: "update-available",
                group: "sandvisor-updates");
        }
    }

    private async Task<bool> ProbeServiceConnectedAsync(CancellationToken cancellationToken)
    {
        if (_backend.IsServiceConnected)
        {
            return true;
        }

        try
        {
            IpcResponse resp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                cancellationToken).ConfigureAwait(false);
            return resp.Success || _backend.IsServiceConnected;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    private async Task<UpdateStageOutcome> StageUpdatePackageViaServiceAsync(
        StageUpdatePackageRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.StageVerifiedUpdatePackage,
                    StageUpdatePackage: request),
                cancellationToken).ConfigureAwait(false);

            return response.Success && !string.IsNullOrWhiteSpace(response.StagedUpdateInstallerPath)
                ? new UpdateStageOutcome(true, response.StagedUpdateInstallerPath)
                : new UpdateStageOutcome(false, ErrorMessage: response.ErrorMessage ?? "Update staging failed.");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new UpdateStageOutcome(false, ErrorMessage: ex.Message);
        }
    }

    private static string ResolveCurrentAppVersion()
    {
        Assembly assembly = typeof(App).Assembly;
        string? informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        string formatted = SettingsViewModel.FormatVersionDisplay(informational, assembly.GetName().Version);
        return formatted.StartsWith('v') || formatted.StartsWith('V') ? formatted[1..] : formatted;
    }

    private (Dictionary<string, int> PidsBySandbox, long Version) CaptureWorkerProcessIdsSnapshot()
    {
        lock (_workerPidSnapshotLock)
        {
            long version = ++_workerPidSnapshotVersion;
            return (_railController.GetWorkerProcessIdsBySandboxSnapshot(), version);
        }
    }

    private void BeginBackgroundReadinessOwnership(string sandboxId)
    {
        lock (_readinessTrackingLock)
        {
            _activeBackgroundReadinessSandboxCounts[sandboxId] =
                _activeBackgroundReadinessSandboxCounts.TryGetValue(sandboxId, out int count) ? count + 1 : 1;
        }
    }

    private void EndBackgroundReadinessOwnership(string sandboxId)
    {
        lock (_readinessTrackingLock)
        {
            if (_activeBackgroundReadinessSandboxCounts.TryGetValue(sandboxId, out int count))
            {
                if (count <= 1)
                {
                    _activeBackgroundReadinessSandboxCounts.Remove(sandboxId);
                }
                else
                {
                    _activeBackgroundReadinessSandboxCounts[sandboxId] = count - 1;
                }
            }
        }
    }

    private bool HasBackgroundReadinessOwner(string sandboxId)
    {
        lock (_readinessTrackingLock)
        {
            return _activeBackgroundReadinessSandboxCounts.ContainsKey(sandboxId);
        }
    }

    private void OnMenuOpenRequested()
    {
        OpenOrActivateUi([], openSandboxId: null);
    }

    private void OnMenuExitRequested()
    {
        RequestExit();
    }

    private void OnSessionEnding()
    {
        RequestExit();
    }

    private void RequestExit()
    {
        if (_exiting)
        {
            return;
        }

        _exiting = true;
        _trayIcon.PostToTrayThread(() => PostQuitMessage(0));
    }

    private void OpenOrActivateUi(IReadOnlyList<string> args, string? openSandboxId)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        bool shouldPushNow = false;
        int? existingUiPid = null;
        Process? processToSpawnCheck = null;

        lock (_uiProcessLock)
        {
            if (_uiProcess is { } existingUi)
            {
                bool exited = false;
                try
                {
                    exited = existingUi.HasExited;
                }
                catch (InvalidOperationException)
                {
                    exited = true;
                }

                if (exited)
                {
                    existingUi.Dispose();
                    _uiProcess = null;
                }
            }

            if (_uiProcess is not null && !_uiProcessClosing)
            {
                if (_bridgeServer.IsUiConnected)
                {
                    shouldPushNow = true;
                    existingUiPid = TryGetProcessIdSafe(_uiProcess);
                }
                else
                {
                    // UI process is still booting; queue activation to deliver as soon as bridge connects.
                    _pendingUiActivations.Enqueue((args, openSandboxId));
                    if (!App.IsBackgroundContextMenuActivation(args))
                    {
                        _pendingUiForegroundActivation = true;
                    }
                }
            }
            else
            {
                // If an old --ui process is in the middle of exiting, detach tracking so OnUiProcessExited
                // ignores it and immediately spawn a clean new --ui instance without losing this activation.
                _uiProcess = null;
                _uiProcessClosing = false;
                processToSpawnCheck = SpawnUiProcessLocked(args, openSandboxId);
                if (processToSpawnCheck is not null)
                {
                    _pendingUiForegroundActivation = true;
                }
            }
        }

        if (shouldPushNow)
        {
            if (existingUiPid is { } targetPid)
            {
                bool granted = ForegroundWindowHelper.TryAllowSetForegroundWindow(targetPid);
                AppDiagnostics.Debug("TrayHost", $"Foreground handoff to existing --ui (pid={targetPid}): granted={granted}.");
            }

            _ = _bridgeServer.TryPushEventAsync(
                new TrayBridgeEvent(
                    Kind: TrayBridgeEvents.ActivateWindow,
                    ActivationArguments: args.Count > 0 ? args : null,
                    OpenSandboxId: openSandboxId),
                _shutdownCts.Token);
        }
        else if (processToSpawnCheck is not null)
        {
            AppDiagnostics.Info("TrayHost", $"Spawned on-demand --ui process (pid={processToSpawnCheck.Id}).");
        }
    }

    private Process? SpawnUiProcessLocked(IReadOnlyList<string> forwardedArgs, string? openSandboxId)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            AppDiagnostics.Error("TrayHost", "Cannot spawn --ui process because Environment.ProcessPath is unavailable.");
            return null;
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            WorkingDirectory = AppContext.BaseDirectory,
        };

        startInfo.ArgumentList.Add(UiProcessFlag);
        startInfo.ArgumentList.Add(TrayBridgeFlag);
        startInfo.ArgumentList.Add(_bridgeServer.PipeName);

        if (AppDiagnostics.IsDebugEnabled)
        {
            startInfo.ArgumentList.Add(DebugFlag);
        }

        if (!string.IsNullOrWhiteSpace(openSandboxId))
        {
            startInfo.ArgumentList.Add(OpenSandboxFlag);
            startInfo.ArgumentList.Add(openSandboxId);
        }

        bool deliverOverBridge = ShouldDeliverArgsOverBridge(forwardedArgs);
        if (!deliverOverBridge)
        {
            for (int i = 0; i < forwardedArgs.Count; i++)
            {
                string arg = forwardedArgs[i];
                if (!string.Equals(arg, "--tray", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(arg, "--toast-activated", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(arg, UiProcessFlag, StringComparison.OrdinalIgnoreCase))
                {
                    startInfo.ArgumentList.Add(arg);
                }
            }
        }

        try
        {
            Process? process = Process.Start(startInfo);
            if (process is null)
            {
                AppDiagnostics.Error("TrayHost", "Process.Start returned null for --ui child process.");
                return null;
            }

            if (deliverOverBridge)
            {
                _pendingUiActivations.Enqueue((forwardedArgs, openSandboxId));
            }

            process.EnableRaisingEvents = true;
            process.Exited += OnUiProcessExited;
            _uiProcess = process;
            return process;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            AppDiagnostics.Error("TrayHost", "Failed to start on-demand --ui child process.", ex);
            return null;
        }
    }

    private int? GetExpectedUiProcessId()
    {
        lock (_uiProcessLock)
        {
            return TryGetProcessIdSafe(_uiProcess);
        }
    }

    private static int? TryGetProcessIdSafe(Process? process)
    {
        if (process is null)
        {
            return null;
        }

        try
        {
            return process.HasExited ? null : process.Id;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private void OnUiProcessExited(object? sender, EventArgs e)
    {
        List<(IReadOnlyList<string> Args, string? OpenSandboxId)>? orphanedActivations = null;
        if (sender is Process exited)
        {
            lock (_uiProcessLock)
            {
                if (ReferenceEquals(_uiProcess, exited))
                {
                    _uiProcess = null;
                    _uiProcessClosing = false;
                    _pendingUiForegroundActivation = false;
                    if (_pendingUiActivations.Count > 0)
                    {
                        orphanedActivations = new List<(IReadOnlyList<string>, string?)>(_pendingUiActivations.Count);
                        while (_pendingUiActivations.Count > 0)
                        {
                            orphanedActivations.Add(_pendingUiActivations.Dequeue());
                        }
                    }
                }
            }

            exited.Exited -= OnUiProcessExited;
            exited.Dispose();
        }

        if (!_disposed && !_exiting)
        {
            AppDiagnostics.Info("TrayHost", "On-demand --ui process exited; returning to lightweight tray residency.");
            UpdateBackgroundWatchdogSchedule();

            if (orphanedActivations is not null)
            {
                for (int i = 0; i < orphanedActivations.Count; i++)
                {
                    OpenOrActivateUi(orphanedActivations[i].Args, orphanedActivations[i].OpenSandboxId);
                }
            }
        }
    }

    private void OnUiBridgeConnectionChanged(bool connected)
    {
        UpdateBackgroundWatchdogSchedule();

        if (!connected)
        {
            if (!_disposed && !_exiting)
            {
                _ = Task.Run(() => ProbeSoftwareJobOnUiDisconnectAsync(_shutdownCts.Token));
            }

            return;
        }

        if (_disposed || _exiting)
        {
            return;
        }

        List<(IReadOnlyList<string> Args, string? OpenSandboxId)>? pending = null;
        bool shouldActivateForeground = false;
        int? connectedUiPid;
        lock (_uiProcessLock)
        {
            connectedUiPid = TryGetProcessIdSafe(_uiProcess);
            if (_pendingUiForegroundActivation)
            {
                shouldActivateForeground = true;
                _pendingUiForegroundActivation = false;
            }

            if (_pendingUiActivations.Count > 0)
            {
                pending = new List<(IReadOnlyList<string>, string?)>(_pendingUiActivations.Count);
                while (_pendingUiActivations.Count > 0)
                {
                    pending.Add(_pendingUiActivations.Dequeue());
                }
            }
        }

        // By the time --ui connects to TrayHostBridgeServer, Avalonia's Win32 platform has initialized
        // win32k GUI state for the child process so AllowSetForegroundWindow(uiPid) succeeds reliably.
        if ((shouldActivateForeground || pending is not null) && connectedUiPid is { } uiPid)
        {
            bool granted = ForegroundWindowHelper.TryAllowSetForegroundWindow(uiPid);
            AppDiagnostics.Debug("TrayHost", $"Foreground handoff to newly connected --ui (pid={uiPid}): granted={granted}.");
        }

        if (pending is not null)
        {
            _ = Task.Run(async () =>
            {
                for (int i = 0; i < pending.Count; i++)
                {
                    await _bridgeServer.TryPushEventAsync(
                        new TrayBridgeEvent(
                            Kind: TrayBridgeEvents.ActivateWindow,
                            ActivationArguments: pending[i].Args.Count > 0 ? pending[i].Args : null,
                            OpenSandboxId: pending[i].OpenSandboxId),
                        _shutdownCts.Token).ConfigureAwait(false);
                }
            });
        }
        else if (shouldActivateForeground)
        {
            _ = _bridgeServer.TryPushEventAsync(
                new TrayBridgeEvent(Kind: TrayBridgeEvents.ActivateWindow),
                _shutdownCts.Token);
        }

        // Always sync the latest update snapshot (including buffered JustUpdatedFromVersion) once UI connects.
        _ = _bridgeServer.TryPushEventAsync(
            new TrayBridgeEvent(
                Kind: TrayBridgeEvents.UpdateStateChanged,
                UpdateState: _updateCoordinator.CurrentSnapshot),
            _shutdownCts.Token);
    }

    private void ShutdownUiProcessBestEffort()
    {
        Process? uiProc;
        lock (_uiProcessLock)
        {
            uiProc = _uiProcess;
            _uiProcess = null;
        }

        if (uiProc is null)
        {
            return;
        }

        try
        {
            if (_bridgeServer.IsUiConnected)
            {
                _ = _bridgeServer.TryPushEventAsync(new TrayBridgeEvent(TrayBridgeEvents.ShutdownUi))
                    .Wait(TimeSpan.FromMilliseconds(500));
            }

            if (!uiProc.HasExited && !uiProc.WaitForExit((int)s_uiGracefulShutdownTimeout.TotalMilliseconds))
            {
                uiProc.Kill(entireProcessTree: false);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
        {
        }
        finally
        {
            uiProc.Exited -= OnUiProcessExited;
            uiProc.Dispose();
        }
    }

    private async Task<TrayBridgeResponse> HandleBridgeRequestAsync(
        TrayBridgeRequest request,
        CancellationToken cancellationToken)
    {
        switch (request.Command)
        {
            case TrayBridgeCommands.ConnectAndLaunch:
                if (request.Sandbox is null || request.Redirection is null)
                {
                    return new TrayBridgeResponse(request.RequestId, Success: false, ErrorMessage: "Missing sandbox payload.");
                }

                await _railController.ConnectAndLaunchAsync(
                    request.Sandbox,
                    request.Redirection,
                    request.GuestExecutablePath,
                    request.GuestFilePath,
                    request.GuestWorkingDirectory,
                    request.Arguments,
                    request.GracePeriodSeconds ?? Volatile.Read(ref _gracePeriodSeconds),
                    cancellationToken).ConfigureAwait(false);
                (Dictionary<string, int> workerPidsBySandbox, long workerPidsVersion) = CaptureWorkerProcessIdsSnapshot();
                PushWorkerProcessIdsToUi();
                UpdateBackgroundWatchdogSchedule();
                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: true,
                    WorkerProcessIdsBySandbox: workerPidsBySandbox,
                    WorkerProcessIdsVersion: workerPidsVersion);

            case TrayBridgeCommands.DisconnectSandbox:
                if (!string.IsNullOrWhiteSpace(request.SandboxId))
                {
                    await _railController.DisconnectSandboxAsync(request.SandboxId).ConfigureAwait(false);
                    (Dictionary<string, int> remainingPids, long remainingVersion) = CaptureWorkerProcessIdsSnapshot();
                    PushWorkerProcessIdsToUi();
                    UpdateBackgroundWatchdogSchedule();
                    return new TrayBridgeResponse(
                        request.RequestId,
                        Success: true,
                        WorkerProcessIdsBySandbox: remainingPids,
                        WorkerProcessIdsVersion: remainingVersion);
                }

                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.UpdateBorderColor:
                if (!string.IsNullOrWhiteSpace(request.SandboxId) && !string.IsNullOrWhiteSpace(request.AccentColorHex))
                {
                    _railController.UpdateBorderColor(request.SandboxId, request.AccentColorHex, request.SandboxLabel);
                }

                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.ReconcileRunningSandboxes:
            {
                IReadOnlyList<string> ids = request.ActiveSandboxIds ?? [];
                Volatile.Write(ref _lastKnownRunningCount, ids.Count);
                var activeSet = new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
                await _railController.ReconcileRunningSandboxesAsync(
                    activeSet,
                    includeMaintenance: request.IncludeMaintenanceInReconcile ?? false).ConfigureAwait(false);
                (Dictionary<string, int> reconciledPids, long reconciledVersion) = CaptureWorkerProcessIdsSnapshot();
                PushWorkerProcessIdsToUi();
                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: true,
                    WorkerProcessIdsBySandbox: reconciledPids,
                    WorkerProcessIdsVersion: reconciledVersion);
            }

            case TrayBridgeCommands.SetDebugLogging:
                if (request.DebugLoggingEnabled.HasValue)
                {
                    AppDiagnostics.SetDebugEnabled(request.DebugLoggingEnabled.Value);
                    _railController.SetDebugLoggingEnabled(request.DebugLoggingEnabled.Value);
                }

                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.GetTrackedWindowCounts:
            {
                (Dictionary<string, int> snapshotPids, long snapshotVersion) = CaptureWorkerProcessIdsSnapshot();
                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: true,
                    TrackedWindowCounts: _railController.GetTrackedWindowCountsSnapshot(),
                    WorkerProcessIdsBySandbox: snapshotPids,
                    WorkerProcessIdsVersion: snapshotVersion);
            }

            case TrayBridgeCommands.ShowNotification:
                _toastNotifications.Show(
                    request.NotificationTitle ?? "Sandvisor",
                    request.NotificationMessage ?? string.Empty,
                    (NativeNotificationSeverity)(request.NotificationSeverity ?? 0),
                    request.NotificationSandboxId,
                    request.NotificationTag,
                    request.NotificationGroup);
                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.ShowProgressNotification:
                if (!string.IsNullOrWhiteSpace(request.NotificationTag) && !string.IsNullOrWhiteSpace(request.NotificationGroup))
                {
                    _toastNotifications.ShowProgress(
                        request.NotificationTag,
                        request.NotificationGroup,
                        request.NotificationTitle ?? "Sandvisor",
                        request.NotificationTargetLabel ?? string.Empty,
                        request.NotificationStatusText ?? string.Empty,
                        request.NotificationProgressValue ?? 0.0,
                        request.NotificationValueStringOverride,
                        request.NotificationIsIndeterminate ?? false,
                        request.NotificationSandboxId,
                        request.NotificationCancelLabel,
                        request.NotificationCancelOperationId);
                }

                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.UpdateProgressNotification:
                if (!string.IsNullOrWhiteSpace(request.NotificationTag) && !string.IsNullOrWhiteSpace(request.NotificationGroup))
                {
                    _toastNotifications.UpdateProgress(
                        request.NotificationTag,
                        request.NotificationGroup,
                        request.NotificationSequenceNumber ?? 1u,
                        request.NotificationStatusText ?? string.Empty,
                        request.NotificationProgressValue ?? 0.0,
                        request.NotificationValueStringOverride,
                        request.NotificationIsIndeterminate ?? false);
                }

                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.RemoveNotification:
                if (!string.IsNullOrWhiteSpace(request.NotificationTag) && !string.IsNullOrWhiteSpace(request.NotificationGroup))
                {
                    _toastNotifications.Remove(request.NotificationTag, request.NotificationGroup);
                }

                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.SaveUiWindowState:
                if (request.WindowState is not null)
                {
                    lock (_flyoutStateLock)
                    {
                        _savedWindowState = request.WindowState;
                    }
                }

                if (request.IsClosingToTray == true)
                {
                    lock (_uiProcessLock)
                    {
                        _uiProcessClosing = true;
                    }
                }

                ApplyPreferences(
                    request.UiTheme,
                    request.UiLanguage,
                    request.DebugLoggingEnabled,
                    request.GracePeriodSeconds,
                    request.EnableSidebarMica,
                    request.EnableAnimations);
                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.GetStartupSnapshot:
                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: true,
                    StartupSnapshot: BuildStartupSnapshot());

            case TrayBridgeCommands.SyncPreferences:
                ApplyPreferences(
                    request.UiTheme,
                    request.UiLanguage,
                    request.DebugLoggingEnabled,
                    request.GracePeriodSeconds,
                    request.EnableSidebarMica,
                    request.EnableAnimations);
                return new TrayBridgeResponse(request.RequestId, Success: true);

            case TrayBridgeCommands.GetUpdateStatus:
                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: true,
                    UpdateState: _updateCoordinator.CurrentSnapshot);

            case TrayBridgeCommands.CheckForUpdates:
            {
                bool isManual = request.IsManualCheck ?? true;
                bool skipAutoDownload = request.SkipAutoDownload == true;
                UpdateStateSnapshot snap = await _updateCoordinator.CheckForUpdatesAsync(
                    isManual: isManual,
                    skipAutoDownload: skipAutoDownload,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                return new TrayBridgeResponse(request.RequestId, Success: true, UpdateState: snap);
            }

            case TrayBridgeCommands.DownloadUpdate:
            {
                UpdateStateSnapshot snap = await _updateCoordinator.DownloadCurrentUpdateAsync(isBackground: false, cancellationToken)
                    .ConfigureAwait(false);
                return new TrayBridgeResponse(request.RequestId, Success: true, UpdateState: snap);
            }

            case TrayBridgeCommands.CancelUpdateDownload:
                _updateCoordinator.CancelDownload();
                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: true,
                    UpdateState: _updateCoordinator.CurrentSnapshot);

            case TrayBridgeCommands.SkipUpdateVersion:
            {
                UpdateStateSnapshot snap = await _updateCoordinator.SkipCurrentUpdateAsync(cancellationToken)
                    .ConfigureAwait(false);
                return new TrayBridgeResponse(request.RequestId, Success: true, UpdateState: snap);
            }

            case TrayBridgeCommands.SetUpdatePreferences:
            {
                UpdateStateSnapshot snap = await _updateCoordinator.UpdatePreferencesAsync(
                    channel: request.UpdateChannel,
                    autoCheckEnabled: request.AutoCheckUpdates,
                    autoDownloadEnabled: request.AutoDownloadUpdates,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                return new TrayBridgeResponse(request.RequestId, Success: true, UpdateState: snap);
            }

            case TrayBridgeCommands.ApplyUpdateAndShutdown:
            {
                string effectiveLang = SandvisorConfigStore.NormalizeUiLanguage(
                    !string.IsNullOrWhiteSpace(request.UiLanguage)
                        ? request.UiLanguage
                        : SandvisorLocalizer.ConfiguredLanguage);
                string effectiveTheme = SandvisorConfigStore.NormalizeUiTheme(
                    !string.IsNullOrWhiteSpace(request.UiTheme)
                        ? request.UiTheme
                        : _currentUiTheme);

                UpdateApplyLaunchResult launchResult = await _updateCoordinator.TryLaunchStagedUpdateAsync(
                    waitForPid: Environment.ProcessId,
                    language: effectiveLang,
                    theme: effectiveTheme,
                    relaunchUi: true,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (launchResult.Status == UpdateApplyLaunchStatus.Launched)
                {
                    // Delay slightly so the bridge response reaches --ui before tray shuts down UI and exits.
                    _ = Task.Run(async () =>
                    {
                        await Task.Delay(120, CancellationToken.None).ConfigureAwait(false);
                        RequestExit();
                    }, CancellationToken.None);
                }

                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: launchResult.Status == UpdateApplyLaunchStatus.Launched,
                    ErrorMessage: launchResult.ErrorMessage,
                    UpdateState: _updateCoordinator.CurrentSnapshot,
                    UpdateApplyStatus: (int)launchResult.Status);
            }

            case TrayBridgeCommands.ClearJustUpdatedFlag:
                _updateCoordinator.ClearJustUpdatedFlag();
                return new TrayBridgeResponse(request.RequestId, Success: true);

            default:
                return new TrayBridgeResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: $"Unsupported tray bridge command '{request.Command}'.");
        }
    }

    private void OnRailWindowCountChanged(string sandboxId, int count)
    {
        if (_bridgeServer.IsUiConnected)
        {
            _ = _bridgeServer.TryPushEventAsync(
                new TrayBridgeEvent(
                    Kind: TrayBridgeEvents.WindowCountChanged,
                    SandboxId: sandboxId,
                    WindowCount: count),
                _shutdownCts.Token);
        }

        if (_statusFlyout.IsVisible)
        {
            PostFlyoutSnapshotRefresh();
        }
    }

    private void OnRailSessionError(string sandboxId, string message)
    {
        if (_bridgeServer.IsUiConnected && !_uiProcessClosing)
        {
            _ = _bridgeServer.TryPushEventAsync(
                new TrayBridgeEvent(
                    Kind: TrayBridgeEvents.SessionError,
                    SandboxId: sandboxId,
                    ErrorMessage: message),
                _shutdownCts.Token);
        }
        else if (!HasBackgroundReadinessOwner(sandboxId))
        {
            PersistTrayClientError(
                sandboxId,
                titleKey: "AppActivity.SessionError",
                titleArg: sandboxId,
                detail: message);
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                message,
                NativeNotificationSeverity.Error,
                sandboxId,
                tag: $"rail-err-{sandboxId}",
                group: "rail-err");
        }
    }

    private void OnRailSessionDisconnected(string sandboxId, int reason, int extendedReason)
    {
        if (_bridgeServer.IsUiConnected && !_uiProcessClosing)
        {
            _ = _bridgeServer.TryPushEventAsync(
                new TrayBridgeEvent(
                    Kind: TrayBridgeEvents.SessionDisconnected,
                    SandboxId: sandboxId,
                    DisconnectReason: reason,
                    ExtendedDisconnectReason: extendedReason),
                _shutdownCts.Token);
        }
        else if (!_disposed && !_exiting)
        {
            _ = HandleBackgroundRailDisconnectAsync(sandboxId, reason, extendedReason);
        }

        PushWorkerProcessIdsToUi();
        UpdateBackgroundWatchdogSchedule();
    }

    private void PushWorkerProcessIdsToUi()
    {
        if (!_bridgeServer.IsUiConnected || _uiProcessClosing)
        {
            return;
        }

        (Dictionary<string, int> snapshotPids, long snapshotVersion) = CaptureWorkerProcessIdsSnapshot();
        _ = _bridgeServer.TryPushEventAsync(
            new TrayBridgeEvent(
                Kind: TrayBridgeEvents.WorkerProcessIdsChanged,
                WorkerProcessIdsBySandbox: snapshotPids,
                WorkerProcessIdsVersion: snapshotVersion),
            _shutdownCts.Token);
    }

    private async Task HandleBackgroundRailDisconnectAsync(string sandboxId, int disconnectReason, int extendedDisconnectReason)
    {
        const string MaintPrefix = "maint-";
        bool isMaintenance = sandboxId.StartsWith(MaintPrefix, StringComparison.OrdinalIgnoreCase);
        bool isUnexpected = RailSessionManager.IsUnexpectedDisconnectReason(disconnectReason, extendedDisconnectReason);

        if (!isMaintenance && !isUnexpected)
        {
            return;
        }

        try
        {
            IpcResponse statusResp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                _shutdownCts.Token).ConfigureAwait(false);

            if (!statusResp.Success || statusResp.RunningSandboxes is null)
            {
                return;
            }

            RunningSandboxInfo? runningMatch = null;
            for (int i = 0; i < statusResp.RunningSandboxes.Count; i++)
            {
                if (string.Equals(statusResp.RunningSandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    runningMatch = statusResp.RunningSandboxes[i];
                    break;
                }
            }

            if (isMaintenance)
            {
                if (isUnexpected)
                {
                    bool maintStillRunning = runningMatch is not null
                        || (!statusResp.HasAdminAccess && statusResp.HasActiveTemplateMaintenance);
                    if (maintStillRunning)
                    {
                        string templateId = sandboxId[MaintPrefix.Length..];
                        string notificationTitle = runningMatch?.Name
                            ?? FindTemplateName(statusResp.State, templateId)
                            ?? templateId;
                        string unexpectedMessage = SandvisorLocalizer.Format("RailErr.DisconnectedUnexpectedly", disconnectReason);
                        AppDiagnostics.Warning(
                            "TrayHost",
                            $"Unexpected disconnect while maintenance session='{sandboxId}' still running: reason={disconnectReason} extended={extendedDisconnectReason}.");
                        PersistTrayClientError(
                            templateId,
                            titleKey: "AppActivity.SessionError",
                            titleArg: notificationTitle,
                            detail: unexpectedMessage,
                            detailKey: "RailErr.DisconnectedUnexpectedly",
                            detailArgs: [disconnectReason.ToString(CultureInfo.InvariantCulture)],
                            category: ActivityCategory.Template);
                        ShowTrayNotification(
                            notificationTitle,
                            unexpectedMessage,
                            NativeNotificationSeverity.Error,
                            sandboxIdToOpen: null);
                    }

                    return;
                }

                // Standard-user GetStatus omits maint-* sessions when the caller lacks an admin lease.
                // Reason 1 is local user-initiated close of the Full-Desktop RDP window; wake --ui so
                // the user receives the one-click "Seal now / Keep running" confirmation modal.
                const int LocalUserClosedDisconnectReason = 1;
                bool shouldPromptSeal = runningMatch is not null
                    || (!statusResp.HasAdminAccess && disconnectReason == LocalUserClosedDisconnectReason);
                if (shouldPromptSeal)
                {
                    OpenOrActivateUi(["--maintenance-closed", sandboxId], openSandboxId: null);
                }

                return;
            }

            if (runningMatch is null)
            {
                return;
            }

            string message = SandvisorLocalizer.Format("RailErr.DisconnectedUnexpectedly", disconnectReason);
            AppDiagnostics.Warning(
                "TrayHost",
                $"Unexpected disconnect while sandbox='{sandboxId}' still running: reason={disconnectReason} extended={extendedDisconnectReason}.");
            PersistTrayClientError(
                sandboxId,
                titleKey: "AppActivity.SessionError",
                titleArg: sandboxId,
                detail: message,
                detailKey: "RailErr.DisconnectedUnexpectedly",
                detailArgs: [disconnectReason.ToString(CultureInfo.InvariantCulture)]);
            ShowTrayNotification(
                runningMatch.Name,
                message,
                NativeNotificationSeverity.Error,
                sandboxIdToOpen: sandboxId);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayHost", $"Background disconnect check failed for '{sandboxId}': {ex.Message}");
        }
    }

    private void PersistTrayClientError(
        string sandboxId,
        string titleKey,
        string titleArg,
        string? detail,
        string? detailKey = null,
        IReadOnlyList<string>? detailArgs = null,
        ActivityCategory category = ActivityCategory.Sandbox)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        string title = AppStrings.Format(titleKey, titleArg);
        _ = Task.Run(async () =>
        {
            try
            {
                _ = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.RecordClientActivity,
                        RecordClientActivity: new RecordClientActivityRequest(
                            Category: category,
                            Severity: ActivitySeverity.Error,
                            Title: title,
                            Detail: detail,
                            TargetId: sandboxId,
                            TitleKey: titleKey,
                            TitleArgs: [titleArg],
                            DetailKey: detailKey,
                            DetailArgs: detailArgs)),
                    _shutdownCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Debug("TrayHost", $"RecordClientActivity failed for '{sandboxId}': {ex.Message}");
            }
        }, CancellationToken.None);
    }

    private void ShowTrayNotification(
        string title,
        string message,
        NativeNotificationSeverity severity,
        string? sandboxIdToOpen = null,
        string? tag = null,
        string? group = null)
    {
        _toastNotifications.Show(title, message, severity, sandboxIdToOpen, tag, group);
    }

    // ---------- Direct Background Context-Menu Launches (--run-ephemeral / --run-persistent / --map-ro / --copy-ephemeral) ----------

    private void EnqueueBackgroundRunBatch(LifecycleMode lifecycle, FileDeliveryMode deliveryMode, List<string> rawPaths)
    {
        if (rawPaths.Count == 0)
        {
            return;
        }

        PendingBackgroundBatch batch;
        CancellationTokenSource delayCts;
        CancellationToken delayToken;
        PendingBackgroundBatch? previousToFlush = null;

        lock (_batchLock)
        {
            if (_disposed || _exiting)
            {
                return;
            }

            if (_pendingBackgroundBatch is { Sealed: false } existing)
            {
                if (existing.Lifecycle == lifecycle && existing.DeliveryMode == deliveryMode)
                {
                    batch = existing;
                    CancellationTokenSource oldCts = batch.DelayCts;
                    delayCts = new CancellationTokenSource();
                    delayToken = delayCts.Token;
                    batch.DelayCts = delayCts;
                    oldCts.Cancel();
                    oldCts.Dispose();
                }
                else
                {
                    existing.Sealed = true;
                    existing.DelayCts.Cancel();
                    previousToFlush = existing;

                    delayCts = new CancellationTokenSource();
                    delayToken = delayCts.Token;
                    batch = new PendingBackgroundBatch(lifecycle, deliveryMode) { DelayCts = delayCts };
                    _pendingBackgroundBatch = batch;
                }
            }
            else
            {
                delayCts = new CancellationTokenSource();
                delayToken = delayCts.Token;
                batch = new PendingBackgroundBatch(lifecycle, deliveryMode) { DelayCts = delayCts };
                _pendingBackgroundBatch = batch;
            }

            for (int i = 0; i < rawPaths.Count; i++)
            {
                string candidate = rawPaths[i];
                if (!string.IsNullOrWhiteSpace(candidate) && batch.SeenPaths.Add(candidate))
                {
                    batch.Paths.Add(candidate);
                }
            }
        }

        if (previousToFlush is not null)
        {
            _ = Task.Run(() => ExecuteBackgroundRunBatchAsync(
                previousToFlush.Lifecycle,
                previousToFlush.DeliveryMode,
                previousToFlush.Paths));
        }

        _ = Task.Run(async () =>
        {
            bool shouldExecute = false;
            try
            {
                await Task.Delay(ActivationBatchDelayMs, delayToken).ConfigureAwait(false);
                lock (_batchLock)
                {
                    if (!_disposed && !batch.Sealed && ReferenceEquals(batch.DelayCts, delayCts))
                    {
                        batch.Sealed = true;
                        if (ReferenceEquals(_pendingBackgroundBatch, batch))
                        {
                            _pendingBackgroundBatch = null;
                        }

                        shouldExecute = true;
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                delayCts.Dispose();
            }

            if (shouldExecute)
            {
                await ExecuteBackgroundRunBatchAsync(batch.Lifecycle, batch.DeliveryMode, batch.Paths).ConfigureAwait(false);
            }
        });
    }

    private async Task ExecuteBackgroundRunBatchAsync(
        LifecycleMode lifecycle,
        FileDeliveryMode deliveryMode,
        List<string> rawPaths)
    {
        if (_disposed || _exiting || rawPaths.Count == 0)
        {
            return;
        }

        List<string> normalizedPaths = new(rawPaths.Count);
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        bool requiresHostInstallWarning = false;

        for (int i = 0; i < rawPaths.Count; i++)
        {
            string rawPath = rawPaths[i];
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            PathAnalysisResult analysis;
            try
            {
                analysis = PathSafetyAnalyzer.Analyze(rawPath);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                AppDiagnostics.Warning("TrayHost", $"Rejected background context-menu path '{rawPath}': {ex.Message}", ex);
                ShowTrayNotification(AppStrings.Get("Notify.FailedTitle"), ex.Message, NativeNotificationSeverity.Error);
                return;
            }

            if (seen.Add(analysis.NormalizedPath))
            {
                normalizedPaths.Add(analysis.NormalizedPath);
            }

            if (analysis.RequiresHostInstallWarning)
            {
                requiresHostInstallWarning = true;
            }
        }

        if (normalizedPaths.Count == 0)
        {
            return;
        }

        // Escalate to --ui when interactive host-installed confirmation is required, preserving lifecycle and delivery mode.
        if (requiresHostInstallWarning)
        {
            List<string> escalatedArgs = new(normalizedPaths.Count + 5)
            {
                "--choose",
                "--mode",
                lifecycle == LifecycleMode.Persistent ? "persistent" : "ephemeral",
            };
            if (deliveryMode != FileDeliveryMode.Auto)
            {
                escalatedArgs.Add("--delivery");
                escalatedArgs.Add(deliveryMode switch
                {
                    FileDeliveryMode.Copy => "copy",
                    FileDeliveryMode.MapReadOnly => "map-ro",
                    FileDeliveryMode.MapReadWrite => "map-rw",
                    _ => "auto",
                });
            }

            escalatedArgs.AddRange(normalizedPaths);
            OpenOrActivateUi(escalatedArgs, openSandboxId: null);
            return;
        }

        const string ToastGroup = "sandbox-launch";
        string? toastTag = null;
        Interlocked.Increment(ref _activeBackgroundLaunches);
        UpdateBackgroundWatchdogSchedule();
        try
        {
            CancellationToken ct = _shutdownCts.Token;
            IpcResponse statusResp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                ct).ConfigureAwait(false);

            if (!statusResp.Success || statusResp.State is not SandvisorStateDocument state)
            {
                ShowTrayNotification(
                    AppStrings.Get("Notify.FailedTitle"),
                    statusResp.ErrorMessage ?? AppStrings.Get("Service.OfflineOperationBlocked"),
                    NativeNotificationSeverity.Error);
                return;
            }

            ApplyPreferences(
                state.Settings.UiTheme,
                state.Settings.UiLanguage,
                DiagnosticLogPaths.IsDebugLogLevel(state.Settings.LogLevel),
                state.Settings.ProcessExitGracePeriodSeconds,
                state.Settings.EnableSidebarMica,
                state.Settings.EnableAnimations);

            UpdateCachedServiceSnapshot(
                connected: true,
                state: state,
                running: statusResp.RunningSandboxes,
                standby: statusResp.StandbyStatus,
                hostEnvironmentReady: statusResp.IsHostEnvironmentReady,
                hostGpus: statusResp.HostGpus);

            // If host virtualization is not ready, onboarding is incomplete, or no compatible sealed template exists,
            // open UI for guidance instead of starting a doomed background launch toast.
            if (!statusResp.IsHostEnvironmentReady
                || (state.BaseImages.Count == 0 && !state.Settings.OnboardingCompleted)
                || !GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(state))
            {
                OpenOrActivateUi([], openSandboxId: null);
                return;
            }

            bool mayCopy = deliveryMode == FileDeliveryMode.Copy;
            if (!mayCopy && deliveryMode == FileDeliveryMode.Auto)
            {
                for (int i = 0; i < normalizedPaths.Count; i++)
                {
                    if (!Directory.Exists(normalizedPaths[i]))
                    {
                        mayCopy = true;
                        break;
                    }
                }
            }

            string operationId = Guid.NewGuid().ToString("N");
            string displayLabel = FormatLaunchDisplayLabel(normalizedPaths);
            toastTag = $"launch-{Guid.NewGuid():N}"[..24];
            uint toastSequence = 1u;
            _toastNotifications.ShowProgress(
                tag: toastTag,
                group: ToastGroup,
                title: AppStrings.Get("Notify.StartingTitle"),
                targetLabel: displayLabel,
                statusText: AppStrings.Get("Home.LaunchStepPreparing"),
                progressValue: 0.25,
                valueStringOverride: "25%",
                cancelActionLabel: mayCopy ? SandvisorLocalizer.Get("Common.Cancel") : null,
                cancelOperationId: mayCopy ? operationId : null);

            IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates =
                GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
            string? templateId = ResolveDefaultTemplateId(state.Settings.DefaultTemplateId, compatibleTemplates);
            NetworkIsolationMode networkMode = state.Settings.DefaultNetworkMode;
            NetworkProfileConfig? customNet = networkMode is NetworkIsolationMode.StandardNat
                or NetworkIsolationMode.Transparent
                or NetworkIsolationMode.VpnTunnel
                ? (state.Settings.DefaultCustomNetworkProfile is { } saved && saved.Mode == networkMode
                    ? saved
                    : new NetworkProfileConfig(networkMode))
                : null;

            IReadOnlyList<string>? additionalPaths = normalizedPaths.Count > 1
                ? normalizedPaths.GetRange(1, normalizedPaths.Count - 1)
                : null;

            var launchRequest = new LaunchSandboxRequest(
                TargetPath: normalizedPaths[0],
                Arguments: null,
                LifecycleMode: lifecycle,
                SandboxId: null,
                TemplateId: templateId,
                NetworkOverride: networkMode,
                ForceHostInstalledRun: false,
                CustomNetworkProfile: customNet,
                AdditionalTargetPaths: additionalPaths,
                DeliveryMode: deliveryMode,
                OperationId: operationId);

            DateTimeOffset launchStartedUtc = DateTimeOffset.UtcNow;
            bool isVpnNetwork = networkMode == NetworkIsolationMode.VpnTunnel;
            IpcResponse launchResp;
            if (mayCopy || isVpnNetwork)
            {
                using var copyPollCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                Task<uint> pollTask = MonitorBackgroundCopyProgressAsync(
                    operationId,
                    toastTag,
                    ToastGroup,
                    toastSequence,
                    isVpnNetwork: isVpnNetwork,
                    copyPollCts.Token);
                try
                {
                    launchResp = await _backend.SendAsync(
                        new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                        ct).ConfigureAwait(false);
                }
                finally
                {
                    await copyPollCts.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        toastSequence = await pollTask.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
            }
            else
            {
                launchResp = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                    ct).ConfigureAwait(false);
            }

            if (!launchResp.Success || launchResp.LaunchedSandbox is null)
            {
                if (string.Equals(launchResp.ErrorCode, IpcErrorCodes.OperationCanceled, StringComparison.OrdinalIgnoreCase))
                {
                    ShowTrayNotification(
                        AppStrings.Get("Notify.StartingTitle"),
                        AppStrings.Get("Home.CopyCancelledToast"),
                        NativeNotificationSeverity.Info,
                        tag: toastTag,
                        group: ToastGroup);
                    return;
                }

                ShowTrayNotification(
                    AppStrings.Get("Notify.FailedTitle"),
                    launchResp.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"),
                    NativeNotificationSeverity.Error,
                    tag: toastTag,
                    group: ToastGroup);
                return;
            }

            RunningSandboxInfo launched = launchResp.LaunchedSandbox;
            Volatile.Write(ref _lastKnownRunningCount, Math.Max(1, Volatile.Read(ref _lastKnownRunningCount)));

            RailLaunchReadinessResult readiness = new(RailLaunchReadinessKind.WindowlessReady);
            if (launched.LocalRdpTunnelPort > 0)
            {
                toastSequence++;
                _toastNotifications.UpdateProgress(
                    tag: toastTag,
                    group: ToastGroup,
                    sequenceNumber: toastSequence,
                    statusText: AppStrings.Get("Home.LaunchStepLaunching"),
                    progressValue: 0.90,
                    valueStringOverride: "90%");

                DeviceRedirectionSettings redirection = launched.EffectiveRedirection
                    ?? new DeviceRedirectionSettings(Clipboard: state.Settings.DefaultClipboardMode);
                GuestLaunchDescriptor? cmd = launched.LaunchCommand;
                int graceSeconds = Math.Clamp(state.Settings.ProcessExitGracePeriodSeconds, 10, 300);
                bool shouldWaitForReady = !launched.UseFullDesktopRdp && cmd is not null;

                BeginBackgroundReadinessOwnership(launched.SandboxId);
                try
                {
                    using RailLaunchReadinessScope readinessScope = RailLaunchReadinessWaiter.Begin(
                        _railController,
                        launched.SandboxId,
                        shouldWaitForReady);

                    try
                    {
                        await _railController.ConnectAndLaunchAsync(
                            launched,
                            redirection,
                            guestExecutablePath: cmd?.ExecutablePath,
                            guestFilePath: cmd?.FilePath,
                            guestWorkingDirectory: cmd?.WorkingDirectory,
                            arguments: cmd?.Arguments,
                            gracePeriodSeconds: graceSeconds,
                            cancellationToken: ct).ConfigureAwait(false);
                    }
                    catch (Exception connectEx) when (connectEx is not OperationCanceledException and not OutOfMemoryException)
                    {
                        PersistTrayClientError(
                            launched.SandboxId,
                            titleKey: "AppActivity.DisplayConnectionFailed",
                            titleArg: launched.Name,
                            detail: connectEx.Message);
                        throw;
                    }

                    PushWorkerProcessIdsToUi();

                    readiness = await readinessScope.WaitAsync(
                        _backend,
                        launchStartedUtc,
                        cancellationToken: ct).ConfigureAwait(false);
                }
                finally
                {
                    EndBackgroundReadinessOwnership(launched.SandboxId);
                }

                if (readiness.Kind == RailLaunchReadinessKind.SessionFailed)
                {
                    string errorDetail = readiness.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error");
                    if (!(_bridgeServer.IsUiConnected && !_uiProcessClosing))
                    {
                        PersistTrayClientError(
                            launched.SandboxId,
                            titleKey: "AppActivity.DisplayConnectionFailed",
                            titleArg: launched.Name,
                            detail: errorDetail);
                    }

                    ShowTrayNotification(
                        AppStrings.Get("Notify.FailedTitle"),
                        errorDetail,
                        NativeNotificationSeverity.Error,
                        sandboxIdToOpen: launched.SandboxId,
                        tag: toastTag,
                        group: ToastGroup);
                    return;
                }

                if (readiness.Kind == RailLaunchReadinessKind.Disconnected)
                {
                    _toastNotifications.Remove(toastTag, ToastGroup);
                    return;
                }
            }

            if (!string.IsNullOrWhiteSpace(launchResp.WarningMessage))
            {
                ShowTrayNotification(
                    AppStrings.Get("Network.VpnWarningTitle"),
                    launchResp.WarningMessage,
                    NativeNotificationSeverity.Warning,
                    sandboxIdToOpen: launched.SandboxId,
                    tag: toastTag,
                    group: ToastGroup);
            }
            else
            {
                // Replace the active progress toast in-place with a standard short completion toast so
                // background launches consistently transition out of "90% Launching" regardless of whether
                // a UAC prompt or RAIL window immediately claimed foreground focus.
                ShowTrayNotification(
                    AppStrings.Get("Notify.StartedTitle"),
                    displayLabel,
                    NativeNotificationSeverity.Info,
                    sandboxIdToOpen: launched.SandboxId,
                    tag: toastTag,
                    group: ToastGroup);
            }
        }
        catch (OperationCanceledException)
        {
            if (toastTag is not null)
            {
                _toastNotifications.Remove(toastTag, ToastGroup);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("TrayHost", "Background context-menu sandbox launch failed.", ex);
            ShowTrayNotification(
                AppStrings.Get("Notify.FailedTitle"),
                ex.Message,
                NativeNotificationSeverity.Error,
                tag: toastTag,
                group: toastTag is not null ? ToastGroup : null);
        }
        finally
        {
            Interlocked.Decrement(ref _activeBackgroundLaunches);
            UpdateBackgroundWatchdogSchedule();
        }
    }

    // ---------- Zero-Idle-CPU Background Watchdog (Active ONLY While Sandboxes Run Without UI) ----------

    private void UpdateBackgroundWatchdogSchedule()
    {
        if (_disposed || _exiting)
        {
            return;
        }

        bool needsWatchdog = !_bridgeServer.IsUiConnected
            && (_railController.HasActiveSessions
                || Volatile.Read(ref _lastKnownRunningCount) > 0
                || Volatile.Read(ref _activeBackgroundLaunches) > 0
                || Volatile.Read(ref _hasActiveSoftwareJob) != 0);

        lock (_watchdogLock)
        {
            if (_disposed || _exiting)
            {
                return;
            }

            if (needsWatchdog && !_watchdogArmed)
            {
                _watchdogArmed = true;
                _watchdogTimer.Change(s_backgroundWatchdogInterval, s_backgroundWatchdogInterval);
            }
            else if (!needsWatchdog && _watchdogArmed)
            {
                _watchdogArmed = false;
                _watchdogTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
                _backend.CloseIdleConnections();
            }
        }
    }

    private void OnBackgroundWatchdogTick(object? state)
    {
        if (_disposed || _exiting || _bridgeServer.IsUiConnected)
        {
            UpdateBackgroundWatchdogSchedule();
            return;
        }

        if (Interlocked.CompareExchange(ref _watchdogPollInFlight, 1, 0) != 0)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                IpcResponse response = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                    _shutdownCts.Token).ConfigureAwait(false);

                if (!response.Success)
                {
                    UpdateCachedServiceSnapshot(connected: false, state: null, running: null, standby: null);
                    return;
                }

                if (response.State?.Settings is { } watchdogSettings)
                {
                    ApplyPreferences(
                        watchdogSettings.UiTheme,
                        watchdogSettings.UiLanguage,
                        DiagnosticLogPaths.IsDebugLogLevel(watchdogSettings.LogLevel),
                        watchdogSettings.ProcessExitGracePeriodSeconds,
                        watchdogSettings.EnableSidebarMica,
                        watchdogSettings.EnableAnimations);
                }

                UpdateCachedServiceSnapshot(
                    connected: true,
                    state: response.State,
                    running: response.RunningSandboxes,
                    standby: response.StandbyStatus,
                    hostEnvironmentReady: response.IsHostEnvironmentReady,
                    hostGpus: response.HostGpus);

                IReadOnlyList<RunningSandboxInfo> running = response.RunningSandboxes ?? [];
                Volatile.Write(ref _lastKnownRunningCount, running.Count);

                var activeIds = new HashSet<string>(running.Count, StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < running.Count; i++)
                {
                    activeIds.Add(running[i].SandboxId);
                }

                // Unprivileged GetStatus intentionally omits maint-* template maintenance sessions; only reconcile
                // maintenance workers when the caller holds admin access.
                await _railController.ReconcileRunningSandboxesAsync(
                    activeIds,
                    includeMaintenance: response.HasAdminAccess).ConfigureAwait(false);
                NotifyUnresponsiveGuestAgents(running);
                ObserveBackgroundSoftwareJob(response.TemplateSoftwareJob);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Debug("TrayHost", $"Background watchdog tick failed: {ex.Message}");
            }
            finally
            {
                Interlocked.Exchange(ref _watchdogPollInFlight, 0);
                UpdateBackgroundWatchdogSchedule();
            }
        });
    }

    private void NotifyUnresponsiveGuestAgents(IReadOnlyList<RunningSandboxInfo> runningSandboxes)
    {
        var activeUnresponsiveKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.State == SandboxInstanceState.Maintenance
                || running.AgentHealth == GuestAgentHealth.Healthy)
            {
                continue;
            }

            string key = $"{running.SandboxId}:{running.ComputeSystemId}";
            activeUnresponsiveKeys.Add(key);

            if (!_notifiedUnresponsiveSandboxIds.Add(key))
            {
                continue;
            }

            ShowTrayNotification(
                AppStrings.Format("Notify.AgentUnresponsiveTitle", running.Name),
                AppStrings.Get("Notify.AgentUnresponsiveBody"),
                NativeNotificationSeverity.Warning,
                running.SandboxId);
        }

        if (_notifiedUnresponsiveSandboxIds.Count > 0)
        {
            _notifiedUnresponsiveSandboxIds.RemoveWhere(key => !activeUnresponsiveKeys.Contains(key));
        }
    }

    private async Task ProbeSoftwareJobOnUiDisconnectAsync(CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                cancellationToken).ConfigureAwait(false);
            if (!response.Success)
            {
                UpdateCachedServiceSnapshot(connected: false, state: null, running: null, standby: null);
                return;
            }

            if (response.State?.Settings is { } disconnectSettings)
            {
                ApplyPreferences(
                    disconnectSettings.UiTheme,
                    disconnectSettings.UiLanguage,
                    DiagnosticLogPaths.IsDebugLogLevel(disconnectSettings.LogLevel),
                    disconnectSettings.ProcessExitGracePeriodSeconds,
                    disconnectSettings.EnableSidebarMica,
                    disconnectSettings.EnableAnimations);
            }

            UpdateCachedServiceSnapshot(
                connected: true,
                state: response.State,
                running: response.RunningSandboxes,
                standby: response.StandbyStatus,
                hostEnvironmentReady: response.IsHostEnvironmentReady,
                hostGpus: response.HostGpus);

            ObserveBackgroundSoftwareJob(response.TemplateSoftwareJob);
            UpdateBackgroundWatchdogSchedule();
            if (Volatile.Read(ref _hasActiveSoftwareJob) == 0
                && Volatile.Read(ref _lastKnownRunningCount) == 0
                && !_bridgeServer.IsUiConnected
                && !_statusFlyout.IsVisible)
            {
                _backend.CloseIdleConnections();
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayHost", $"Software job disconnect probe skipped: {ex.Message}");
        }
    }

    private void ObserveBackgroundSoftwareJob(TemplateSoftwareJobState? job)
    {
        if (job is null || !job.CanViewDetails)
        {
            Volatile.Write(ref _hasActiveSoftwareJob, 0);
            return;
        }

        if (job.IsRunning)
        {
            Volatile.Write(ref _hasActiveSoftwareJob, 1);
            Volatile.Write(ref _lastObservedRunningSoftwareJobOpId, job.OperationId);
            return;
        }

        Volatile.Write(ref _hasActiveSoftwareJob, 0);
        if (!job.IsCompleted || _bridgeServer.IsUiConnected)
        {
            return;
        }

        string? lastRunningOpId = Volatile.Read(ref _lastObservedRunningSoftwareJobOpId);
        if (!string.Equals(lastRunningOpId, job.OperationId, StringComparison.Ordinal))
        {
            return;
        }

        if (string.Equals(Interlocked.Exchange(ref _notifiedSoftwareJobOpId, job.OperationId), job.OperationId, StringComparison.Ordinal))
        {
            return;
        }

        string launchArgs = ToastXmlBuilder.BuildOpenSoftwareJobArguments(job.TemplateId);
        if (job.Phase is TemplateSoftwareJobPhase.Failed or TemplateSoftwareJobPhase.CompletedWithErrors)
        {
            _toastNotifications.ShowActionToast(
                AppStrings.Format("SoftwareStore.ToastFailedTitleFormat", job.TemplateName),
                job.ErrorMessage ?? AppStrings.Get("SoftwareStore.ToastFailedBody"),
                launchArgs,
                NativeNotificationSeverity.Warning,
                tag: $"swjob-{job.TemplateId}",
                group: "sandvisor-software");
        }
        else if (job.Phase == TemplateSoftwareJobPhase.Completed)
        {
            string body = job.AutoSealed
                ? AppStrings.Get("SoftwareStore.ToastCompletedSealedBody")
                : (job.ReadyToOpenRdp
                    ? AppStrings.Get("SoftwareStore.ToastReadyForDesktopBody")
                    : AppStrings.Get("SoftwareStore.ToastCompletedBody"));
            _toastNotifications.ShowActionToast(
                AppStrings.Format("SoftwareStore.ToastCompletedTitleFormat", job.TemplateName),
                body,
                launchArgs,
                NativeNotificationSeverity.Info,
                tag: $"swjob-{job.TemplateId}",
                group: "sandvisor-software");
        }
    }

    internal static bool IsPureTrayFlagOnly(IReadOnlyList<string> args)
    {
        if (args.Count == 0)
        {
            return false;
        }

        bool hasTrayFlag = false;
        for (int i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], "--tray", StringComparison.OrdinalIgnoreCase))
            {
                hasTrayFlag = true;
            }
            else
            {
                return false;
            }
        }

        return hasTrayFlag;
    }

    private async Task<uint> MonitorBackgroundCopyProgressAsync(
        string operationId,
        string toastTag,
        string toastGroup,
        uint initialSequence,
        bool isVpnNetwork,
        CancellationToken cancellationToken)
    {
        uint sequence = initialSequence;
        long lastSampleTimestamp = 0;
        long lastSampleBytes = 0;
        bool hasCopySample = false;
        bool notifiedVpnPhase = false;
        double? lastSpeedBps = null;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(500, cancellationToken).ConfigureAwait(false);
                IpcResponse status = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                    cancellationToken).ConfigureAwait(false);
                if (!status.Success)
                {
                    continue;
                }

                CopyProgressInfo? match = null;
                if (status.ActiveCopyOperations is { Count: > 0 } ops)
                {
                    for (int i = 0; i < ops.Count; i++)
                    {
                        if (string.Equals(ops[i].OperationId, operationId, StringComparison.OrdinalIgnoreCase)
                            && !ops[i].IsCompleted
                            && !ops[i].IsCanceled)
                        {
                            match = ops[i];
                            break;
                        }
                    }
                }

                if (match is null)
                {
                    hasCopySample = false;
                    lastSpeedBps = null;

                    if (isVpnNetwork
                        && !notifiedVpnPhase
                        && string.Equals(status.ActiveLaunchPhase, "ConfiguringVpn", StringComparison.OrdinalIgnoreCase))
                    {
                        notifiedVpnPhase = true;
                        sequence++;
                        _toastNotifications.UpdateProgress(
                            tag: toastTag,
                            group: toastGroup,
                            sequenceNumber: sequence,
                            statusText: AppStrings.Get("Home.LaunchStepVpn"),
                            progressValue: 0.85,
                            valueStringOverride: "85%",
                            isIndeterminate: false);
                    }

                    continue;
                }

                notifiedVpnPhase = false;

                long now = Stopwatch.GetTimestamp();
                if (!hasCopySample)
                {
                    hasCopySample = true;
                    lastSampleTimestamp = now;
                    lastSampleBytes = match.BytesCopied;
                    lastSpeedBps = null;
                }
                else
                {
                    double elapsedSeconds = Stopwatch.GetElapsedTime(lastSampleTimestamp, now).TotalSeconds;
                    if (elapsedSeconds >= 0.4 && match.BytesCopied > lastSampleBytes)
                    {
                        lastSpeedBps = (match.BytesCopied - lastSampleBytes) / elapsedSeconds;
                        lastSampleTimestamp = now;
                        lastSampleBytes = match.BytesCopied;
                    }
                    else if (elapsedSeconds >= 2.0 && match.BytesCopied <= lastSampleBytes)
                    {
                        lastSpeedBps = null;
                    }
                }

                bool indeterminate = CopyProgressFormatter.IsIndeterminate(match);
                double percent = CopyProgressFormatter.ComputePercent(match);
                double scaledFraction = indeterminate ? 0.0 : Math.Clamp(0.25 + (percent / 100.0 * 0.60), 0.25, 0.85);
                string statusText = CopyProgressFormatter.FormatStatusSummary(match, lastSpeedBps);
                string valueString = indeterminate ? string.Empty : $"{(int)Math.Round(percent)}%";

                sequence++;
                _toastNotifications.UpdateProgress(
                    tag: toastTag,
                    group: toastGroup,
                    sequenceNumber: sequence,
                    statusText: statusText,
                    progressValue: scaledFraction,
                    valueStringOverride: valueString,
                    isIndeterminate: indeterminate);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayHost", $"Background copy progress poll stopped: {ex.Message}");
        }

        return sequence;
    }

    internal static bool TryExpandPathsFileArguments(
        IReadOnlyList<string> args,
        out IReadOnlyList<string> expanded,
        out string? errorMessage)
    {
        errorMessage = null;
        bool hasPathsFile = false;
        for (int i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], "--paths-file", StringComparison.OrdinalIgnoreCase))
            {
                hasPathsFile = true;
                break;
            }
        }

        if (!hasPathsFile)
        {
            expanded = args;
            return true;
        }

        var result = new List<string>(args.Count + 16);
        for (int i = 0; i < args.Count; i++)
        {
            if (string.Equals(args[i], "--paths-file", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Count || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    expanded = [];
                    errorMessage = "Missing file path after --paths-file.";
                    return false;
                }

                string filePath = args[++i];
                try
                {
                    IReadOnlyList<string> filePaths = PathsFileHelper.ReadAndConsumePathsFile(filePath);
                    for (int j = 0; j < filePaths.Count; j++)
                    {
                        result.Add(filePaths[j]);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException or Win32Exception)
                {
                    expanded = [];
                    errorMessage = ex.Message;
                    return false;
                }
            }
            else
            {
                result.Add(args[i]);
            }
        }

        expanded = result;
        return true;
    }

    private static bool ShouldDeliverArgsOverBridge(IReadOnlyList<string> args)
    {
        if (args.Count > 32)
        {
            return true;
        }

        int totalChars = 0;
        for (int i = 0; i < args.Count; i++)
        {
            totalChars += args[i].Length + 3;
            if (totalChars > 24_000)
            {
                return true;
            }
        }

        return false;
    }

    internal static bool TryExtractBackgroundRunCommand(
        IReadOnlyList<string> args,
        out LifecycleMode lifecycle,
        out FileDeliveryMode deliveryMode,
        out List<string> paths)
    {
        lifecycle = LifecycleMode.Ephemeral;
        deliveryMode = FileDeliveryMode.Auto;
        paths = [];

        if (args.Count == 0)
        {
            return false;
        }

        bool found = false;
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
                found = true;
                if (string.Equals(arg, "--run-persistent", StringComparison.OrdinalIgnoreCase))
                {
                    lifecycle = LifecycleMode.Persistent;
                    deliveryMode = FileDeliveryMode.Auto;
                }
                else if (string.Equals(arg, "--map-ro", StringComparison.OrdinalIgnoreCase))
                {
                    lifecycle = LifecycleMode.Ephemeral;
                    deliveryMode = FileDeliveryMode.MapReadOnly;
                }
                else if (string.Equals(arg, "--copy-ephemeral", StringComparison.OrdinalIgnoreCase))
                {
                    lifecycle = LifecycleMode.Ephemeral;
                    deliveryMode = FileDeliveryMode.Copy;
                }
                else
                {
                    lifecycle = LifecycleMode.Ephemeral;
                    deliveryMode = FileDeliveryMode.Auto;
                }

                while (i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    string candidate = args[++i];
                    if (!string.IsNullOrWhiteSpace(candidate))
                    {
                        paths.Add(candidate);
                    }
                }
            }
        }

        return found && paths.Count > 0;
    }

    private static string? FindTemplateName(SandvisorStateDocument? state, string templateId)
    {
        if (state is null || string.IsNullOrWhiteSpace(templateId))
        {
            return null;
        }

        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Templates[i].Name;
            }
        }

        return null;
    }

    private static string? ResolveDefaultTemplateId(
        string? configuredDefaultId,
        IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates)
    {
        if (compatibleTemplates.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(configuredDefaultId))
        {
            for (int i = 0; i < compatibleTemplates.Count; i++)
            {
                if (string.Equals(compatibleTemplates[i].Id, configuredDefaultId, StringComparison.OrdinalIgnoreCase))
                {
                    return compatibleTemplates[i].Id;
                }
            }
        }

        return compatibleTemplates[0].Id;
    }

    private static string FormatLaunchDisplayLabel(List<string> normalizedPaths)
    {
        if (normalizedPaths.Count == 0)
        {
            return string.Empty;
        }

        string trimmedFirst = Path.TrimEndingDirectorySeparator(normalizedPaths[0]);
        string firstLeaf = Path.GetFileName(trimmedFirst);
        if (string.IsNullOrWhiteSpace(firstLeaf))
        {
            firstLeaf = normalizedPaths[0];
        }

        return normalizedPaths.Count == 1
            ? firstLeaf
            : AppStrings.Format("Notify.MultiTargetFormat", firstLeaf, normalizedPaths.Count);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Msg
    {
        public nint Hwnd;
        public uint Message;
        public nuint WParam;
        public nint LParam;
        public uint Time;
        public Win32Point Pt;
        public uint LPrivate;
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetMessageW(out Win32Msg lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TranslateMessage(in Win32Msg lpMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DispatchMessageW(in Win32Msg lpMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void PostQuitMessage(int nExitCode);
}
