using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Sandvisor.App.Interop;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Updates;
using static Sandvisor.App.Interop.User32;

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
    private const int MaxPostRebootReconnectAttempts = 3;
    private static readonly TimeSpan s_backgroundWatchdogInterval = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan s_rebootWatchdogInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_unexpectedDisconnectReprobeDelay = TimeSpan.FromMilliseconds(2500);
    private static readonly TimeSpan s_flyoutRefreshInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_uiGracefulShutdownTimeout = TimeSpan.FromSeconds(2);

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
    private readonly ActivationPathBatcher<(LifecycleMode Lifecycle, FileDeliveryMode DeliveryMode)> _backgroundBatcher;
    private readonly Timer _watchdogTimer;
    private readonly Timer _flyoutRefreshTimer;
    private readonly Lock _uiProcessLock = new();
    private readonly Lock _watchdogLock = new();
    private readonly Lock _flyoutRefreshTimerLock = new();
    private readonly Lock _flyoutStateLock = new();
    private readonly Lock _readinessTrackingLock = new();
    private readonly Lock _workerPidSnapshotLock = new();
    private readonly Lock _displaySessionsLock = new();
    private readonly Dictionary<string, int> _activeBackgroundReadinessSandboxCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, TrackedDisplaySession> _activeDisplaySessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, TraySandboxBusyKind> _flyoutBusyBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private long _workerPidSnapshotVersion;
    private readonly Queue<(IReadOnlyList<string> Args, string? OpenSandboxId)> _pendingUiActivations = new();
    private readonly HashSet<string> _notifiedUnresponsiveSandboxIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _shutdownCts = new();

    private Process? _uiProcess;
    private bool _uiProcessClosing;
    private bool _pendingUiForegroundActivation;
    private TrayUiWindowState? _savedWindowState;
    private readonly Lock _proxyMirrorWriteLock = new();
    private SandvisorStateDocument? _lastKnownState;
    private HostProxySettingsSnapshot? _lastMirroredHostProxy;
    private IReadOnlyList<RunningSandboxInfo> _lastKnownRunningSandboxes = [];
    private IReadOnlyList<HostGpuDeviceInfo> _lastKnownHostGpus = [];
    private WarmStandbyStatus? _lastKnownStandbyStatus;
    private bool _lastKnownSoftwareJobRunning;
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
    private bool _watchdogUsingFastInterval;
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

        _backgroundBatcher = new ActivationPathBatcher<(LifecycleMode Lifecycle, FileDeliveryMode DeliveryMode)>(
            getDelayMs: static () => ActivationBatchDelayMs,
            executeBatchAsync: (key, paths) => ExecuteBackgroundRunBatchAsync(
                key.Lifecycle,
                key.DeliveryMode,
                paths is List<string> list ? list : [.. paths]),
            shouldAbort: () => _disposed || _exiting);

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

        _backgroundBatcher.Dispose();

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
                hostGpus: response.HostGpus,
                softwareJob: response.TemplateSoftwareJob);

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
            ? SandvisorStateNormalizer.NormalizeUiLanguage(uiLanguage)
            : null;
        string? normalizedTheme = !string.IsNullOrWhiteSpace(uiTheme)
            ? SandvisorStateNormalizer.NormalizeUiTheme(uiTheme)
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

        if (enableAnimations.HasValue)
        {
            _statusFlyout.SetAnimationsEnabled(enableAnimations.Value);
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

        // Host Desktop / Start Menu app shortcut direct launch (--launch-app <appId>).
        if (TryExtractLaunchAppCommand(expandedArgs, out string launchAppId))
        {
            _ = Task.Run(() => ExecuteBackgroundAppLaunchAsync(launchAppId), CancellationToken.None);
            return;
        }

        // Silent background RAIL attach (--attach <sandbox-id> --background): attach the RAIL worker
        // directly from the tray daemon with zero Avalonia --ui dashboard activation or focus steal.
        if (TryExtractBackgroundAttachCommand(expandedArgs, out string backgroundAttachSandboxId))
        {
            _ = Task.Run(() => ExecuteBackgroundAttachAsync(backgroundAttachSandboxId), CancellationToken.None);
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
            language: SandvisorStateNormalizer.NormalizeUiLanguage(SandvisorLocalizer.ConfiguredLanguage),
            theme: SandvisorStateNormalizer.NormalizeUiTheme(_currentUiTheme),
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

    internal static bool TryExtractLaunchAppCommand(
        IReadOnlyList<string> args,
        out string appId)
    {
        appId = string.Empty;
        for (int i = 0; i < args.Count - 1; i++)
        {
            if (string.Equals(args[i], AppShortcutManifestStore.LaunchAppFlag, StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(args[i + 1]))
            {
                appId = args[i + 1].Trim();
                return true;
            }
        }

        return false;
    }

    internal static bool TryExtractBackgroundAttachCommand(
        IReadOnlyList<string> args,
        out string sandboxId)
    {
        sandboxId = string.Empty;
        if (args.Count < 3)
        {
            return false;
        }

        bool hasBackground = false;
        string? candidateId = null;

        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--background", StringComparison.OrdinalIgnoreCase))
            {
                hasBackground = true;
            }
            else if (string.Equals(arg, "--attach", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Count)
            {
                candidateId = args[++i]?.Trim();
            }
            else if (string.Equals(arg, "--tray", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            else
            {
                return false;
            }
        }

        if (!hasBackground || string.IsNullOrWhiteSpace(candidateId))
        {
            return false;
        }

        sandboxId = candidateId;
        return true;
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

}
