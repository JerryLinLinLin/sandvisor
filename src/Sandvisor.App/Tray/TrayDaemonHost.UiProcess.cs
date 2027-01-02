using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Principal;
using Sandvisor.App.Interop;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Updates;
using static Sandvisor.App.Interop.User32;

namespace Sandvisor.App.Tray;

internal sealed partial class TrayDaemonHost
{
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

        // The UI announces the end of a running job from now on. If it closes earlier, the probe above finds the job again.
        // A job that ended just before was only seen running here, so the UI does not know that it is news.
        if (Interlocked.Exchange(ref _lastObservedRunningSoftwareJobOpId, null) is { } observedOperationId)
        {
            _ = Task.Run(() => AnnounceJobThatEndedBeforeUiConnectedAsync(observedOperationId, _shutdownCts.Token));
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

                int connectGraceSeconds = request.GracePeriodSeconds ?? Volatile.Read(ref _gracePeriodSeconds);
                await _railController.ConnectAndLaunchAsync(
                    request.Sandbox,
                    request.Redirection,
                    request.GuestExecutablePath,
                    request.GuestFilePath,
                    request.GuestWorkingDirectory,
                    request.Arguments,
                    connectGraceSeconds,
                    cancellationToken).ConfigureAwait(false);
                TrackActiveDisplaySession(request.Sandbox, request.Redirection, connectGraceSeconds);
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
                    UntrackDisplaySession(request.SandboxId);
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

            case TrayBridgeCommands.FocusSandboxWindows:
            {
                bool focused = !string.IsNullOrWhiteSpace(request.SandboxId)
                    && await _railController
                        .FocusSandboxWindowsAsync(request.SandboxId, cancellationToken)
                        .ConfigureAwait(false);
                return new TrayBridgeResponse(request.RequestId, Success: focused);
            }

            case TrayBridgeCommands.ReconcileRunningSandboxes:
            {
                bool includeMaint = request.IncludeMaintenanceInReconcile ?? false;
                if (request.RunningSandboxes is not null)
                {
                    Volatile.Write(ref _lastKnownRunningCount, request.RunningSandboxes.Count);
                    await ReconcileDisplaySessionsAsync(
                        request.RunningSandboxes,
                        includeMaintenance: includeMaint,
                        hasRestartingTemplateMaintenance: request.HasRestartingTemplateMaintenance == true,
                        hasActiveTemplateMaintenance: includeMaint
                            ? HasAnyTemplateMaintenance(request.RunningSandboxes)
                            : (request.HasActiveTemplateMaintenance == true || request.HasRestartingTemplateMaintenance == true)).ConfigureAwait(false);
                }
                else
                {
                    IReadOnlyList<string> ids = request.ActiveSandboxIds ?? [];
                    Volatile.Write(ref _lastKnownRunningCount, ids.Count);
                    var activeSet = new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
                    await _railController.ReconcileRunningSandboxesAsync(
                        activeSet,
                        includeMaintenance: includeMaint).ConfigureAwait(false);
                }

                (Dictionary<string, int> reconciledPids, long reconciledVersion) = CaptureWorkerProcessIdsSnapshot();
                PushWorkerProcessIdsToUi();
                UpdateBackgroundWatchdogSchedule();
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

            case TrayBridgeCommands.EnsureReleaseNotesLoaded:
            {
                UpdateStateSnapshot snap = await _updateCoordinator.EnsureReleaseNotesLoadedAsync(cancellationToken)
                    .ConfigureAwait(false);
                return new TrayBridgeResponse(request.RequestId, Success: true, UpdateState: snap);
            }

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
                string effectiveLang = SandvisorStateNormalizer.NormalizeUiLanguage(
                    !string.IsNullOrWhiteSpace(request.UiLanguage)
                        ? request.UiLanguage
                        : SandvisorLocalizer.ConfiguredLanguage);
                string effectiveTheme = SandvisorStateNormalizer.NormalizeUiTheme(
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
        const int LocalUserClosedDisconnectReason = 1;
        if (reason == LocalUserClosedDisconnectReason
            && sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
        {
            UntrackDisplaySession(sandboxId);
        }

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
        const int LocalUserClosedDisconnectReason = 1;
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

            RunningSandboxInfo? runningMatch = FindRunningSandbox(statusResp.RunningSandboxes, sandboxId);
            if (IsSandboxRebootingOrShuttingDown(runningMatch, isMaintenance, statusResp))
            {
                MarkDisplaySessionPendingReconnect(sandboxId);
                UpdateBackgroundWatchdogSchedule();
                return;
            }

            // Defer non-user disconnects once (2.5s) to distinguish early guest OS reboot RDP drops
            // from genuine transport failures before showing an error toast or waking --ui.
            if (disconnectReason != LocalUserClosedDisconnectReason
                && (runningMatch is not null || (isMaintenance && !statusResp.HasAdminAccess && statusResp.HasActiveTemplateMaintenance)))
            {
                string? observedVmId = runningMatch?.ComputeSystemId;
                await Task.Delay(s_unexpectedDisconnectReprobeDelay, _shutdownCts.Token).ConfigureAwait(false);

                statusResp = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                    _shutdownCts.Token).ConfigureAwait(false);
                if (!statusResp.Success || statusResp.RunningSandboxes is null)
                {
                    return;
                }

                runningMatch = FindRunningSandbox(statusResp.RunningSandboxes, sandboxId);
                if (IsSandboxRebootingOrShuttingDown(runningMatch, isMaintenance, statusResp))
                {
                    MarkDisplaySessionPendingReconnect(sandboxId);
                    UpdateBackgroundWatchdogSchedule();
                    return;
                }

                if (runningMatch is not null
                    && !string.IsNullOrWhiteSpace(observedVmId)
                    && !string.Equals(runningMatch.ComputeSystemId, observedVmId, StringComparison.OrdinalIgnoreCase))
                {
                    await ReconcileDisplaySessionsAsync(
                        statusResp.RunningSandboxes,
                        includeMaintenance: statusResp.HasAdminAccess,
                        hasRestartingTemplateMaintenance: statusResp.HasRestartingTemplateMaintenance,
                        hasActiveTemplateMaintenance: statusResp.HasActiveTemplateMaintenance).ConfigureAwait(false);
                    return;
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
}
