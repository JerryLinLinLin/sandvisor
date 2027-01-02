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
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Updates;
using static Sandvisor.App.Interop.User32;

namespace Sandvisor.App.Tray;

internal sealed partial class TrayDaemonHost
{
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
            hostGpus: response.HostGpus,
            softwareJob: response.TemplateSoftwareJob);

        int runningCount = response.RunningSandboxes?.Count ?? 0;
        Volatile.Write(ref _lastKnownRunningCount, runningCount);
        if (!_bridgeServer.IsUiConnected && response.RunningSandboxes is not null)
        {
            await ReconcileDisplaySessionsAsync(
                response.RunningSandboxes,
                includeMaintenance: response.HasAdminAccess,
                hasRestartingTemplateMaintenance: response.HasRestartingTemplateMaintenance,
                hasActiveTemplateMaintenance: response.HasActiveTemplateMaintenance).ConfigureAwait(false);
        }

        UpdateBackgroundWatchdogSchedule();
        PostFlyoutSnapshotRefresh();
    }

    private void UpdateCachedServiceSnapshot(
        bool connected,
        SandvisorStateDocument? state,
        IReadOnlyList<RunningSandboxInfo>? running,
        WarmStandbyStatus? standby,
        bool hostEnvironmentReady = true,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = null,
        TemplateSoftwareJobState? softwareJob = null)
    {
        bool shouldSyncProxyMirror = false;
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
                    shouldSyncProxyMirror = true;
                }

                _lastKnownRunningSandboxes = running ?? [];
                _lastKnownStandbyStatus = standby;
                _lastKnownSoftwareJobRunning = softwareJob is { IsRunning: true };
                if (hostGpus is not null)
                {
                    _lastKnownHostGpus = hostGpus;
                }
            }
            else
            {
                _lastKnownRunningSandboxes = [];
                _lastKnownStandbyStatus = null;
                _lastKnownSoftwareJobRunning = false;
            }
        }

        if (shouldSyncProxyMirror)
        {
            SyncLatestHostProxyMirrorSerialized();
        }
    }

    private void SyncLatestHostProxyMirrorSerialized()
    {
        lock (_proxyMirrorWriteLock)
        {
            HostProxySettingsSnapshot? desired;
            lock (_flyoutStateLock)
            {
                desired = _lastKnownState is { } state
                    ? new HostProxySettingsSnapshot(
                        state.Settings.HostProxyMode,
                        state.Settings.HostCustomProxyUrl)
                    : null;
            }

            if (desired is null || _lastMirroredHostProxy == desired)
            {
                return;
            }

            if (HostProxyLocalStore.TryWriteCurrent(desired))
            {
                _lastMirroredHostProxy = desired;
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
        bool softwareJobRunning;

        lock (_flyoutStateLock)
        {
            // Keep the tray flyout optimistic until the first live status probe resolves.
            connected = !_hasServiceSnapshot || _lastKnownServiceConnected;
            hostEnvironmentReady = _lastKnownHostEnvironmentReady;
            state = _lastKnownState;
            running = _lastKnownRunningSandboxes;
            standby = _lastKnownStandbyStatus;
            softwareJobRunning = _lastKnownSoftwareJobRunning;
        }

        Dictionary<string, int> trackedWindowCounts = _railController.GetTrackedWindowCountsSnapshot();
        var items = new List<TrayFlyoutSandboxItem>(running.Count);
        for (int i = 0; i < running.Count; i++)
        {
            RunningSandboxInfo info = running[i];
            if (info.IsTemplateMaintenance || info.State == SandboxInstanceState.WarmStandby)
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
            IsHostEnvironmentReady: hostEnvironmentReady,
            IsOnlyTemplateUpdating: !canQuickLaunchNew && softwareJobRunning,
            IsOnlyTemplateNotFinalized: !canQuickLaunchNew
                && !softwareJobRunning
                && GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(state));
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
            TrackActiveDisplaySession(launched, redirection, graceSeconds);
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
        UntrackDisplaySession(sandboxId);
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
        UntrackDisplaySession(sandboxId);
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
            TrackActiveDisplaySession(restarted, redirection, graceSeconds);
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
        UntrackDisplaySession(sandboxId);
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
                hostGpus: statusResp.HostGpus,
                softwareJob: statusResp.TemplateSoftwareJob);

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
                TrackActiveDisplaySession(launched, redirection, graceSeconds);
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
}
