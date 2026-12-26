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
    // ---------- Direct Background Context-Menu Launches (--run-ephemeral / --run-persistent / --map-ro / --copy-ephemeral) ----------

    private void EnqueueBackgroundRunBatch(LifecycleMode lifecycle, FileDeliveryMode deliveryMode, List<string> rawPaths)
    {
        if (rawPaths.Count == 0)
        {
            return;
        }

        _backgroundBatcher.EnqueueFireAndForget((lifecycle, deliveryMode), rawPaths);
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
        LaunchProgressToastSession? toastSession = null;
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
            string toastTag = $"launch-{Guid.NewGuid():N}"[..24];
            NetworkIsolationMode networkMode = state.Settings.DefaultNetworkMode;
            bool isVpnNetwork = networkMode == NetworkIsolationMode.VpnTunnel;
            toastSession = new LaunchProgressToastSession(
                _toastNotifications,
                toastTag,
                ToastGroup,
                displayLabel,
                hasFilesToCopy: mayCopy,
                isVpnNetwork: isVpnNetwork,
                isTargetAlreadyRunning: false,
                cancelOperationId: mayCopy ? operationId : null,
                suppressInitialWhenMainWindowFocused: false,
                usePercentageStyle: true);
            toastSession.Start();

            IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates =
                GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
            string? templateId = ResolveDefaultTemplateId(state.Settings.DefaultTemplateId, compatibleTemplates);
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
            IpcResponse launchResp;
            if (mayCopy || isVpnNetwork)
            {
                using var copyPollCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                LaunchProgressToastSession activeSession = toastSession;
                Task pollTask = LaunchProgressMonitor.MonitorAsync(
                    _backend,
                    operationId,
                    trackCopyProgress: true,
                    pollInterval: TimeSpan.FromMilliseconds(500),
                    onCopyProgress: sample => activeSession.UpdateCopyProgress(
                        sample.Percent,
                        sample.StatusSummary,
                        sample.IsIndeterminate),
                    onCopyCleared: null,
                    onLaunchPhase: phase =>
                    {
                        if (isVpnNetwork && string.Equals(phase, "ConfiguringVpn", StringComparison.OrdinalIgnoreCase))
                        {
                            activeSession.AdvanceToConfiguringVpn();
                        }
                    },
                    logCategory: "TrayHost",
                    cancellationToken: copyPollCts.Token);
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
                        await pollTask.ConfigureAwait(false);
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
                    toastSession.ShowCanceled(AppStrings.Get("Home.CopyCancelledToast"));
                    return;
                }

                toastSession.Fail(launchResp.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"));
                return;
            }

            RunningSandboxInfo launched = launchResp.LaunchedSandbox;
            Volatile.Write(ref _lastKnownRunningCount, Math.Max(1, Volatile.Read(ref _lastKnownRunningCount)));

            RailLaunchReadinessResult readiness = new(RailLaunchReadinessKind.WindowlessReady);
            if (launched.LocalRdpTunnelPort > 0)
            {
                toastSession.AdvanceToLaunching();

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

                    toastSession.Fail(errorDetail, sandboxIdToOpen: launched.SandboxId);
                    return;
                }

                if (readiness.Kind == RailLaunchReadinessKind.Disconnected)
                {
                    toastSession.Cancel();
                    return;
                }
            }

            // Replace the active progress toast in-place with a standard short completion toast so
            // background launches consistently transition out of "90% Launching" regardless of whether
            // a UAC prompt or RAIL window immediately claimed foreground focus.
            toastSession.Complete(launched.SandboxId, launchResp.WarningMessage);
        }
        catch (OperationCanceledException)
        {
            toastSession?.Cancel();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("TrayHost", "Background context-menu sandbox launch failed.", ex);
            if (toastSession is not null)
            {
                toastSession.Fail(ex.Message);
            }
            else
            {
                ShowTrayNotification(
                    AppStrings.Get("Notify.FailedTitle"),
                    ex.Message,
                    NativeNotificationSeverity.Error);
            }
        }
        finally
        {
            toastSession?.Dispose();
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
}
