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
    // ---------- Direct Silent Background RAIL Attach (--attach <sandbox-id> --background) ----------

    private async Task ExecuteBackgroundAttachAsync(string sandboxId)
    {
        if (_disposed || _exiting || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        try
        {
            CancellationToken ct = _shutdownCts.Token;
            IpcResponse statusResp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                ct).ConfigureAwait(false);

            if (!statusResp.Success || statusResp.RunningSandboxes is null)
            {
                AppDiagnostics.Warning(
                    "TrayHost",
                    $"Background attach failed querying status for sandbox='{sandboxId}': {statusResp.ErrorMessage}");
                return;
            }

            RunningSandboxInfo? target = null;
            for (int i = 0; i < statusResp.RunningSandboxes.Count; i++)
            {
                if (string.Equals(statusResp.RunningSandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    target = statusResp.RunningSandboxes[i];
                    break;
                }
            }

            if (target is null)
            {
                AppDiagnostics.Warning("TrayHost", $"Background attach skipped: sandbox='{sandboxId}' is no longer running.");
                return;
            }

            int graceSeconds = statusResp.State?.Settings.ProcessExitGracePeriodSeconds ?? Volatile.Read(ref _gracePeriodSeconds);
            DeviceRedirectionSettings redirection = target.EffectiveRedirection ?? new DeviceRedirectionSettings();

            if (target.State == SandboxInstanceState.Restarting)
            {
                TrackActiveDisplaySession(target, redirection, graceSeconds);
                MarkDisplaySessionPendingReconnect(target.SandboxId, startInBackground: true);
                Volatile.Write(ref _lastKnownRunningCount, Math.Max(1, statusResp.RunningSandboxes.Count));
                UpdateBackgroundWatchdogSchedule();
                AppDiagnostics.Info("TrayHost", $"Sandbox='{target.SandboxId}' is restarting; armed silent post-reboot reconnect.");
                return;
            }

            if (target.LocalRdpTunnelPort <= 0)
            {
                AppDiagnostics.Warning("TrayHost", $"Background attach skipped: sandbox='{target.SandboxId}' has no active RDP tunnel port.");
                return;
            }

            await _railController.ConnectAndLaunchAsync(
                target,
                redirection,
                target.LaunchCommand?.ExecutablePath,
                target.LaunchCommand?.FilePath,
                target.LaunchCommand?.WorkingDirectory,
                target.LaunchCommand?.Arguments,
                graceSeconds,
                startInBackground: true,
                ct).ConfigureAwait(false);

            TrackActiveDisplaySession(target, redirection, graceSeconds);
            PushWorkerProcessIdsToUi();
            Volatile.Write(ref _lastKnownRunningCount, Math.Max(1, statusResp.RunningSandboxes.Count));
            UpdateBackgroundWatchdogSchedule();
            AppDiagnostics.Info("TrayHost", $"Silently attached background RAIL worker for sandbox='{target.SandboxId}'.");
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("TrayHost", $"Silent background RAIL attach failed for sandbox='{sandboxId}': {ex.Message}", ex);
        }
    }

    // ---------- Direct Host Shortcut App Launches (--launch-app <appId>) ----------

    private async Task ExecuteBackgroundAppLaunchAsync(string appId)
    {
        if (_disposed || _exiting || string.IsNullOrWhiteSpace(appId))
        {
            return;
        }

        string normalizedAppId = appId.Trim();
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

            IReadOnlyList<RunningSandboxInfo> runningList = statusResp.RunningSandboxes ?? [];
            UpdateCachedServiceSnapshot(
                connected: true,
                state: state,
                running: runningList,
                standby: statusResp.StandbyStatus,
                hostEnvironmentReady: statusResp.IsHostEnvironmentReady,
                hostGpus: statusResp.HostGpus,
                softwareJob: statusResp.TemplateSoftwareJob);

            if (!statusResp.IsHostEnvironmentReady
                || !GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(state))
            {
                OpenOrActivateUi([AppShortcutManifestStore.LaunchAppFlag, normalizedAppId], openSandboxId: null);
                return;
            }

            SandboxAppEntry? app = state.Apps?.FirstOrDefault(
                a => string.Equals(a.Id, normalizedAppId, StringComparison.OrdinalIgnoreCase));
            bool isTemplateUnlocked = app is not null && state.Templates.Any(
                t => string.Equals(t.Id, app.TemplateId, StringComparison.OrdinalIgnoreCase) && !t.IsSealedReadOnly);
            if (app is null || app.IsHidden || isTemplateUnlocked)
            {
                OpenOrActivateUi([AppShortcutManifestStore.LaunchAppFlag, normalizedAppId], openSandboxId: null);
                return;
            }

            SandvisorGlobalSettings newSandboxSettings = state.Settings.WithAppIsolationApplied();

            // Collect currently running instances belonging to this app.
            List<RunningSandboxInfo> runningForApp = [];
            for (int i = 0; i < runningList.Count; i++)
            {
                RunningSandboxInfo sb = runningList[i];
                if (sb.IsTemplateMaintenance)
                {
                    continue;
                }

                bool matches = string.Equals(sb.LaunchedAppId, app.Id, StringComparison.OrdinalIgnoreCase)
                    || (sb.ActiveAppIds is { Count: > 0 } activeIds
                        && activeIds.Any(id => string.Equals(id, app.Id, StringComparison.OrdinalIgnoreCase)))
                    || (!string.IsNullOrWhiteSpace(app.BoundPersistentSandboxId)
                        && string.Equals(sb.SandboxId, app.BoundPersistentSandboxId, StringComparison.OrdinalIgnoreCase));
                if (matches)
                {
                    runningForApp.Add(sb);
                }
            }

            LifecycleMode targetLifecycle = LifecycleMode.Ephemeral;
            string? targetExistingSandboxId = null;
            bool shouldBindCreatedPersistentSandbox = false;

            if (runningForApp.Count > 0)
            {
                switch (app.ReclickMode)
                {
                    case AppReclickPreference.FocusExisting:
                    {
                        RunningSandboxInfo targetRunning = runningForApp[0];
                        bool focused = await _railController.FocusSandboxWindowsAsync(targetRunning.SandboxId, ct).ConfigureAwait(false);
                        if (!focused && targetRunning.LocalRdpTunnelPort > 0)
                        {
                            DeviceRedirectionSettings redir = targetRunning.EffectiveRedirection
                                ?? new DeviceRedirectionSettings(Clipboard: app.Clipboard ?? newSandboxSettings.DefaultClipboardMode);
                            int grace = Math.Clamp(state.Settings.ProcessExitGracePeriodSeconds, 10, 300);
                            await _railController.ConnectAndLaunchAsync(
                                targetRunning,
                                redir,
                                guestExecutablePath: null,
                                guestFilePath: null,
                                guestWorkingDirectory: null,
                                arguments: null,
                                gracePeriodSeconds: grace,
                                cancellationToken: ct).ConfigureAwait(false);
                            TrackActiveDisplaySession(targetRunning, redir, grace);
                            _ = await _railController.FocusSandboxWindowsAsync(targetRunning.SandboxId, ct).ConfigureAwait(false);
                        }

                        return;
                    }

                    case AppReclickPreference.LaunchNewInstance:
                        targetLifecycle = LifecycleMode.Ephemeral;
                        targetExistingSandboxId = null;
                        break;

                    case AppReclickPreference.OpenWindowInSameSandbox:
                        targetLifecycle = LifecycleMode.Persistent;
                        targetExistingSandboxId = runningForApp[0].SandboxId;
                        break;

                    default:
                        // Ask -> escalate cleanly to UI dialog.
                        OpenOrActivateUi([AppShortcutManifestStore.LaunchAppFlag, normalizedAppId], openSandboxId: null);
                        return;
                }
            }
            else if (app.LaunchMode == AppLaunchModePreference.Ephemeral)
            {
                targetLifecycle = LifecycleMode.Ephemeral;
                targetExistingSandboxId = null;
            }
            else if (app.LaunchMode == AppLaunchModePreference.Persistent)
            {
                if (string.IsNullOrWhiteSpace(app.BoundPersistentSandboxId))
                {
                    // Pre-configured Persistent default with no bound sandbox yet -> create & bind automatically!
                    targetLifecycle = LifecycleMode.Persistent;
                    targetExistingSandboxId = null;
                    shouldBindCreatedPersistentSandbox = true;
                }
                else if (state.Sandboxes.Any(s => string.Equals(s.Id, app.BoundPersistentSandboxId, StringComparison.OrdinalIgnoreCase)
                    && s.LifecycleMode == LifecycleMode.Persistent
                    && string.Equals(s.TemplateId, app.TemplateId, StringComparison.OrdinalIgnoreCase)))
                {
                    targetLifecycle = LifecycleMode.Persistent;
                    targetExistingSandboxId = app.BoundPersistentSandboxId;
                }
                else
                {
                    // Bound persistent sandbox was deleted -> show first-launch choice modal in UI.
                    OpenOrActivateUi([AppShortcutManifestStore.LaunchAppFlag, normalizedAppId], openSandboxId: null);
                    return;
                }
            }
            else
            {
                // Ask -> show first-launch choice modal in UI.
                OpenOrActivateUi([AppShortcutManifestStore.LaunchAppFlag, normalizedAppId], openSandboxId: null);
                return;
            }

            // Proceed silently in background with WinRT progress toast + RAIL worker!
            const string ToastGroup = "sandbox-launch";
            string toastTag = $"launch-{Guid.NewGuid():N}"[..24];
            NetworkIsolationMode effectiveNetMode = app.Network?.Mode ?? newSandboxSettings.DefaultNetworkMode;
            bool isVpnNetwork = effectiveNetMode == NetworkIsolationMode.VpnTunnel;
            bool isTargetAlreadyRunning = !string.IsNullOrWhiteSpace(targetExistingSandboxId)
                && runningList.Any(r => string.Equals(r.SandboxId, targetExistingSandboxId, StringComparison.OrdinalIgnoreCase));

            toastSession = new LaunchProgressToastSession(
                _toastNotifications,
                toastTag,
                ToastGroup,
                app.DisplayName,
                hasFilesToCopy: false,
                isVpnNetwork: isVpnNetwork,
                isTargetAlreadyRunning: isTargetAlreadyRunning,
                cancelOperationId: null,
                suppressInitialWhenMainWindowFocused: false,
                usePercentageStyle: true);
            toastSession.Start();

            GuestLaunchDescriptor? guestLaunch = ViewModels.AppsViewModel.BuildGuestLaunchDescriptor(app.LaunchTarget);
            NetworkProfileConfig? customNet = app.Network is not null
                && app.Network.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.InternetOnly)
                ? app.Network
                : null;

            var launchRequest = new LaunchSandboxRequest(
                TargetPath: null,
                Arguments: null,
                LifecycleMode: targetLifecycle,
                SandboxId: targetExistingSandboxId,
                TemplateId: string.IsNullOrWhiteSpace(targetExistingSandboxId) ? app.TemplateId : null,
                NetworkOverride: app.Network?.Mode,
                CustomNetworkProfile: customNet,
                ClipboardOverride: app.Clipboard,
                BehaviorMonitoringOverride: app.EnableBehaviorMonitoring,
                GpuModeOverride: app.Gpu?.Mode,
                GpuDeviceInterfacePathOverride: app.Gpu?.DeviceInterfacePath,
                AppId: app.Id,
                GuestAppLaunch: guestLaunch,
                AppWingetId: app.WingetId,
                AppDisplayName: app.DisplayName,
                CustomSandboxName: string.IsNullOrWhiteSpace(targetExistingSandboxId) ? app.DisplayName : null,
                BorderAccentHexOverride: app.BorderAccentHex);

            DateTimeOffset launchStartedUtc = DateTimeOffset.UtcNow;
            IpcResponse launchResp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                ct).ConfigureAwait(false);

            if (!launchResp.Success || launchResp.LaunchedSandbox is null)
            {
                toastSession.Fail(launchResp.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"));
                return;
            }

            RunningSandboxInfo launched = launchResp.LaunchedSandbox;
            Volatile.Write(ref _lastKnownRunningCount, Math.Max(1, Volatile.Read(ref _lastKnownRunningCount)));

            if (shouldBindCreatedPersistentSandbox && !string.IsNullOrWhiteSpace(launched.SandboxId))
            {
                _ = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.UpsertSandboxApp,
                        AppEntry: app with { BoundPersistentSandboxId = launched.SandboxId }),
                    ct).ConfigureAwait(false);
            }

            if (launched.LocalRdpTunnelPort > 0)
            {
                toastSession.AdvanceToLaunching();

                DeviceRedirectionSettings redirection = launched.EffectiveRedirection
                    ?? new DeviceRedirectionSettings(Clipboard: app.Clipboard ?? newSandboxSettings.DefaultClipboardMode);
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

                    await _railController.ConnectAndLaunchAsync(
                        launched,
                        redirection,
                        guestExecutablePath: cmd?.ExecutablePath,
                        guestFilePath: cmd?.FilePath,
                        guestWorkingDirectory: cmd?.WorkingDirectory,
                        arguments: cmd?.Arguments,
                        gracePeriodSeconds: graceSeconds,
                        cancellationToken: ct).ConfigureAwait(false);
                    TrackActiveDisplaySession(launched, redirection, graceSeconds);
                    PushWorkerProcessIdsToUi();

                    RailLaunchReadinessResult readiness = await readinessScope.WaitAsync(
                        _backend,
                        launchStartedUtc,
                        cancellationToken: ct).ConfigureAwait(false);

                    if (readiness.Kind == RailLaunchReadinessKind.SessionFailed)
                    {
                        toastSession.Fail(readiness.ErrorMessage ?? SandvisorLocalizer.Get("Common.Error"), sandboxIdToOpen: launched.SandboxId);
                        return;
                    }

                    if (readiness.Kind == RailLaunchReadinessKind.Disconnected)
                    {
                        toastSession.Cancel();
                        return;
                    }
                }
                finally
                {
                    EndBackgroundReadinessOwnership(launched.SandboxId);
                }
            }

            toastSession.Complete(launched.SandboxId, launchResp.WarningMessage);
        }
        catch (OperationCanceledException)
        {
            toastSession?.Cancel();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("TrayHost", $"Background app shortcut launch failed for '{normalizedAppId}'.", ex);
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
                hostGpus: statusResp.HostGpus,
                softwareJob: statusResp.TemplateSoftwareJob);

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
                        TrackActiveDisplaySession(launched, redirection, graceSeconds);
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

        bool needsFastPoll = HasRestartingOrPendingDisplaySessions();
        bool needsWatchdog = !_bridgeServer.IsUiConnected
            && (_railController.HasActiveSessions
                || HasActiveOrPendingDisplaySessions()
                || Volatile.Read(ref _lastKnownRunningCount) > 0
                || Volatile.Read(ref _activeBackgroundLaunches) > 0
                || Volatile.Read(ref _hasActiveSoftwareJob) != 0);

        lock (_watchdogLock)
        {
            if (_disposed || _exiting)
            {
                return;
            }

            if (needsWatchdog && (!_watchdogArmed || _watchdogUsingFastInterval != needsFastPoll))
            {
                _watchdogArmed = true;
                _watchdogUsingFastInterval = needsFastPoll;
                TimeSpan interval = needsFastPoll ? s_rebootWatchdogInterval : s_backgroundWatchdogInterval;
                _watchdogTimer.Change(interval, interval);
            }
            else if (!needsWatchdog && _watchdogArmed)
            {
                _watchdogArmed = false;
                _watchdogUsingFastInterval = false;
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
                    hostGpus: response.HostGpus,
                    softwareJob: response.TemplateSoftwareJob);

                IReadOnlyList<RunningSandboxInfo> running = response.RunningSandboxes ?? [];
                Volatile.Write(ref _lastKnownRunningCount, running.Count);

                // Unprivileged GetStatus intentionally omits maint-* template maintenance sessions; only reconcile
                // maintenance workers when the caller holds admin access (or when a maintenance reboot is reported).
                await ReconcileDisplaySessionsAsync(
                    running,
                    includeMaintenance: response.HasAdminAccess,
                    hasRestartingTemplateMaintenance: response.HasRestartingTemplateMaintenance,
                    hasActiveTemplateMaintenance: response.HasActiveTemplateMaintenance).ConfigureAwait(false);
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
            if (running.IsTemplateMaintenance
                || running.State == SandboxInstanceState.Restarting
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
                hostGpus: response.HostGpus,
                softwareJob: response.TemplateSoftwareJob);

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

            // Only a job that runs without the UI is announced here. The UI tells the user about the others itself.
            Volatile.Write(ref _lastObservedRunningSoftwareJobOpId, _bridgeServer.IsUiConnected ? null : job.OperationId);
            return;
        }

        Volatile.Write(ref _hasActiveSoftwareJob, 0);
        if (!job.IsCompleted || _bridgeServer.IsUiConnected)
        {
            return;
        }

        string? lastRunningOpId = Volatile.Read(ref _lastObservedRunningSoftwareJobOpId);
        if (string.Equals(lastRunningOpId, job.OperationId, StringComparison.Ordinal))
        {
            AnnounceFinishedSoftwareJob(job);
        }
    }

    private async Task AnnounceJobThatEndedBeforeUiConnectedAsync(string operationId, CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                cancellationToken).ConfigureAwait(false);
            if (response.TemplateSoftwareJob is { IsCompleted: true, CanViewDetails: true } job
                && string.Equals(job.OperationId, operationId, StringComparison.Ordinal))
            {
                AnnounceFinishedSoftwareJob(job);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("TrayHost", $"Software job connect probe skipped: {ex.Message}");
        }
    }

    private void AnnounceFinishedSoftwareJob(TemplateSoftwareJobState job)
    {
        if (string.Equals(Interlocked.Exchange(ref _notifiedSoftwareJobOpId, job.OperationId), job.OperationId, StringComparison.Ordinal))
        {
            return;
        }

        if (!SoftwareJobText.IsWorthANotification(job))
        {
            return;
        }

        string launchArgs = ToastXmlBuilder.BuildOpenSoftwareJobArguments(job.TemplateId);
        _toastNotifications.ShowActionToast(
            SoftwareJobText.GetResultTitle(job),
            job.ReadyToOpenRdp
                ? AppStrings.Get("SoftwareStore.ToastReadyForDesktopBody")
                : SoftwareJobText.GetNotificationBody(job),
            launchArgs,
            job.Phase == TemplateSoftwareJobPhase.Completed
                ? NativeNotificationSeverity.Info
                : NativeNotificationSeverity.Warning,
            tag: $"swjob-{job.TemplateId}",
            group: "sandvisor-software");
    }

    // ---------- Single-Owner Display Session Tracking & Post-Reboot Silent RAIL/Desktop Reconnect ----------

    private sealed class TrackedDisplaySession
    {
        public required string SandboxId { get; init; }
        public required string LastComputeSystemId { get; set; }
        public required bool UseFullDesktopRdp { get; init; }
        public required DeviceRedirectionSettings Redirection { get; set; }
        public required int GracePeriodSeconds { get; set; }
        public bool PendingReconnect { get; set; }
        public bool PendingBackgroundAttach { get; set; }
        public string? ReconnectTargetComputeSystemId { get; set; }
        public int ReconnectAttempts { get; set; }
        public bool ReconnectInFlight { get; set; }
    }

    private void TrackActiveDisplaySession(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        int gracePeriodSeconds)
    {
        if (string.IsNullOrWhiteSpace(sandbox.SandboxId) || string.IsNullOrWhiteSpace(sandbox.ComputeSystemId))
        {
            return;
        }

        lock (_displaySessionsLock)
        {
            if (_activeDisplaySessions.TryGetValue(sandbox.SandboxId, out TrackedDisplaySession? existing))
            {
                existing.LastComputeSystemId = sandbox.ComputeSystemId;
                existing.Redirection = sandbox.EffectiveRedirection ?? redirection;
                existing.GracePeriodSeconds = gracePeriodSeconds;
                existing.PendingReconnect = false;
                existing.PendingBackgroundAttach = false;
                existing.ReconnectTargetComputeSystemId = null;
                existing.ReconnectAttempts = 0;
            }
            else
            {
                _activeDisplaySessions[sandbox.SandboxId] = new TrackedDisplaySession
                {
                    SandboxId = sandbox.SandboxId,
                    LastComputeSystemId = sandbox.ComputeSystemId,
                    UseFullDesktopRdp = sandbox.UseFullDesktopRdp,
                    Redirection = sandbox.EffectiveRedirection ?? redirection,
                    GracePeriodSeconds = gracePeriodSeconds,
                };
            }
        }
    }

    private void UntrackDisplaySession(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        lock (_displaySessionsLock)
        {
            _activeDisplaySessions.Remove(sandboxId);
        }
    }

    private void MarkDisplaySessionPendingReconnect(string sandboxId, bool startInBackground = false)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        lock (_displaySessionsLock)
        {
            if (_activeDisplaySessions.TryGetValue(sandboxId, out TrackedDisplaySession? existing))
            {
                existing.PendingReconnect = true;
                if (startInBackground)
                {
                    existing.PendingBackgroundAttach = true;
                }
            }
        }
    }

    private bool HasActiveOrPendingDisplaySessions()
    {
        lock (_displaySessionsLock)
        {
            return _activeDisplaySessions.Count > 0;
        }
    }

    private bool HasRestartingOrPendingDisplaySessions()
    {
        lock (_displaySessionsLock)
        {
            foreach (TrackedDisplaySession session in _activeDisplaySessions.Values)
            {
                if (session.PendingReconnect || session.ReconnectInFlight)
                {
                    return true;
                }
            }
        }

        lock (_flyoutStateLock)
        {
            for (int i = 0; i < _lastKnownRunningSandboxes.Count; i++)
            {
                if (_lastKnownRunningSandboxes[i].State == SandboxInstanceState.Restarting)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private async Task ReconcileDisplaySessionsAsync(
        IReadOnlyList<RunningSandboxInfo> running,
        bool includeMaintenance,
        bool hasRestartingTemplateMaintenance,
        bool hasActiveTemplateMaintenance)
    {
        await _railController.ReconcileRunningSandboxesAsync(
            running,
            includeMaintenance,
            hasRestartingTemplateMaintenance).ConfigureAwait(false);

        Dictionary<string, RunningSandboxInfo> byId = new(running.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < running.Count; i++)
        {
            byId[running[i].SandboxId] = running[i];
        }

        List<(RunningSandboxInfo Sandbox, DeviceRedirectionSettings Redirection, int GraceSeconds, bool StartInBackground)>? reconnectTargets = null;
        lock (_displaySessionsLock)
        {
            List<string>? toRemove = null;
            foreach (KeyValuePair<string, TrackedDisplaySession> entry in _activeDisplaySessions)
            {
                string sandboxId = entry.Key;
                TrackedDisplaySession tracked = entry.Value;
                bool isMaint = sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase);

                if (!byId.TryGetValue(sandboxId, out RunningSandboxInfo? current))
                {
                    if (!includeMaintenance && isMaint)
                    {
                        if (hasRestartingTemplateMaintenance)
                        {
                            tracked.PendingReconnect = true;
                        }
                        else if (!hasActiveTemplateMaintenance)
                        {
                            toRemove ??= [];
                            toRemove.Add(sandboxId);
                        }
                        else
                        {
                            tracked.PendingReconnect = false;
                        }

                        continue;
                    }

                    toRemove ??= [];
                    toRemove.Add(sandboxId);
                    continue;
                }

                if (current.State == SandboxInstanceState.Restarting)
                {
                    tracked.PendingReconnect = true;
                    continue;
                }

                if (current.State is SandboxInstanceState.Running or SandboxInstanceState.Maintenance
                    && current.LocalRdpTunnelPort > 0
                    && !string.Equals(current.ComputeSystemId, tracked.LastComputeSystemId, StringComparison.OrdinalIgnoreCase))
                {
                    if (tracked.ReconnectInFlight)
                    {
                        continue;
                    }

                    if (!string.Equals(tracked.ReconnectTargetComputeSystemId, current.ComputeSystemId, StringComparison.OrdinalIgnoreCase))
                    {
                        tracked.ReconnectTargetComputeSystemId = current.ComputeSystemId;
                        tracked.ReconnectAttempts = 0;
                    }

                    if (tracked.ReconnectAttempts >= MaxPostRebootReconnectAttempts)
                    {
                        tracked.PendingReconnect = false;
                        tracked.PendingBackgroundAttach = false;
                        continue;
                    }

                    tracked.ReconnectAttempts++;
                    tracked.ReconnectInFlight = true;
                    tracked.PendingReconnect = false;
                    reconnectTargets ??= [];
                    reconnectTargets.Add((
                        current,
                        current.EffectiveRedirection ?? tracked.Redirection,
                        tracked.GracePeriodSeconds,
                        tracked.PendingBackgroundAttach));
                }
            }

            if (toRemove is not null)
            {
                for (int i = 0; i < toRemove.Count; i++)
                {
                    _activeDisplaySessions.Remove(toRemove[i]);
                }
            }
        }

        if (reconnectTargets is null)
        {
            return;
        }

        for (int i = 0; i < reconnectTargets.Count; i++)
        {
            (RunningSandboxInfo targetSandbox, DeviceRedirectionSettings redirection, int graceSeconds, bool startInBackground) = reconnectTargets[i];
            _ = Task.Run(
                () => ReconnectAfterGuestRebootAsync(targetSandbox, redirection, graceSeconds, startInBackground),
                CancellationToken.None);
        }
    }

    private async Task ReconnectAfterGuestRebootAsync(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        int gracePeriodSeconds,
        bool startInBackground)
    {
        if (_disposed || _exiting)
        {
            return;
        }

        lock (_displaySessionsLock)
        {
            if (!_activeDisplaySessions.TryGetValue(sandbox.SandboxId, out TrackedDisplaySession? active)
                || !active.ReconnectInFlight
                || !string.Equals(active.ReconnectTargetComputeSystemId, sandbox.ComputeSystemId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        bool succeeded = false;
        bool shouldDisconnectOrphan = false;
        try
        {
            AppDiagnostics.Info(
                "TrayHost",
                $"Silently reconnecting display session after guest OS reboot for sandbox='{sandbox.SandboxId}' vmId='{sandbox.ComputeSystemId}' fullDesktop={sandbox.UseFullDesktopRdp}.");
            await _railController.ConnectAndLaunchAsync(
                sandbox,
                redirection,
                guestExecutablePath: null,
                guestFilePath: null,
                guestWorkingDirectory: null,
                arguments: null,
                gracePeriodSeconds: gracePeriodSeconds,
                startInBackground: startInBackground,
                cancellationToken: _shutdownCts.Token).ConfigureAwait(false);
            succeeded = true;
            PushWorkerProcessIdsToUi();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning(
                "TrayHost",
                $"Silent post-reboot display reconnect failed for sandbox='{sandbox.SandboxId}' vmId='{sandbox.ComputeSystemId}': {ex.Message}",
                ex);
        }
        finally
        {
            lock (_displaySessionsLock)
            {
                if (_activeDisplaySessions.TryGetValue(sandbox.SandboxId, out TrackedDisplaySession? tracked))
                {
                    tracked.ReconnectInFlight = false;
                    if (succeeded)
                    {
                        tracked.LastComputeSystemId = sandbox.ComputeSystemId;
                        tracked.Redirection = sandbox.EffectiveRedirection ?? redirection;
                        tracked.PendingReconnect = false;
                        tracked.PendingBackgroundAttach = false;
                        tracked.ReconnectTargetComputeSystemId = null;
                        tracked.ReconnectAttempts = 0;
                    }
                    else
                    {
                        tracked.PendingReconnect = tracked.ReconnectAttempts < MaxPostRebootReconnectAttempts;
                    }
                }
                else if (succeeded)
                {
                    shouldDisconnectOrphan = true;
                }
            }

            UpdateBackgroundWatchdogSchedule();
        }

        if (shouldDisconnectOrphan)
        {
            await _railController.DisconnectSandboxAsync(sandbox.SandboxId).ConfigureAwait(false);
            PushWorkerProcessIdsToUi();
        }
    }

    private static RunningSandboxInfo? FindRunningSandbox(
        IReadOnlyList<RunningSandboxInfo> running,
        string sandboxId)
    {
        for (int i = 0; i < running.Count; i++)
        {
            if (string.Equals(running[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return running[i];
            }
        }

        return null;
    }

    private static bool HasAnyTemplateMaintenance(IReadOnlyList<RunningSandboxInfo> running)
    {
        for (int i = 0; i < running.Count; i++)
        {
            if (running[i].IsTemplateMaintenance)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSandboxRebootingOrShuttingDown(
        RunningSandboxInfo? runningMatch,
        bool isMaintenance,
        IpcResponse statusResp)
    {
        if (runningMatch is not null
            && (runningMatch.State == SandboxInstanceState.Restarting || runningMatch.IsOsShutdownPending))
        {
            return true;
        }

        return isMaintenance && statusResp.HasRestartingTemplateMaintenance;
    }
}
