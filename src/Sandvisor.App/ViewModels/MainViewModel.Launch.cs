using System.Collections.ObjectModel;
using System.Diagnostics;
using Avalonia;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.App.ViewModels;

public sealed partial class MainViewModel
{
    public void NotifyStartupActivationArgs(IReadOnlyList<string> args)
    {
        if (ContainsSkipOnboardingActivationFlag(args))
        {
            _onboardingDismissedThisSession = true;
            IsOnboardingActive = false;
            return;
        }

        if (!IsOnboardingActive && ContainsUpdateActivationFlag(args))
        {
            _onboardingDismissedThisSession = true;
        }
    }

    public async Task HandleDroppedPathAsync(
        string path,
        string? targetSandboxId = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        await HandleDroppedPathsAsync([path], targetSandboxId, cancellationToken: cancellationToken);
    }

    internal const int MaxIntakePathCount = 64;
    private const int MaxIntakeScannedLines = 512;
    private const int MaxIntakeLineLength = 4096;

    internal static void ParseBoundedPathLines(string text, List<string> destination, HashSet<string>? seen = null)
    {
        int scannedLines = 0;
        foreach (ReadOnlySpan<char> rawLine in text.AsSpan().EnumerateLines())
        {
            if (++scannedLines > MaxIntakeScannedLines || destination.Count >= MaxIntakePathCount)
            {
                break;
            }

            ReadOnlySpan<char> trimmed = rawLine.Trim();
            if (trimmed.IsEmpty || trimmed.Length > MaxIntakeLineLength)
            {
                continue;
            }

            ReadOnlySpan<char> unquoted = trimmed.Trim('"').Trim();
            if (unquoted.IsEmpty)
            {
                continue;
            }

            string candidate = unquoted.ToString();
            if (seen is null || seen.Add(candidate))
            {
                destination.Add(candidate);
            }
        }
    }

    public async Task HandleDroppedPathsAsync(
        IReadOnlyList<string> paths,
        string? targetSandboxId = null,
        bool requireConfirmationDialog = false,
        CancellationToken cancellationToken = default)
    {
        await HandleDroppedPathsCoreAsync(
            paths,
            targetSandboxId,
            lifecycleOverride: null,
            deliveryModeOverride: null,
            requireConfirmationDialog,
            cancellationToken);
    }

    private async Task HandleDroppedPathsCoreAsync(
        IReadOnlyList<string> paths,
        string? targetSandboxId,
        LifecycleMode? lifecycleOverride,
        FileDeliveryMode? deliveryModeOverride,
        bool requireConfirmationDialog = false,
        CancellationToken cancellationToken = default)
    {
        if (paths is null || paths.Count == 0)
        {
            return;
        }

        bool isDirectRowDrop = !string.IsNullOrWhiteSpace(targetSandboxId);
        string? effectiveTargetId = targetSandboxId;
        if (string.IsNullOrWhiteSpace(effectiveTargetId)
            && !lifecycleOverride.HasValue
            && IsTargetExisting)
        {
            if (SelectedExistingSandbox is null)
            {
                ShowErrorDialog(Loc.Instance.HomeNoExistingSandboxes);
                return;
            }

            effectiveTargetId = SelectedExistingSandbox.Id;
        }

        // Direct row drops ALWAYS use safe Auto (never silently inheriting Home's Read-Write toggle).
        FileDeliveryMode effectiveDelivery = deliveryModeOverride
            ?? (isDirectRowDrop ? FileDeliveryMode.Auto : SelectedHomeFileDeliveryMode);

        List<string> normalizedPaths = new(paths.Count);
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        PathAnalysisResult? hostInstallWarning = null;

        for (int i = 0; i < paths.Count; i++)
        {
            string rawPath = paths[i];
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
                AppDiagnostics.Warning("DropIntake", $"Rejected dropped path '{rawPath}': {ex.Message}", ex);
                if (_nativeNotifications is { IsMainWindowFocused: false })
                {
                    _nativeNotifications.Show(
                        Loc.Instance.NotifyFailedTitle,
                        ex.Message,
                        NativeNotificationSeverity.Error);
                }
                else
                {
                    ShowErrorDialog(ex.Message);
                }

                return;
            }

            if (seen.Add(analysis.NormalizedPath))
            {
                normalizedPaths.Add(analysis.NormalizedPath);
            }

            if (hostInstallWarning is null && analysis.RequiresHostInstallWarning)
            {
                hostInstallWarning = analysis;
            }
        }

        if (normalizedPaths.Count == 0)
        {
            return;
        }

        // Ironclad UI rule: Read-Write selected on Home ALWAYS opens LaunchOptionsDialog for explicit confirmation
        // and immediately resets Home's selector back to Auto so RW is strictly one-shot.
        // Clipboard pastes and plain-text drops ALSO open LaunchOptionsDialog so invisible or
        // guest-tainted clipboard content can never silently deliver host files into a sandbox.
        bool isOneShotReadWrite = !deliveryModeOverride.HasValue && effectiveDelivery == FileDeliveryMode.MapReadWrite;
        if (isOneShotReadWrite)
        {
            SelectedHomeFileDeliveryMode = FileDeliveryMode.Auto;
        }

        if (isOneShotReadWrite || requireConfirmationDialog)
        {
            OpenLaunchOptionsDialog(
                normalizedPaths,
                lifecycleOverride: lifecycleOverride,
                deliveryOverride: effectiveDelivery,
                initialExistingSandboxId: effectiveTargetId);
            return;
        }

        AppDiagnostics.Debug(
            "DropIntake",
            $"Accepted {normalizedPaths.Count} path(s) targetSandbox='{effectiveTargetId ?? "<new>"}' lifecycleOverride={lifecycleOverride?.ToString() ?? "<none>"} delivery={effectiveDelivery} hostInstallWarning={hostInstallWarning is not null}.");

        // Enforce F-05 host-installed warning for ALL entry points (Home drop well, Paste, Browse, Explorer context menu, AND existing sandbox rows).
        if (hostInstallWarning is not null)
        {
            PendingHostInstallWarningPath = normalizedPaths[0];
            PendingHostInstallWarningMessage = hostInstallWarning.WarningMessage;
            _pendingHostInstallAdditionalPaths = normalizedPaths.Count > 1
                ? normalizedPaths.GetRange(1, normalizedPaths.Count - 1)
                : [];
            _pendingHostInstallTargetSandboxId = effectiveTargetId;
            _pendingHostInstallLifecycleOverride = lifecycleOverride;
            _pendingHostInstallDeliveryOverride = effectiveDelivery;

            ShowDialog(new ModalDialogViewModel(
                kind: ModalDialogKind.HostInstalledWarning,
                title: Loc.Instance.DialogHostInstalledTitle,
                message: hostInstallWarning.WarningMessage ?? hostInstallWarning.NormalizedPath,
                primaryLabel: Loc.Instance.DialogHostInstalledUseInstaller,
                close: CloseDialog,
                isPrimaryDanger: false,
                secondaryLabel: Loc.Instance.DialogHostInstalledRunAnyway,
                cancelLabel: Loc.Instance.CommonCancel,
                onPrimaryAsync: () =>
                {
                    SwitchToPersistentInstaller();
                    return Task.CompletedTask;
                },
                onSecondaryAsync: ConfirmRunHostInstalledAsync,
                onCancel: ClearPendingHostInstallWarning));
            return;
        }

        await LaunchPathsCoreAsync(
            normalizedPaths,
            effectiveTargetId,
            forceHostInstalledRun: false,
            cancellationToken,
            lifecycleOverride: lifecycleOverride,
            deliveryMode: effectiveDelivery);
    }

    public async Task PastePathFromClipboardAsync(
        string? clipboardText,
        IReadOnlyList<string>? clipboardFiles = null,
        CancellationToken cancellationToken = default)
    {
        if (clipboardFiles is not null && clipboardFiles.Count > 0)
        {
            List<string> validFiles = [];
            for (int i = 0; i < clipboardFiles.Count && validFiles.Count < MaxIntakePathCount; i++)
            {
                if (!string.IsNullOrWhiteSpace(clipboardFiles[i]))
                {
                    validFiles.Add(clipboardFiles[i]);
                }
            }

            if (validFiles.Count > 0)
            {
                await HandleDroppedPathsAsync(
                    validFiles,
                    targetSandboxId: null,
                    requireConfirmationDialog: true,
                    cancellationToken: cancellationToken);
                return;
            }
        }

        if (!string.IsNullOrWhiteSpace(clipboardText))
        {
            List<string> parsedPaths = [];
            HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
            ParseBoundedPathLines(clipboardText, parsedPaths, seen);

            if (parsedPaths.Count > 0)
            {
                await HandleDroppedPathsAsync(
                    parsedPaths,
                    targetSandboxId: null,
                    requireConfirmationDialog: true,
                    cancellationToken: cancellationToken);
                return;
            }
        }

        ShowToast(Loc.Instance.HomePastePathTooltip, Loc.Instance.HomeClipboardEmpty, isError: true);
    }

    public async Task HandleStartupArgumentsAsync(
        IReadOnlyList<string> args,
        CancellationToken cancellationToken = default)
    {
        if (args.Count == 0)
        {
            return;
        }

        if (!TrayDaemonHost.TryExpandPathsFileArguments(args, out IReadOnlyList<string> expandedArgs, out string? pathsError))
        {
            ShowErrorDialog(pathsError ?? Loc.Instance.CommonError);
            return;
        }

        NotifyStartupActivationArgs(expandedArgs);

        for (int i = 0; i < expandedArgs.Count; i++)
        {
            if (string.Equals(expandedArgs[i], "--open-updates", StringComparison.OrdinalIgnoreCase))
            {
                await SyncInitialUpdateStatusAsync(cancellationToken);
                if (IsOnboardingActive)
                {
                    if (Onboarding.CurrentStep == OnboardingStep.UpdateCheck)
                    {
                        return;
                    }

                    if (Onboarding.IsBuilding || Onboarding.IsCreatingTemplate || Onboarding.IsRemediatingEnvironment)
                    {
                        return;
                    }

                    if (!Onboarding.IsEnvironmentOnlyMode
                        && Onboarding.CurrentStep != OnboardingStep.Ready
                        && _updateState.Phase is UpdatePhase.Available
                            or UpdatePhase.ReadyToRestart
                            or UpdatePhase.Downloading
                            or UpdatePhase.Verifying)
                    {
                        Onboarding.EnterUpdateCheck(_updateState);
                        return;
                    }

                    _onboardingDismissedThisSession = true;
                    IsOnboardingActive = false;
                }

                if (HasUpdateModalCandidate)
                {
                    OpenUpdateModal();
                }
                else
                {
                    if (Settings.HasSearchQuery)
                    {
                        Settings.ClearSearchCommand.Execute(null);
                    }

                    CurrentSection = NavigationSection.Settings;
                }

                return;
            }

            if (string.Equals(expandedArgs[i], "--apply-update", StringComparison.OrdinalIgnoreCase))
            {
                await SyncInitialUpdateStatusAsync(cancellationToken);
                if (IsOnboardingActive
                    && Onboarding.CurrentStep == OnboardingStep.UpdateCheck
                    && _updateState.Phase == UpdatePhase.ReadyToRestart)
                {
                    await Onboarding.StartOnboardingUpdateCommand.ExecuteAsync(null);
                    return;
                }

                if (_updateState.Phase == UpdatePhase.ReadyToRestart)
                {
                    OpenUpdateModal();
                }
                else
                {
                    await RequestRestartToUpdateAsync();
                }

                return;
            }

            if (string.Equals(expandedArgs[i], "--choose", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectChooseArguments(
                    expandedArgs,
                    ref i,
                    out LifecycleMode? chooseLifecycle,
                    out FileDeliveryMode? chooseDelivery);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(
                        ActivationBatchKind.Choose,
                        rawPaths,
                        cancellationToken,
                        chooseLifecycle,
                        chooseDelivery);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--attach", StringComparison.OrdinalIgnoreCase) && i + 1 < expandedArgs.Count)
            {
                string sandboxId = expandedArgs[++i];
                await AttachToRunningSandboxAsync(sandboxId, cancellationToken);
                return;
            }

            if (string.Equals(expandedArgs[i], "--open-software-job", StringComparison.OrdinalIgnoreCase) && i + 1 < expandedArgs.Count)
            {
                string softwareJobTemplateId = expandedArgs[++i];
                CurrentSection = NavigationSection.Templates;
                OpenTemplateSoftwareModal(softwareJobTemplateId, preferInventoryTab: false, showCompletedJobSummary: true);
                return;
            }

            if (string.Equals(expandedArgs[i], AppShortcutManifestStore.LaunchAppFlag, StringComparison.OrdinalIgnoreCase) && i + 1 < expandedArgs.Count)
            {
                string targetAppId = expandedArgs[++i];
                CurrentSection = NavigationSection.Apps;
                await Apps.HandleExternalAppLaunchAsync(targetAppId);
                return;
            }

            if (string.Equals(expandedArgs[i], "--maintenance-closed", StringComparison.OrdinalIgnoreCase) && i + 1 < expandedArgs.Count)
            {
                string maintenanceSandboxId = expandedArgs[++i];
                await HandleRailDisconnectedAsync(
                    maintenanceSandboxId,
                    disconnectReason: 1,
                    extendedDisconnectReason: 0,
                    fromBackgroundMaintenanceClose: true);
                return;
            }

            if (string.Equals(expandedArgs[i], "--run-ephemeral", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunEphemeral, rawPaths, cancellationToken);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--run-persistent", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunPersistent, rawPaths, cancellationToken);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--map-ro", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunMapReadOnly, rawPaths, cancellationToken);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--copy-ephemeral", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunCopyEphemeral, rawPaths, cancellationToken);
                    return;
                }
            }
        }
    }

    [RelayCommand]
    private void ContinueLaunchInBackground()
    {
        if (!IsHomeLaunching)
        {
            return;
        }

        IsHomeLaunchBackgrounded = true;
        NotifySidebarStatusChanged();
    }

    [RelayCommand]
    private async Task CancelHomeLaunchAsync()
    {
        string? opId = _activeLaunchOperationId;
        if (string.IsNullOrWhiteSpace(opId) || IsCancellingHomeLaunch)
        {
            return;
        }

        IsCancellingHomeLaunch = true;
        await CancelLaunchOperationByIdAsync(opId);
    }

    [RelayCommand]
    private Task CancelStatusPopoverTaskAsync() => CancelHomeLaunchAsync();

    public async Task CancelLaunchOperationByIdAsync(string operationId)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            return;
        }

        try
        {
            if (string.Equals(_activeLaunchOperationId, operationId, StringComparison.OrdinalIgnoreCase))
            {
                RunOnUiThread(() => IsCancellingHomeLaunch = true);
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            _ = await _backend.CancelLaunchOperationAsync(operationId, cts.Token);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Launch", $"CancelLaunchOperation failed for '{operationId}': {ex.Message}", ex);
        }
    }

    [RelayCommand]
    private async Task ConfirmRunHostInstalledAsync()
    {
        string? pendingPath = PendingHostInstallWarningPath;
        IReadOnlyList<string> additionalPaths = _pendingHostInstallAdditionalPaths;
        string? targetSandboxId = _pendingHostInstallTargetSandboxId;
        LifecycleMode? lifecycleOverride = _pendingHostInstallLifecycleOverride;
        FileDeliveryMode? deliveryOverride = _pendingHostInstallDeliveryOverride;
        ClearPendingHostInstallWarning();
        CloseDialog();

        if (string.IsNullOrWhiteSpace(pendingPath))
        {
            return;
        }

        List<string> allPaths = new(1 + additionalPaths.Count) { pendingPath };
        for (int i = 0; i < additionalPaths.Count; i++)
        {
            allPaths.Add(additionalPaths[i]);
        }

        await LaunchPathsCoreAsync(
            allPaths,
            targetSandboxId,
            forceHostInstalledRun: true,
            CancellationToken.None,
            lifecycleOverride: lifecycleOverride,
            deliveryMode: deliveryOverride ?? FileDeliveryMode.Auto);
    }

    private async Task LaunchPathsCoreAsync(
        List<string> normalizedPaths,
        string? targetSandboxId,
        bool forceHostInstalledRun,
        CancellationToken cancellationToken,
        LifecycleMode? lifecycleOverride = null,
        FileDeliveryMode deliveryMode = FileDeliveryMode.Auto,
        IReadOnlyList<TargetDeliveryEntry>? targetDeliveries = null,
        bool allowRestartForPlan9 = false,
        bool discardSavedStateForPlan9 = false,
        string? templateIdOverride = null,
        NetworkIsolationMode? networkModeOverride = null,
        NetworkProfileConfig? customNetworkOverride = null)
    {
        if (normalizedPaths.Count == 0)
        {
            return;
        }

        if (IsHostEnvironmentDegraded)
        {
            OpenEnvironmentSetup();
            return;
        }

        bool hasTargetSandbox = !string.IsNullOrWhiteSpace(targetSandboxId);
        bool hasFilesToCopy = false;
        bool hasDirectoriesToShare = false;

        if (targetDeliveries is { Count: > 0 })
        {
            for (int i = 0; i < targetDeliveries.Count; i++)
            {
                bool isDir = Directory.Exists(targetDeliveries[i].HostPath);
                FileDeliveryMode itemMode = targetDeliveries[i].DeliveryMode == FileDeliveryMode.Auto
                    ? (isDir ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy)
                    : targetDeliveries[i].DeliveryMode;
                if (itemMode == FileDeliveryMode.Copy)
                {
                    hasFilesToCopy = true;
                }
                else
                {
                    hasDirectoriesToShare = true;
                }
            }
        }
        else
        {
            for (int i = 0; i < normalizedPaths.Count; i++)
            {
                bool isDir = Directory.Exists(normalizedPaths[i]);
                FileDeliveryMode itemMode = deliveryMode == FileDeliveryMode.Auto
                    ? (isDir ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy)
                    : deliveryMode;
                if (itemMode == FileDeliveryMode.Copy)
                {
                    hasFilesToCopy = true;
                }
                else
                {
                    hasDirectoriesToShare = true;
                }
            }
        }

        NetworkIsolationMode effectiveNewNetworkMode = networkModeOverride ?? SelectedNetworkMode;
        bool isTargetAlreadyRunning = hasTargetSandbox && IsSandboxCurrentlyRunning(targetSandboxId!);
        bool isVpnNetwork = !isTargetAlreadyRunning
            && (hasTargetSandbox
                ? ResolveNetworkModeForSandbox(targetSandboxId!) == NetworkIsolationMode.VpnTunnel
                : effectiveNewNetworkMode == NetworkIsolationMode.VpnTunnel);

        string operationId = Guid.NewGuid().ToString("N");
        Interlocked.Increment(ref _activeLaunchCount);
        bool ownsHomeLaunchCard = Interlocked.CompareExchange(
            ref _homeLaunchCardOwnerOperationId,
            operationId,
            null) is null;
        if (ownsHomeLaunchCard)
        {
            _activeLaunchOperationId = operationId;
        }

        EnterBusy();
        if (hasTargetSandbox)
        {
            Sandboxes.SetSandboxBusy(targetSandboxId!, SandboxBusyAction.Starting);
        }

        if (ownsHomeLaunchCard)
        {
            BeginHomeLaunchProgress(hasFilesToCopy, isTargetAlreadyRunning, isCancellable: hasFilesToCopy);
        }
        string targetDisplayLabel = FormatLaunchTargetDisplayLabel(normalizedPaths);
        string launchToastTag = $"launch-{Interlocked.Increment(ref _launchNotificationCounter)}";
        using var launchProgressToast = new LaunchProgressToastSession(
            _nativeNotifications,
            launchToastTag,
            LaunchToastGroup,
            targetDisplayLabel,
            hasFilesToCopy,
            isVpnNetwork,
            isTargetAlreadyRunning,
            cancelOperationId: hasFilesToCopy ? operationId : null);

        try
        {
            LifecycleMode lifecycle = lifecycleOverride
                ?? (hasTargetSandbox
                    ? ResolveLifecycleForSandbox(targetSandboxId!)
                    : SelectedLifecycleMode);

            bool effectiveIsCustomNet = effectiveNewNetworkMode is NetworkIsolationMode.StandardNat
                or NetworkIsolationMode.Transparent
                or NetworkIsolationMode.VpnTunnel;
            NetworkProfileConfig? customNet = !hasTargetSandbox && effectiveIsCustomNet
                ? (customNetworkOverride ?? _customHomeNetworkConfig ?? new NetworkProfileConfig(effectiveNewNetworkMode))
                : null;

            IReadOnlyList<string>? additionalTargetPaths = normalizedPaths.Count > 1
                ? normalizedPaths.Skip(1).ToList()
                : null;

            ClipboardMode? clipboardOverride = hasTargetSandbox
                ? null
                : SelectedHomeClipboardOption?.Value;
            bool? behaviorMonitoringOverride = hasTargetSandbox
                ? null
                : HomeBehaviorMonitoringEnabled;
            GpuMode? gpuModeOverride = hasTargetSandbox
                ? null
                : (HomeGpuEnabled ? GpuMode.Default : GpuMode.Disabled);

            var launchRequest = new LaunchSandboxRequest(
                TargetPath: normalizedPaths[0],
                Arguments: null,
                LifecycleMode: lifecycle,
                SandboxId: hasTargetSandbox ? targetSandboxId : null,
                TemplateId: hasTargetSandbox ? null : (templateIdOverride ?? SelectedTemplateId),
                NetworkOverride: hasTargetSandbox ? null : effectiveNewNetworkMode,
                ForceHostInstalledRun: forceHostInstalledRun,
                CustomNetworkProfile: customNet,
                AdditionalTargetPaths: additionalTargetPaths,
                ClipboardOverride: clipboardOverride,
                BehaviorMonitoringOverride: behaviorMonitoringOverride,
                GpuModeOverride: gpuModeOverride,
                DeliveryMode: deliveryMode,
                TargetEntries: targetDeliveries,
                RestartForPlan9IfNeeded: allowRestartForPlan9 || discardSavedStateForPlan9,
                OperationId: operationId);

            AppDiagnostics.Debug(
                "Launch",
                $"Launching {normalizedPaths.Count} path(s) target='{hasTargetSandbox}' sandboxId='{targetSandboxId ?? "<new>"}' lifecycle={lifecycle} delivery={deliveryMode}.");

            launchProgressToast.Start();

            DateTimeOffset launchStartedUtc = DateTimeOffset.UtcNow;
            IpcResponse response;
            // Poll launch phase AND live copy progress even when targeting an already-running sandbox!
            if (hasFilesToCopy || isVpnNetwork)
            {
                using var phaseCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                Task phaseMonitorTask = MonitorLaunchPhaseAsync(
                    operationId,
                    hasFilesToCopy,
                    isVpnNetwork,
                    ownsHomeLaunchCard,
                    launchProgressToast,
                    phaseCts.Token);
                try
                {
                    response = await _backend.SendAsync(
                        new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                        cancellationToken);
                }
                finally
                {
                    await phaseCts.CancelAsync();
                    try
                    {
                        await phaseMonitorTask;
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
            }
            else
            {
                response = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                    cancellationToken);
            }

            if (!response.Success || response.LaunchedSandbox is null)
            {
                if (string.Equals(response.ErrorCode, IpcErrorCodes.OperationCanceled, StringComparison.OrdinalIgnoreCase))
                {
                    launchProgressToast.Cancel();
                    ShowToast(Loc.Instance.NotifyStartingTitle, Loc.Instance.HomeCopyCancelledToast);
                    return;
                }

                if (string.Equals(response.ErrorCode, IpcErrorCodes.Plan9RestartRequired, StringComparison.OrdinalIgnoreCase)
                    && hasTargetSandbox)
                {
                    launchProgressToast.Cancel();
                    ShowPlan9RestartChoiceDialog(
                        response.ErrorMessage ?? Loc.Instance.LaunchOptionsPlan9RestartNotice,
                        normalizedPaths,
                        targetSandboxId!,
                        forceHostInstalledRun,
                        lifecycleOverride,
                        deliveryMode,
                        targetDeliveries,
                        isSavedStateConflict: false);
                    return;
                }

                if (string.Equals(response.ErrorCode, IpcErrorCodes.SavedStateBlocksPlan9, StringComparison.OrdinalIgnoreCase)
                    && hasTargetSandbox)
                {
                    launchProgressToast.Cancel();
                    ShowPlan9RestartChoiceDialog(
                        response.ErrorMessage ?? Loc.Instance.LaunchOptionsSavedStateMapNotice,
                        normalizedPaths,
                        targetSandboxId!,
                        forceHostInstalledRun,
                        lifecycleOverride,
                        deliveryMode,
                        targetDeliveries,
                        isSavedStateConflict: true);
                    return;
                }

                string errorMessage = response.ErrorMessage ?? Loc.Instance.CommonError;
                AppDiagnostics.Warning("Launch", $"LaunchSandbox failed for '{normalizedPaths[0]}': {response.ErrorMessage}");
                if (_nativeNotifications is { IsMainWindowFocused: false })
                {
                    launchProgressToast.Fail(errorMessage);
                }
                else
                {
                    launchProgressToast.Cancel();
                    ShowErrorDialog(errorMessage);
                }

                return;
            }

            bool effectiveVpnNetwork = isVpnNetwork
                || (!isTargetAlreadyRunning && response.LaunchedSandbox.NetworkMode == NetworkIsolationMode.VpnTunnel);
            if (ownsHomeLaunchCard)
            {
                AdvanceHomeLaunchToAttaching(hasFilesToCopy, hasDirectoriesToShare, effectiveVpnNetwork);
            }

            launchProgressToast.AdvanceToLaunching();

            DeviceRedirectionSettings redirection = response.LaunchedSandbox.EffectiveRedirection
                ?? (!hasTargetSandbox && clipboardOverride.HasValue
                    ? new DeviceRedirectionSettings(Clipboard: clipboardOverride.Value)
                    : ResolveRedirectionSettings(response.LaunchedSandbox));

            bool wasMainWindowFocusedBeforeAttach = _nativeNotifications is { IsMainWindowFocused: true };
            RailLaunchReadinessResult attachResult = await AttachRailForLaunchedSandboxCoreAsync(
                response.LaunchedSandbox,
                redirection,
                launchStartedUtc,
                cancellationToken,
                launchProgressToast);

            if (attachResult.IsReady)
            {
                if (ownsHomeLaunchCard)
                {
                    CompleteHomeLaunchSteps();
                }

                bool isMainWindowFocusedNow = _nativeNotifications is not { IsMainWindowFocused: false };
                bool hasShownProgressToast = launchProgressToast.HasShownProgressToast;
                bool isThisSandboxFocused = false;
                if (!isMainWindowFocusedNow && !hasShownProgressToast && wasMainWindowFocusedBeforeAttach)
                {
                    isThisSandboxFocused = await RailLaunchReadinessWaiter.WaitForSandboxFocusSettleAsync(
                        _nativeNotifications,
                        response.LaunchedSandbox.SandboxId,
                        allowSettleDelay: attachResult.Kind == RailLaunchReadinessKind.WindowReady,
                        settleTimeout: RailFocusSettleTimeout,
                        cancellationToken: cancellationToken);
                    isMainWindowFocusedNow = _nativeNotifications is not { IsMainWindowFocused: false };
                    if (!isThisSandboxFocused && !isMainWindowFocusedNow)
                    {
                        isThisSandboxFocused = _nativeNotifications?.IsRailWindowFocusedForSandbox(
                            response.LaunchedSandbox.SandboxId) == true;
                    }
                }
                bool hasWarning = !string.IsNullOrWhiteSpace(response.WarningMessage);
                bool isForegroundLaunchTakenByRail = !hasShownProgressToast
                    && wasMainWindowFocusedBeforeAttach
                    && isThisSandboxFocused;

                if (isMainWindowFocusedNow || isForegroundLaunchTakenByRail)
                {
                    launchProgressToast.Cancel();
                    ShowToast(
                        response.LaunchedSandbox.Name,
                        SandvisorLocalizer.Format("Home.LaunchedStatus", response.LaunchedSandbox.Name));
                    if (hasWarning)
                    {
                        ShowToast(Loc.Instance.NetworkVpnWarningTitle, response.WarningMessage!, ToastSeverity.Warning);
                    }
                }
                else
                {
                    // Whenever a native progress toast was shown (or a foreground launch lost focus to another
                    // app/sandbox), transition it in-place to the standard short "Started in sandbox" toast.
                    launchProgressToast.Complete(
                        response.LaunchedSandbox.SandboxId,
                        response.WarningMessage);
                }

                if (ownsHomeLaunchCard
                    && isMainWindowFocusedNow
                    && HomeLaunchResetDelayMs > 0
                    && !cancellationToken.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(HomeLaunchResetDelayMs, cancellationToken);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
            }

            if (!cancellationToken.IsCancellationRequested)
            {
                await RefreshStateAsync(cancellationToken);
            }
        }
        finally
        {
            if (string.Equals(_activeLaunchOperationId, operationId, StringComparison.Ordinal))
            {
                _activeLaunchOperationId = null;
            }

            Interlocked.Decrement(ref _activeLaunchCount);

            if (ownsHomeLaunchCard)
            {
                Interlocked.CompareExchange(ref _homeLaunchCardOwnerOperationId, null, operationId);
                EndHomeLaunchProgress();
            }

            if (hasTargetSandbox)
            {
                Sandboxes.SetSandboxBusy(targetSandboxId!, SandboxBusyAction.None);
            }

            ExitBusy();
        }
    }

    private void ShowPlan9RestartChoiceDialog(
        string message,
        List<string> normalizedPaths,
        string targetSandboxId,
        bool forceHostInstalledRun,
        LifecycleMode? lifecycleOverride,
        FileDeliveryMode deliveryMode,
        IReadOnlyList<TargetDeliveryEntry>? targetDeliveries,
        bool isSavedStateConflict)
    {
        ShowDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: isSavedStateConflict
                ? Loc.Instance.HomeSavedStatePlan9Title
                : Loc.Instance.HomePlan9RestartTitle,
            message: message,
            primaryLabel: isSavedStateConflict
                ? Loc.Instance.HomeSavedStatePlan9StartFreshAction
                : Loc.Instance.HomePlan9RestartAction,
            close: CloseDialog,
            isPrimaryDanger: true,
            secondaryLabel: Loc.Instance.HomePlan9SwitchToCopyAction,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => LaunchPathsCoreAsync(
                normalizedPaths,
                targetSandboxId,
                forceHostInstalledRun,
                CancellationToken.None,
                lifecycleOverride: lifecycleOverride,
                deliveryMode: deliveryMode,
                targetDeliveries: targetDeliveries,
                allowRestartForPlan9: !isSavedStateConflict,
                discardSavedStateForPlan9: isSavedStateConflict),
            onSecondaryAsync: () => LaunchPathsCoreAsync(
                normalizedPaths,
                targetSandboxId,
                forceHostInstalledRun,
                CancellationToken.None,
                lifecycleOverride: lifecycleOverride,
                deliveryMode: FileDeliveryMode.Copy,
                targetDeliveries: null)));
    }

    private void EnterBusy()
    {
        if (Interlocked.Increment(ref _busyDepth) == 1)
        {
            RunOnUiThread(() => IsBusy = true);
        }
    }

    private void ExitBusy()
    {
        if (Interlocked.Decrement(ref _busyDepth) <= 0)
        {
            Interlocked.Exchange(ref _busyDepth, 0);
            RunOnUiThread(() => IsBusy = false);
        }
    }

    private void BeginHomeLaunchProgress(
        bool hasFilesToCopy = false,
        bool isTargetAlreadyRunning = false,
        bool isCancellable = false)
    {
        RunOnUiThread(() =>
        {
            HomeLaunchSteps.Clear();
            if (isTargetAlreadyRunning && hasFilesToCopy)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepPreparing", isCompleted: true));
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepCopying", isCompleted: false));
            }
            else
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepPreparing", isCompleted: false));
            }

            IsHomeLaunchBackgrounded = false;
            _allowHomeCopyProgressUpdates = hasFilesToCopy;
            ClearHomeCopyProgressOnUiThread(clearCancellable: false, closeCopyPhase: false);
            IsCancellingHomeLaunch = false;
            HasCancellableLaunchOperation = isCancellable;
            IsHomeLaunching = true;
            NotifySidebarStatusChanged();
        });
    }

    private void ClearHomeCopyProgress(bool clearCancellable = false, bool closeCopyPhase = false)
    {
        RunOnUiThread(() =>
        {
            ClearHomeCopyProgressOnUiThread(clearCancellable, closeCopyPhase);
        });
    }

    private void ClearHomeCopyProgressOnUiThread(bool clearCancellable, bool closeCopyPhase)
    {
        if (closeCopyPhase)
        {
            _allowHomeCopyProgressUpdates = false;
        }

        IsHomeCopyProgressActive = false;
        IsHomeCopyIndeterminate = false;
        HomeCopyProgressPercent = 0;
        HomeCopyProgressSummaryText = string.Empty;
        HomeCopyProgressCompactSummaryText = string.Empty;

        if (clearCancellable)
        {
            IsCancellingHomeLaunch = false;
            HasCancellableLaunchOperation = false;
        }
    }

    private void AdvanceHomeLaunchToCopying()
    {
        RunOnUiThread(() =>
        {
            if (!IsHomeLaunching)
            {
                return;
            }

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepCopying", StringComparison.Ordinal))
                {
                    return;
                }
            }

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
            }

            HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepCopying", isCompleted: false));
        });
    }

    private void AdvanceHomeLaunchToConfiguringVpn()
    {
        RunOnUiThread(() =>
        {
            if (!IsHomeLaunching)
            {
                return;
            }

            ClearHomeCopyProgressOnUiThread(clearCancellable: false, closeCopyPhase: false);

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal))
                {
                    return;
                }
            }

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
            }

            HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepVpn", isCompleted: false));
        });
    }

    private void AdvanceHomeLaunchToAttaching(
        bool hasFilesToCopy = false,
        bool hasDirectoriesToShare = true,
        bool isVpnNetwork = false)
    {
        RunOnUiThread(() =>
        {
            ClearHomeCopyProgressOnUiThread(clearCancellable: true, closeCopyPhase: true);

            bool hasCopyStep = false;
            bool hasVpnStep = false;
            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
                if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepCopying", StringComparison.Ordinal))
                {
                    hasCopyStep = true;
                }
                else if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal))
                {
                    hasVpnStep = true;
                }
            }

            if (hasFilesToCopy && !hasCopyStep)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepCopying", isCompleted: true));
            }

            if (isVpnNetwork && !hasVpnStep)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepVpn", isCompleted: true));
            }

            if (hasDirectoriesToShare || !hasFilesToCopy)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepSharing", isCompleted: true));
            }

            HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepLaunching", isCompleted: false));
        });
    }

    private bool IsSandboxCurrentlyRunning(string sandboxId)
    {
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (string.Equals(_lastRunning[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private Task MonitorLaunchPhaseAsync(
        string operationId,
        bool hasFilesToCopy,
        bool isVpnNetwork,
        bool ownsHomeLaunchCard,
        LaunchProgressToastSession launchProgressToast,
        CancellationToken cancellationToken)
    {
        return LaunchProgressMonitor.MonitorAsync(
            _backend,
            operationId,
            trackCopyProgress: hasFilesToCopy,
            pollInterval: TimeSpan.FromMilliseconds(250),
            onCopyProgress: sample =>
            {
                if (ownsHomeLaunchCard)
                {
                    AdvanceHomeLaunchToCopying();
                    RunOnUiThread(() =>
                    {
                        if (!IsHomeLaunching
                            || !_allowHomeCopyProgressUpdates
                            || cancellationToken.IsCancellationRequested)
                        {
                            return;
                        }

                        IsHomeCopyProgressActive = true;
                        IsHomeCopyIndeterminate = sample.IsIndeterminate;
                        HomeCopyProgressPercent = sample.Percent;
                        HomeCopyProgressSummaryText = sample.StatusSummary;
                        HomeCopyProgressCompactSummaryText = sample.CompactSummary;
                    });
                }

                launchProgressToast.UpdateCopyProgress(sample.Percent, sample.StatusSummary, sample.IsIndeterminate);
            },
            onCopyCleared: () =>
            {
                if (ownsHomeLaunchCard)
                {
                    ClearHomeCopyProgress(clearCancellable: false, closeCopyPhase: false);
                }
            },
            onLaunchPhase: phase =>
            {
                if (hasFilesToCopy && string.Equals(phase, "Copying", StringComparison.OrdinalIgnoreCase))
                {
                    if (ownsHomeLaunchCard)
                    {
                        AdvanceHomeLaunchToCopying();
                    }

                    launchProgressToast.AdvanceToCopying();
                }
                else if ((isVpnNetwork || Volatile.Read(ref _activeLaunchCount) <= 1)
                    && string.Equals(phase, "ConfiguringVpn", StringComparison.OrdinalIgnoreCase))
                {
                    if (ownsHomeLaunchCard)
                    {
                        AdvanceHomeLaunchToConfiguringVpn();
                    }

                    launchProgressToast.AdvanceToConfiguringVpn();
                }
            },
            logCategory: "Launch",
            cancellationToken: cancellationToken);
    }

    private void CompleteHomeLaunchSteps()
    {
        RunOnUiThread(() =>
        {
            ClearHomeCopyProgressOnUiThread(clearCancellable: true, closeCopyPhase: true);
            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
            }
        });
    }

    private void EndHomeLaunchProgress()
    {
        RunOnUiThread(() =>
        {
            IsHomeLaunching = false;
            IsHomeLaunchBackgrounded = false;
            ClearHomeCopyProgressOnUiThread(clearCancellable: true, closeCopyPhase: true);
            HomeLaunchSteps.Clear();
            NotifySidebarStatusChanged();
        });
    }

    private async Task AttachToRunningSandboxAsync(string sandboxId, CancellationToken cancellationToken)
    {
        await RefreshStateAsync(cancellationToken);

        RunningSandboxInfo? target = FindRunningSandboxById(sandboxId);
        if (target is null
            && IsServiceConnected
            && !HasAdminAccess
            && ((sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase) && _hasActiveTemplateMaintenance)
                || _hasOtherUsersRunningSandboxes))
        {
            bool granted = await _backend.RequestAdminSessionAsync(cancellationToken);
            if (!granted)
            {
                ShowToast(
                    Loc.Instance.CommonError,
                    SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
                    ToastSeverity.Warning);
                return;
            }

            await RefreshStateAsync(cancellationToken);
            target = FindRunningSandboxById(sandboxId);
        }

        if (target is null)
        {
            ShowToast(
                Loc.Instance.CommonError,
                SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", sandboxId),
                ToastSeverity.Warning);
            return;
        }

        bool attached = await AttachRailForLaunchedSandboxAsync(
            target,
            ResolveRedirectionSettings(target),
            cancellationToken);
        if (attached)
        {
            ShowToast(target.Name, SandvisorLocalizer.Format("Home.LaunchedStatus", target.Name));
        }
    }

    private RunningSandboxInfo? FindRunningSandboxById(string sandboxId)
    {
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (string.Equals(_lastRunning[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return _lastRunning[i];
            }
        }

        return null;
    }

    private async Task<bool> AttachRailForLaunchedSandboxAsync(
        RunningSandboxInfo launched,
        DeviceRedirectionSettings redirection,
        CancellationToken cancellationToken)
    {
        RailLaunchReadinessResult result = await AttachRailForLaunchedSandboxCoreAsync(
            launched,
            redirection,
            DateTimeOffset.UtcNow,
            cancellationToken);
        return result.IsReady;
    }

    private async Task<RailLaunchReadinessResult> AttachRailForLaunchedSandboxCoreAsync(
        RunningSandboxInfo launched,
        DeviceRedirectionSettings redirection,
        DateTimeOffset launchStartedUtc,
        CancellationToken cancellationToken,
        LaunchProgressToastSession? progressSession = null)
    {
        if (launched.LocalRdpTunnelPort <= 0)
        {
            return new RailLaunchReadinessResult(RailLaunchReadinessKind.WindowlessReady);
        }

        GuestLaunchDescriptor? cmd = launched.LaunchCommand;
        string connectTitleKey = launched.UseFullDesktopRdp
            ? "AppActivity.OpeningFullDesktop"
            : "AppActivity.ConnectingRail";

        Activity.RecordClientEvent(
            launched.UseFullDesktopRdp ? ActivityCategory.Template : ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            Loc.FormatApp(connectTitleKey, launched.Name),
            detail: null,
            launched.SandboxId,
            titleKey: connectTitleKey,
            titleArgs: [launched.Name]);

        string sandboxId = launched.SandboxId;
        bool shouldWaitForReady = !launched.UseFullDesktopRdp && cmd is not null;

        using RailLaunchReadinessScope readinessScope = RailLaunchReadinessWaiter.Begin(
            _railController,
            sandboxId,
            shouldWaitForReady);

        try
        {
            int graceSeconds = Math.Clamp((int)Math.Round(Settings.ProcessExitGracePeriodSeconds), 10, 300);
            await _railController.ConnectAndLaunchAsync(
                launched,
                redirection,
                guestExecutablePath: cmd?.ExecutablePath,
                guestFilePath: cmd?.FilePath,
                guestWorkingDirectory: cmd?.WorkingDirectory,
                arguments: cmd?.Arguments,
                gracePeriodSeconds: graceSeconds,
                cancellationToken: cancellationToken);

            RailLaunchReadinessResult result = await readinessScope.WaitAsync(
                _backend,
                launchStartedUtc,
                LaunchReadinessTimeout,
                WindowlessProcessGrace,
                LaunchReadinessPollInterval,
                cancellationToken);

            if (result.Kind == RailLaunchReadinessKind.SessionFailed)
            {
                if (_nativeNotifications is { IsMainWindowFocused: false })
                {
                    if (progressSession is not null)
                    {
                        progressSession.Fail(result.ErrorMessage ?? Loc.Instance.CommonError);
                    }
                    else
                    {
                        _nativeNotifications.Show(
                            Loc.Instance.NotifyFailedTitle,
                            result.ErrorMessage ?? Loc.Instance.CommonError,
                            NativeNotificationSeverity.Error);
                    }
                }
                else
                {
                    progressSession?.Cancel();
                }
            }
            else if (result.Kind == RailLaunchReadinessKind.Disconnected)
            {
                progressSession?.Cancel();
            }

            return result;
        }
        catch (Exception ex) when (ex is InvalidOperationException
            or OperationCanceledException
            or IOException
            or UnauthorizedAccessException
            or System.Runtime.InteropServices.COMException)
        {
            AppDiagnostics.Error(
                "RailAttach",
                $"Failed to attach RAIL display session for sandbox='{launched.SandboxId}' ({launched.Name}).",
                ex);
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                Loc.FormatApp("AppActivity.DisplayConnectionFailed", launched.Name),
                ex.Message,
                launched.SandboxId,
                titleKey: "AppActivity.DisplayConnectionFailed",
                titleArgs: [launched.Name]);
            if (_nativeNotifications is { IsMainWindowFocused: false })
            {
                if (progressSession is not null)
                {
                    progressSession.Fail(ex.Message);
                }
                else
                {
                    _nativeNotifications.Show(
                        Loc.Instance.NotifyFailedTitle,
                        ex.Message,
                        NativeNotificationSeverity.Error);
                }
            }
            else
            {
                progressSession?.Cancel();
                ShowErrorDialog(ex.Message);
            }

            return new RailLaunchReadinessResult(RailLaunchReadinessKind.SessionFailed, ex.Message);
        }
    }

    private void PrepareChooseTargetDialog(
        List<string> rawPaths,
        LifecycleMode? lifecycleOverride = null,
        FileDeliveryMode? deliveryOverride = null)
    {
        if (rawPaths.Count == 0)
        {
            return;
        }

        List<string> normalizedPaths = new(rawPaths.Count);
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < rawPaths.Count; i++)
        {
            if (string.IsNullOrWhiteSpace(rawPaths[i]))
            {
                continue;
            }

            PathAnalysisResult analysis;
            try
            {
                analysis = PathSafetyAnalyzer.Analyze(rawPaths[i]);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                AppDiagnostics.Warning("DropIntake", $"Rejected choose-target path '{rawPaths[i]}': {ex.Message}", ex);
                ShowErrorDialog(ex.Message);
                return;
            }

            if (seen.Add(analysis.NormalizedPath))
            {
                normalizedPaths.Add(analysis.NormalizedPath);
            }
        }

        if (normalizedPaths.Count == 0)
        {
            return;
        }

        string? initialExistingId = !lifecycleOverride.HasValue && IsTargetExisting
            ? SelectedExistingSandbox?.Id
            : null;
        OpenLaunchOptionsDialog(
            normalizedPaths,
            lifecycleOverride: lifecycleOverride,
            deliveryOverride: deliveryOverride,
            initialExistingSandboxId: initialExistingId);
    }

    public void OpenLaunchOptionsDialog(
        IReadOnlyList<string> normalizedPaths,
        LifecycleMode? lifecycleOverride = null,
        FileDeliveryMode? deliveryOverride = null,
        string? initialExistingSandboxId = null)
    {
        if (normalizedPaths.Count == 0)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            LaunchOptions.Load(
                normalizedPaths: normalizedPaths,
                existingSandboxes: ExistingSandboxes,
                templates: TemplateOptions,
                defaultTemplateId: SelectedTemplateId,
                defaultLifecycle: lifecycleOverride ?? SelectedLifecycleMode,
                defaultNetworkMode: SelectedNetworkMode,
                defaultCustomNetwork: _customHomeNetworkConfig,
                initialDeliveryMode: deliveryOverride ?? SelectedHomeFileDeliveryMode,
                initialExistingSandboxId: initialExistingSandboxId,
                dataRootPath: _lastState?.Settings.DataRootPath);
            IsLaunchOptionsOpen = true;
            RequestRestoreWindow?.Invoke();
        });
    }

    private void CloseLaunchOptionsDialog()
    {
        IsLaunchOptionsOpen = false;
    }

    private async Task ExecuteLaunchOptionsResultAsync(LaunchOptionsResult result)
    {
        if (result.TargetDeliveries.Count == 0)
        {
            return;
        }

        List<string> paths = new(result.TargetDeliveries.Count);
        for (int i = 0; i < result.TargetDeliveries.Count; i++)
        {
            paths.Add(result.TargetDeliveries[i].HostPath);
        }

        await LaunchPathsCoreAsync(
            paths,
            result.TargetSandboxId,
            forceHostInstalledRun: result.ForceHostInstalledRun,
            CancellationToken.None,
            lifecycleOverride: result.TargetSandboxId is null ? result.LifecycleMode : null,
            deliveryMode: result.EffectiveDeliveryMode,
            targetDeliveries: result.TargetDeliveries,
            allowRestartForPlan9: result.AllowRestartForPlan9,
            discardSavedStateForPlan9: result.DiscardSavedStateForPlan9,
            templateIdOverride: result.TemplateId,
            networkModeOverride: result.NetworkMode,
            customNetworkOverride: result.CustomNetworkProfile);
    }

    private void SwitchToPersistentInstaller()
    {
        ClearPendingHostInstallWarning();
        bool prevApplying = _isApplyingHomeSettingsFromState;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            TargetMode = HomeTargetMode.NewSandbox;
            SelectedLifecycleMode = LifecycleMode.Persistent;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = prevApplying;
        }

        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }

        RequestBrowseInstallerFile?.Invoke();
    }

    private void ClearPendingHostInstallWarning()
    {
        PendingHostInstallWarningPath = null;
        PendingHostInstallWarningMessage = null;
        _pendingHostInstallAdditionalPaths = [];
        _pendingHostInstallTargetSandboxId = null;
        _pendingHostInstallLifecycleOverride = null;
        _pendingHostInstallDeliveryOverride = null;
        OnPropertyChanged(nameof(HasHostInstallWarning));
    }

    private Task EnqueueBatchedActivationAsync(
        ActivationBatchKind kind,
        List<string> rawPaths,
        CancellationToken cancellationToken,
        LifecycleMode? chooseLifecycle = null,
        FileDeliveryMode? chooseDelivery = null)
    {
        if (rawPaths.Count == 0)
        {
            return Task.CompletedTask;
        }

        if (ActivationBatchDelayMs <= 0)
        {
            return ExecuteActivationBatchCoreAsync(kind, rawPaths, chooseLifecycle, chooseDelivery, cancellationToken);
        }

        return _activationBatcher.EnqueueAsync((kind, chooseLifecycle, chooseDelivery), rawPaths, cancellationToken);
    }

    private async Task ExecuteActivationBatchCoreAsync(
        ActivationBatchKind kind,
        List<string> rawPaths,
        LifecycleMode? chooseLifecycle,
        FileDeliveryMode? chooseDelivery,
        CancellationToken cancellationToken)
    {
        switch (kind)
        {
            case ActivationBatchKind.RunEphemeral:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Ephemeral,
                    deliveryModeOverride: FileDeliveryMode.Auto,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.RunPersistent:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Persistent,
                    deliveryModeOverride: FileDeliveryMode.Auto,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.RunMapReadOnly:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Ephemeral,
                    deliveryModeOverride: FileDeliveryMode.MapReadOnly,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.RunCopyEphemeral:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Ephemeral,
                    deliveryModeOverride: FileDeliveryMode.Copy,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.Choose:
                RunOnUiThread(() =>
                {
                    CurrentSection = NavigationSection.Home;
                    PrepareChooseTargetDialog(rawPaths, chooseLifecycle, chooseDelivery);
                });
                break;
        }
    }

    private static List<string> CollectFollowingPaths(IReadOnlyList<string> args, ref int index)
    {
        List<string> collected = [];
        while (index + 1 < args.Count && !args[index + 1].StartsWith("--", StringComparison.Ordinal))
        {
            string candidate = args[++index];
            if (!string.IsNullOrWhiteSpace(candidate))
            {
                collected.Add(candidate);
            }
        }

        return collected;
    }

    private static List<string> CollectChooseArguments(
        IReadOnlyList<string> args,
        ref int index,
        out LifecycleMode? lifecycleMode,
        out FileDeliveryMode? deliveryMode)
    {
        lifecycleMode = null;
        deliveryMode = null;
        List<string> collected = [];

        while (index + 1 < args.Count)
        {
            string next = args[index + 1];
            if (string.Equals(next, "--mode", StringComparison.OrdinalIgnoreCase) && index + 2 < args.Count)
            {
                index += 2;
                if (Enum.TryParse(args[index], ignoreCase: true, out LifecycleMode parsedMode)
                    && Enum.IsDefined(parsedMode))
                {
                    lifecycleMode = parsedMode;
                }

                continue;
            }

            if (string.Equals(next, "--delivery", StringComparison.OrdinalIgnoreCase) && index + 2 < args.Count)
            {
                index += 2;
                string rawDelivery = args[index].Trim().ToLowerInvariant();
                deliveryMode = rawDelivery switch
                {
                    "copy" => FileDeliveryMode.Copy,
                    "map-ro" or "mapreadonly" or "readonly" => FileDeliveryMode.MapReadOnly,
                    "map-rw" or "mapreadwrite" or "readwrite" => FileDeliveryMode.MapReadWrite,
                    "auto" => FileDeliveryMode.Auto,
                    _ => deliveryMode,
                };

                continue;
            }

            if (next.StartsWith("--", StringComparison.Ordinal))
            {
                break;
            }

            index++;
            if (!string.IsNullOrWhiteSpace(next))
            {
                collected.Add(next);
            }
        }

        return collected;
    }

    internal static string FormatLaunchTargetDisplayLabel(IReadOnlyList<string> normalizedPaths)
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
            : Loc.FormatApp("Notify.MultiTargetFormat", firstLeaf, normalizedPaths.Count);
    }

    private void OnRailWindowCountChanged(string sandboxId, int count)
    {
        RunOnUiThread(() =>
        {
            const string maintPrefix = "maint-";
            if (sandboxId.StartsWith(maintPrefix, StringComparison.OrdinalIgnoreCase))
            {
                string templateId = sandboxId[maintPrefix.Length..];
                bool isOpen = count > 0;
                Library.UpdateTemplateEditorDesktopOpen(templateId, isOpen);
                TemplateSoftwareModal.UpdateEditorDesktopOpen(templateId, isOpen);
                TemplateEditPathModal.UpdateEditorDesktopOpen(templateId, isOpen);
                return;
            }

            for (int i = 0; i < HomeSandboxes.Count; i++)
            {
                if (string.Equals(HomeSandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    HomeSandboxes[i].ActiveWindowCount = count;
                    break;
                }
            }

            Sandboxes.UpdateRailWindowCount(sandboxId, count);
        });
    }

    private void OnRailSessionError(string sandboxId, string message)
    {
        AppDiagnostics.Error("RailSession", $"Session error sandbox='{sandboxId}': {message}");
        RunOnUiThread(() =>
        {
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                Loc.FormatApp("AppActivity.SessionError", sandboxId),
                message,
                sandboxId,
                titleKey: "AppActivity.SessionError",
                titleArgs: [sandboxId]);
        });
        ShowToast(sandboxId, message, isError: true);
    }

    internal TimeSpan UnexpectedDisconnectReprobeDelay { get; set; } = TimeSpan.FromMilliseconds(2500);

    private void OnRailSessionDisconnected(string sandboxId, int disconnectReason, int extendedDisconnectReason)
    {
        RunOnUiThread(() =>
        {
            _ = HandleRailDisconnectedAsync(sandboxId, disconnectReason, extendedDisconnectReason);
        });
    }

    private async Task HandleRailDisconnectedAsync(
        string sandboxId,
        int disconnectReason,
        int extendedDisconnectReason,
        bool fromBackgroundMaintenanceClose = false)
    {
        const string maintPrefix = "maint-";
        const int localUserClosedDisconnectReason = 1;
        bool isMaintenance = sandboxId.StartsWith(maintPrefix, StringComparison.OrdinalIgnoreCase);

        await RefreshStateAsync();

        RunningSandboxInfo? runningMatch = FindRunningSandboxById(sandboxId);
        bool isRebootingOrShuttingDown = (runningMatch is not null
            && (runningMatch.State == SandboxInstanceState.Restarting || runningMatch.IsOsShutdownPending))
            || (isMaintenance && _hasRestartingTemplateMaintenance);

        if (isRebootingOrShuttingDown)
        {
            if (isMaintenance)
            {
                string restartingTemplateId = sandboxId[maintPrefix.Length..];
                Library.UpdateTemplateEditorDesktopOpen(restartingTemplateId, isEditorDesktopOpen: false);
                TemplateSoftwareModal.UpdateEditorDesktopOpen(restartingTemplateId, isEditorDesktopOpen: false);
                TemplateEditPathModal.UpdateEditorDesktopOpen(restartingTemplateId, isEditorDesktopOpen: false);
            }

            return;
        }

        // Defer non-user disconnects once (2.5s) to suppress false-positive disconnect error toasts
        // and "Seal now?" modals when guest OS reboot drops RDP slightly before HCS reports Reset.
        if (!fromBackgroundMaintenanceClose
            && disconnectReason != localUserClosedDisconnectReason
            && (runningMatch is not null || (isMaintenance && !HasAdminAccess && _hasActiveTemplateMaintenance)))
        {
            string? observedVmId = runningMatch?.ComputeSystemId;
            if (UnexpectedDisconnectReprobeDelay > TimeSpan.Zero)
            {
                await Task.Delay(UnexpectedDisconnectReprobeDelay);
            }

            if (_disposed)
            {
                return;
            }

            await RefreshStateAsync();
            runningMatch = FindRunningSandboxById(sandboxId);
            bool nowRebootingOrShuttingDown = (runningMatch is not null
                && (runningMatch.State == SandboxInstanceState.Restarting || runningMatch.IsOsShutdownPending))
                || (isMaintenance && _hasRestartingTemplateMaintenance);
            bool vmChanged = runningMatch is not null
                && !string.IsNullOrWhiteSpace(observedVmId)
                && !string.Equals(runningMatch.ComputeSystemId, observedVmId, StringComparison.OrdinalIgnoreCase);

            if (nowRebootingOrShuttingDown || vmChanged)
            {
                if (isMaintenance
                    && (nowRebootingOrShuttingDown || _railController.GetTrackedWindowCount(sandboxId) == 0))
                {
                    string restartingTemplateId = sandboxId[maintPrefix.Length..];
                    Library.UpdateTemplateEditorDesktopOpen(restartingTemplateId, isEditorDesktopOpen: false);
                    TemplateSoftwareModal.UpdateEditorDesktopOpen(restartingTemplateId, isEditorDesktopOpen: false);
                    TemplateEditPathModal.UpdateEditorDesktopOpen(restartingTemplateId, isEditorDesktopOpen: false);
                }

                return;
            }
        }

        if (!fromBackgroundMaintenanceClose)
        {
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Info,
                Loc.FormatApp("AppActivity.DisplaySessionClosed", sandboxId),
                null,
                sandboxId,
                titleKey: "AppActivity.DisplaySessionClosed",
                titleArgs: [sandboxId]);
        }

        bool stillRunning = runningMatch is not null;

        // When the user closes a Template Maintenance full-desktop window while the maintenance VM is still running,
        // offer a clean one-click confirmation to seal and save the template immediately.
        if (isMaintenance)
        {
            string templateId = sandboxId[maintPrefix.Length..];
            Library.UpdateTemplateEditorDesktopOpen(templateId, isEditorDesktopOpen: false);
            TemplateSoftwareModal.UpdateEditorDesktopOpen(templateId, isEditorDesktopOpen: false);
            TemplateEditPathModal.UpdateEditorDesktopOpen(templateId, isEditorDesktopOpen: false);

            string templateName = templateId;
            if (_lastState is not null)
            {
                for (int i = 0; i < _lastState.Templates.Count; i++)
                {
                    if (string.Equals(_lastState.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
                    {
                        templateName = _lastState.Templates[i].Name;
                        break;
                    }
                }
            }

            bool maintStillRunning = stillRunning || (!HasAdminAccess && _hasActiveTemplateMaintenance);
            if (!fromBackgroundMaintenanceClose
                && maintStillRunning
                && RailSessionManager.IsUnexpectedDisconnectReason(disconnectReason, extendedDisconnectReason))
            {
                string message = SandvisorLocalizer.Format("RailErr.DisconnectedUnexpectedly", disconnectReason);
                AppDiagnostics.Warning(
                    "RailSession",
                    $"Unexpected disconnect while maintenance session='{sandboxId}' still running: reason={disconnectReason} extended={extendedDisconnectReason}.");
                Activity.RecordClientEvent(
                    ActivityCategory.Template,
                    ActivitySeverity.Error,
                    Loc.FormatApp("AppActivity.SessionError", templateName),
                    message,
                    templateId,
                    titleKey: "AppActivity.SessionError",
                    titleArgs: [templateName],
                    detailKey: "RailErr.DisconnectedUnexpectedly",
                    detailArgs: [disconnectReason.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
                ShowToast(templateName, message, isError: true);
                return;
            }

            // When --ui was woken from the tray host after a local maintenance window close, the freshly spawned
            // --ui process does not yet hold an admin lease (so GetStatus omits maint-* until UAC elevation runs on Seal).
            bool shouldPromptSeal = stillRunning || (fromBackgroundMaintenanceClose && !HasAdminAccess);
            if (shouldPromptSeal)
            {
                // Suppress "Seal now?" dialog while a headless software install job is active on this template.
                if (Library.HasActiveSoftwareJobForTemplate(templateId))
                {
                    ShowToast(
                        templateName,
                        Loc.Instance.SoftwareStoreRdpClosedWhileInstallingToast,
                        ToastSeverity.Info);
                    return;
                }

                ShowDialog(new ModalDialogViewModel(
                    kind: ModalDialogKind.Confirm,
                    title: Loc.Instance.DialogMaintenanceClosedTitle,
                    message: Loc.FormatApp("Dialog.MaintenanceClosedMessage", templateName),
                    primaryLabel: Loc.Instance.DialogMaintenanceSealNow,
                    close: CloseDialog,
                    isPrimaryDanger: false,
                    cancelLabel: Loc.Instance.DialogMaintenanceKeepRunning,
                    onPrimaryAsync: () => Library.SealTemplateByIdAsync(templateId, templateName)));
            }

            return;
        }

        if (stillRunning && RailSessionManager.IsUnexpectedDisconnectReason(disconnectReason, extendedDisconnectReason))
        {
            string message = SandvisorLocalizer.Format("RailErr.DisconnectedUnexpectedly", disconnectReason);
            AppDiagnostics.Warning(
                "RailSession",
                $"Unexpected disconnect while sandbox='{sandboxId}' still running: reason={disconnectReason} extended={extendedDisconnectReason}.");
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                Loc.FormatApp("AppActivity.SessionError", sandboxId),
                message,
                sandboxId,
                titleKey: "AppActivity.SessionError",
                titleArgs: [sandboxId],
                detailKey: "RailErr.DisconnectedUnexpectedly",
                detailArgs: [disconnectReason.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
            ShowToast(sandboxId, message, isError: true);
        }
    }
}
