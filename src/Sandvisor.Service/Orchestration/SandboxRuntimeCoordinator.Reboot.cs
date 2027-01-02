using System.Diagnostics;
using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxRuntimeCoordinator
{
    private static readonly TimeSpan s_rebootRdpReadyTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_vmgsUnlockWaitTimeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan s_vmgsUnlockPollInterval = TimeSpan.FromMilliseconds(100);

    internal Func<ActiveSandboxSession, IReadOnlyList<DetachedVirtualPlan9Entry>?, CancellationToken, Task<ActiveSandboxSession>>?
        CustomGuestRebootPhaseBAsync { get; set; }

    internal async Task<IDisposable> AcquireSandboxLockWithRebootDrainAsync(
        string sandboxId,
        CallerIdentityInfo? caller,
        CancellationToken cancellationToken,
        Func<ActiveSandboxSession, bool>? canCancelReboot = null)
    {
        bool canceledReboot = false;
        while (true)
        {
            // Once we have called MarkExternalStopRequested(), Phase C intentionally leaves oldSession
            // in _runningSessions for this caller to tear down. Never abort re-acquisition on cancellation.
            IDisposable sandboxLock = await AcquireSandboxLockAsync(
                sandboxId,
                canceledReboot ? CancellationToken.None : cancellationToken)
                .ConfigureAwait(false);

            if (!_runningSessions.TryGetValue(sandboxId, out ActiveSandboxSession? session))
            {
                return sandboxLock;
            }

            if (!session.TryGetPendingReboot(out Task? rebootTask, out _) || rebootTask is null)
            {
                return sandboxLock;
            }

            // Never cancel an active reboot before verifying caller authorization and caller guards.
            if ((caller is not null && !IsAuthorizedForSession(caller, session))
                || (canCancelReboot is not null && !canCancelReboot(session)))
            {
                return sandboxLock;
            }

            session.MarkExternalStopRequested();
            canceledReboot = true;
            sandboxLock.Dispose();

            try
            {
                await rebootTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogShutdownCleanupError(_logger, sandboxId, ex);
            }
        }
    }

    private async Task<bool> TryStartDetachedGuestRebootAsync(
        ActiveSandboxSession oldSession,
        string? exitEventData,
        CancellationToken watcherToken)
    {
        // A stop can hold this lock while it waits for the watcher to end. It cancels the token before it waits.
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(oldSession.SandboxId, watcherToken)
            .ConfigureAwait(false);

        if (!_runningSessions.TryGetValue(oldSession.SandboxId, out ActiveSandboxSession? current)
            || !ReferenceEquals(current, oldSession))
        {
            return false;
        }

        if (oldSession.IsExternalStopRequested)
        {
            return false;
        }

        // Zero-Trust rule: never automatically reboot a tampered or forensically held sandbox.
        if (oldSession.IsForensicHoldActive || oldSession.AgentHealth == GuestAgentHealth.Tampered)
        {
            LogGuestRebootSuppressedSecurity(
                _logger,
                oldSession.SandboxId,
                oldSession.AgentHealth,
                oldSession.IsForensicHoldActive);
            return false;
        }

        // Template software jobs manage their own host-bounce lifecycle explicitly.
        if (oldSession.IsTemplateMaintenance
            && !string.IsNullOrWhiteSpace(oldSession.MaintenanceTemplateId)
            && _hasActiveSoftwareJobForTemplate?.Invoke(oldSession.MaintenanceTemplateId) == true)
        {
            return false;
        }

        if (!oldSession.TryReserveGuestRebootSlot(DateTimeOffset.UtcNow, out int recentReboots))
        {
            LogGuestRebootLoopStopped(_logger, oldSession.SandboxId, oldSession.ComputeSystemId, recentReboots);
            _activityLog?.Record(
                oldSession.IsTemplateMaintenance ? ActivityCategory.Template : ActivityCategory.Sandbox,
                ActivitySeverity.Warning,
                SandvisorLocalizer.Format("Activity.SandboxRebootLoopStopped", oldSession.Name),
                SandvisorLocalizer.Get("Activity.SandboxRebootLoopStoppedDetail"),
                oldSession.SandboxId,
                titleKey: "Activity.SandboxRebootLoopStopped",
                titleArgs: [oldSession.Name],
                detailKey: "Activity.SandboxRebootLoopStoppedDetail",
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={oldSession.ComputeSystemId}\nsandboxId={oldSession.SandboxId}\nrecentReboots={recentReboots}\nmaxPerWindow={ActiveSandboxSession.MaxGuestRebootsPerWindow}\nwindowMinutes={ActiveSandboxSession.GuestRebootRateWindow.TotalMinutes:F0}\nexitData={DiagnosticExceptionFormatter.TruncateSingleLine(exitEventData ?? "none", 512)}"),
                ownerSid: oldSession.IsTemplateMaintenance ? null : oldSession.OwnerSid);
            return false;
        }

        if (!oldSession.TryBeginDetachedReboot(out CancellationTokenSource rebootCts))
        {
            return false;
        }

        oldSession.CancelExecLifetime(SandboxExecCancelReason.GuestRebooting);
        InvokeTelemetrySandboxRebootingBestEffort(oldSession.SandboxId);

        LogGuestRebootDetected(_logger, oldSession.SandboxId, oldSession.ComputeSystemId, oldSession.RebootCount + 1);

        Task rebootTask = Task.Run(
            () => ExecuteDetachedGuestRebootAsync(oldSession, rebootCts),
            CancellationToken.None);
        oldSession.SetPendingRebootTask(rebootTask);
        return true;
    }

    private async Task ExecuteDetachedGuestRebootAsync(
        ActiveSandboxSession oldSession,
        CancellationTokenSource rebootCts)
    {
        List<DetachedVirtualPlan9Entry>? detachedVirtualEntries = null;
        bool detachedEntriesTransferred = false;
        ActiveSandboxSession? replacementSession = null;
        Exception? failure = null;

        try
        {
            // Phase A: Release old VM runtime handles under sandboxLock + oldSession.SessionLock.
            // Keep VHDX/VMGS, VM admission ledger entry, Plan 9 authorizer tokens, and telemetry DB intact.
            bool proceedToPhaseB = false;
            using (await AcquireSandboxLockAsync(oldSession.SandboxId, CancellationToken.None).ConfigureAwait(false))
            {
                await oldSession.SessionLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    if (!oldSession.IsExternalStopRequested
                        && !rebootCts.IsCancellationRequested
                        && _runningSessions.TryGetValue(oldSession.SandboxId, out ActiveSandboxSession? current)
                        && ReferenceEquals(current, oldSession))
                    {
                        await StopWatcherBestEffortAsync(oldSession, calledFromWatcher: false).ConfigureAwait(false);

                        VirtualReadOnlyPlan9Server? oldVirtualServer = oldSession.VirtualPlan9Server;
                        oldSession.VirtualPlan9Server = null;
                        if (oldVirtualServer is not null)
                        {
                            detachedVirtualEntries = await oldVirtualServer
                                .DetachAllEntriesAndDisposeAsync()
                                .ConfigureAwait(false);
                        }

                        await SessionVpnManager.DisposeBridgeBestEffortAsync(oldSession).ConfigureAwait(false);
                        await DisposeRdpTunnelBestEffortAsync(oldSession).ConfigureAwait(false);

                        try
                        {
                            if (!oldSession.SystemHandle.IsClosed && !oldSession.SystemHandle.IsInvalid)
                            {
                                await _hcsComputeManager
                                    .TerminateVmAsync(oldSession.SystemHandle, oldSession.ComputeSystemId, CancellationToken.None)
                                    .ConfigureAwait(false);
                            }
                        }
                        catch (HcsOperationException ex) when (ex.HResult == ComputeCore.HcsErrorOperationTimeout)
                        {
                            // The wait for the disk below finds out whether the machine is in the way.
                            oldSession.IsOldVmLeftOver = true;
                            LogVmDidNotEnd(_logger, oldSession.ComputeSystemId, oldSession.SandboxId, ex);
                        }
                        catch (HcsOperationException)
                        {
                            // VM already exited on StopOnReset.
                        }
                        finally
                        {
                            _guestControlClient.UnregisterVmSessionKey(oldSession.RuntimeVmId);
                            await CloseVmHandleAsync(oldSession.SystemHandle, oldSession.SandboxId).ConfigureAwait(false);

                            if (!string.IsNullOrWhiteSpace(oldSession.GpuDriverDiffVhdxPath))
                            {
                                HostEnvironmentService.TryDeleteDiskBestEffort(
                                    _vhdxManager,
                                    oldSession.GpuDriverDiffVhdxPath,
                                    _logger);
                            }

                            if (oldSession.NetworkEndpoint is not null)
                            {
                                await DeleteEndpointBestEffortAsync(oldSession.NetworkEndpoint.EndpointId)
                                    .ConfigureAwait(false);
                            }

                            oldSession.HasReleasedOldRuntimeHandles = true;
                        }

                        proceedToPhaseB = true;
                    }
                }
                finally
                {
                    oldSession.SessionLock.Release();
                }
            }

            if (proceedToPhaseB)
            {
                rebootCts.Token.ThrowIfCancellationRequested();

                // Wait outside locks for vmwp.exe to release exclusive locks on the VHDX and .vmgs files.
                if (CustomGuestRebootPhaseBAsync is null)
                {
                    if (!string.IsNullOrWhiteSpace(oldSession.VhdxPath) && File.Exists(oldSession.VhdxPath))
                    {
                        await WaitForExclusiveVhdxAccessAsync(
                            oldSession.VhdxPath,
                            oldSession.Name,
                            rebootCts.Token,
                            messageKey: oldSession.IsTemplateMaintenance
                                ? "ServiceErr.TemplateDiskLocked"
                                : "ServiceErr.SandboxDiskInUse").ConfigureAwait(false);
                    }

                    if (!string.IsNullOrWhiteSpace(oldSession.VmgsPath) && File.Exists(oldSession.VmgsPath))
                    {
                        await WaitForExclusiveFileAccessBestEffortAsync(oldSession.VmgsPath, s_vmgsUnlockWaitTimeout, rebootCts.Token)
                            .ConfigureAwait(false);
                    }
                }

                rebootCts.Token.ThrowIfCancellationRequested();

                // Phase B: Cold re-boot replacement VM with NO sandboxLock or templateLock held.
                if (CustomGuestRebootPhaseBAsync is { } customPhaseB)
                {
                    replacementSession = await customPhaseB(oldSession, detachedVirtualEntries, rebootCts.Token)
                        .ConfigureAwait(false);
                    if (replacementSession.VirtualPlan9Server is not null)
                    {
                        detachedEntriesTransferred = true;
                    }
                }
                else
                {
                    (replacementSession, detachedEntriesTransferred) = await RebootPhaseBCreateReplacementSessionAsync(
                        oldSession,
                        detachedVirtualEntries,
                        rebootCts.Token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (oldSession.IsExternalStopRequested || rebootCts.IsCancellationRequested)
        {
            // Expected when StopSandbox / DeleteSandbox / Service shutdown cancels an in-flight reboot.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            failure = ex;
            LogGuestRebootFailed(_logger, oldSession.SandboxId, oldSession.ComputeSystemId, ex);
        }

        // Phase C: Atomic session swap or rollback under sandboxLock.
        bool shouldReconcileWarmStandby = false;
        ActiveSandboxSession? replacementToDisposeOutsideLock = null;
        try
        {
            using (await AcquireSandboxLockAsync(oldSession.SandboxId, CancellationToken.None).ConfigureAwait(false))
            {
                bool stillCurrent = _runningSessions.TryGetValue(oldSession.SandboxId, out ActiveSandboxSession? current)
                    && ReferenceEquals(current, oldSession);

                if (oldSession.IsExternalStopRequested || rebootCts.IsCancellationRequested || !stillCurrent)
                {
                    // Caller owns terminal teardown of oldSession with its exact flags
                    // (e.g., sealMaintenanceTemplate: false on service shutdown, wasRunning: true on DeleteSandbox).
                    replacementToDisposeOutsideLock = replacementSession;
                    replacementSession = null;
                    oldSession.ClearPendingReboot(rebootCts);
                }
                else if (replacementSession is not null)
                {
                    replacementSession.AdoptPlan9AuthorizerTokens(oldSession.DetachPlan9AuthorizerTokens());
                    _runningSessions[oldSession.SandboxId] = replacementSession;
                    if (!replacementSession.IsTemplateMaintenance)
                    {
                        replacementSession.SetAlwaysKeepInBackground(oldSession.CaptureFocusGateState().AlwaysKeepInBackground);
                    }
                    replacementSession.WatcherTask = Task.Run(
                        () => WatchSessionLifecycleAsync(replacementSession),
                        CancellationToken.None);

                    oldSession.ClearPendingReboot(rebootCts);
                    oldSession.WatcherCts.Dispose();
                    oldSession.SessionLock.Dispose();

                    LogGuestRebootCompleted(
                        _logger,
                        replacementSession.SandboxId,
                        oldSession.ComputeSystemId,
                        replacementSession.ComputeSystemId,
                        replacementSession.RebootCount);

                    RecordGuestRebootSucceededActivity(oldSession, replacementSession);
                }
                else
                {
                    string errorDetail = failure?.Message ?? "Failed to restart sandbox after guest OS reset.";
                    _activityLog?.Record(
                        oldSession.IsTemplateMaintenance ? ActivityCategory.Template : ActivityCategory.Sandbox,
                        ActivitySeverity.Error,
                        SandvisorLocalizer.Format("Activity.SandboxRebootFailed", oldSession.Name),
                        errorDetail,
                        oldSession.SandboxId,
                        titleKey: "Activity.SandboxRebootFailed",
                        titleArgs: [oldSession.Name],
                        diagnosticTrace: string.Create(
                            CultureInfo.InvariantCulture,
                            $"oldVmId={oldSession.ComputeSystemId}\nsandboxId={oldSession.SandboxId}\nmode={(oldSession.IsTemplateMaintenance ? "Maintenance" : oldSession.LifecycleMode.ToString())}\nerror={failure?.GetType().Name ?? "Unknown"}: {errorDetail}"),
                        ownerSid: oldSession.IsTemplateMaintenance ? null : oldSession.OwnerSid);

                    oldSession.ClearPendingReboot(rebootCts);
                    shouldReconcileWarmStandby = await TeardownRunningSessionLockedCoreAsync(
                        oldSession,
                        calledFromWatcher: true,
                        collectDiagnosticsOnTeardown: false,
                        captureEmergencyVmrs: false,
                        vmAlreadyExited: true,
                        reconcileWarmStandby: true,
                        sealMaintenanceTemplate: true,
                        notifyBackgroundDiskMutation: true,
                        lockWaitToken: CancellationToken.None).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            if (replacementToDisposeOutsideLock is not null)
            {
                await DisposeUncommittedReplacementSessionBestEffortAsync(replacementToDisposeOutsideLock)
                    .ConfigureAwait(false);
            }

            if (!detachedEntriesTransferred && detachedVirtualEntries is { Count: > 0 })
            {
                DisposeDetachedVirtualPlan9Entries(detachedVirtualEntries);
            }

            rebootCts.Dispose();
        }

        if (shouldReconcileWarmStandby)
        {
            _ = Task.Run(
                async () =>
                {
                    try
                    {
                        await _warmStandbyPool.ReconcileAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogMaintenanceReconcileWarning(_logger, oldSession.SandboxId, ex);
                    }
                },
                CancellationToken.None);
        }
    }

    private async Task<(ActiveSandboxSession Session, bool DetachedVirtualEntriesTransferred)>
        RebootPhaseBCreateReplacementSessionAsync(
            ActiveSandboxSession oldSession,
            List<DetachedVirtualPlan9Entry>? detachedVirtualEntries,
            CancellationToken cancellationToken)
    {
        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SandboxProfile? persistedProfile = !oldSession.IsTemplateMaintenance
            && oldSession.LifecycleMode == LifecycleMode.Persistent
                ? ServiceRequestHelpers.FindSandbox(state, oldSession.SandboxId)
                : null;

        SoftwareTemplateRecord? template = !string.IsNullOrWhiteSpace(oldSession.TemplateId)
            ? ServiceRequestHelpers.FindTemplate(state, oldSession.TemplateId) ?? oldSession.Template
            : oldSession.Template;
        BaseImageRecord? baseImage = template is not null
            ? ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId) ?? oldSession.BaseImage
            : oldSession.BaseImage;

        string effectiveName = persistedProfile?.Name ?? oldSession.Name;
        string effectiveBorderAccentHex = persistedProfile?.BorderAccentHex ?? oldSession.BorderAccentHex;
        ResourceQuotaSettings effectiveResources = persistedProfile?.Resources ?? oldSession.EffectiveResources;
        GpuSettings requestedGpu = persistedProfile?.Gpu ?? oldSession.EffectiveGpu;
        NetworkProfileConfig effectiveNetwork = persistedProfile?.Network ?? oldSession.EffectiveNetwork;
        DeviceRedirectionSettings effectiveRedirection = persistedProfile?.Redirection ?? oldSession.EffectiveRedirection;
        bool effectiveTelemetryEnabled = !oldSession.IsTemplateMaintenance
            && (persistedProfile?.EnableBehaviorMonitoring ?? oldSession.IsTelemetryEnabled);
        bool effectiveApiHookingEnabled = !oldSession.IsTemplateMaintenance
            && effectiveTelemetryEnabled
            && (persistedProfile?.EnableApiHooking ?? oldSession.IsApiHookingEnabled);

        if (persistedProfile is not null)
        {
            if (!TryUpdateVmAdmission(
                oldSession.SandboxId,
                oldSession.IsTemplateMaintenance,
                effectiveResources,
                out string? admissionError))
            {
                throw new SandboxAdmissionException(
                    admissionError ?? "Sandbox restart rejected by host resource admission policy.");
            }

            if (!string.IsNullOrWhiteSpace(persistedProfile.SavedStateFilePath))
            {
                HostEnvironmentService.TryDeleteSavedStateBestEffort(persistedProfile.SavedStateFilePath, _logger);
                try
                {
                    await _configStore.UpdateSandboxAsync(
                        persistedProfile.Id,
                        p => p with { SavedStateFilePath = null },
                        cancellationToken).ConfigureAwait(false);
                }
                catch (KeyNotFoundException)
                {
                }
            }
        }

        IReadOnlyList<HostGpuDeviceInfo>? discoveredHostGpus = requestedGpu.Mode != GpuMode.Disabled
            ? GpuDiscovery.EnumeratePartitionableGpus()
            : null;
        (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, bool gpuRequested) =
            ResolveEffectiveGpuSettings(requestedGpu, discoveredHostGpus);

        Guid newVmGuid = Guid.NewGuid();
        string newComputeSystemId = newVmGuid.ToString("D");
        SafeHcsSystemHandle? newSystemHandle = null;
        ActiveSandboxSession? newSession = null;
        HcnEndpointAllocation? newEndpoint = null;
        string? newGpuDriverDiffVhdxPath = null;
        LoopbackHvSocketTunnel? newRdpTunnel = null;
        HostVpnTunnelBridge? newVpnTunnelBridge = null;
        VirtualReadOnlyPlan9Server? newVirtualPlan9Server = null;
        bool detachedEntriesTransferred = false;
        bool committed = false;

        try
        {
            GpuDriverCacheArtifact? gpuDriverCache = null;
            if (gpuRequested && effectiveHostGpus is { Count: > 0 })
            {
                try
                {
                    gpuDriverCache = await _gpuDriverCacheManager
                        .EnsureDriverCacheVhdxAsync(effectiveHostGpus, cancellationToken)
                        .ConfigureAwait(false);

                    if (gpuDriverCache is not null)
                    {
                        newGpuDriverDiffVhdxPath = _gpuDriverCacheManager.CreateSessionAttachmentVhdx(
                            gpuDriverCache.VhdxPath,
                            _configStore.EphemeralDirectory,
                            newVmGuid);
                        HostEnvironmentService.TryGrantParentVhdxAndAncestorsAccess(
                            _vhdxManager,
                            gpuDriverCache.VhdxPath,
                            _logger);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogGpuCacheBuildFailed(_logger, oldSession.SandboxId, ex);
                    if (!string.IsNullOrWhiteSpace(newGpuDriverDiffVhdxPath))
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, newGpuDriverDiffVhdxPath, _logger);
                        newGpuDriverDiffVhdxPath = null;
                    }

                    gpuDriverCache = null;
                }

                if (gpuDriverCache is null)
                {
                    gpuRequested = false;
                    effectiveGpu = new GpuSettings(GpuMode.Disabled);
                    effectiveHostGpus = null;
                    LogColdBootGpuDegraded(_logger, oldSession.SandboxId, requestedGpu.Mode);
                }
            }

            List<(ActivePlan9Mount Mount, bool IsExtra)> folderMountsToReattach =
                CollectFolderMountsForReboot(oldSession, persistedProfile);
            bool needsPlan9Device = oldSession.HasPlan9Device || folderMountsToReattach.Count > 0;

            HostEnvironmentService.TryGrantParentChainAccess(_vhdxManager, oldSession.VhdxPath);

            if (effectiveNetwork.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel))
            {
                newEndpoint = await _hcnNetworkManager
                    .CreateEndpointAsync(oldSession.SandboxId, effectiveNetwork, cancellationToken)
                    .ConfigureAwait(false);
            }

            var bootProfile = new SandboxProfile(
                Id: oldSession.SandboxId,
                Name: effectiveName,
                TemplateId: oldSession.TemplateId,
                LifecycleMode: oldSession.LifecycleMode,
                ActiveVhdxPath: oldSession.VhdxPath,
                SavedStateFilePath: null,
                Resources: effectiveResources,
                Gpu: effectiveGpu,
                Network: effectiveNetwork,
                Redirection: effectiveRedirection,
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: effectiveBorderAccentHex,
                PinnedOnHome: persistedProfile?.PinnedOnHome ?? false,
                CreatedAtUtc: oldSession.InitialSessionStartedAtUtc,
                LastUsedAtUtc: DateTimeOffset.UtcNow,
                EnableBehaviorMonitoring: effectiveTelemetryEnabled,
                OwnerSid: oldSession.OwnerSid,
                LaunchTargetPath: oldSession.LaunchTargetPath,
                LaunchTargetIsDirectory: oldSession.LaunchTargetIsDirectory,
                EnableApiHooking: effectiveApiHookingEnabled,
                HookStagingDirectory: oldSession.HookStagingDirectory);

            IReadOnlyList<HcsPlan9Share>? bootSeedShares = needsPlan9Device
                ? [EnsureColdBootPlan9SeedShare()]
                : null;

            newSystemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                computeSystemId: newComputeSystemId,
                profile: bootProfile,
                vhdxPath: oldSession.VhdxPath,
                vmgsPath: oldSession.VmgsPath,
                guestOwnerSid: oldSession.RdpAuthorizedUserSid,
                endpointId: newEndpoint?.EndpointId,
                plan9Shares: bootSeedShares,
                gpuDriverCacheVhdxPath: newGpuDriverDiffVhdxPath,
                restoreSaveStatePath: null,
                templateSystemId: null,
                stopOnReset: true,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            List<(ActivePlan9Mount Mount, bool IsExtra)> attachedFolderMounts = [];
            for (int i = 0; i < folderMountsToReattach.Count; i++)
            {
                (ActivePlan9Mount candidate, bool isExtra) = folderMountsToReattach[i];
                string authorizerSid = !string.IsNullOrWhiteSpace(candidate.AuthorizerSid)
                    ? candidate.AuthorizerSid
                    : oldSession.OwnerSid;

                HcsPlan9Share? reattachedShare = await TryReattachPlan9FolderShareOnRebootAsync(
                    oldSession,
                    newSystemHandle,
                    newComputeSystemId,
                    candidate,
                    authorizerSid,
                    cancellationToken).ConfigureAwait(false);
                if (reattachedShare is not null)
                {
                    attachedFolderMounts.Add((
                        candidate with
                        {
                            HostPath = reattachedShare.Path,
                            Share = reattachedShare,
                            AuthorizerSid = authorizerSid,
                        },
                        isExtra));
                }
            }

            HcsSystemProperties props = await _hcsComputeManager
                .QueryPropertiesAsync(newSystemHandle, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (props.RuntimeId != Guid.Empty)
            {
                newVmGuid = props.RuntimeId;
            }

            Guid capturedVmGuid = newVmGuid;
            newRdpTunnel = LoopbackHvSocketTunnel.CreateForHvSocket(
                newVmGuid,
                SandvisorConstants.RdpTunnelServiceId,
                allowedProcessIds: null,
                authorizedUserSid: oldSession.RdpAuthorizedUserSid,
                allowSameUserSid: false,
                peerProcessValidator: IsAuthorizedRdpTunnelPeerProcess,
                sessionKeyProvider: () => _guestControlClient.TryGetVmSessionKey(capturedVmGuid),
                authChannel: HvSocketAuthChannel.Rdp,
                diagnosticSink: new LoggerDiagnosticSinkAdapter(_logger));
            _ = newRdpTunnel.Start();

            using (var bootExitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                Task<string?> bootExitTask = _hcsComputeManager.WaitForExitAsync(
                    newSystemHandle,
                    computeSystemId: null,
                    cancellationToken: bootExitCts.Token);

                bool ready;
                try
                {
                    ready = await _guestControlClient
                        .WaitForGuestAgentReadyAsync(newVmGuid, s_guestBootReadyTimeout, bootExitTask, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    await bootExitCts.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        _ = await bootExitTask.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (HcsOperationException)
                    {
                    }
                }

                if (!ready)
                {
                    throw new TimeoutException(
                        $"Timed out waiting for Sandvisor.GuestAgent inside restarted VM '{newVmGuid}' to respond over HvSocket.");
                }
            }

            // Bootstrap a fresh 256-bit per-boot K_vm for the newly booted guest OS.
            if (!_guestControlClient.HasVmSessionKey(newVmGuid))
            {
                _ = await _guestControlClient
                    .TryBootstrapSessionKeyAsync(newVmGuid, cancellationToken)
                    .ConfigureAwait(false);
            }

            GuestAgentIdentity identity = await _guestControlClient
                .PingIdentityAsync(newVmGuid, cancellationToken)
                .ConfigureAwait(false);
            if (!identity.Ready)
            {
                throw new InvalidOperationException(
                    $"Restarted sandbox '{effectiveName}' (VM '{newComputeSystemId}') did not respond to post-bootstrap Ping.");
            }

            string? initialAgentInstanceId = identity.AgentInstanceId;
            bool supportsTelemetryStream = identity.SupportsTelemetryStream;
            bool guestAgentUpToDate = oldSession.IsGuestAgentUpToDate
                || await _guestControlClient.IsIdentityUpToDateAsync(identity, cancellationToken).ConfigureAwait(false);
            string? validatedGuestProfile = SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(
                identity.GuestUserProfilePath,
                oldSession.GuestUsername) ?? oldSession.GuestUserProfilePath;

            // GPU-PV bring-up on fresh cold re-boot.
            bool hasGpuPv = false;
            if (gpuRequested)
            {
                HcsGpuConfiguration? gpuConfiguration = HcsComputeManager.BuildGpuConfiguration(
                    effectiveGpu,
                    effectiveHostGpus);
                string? expectedDriverHash = gpuDriverCache?.Hash;
                if (guestAgentUpToDate && gpuConfiguration is not null && !string.IsNullOrWhiteSpace(expectedDriverHash))
                {
                    try
                    {
                        GuestControlResponse prepResp = await _guestControlClient
                            .PrepareGpuDriversAsync(newVmGuid, expectedDriverHash, cancellationToken)
                            .ConfigureAwait(false);
                        if (!prepResp.Success)
                        {
                            throw new InvalidOperationException(
                                prepResp.ErrorMessage ?? "GuestAgent failed to mount GPU driver cache volume.");
                        }

                        await _hcsComputeManager.UpdateGpuRuntimeAsync(
                            newSystemHandle,
                            gpuConfiguration,
                            newComputeSystemId,
                            cancellationToken).ConfigureAwait(false);
                        hasGpuPv = true;

                        GuestControlResponse verifyResp = await _guestControlClient
                            .VerifyGpuReadyAsync(newVmGuid, cancellationToken)
                            .ConfigureAwait(false);
                        if (verifyResp.Success && verifyResp.GpuReady == true)
                        {
                            LogGpuPvVerified(_logger, oldSession.SandboxId, newComputeSystemId, verifyResp.GpuStatusDetail ?? "OK");
                        }
                        else
                        {
                            LogGpuPvVerifyIncomplete(
                                _logger,
                                oldSession.SandboxId,
                                newComputeSystemId,
                                verifyResp.GpuStatusDetail ?? verifyResp.ErrorMessage ?? "vrd.inf not ready");
                        }
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogGpuBringUpDegraded(_logger, oldSession.SandboxId, newComputeSystemId, ex);
                    }
                }
            }
            else if (oldSession.LifecycleMode == LifecycleMode.Persistent && guestAgentUpToDate)
            {
                try
                {
                    _ = await _guestControlClient
                        .CleanupGpuDriversAsync(newVmGuid, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogGpuCleanupBestEffortWarning(_logger, oldSession.SandboxId, ex);
                }
            }

            // Re-mount Plan 9 folder shares inside the guest.
            List<ActivePlan9Mount> nextProfileMounts = [];
            List<ActivePlan9Mount> nextExtraMounts = [];
            List<HcsPlan9Share> nextExtraShares = [];
            for (int i = 0; i < attachedFolderMounts.Count; i++)
            {
                (ActivePlan9Mount mount, bool isExtra) = attachedFolderMounts[i];
                try
                {
                    await _guestControlClient.MountPlan9ShareAsync(
                        newVmGuid,
                        mount.Share.AccessName,
                        mount.GuestMountPoint,
                        mount.ReadOnly,
                        mount.Share.Port,
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    if (isExtra)
                    {
                        nextExtraShares.Add(mount.Share);
                        nextExtraMounts.Add(mount);
                    }
                    else
                    {
                        nextProfileMounts.Add(mount);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogGuestAgentResyncMountWarning(
                        _logger,
                        oldSession.SandboxId,
                        mount.Share.AccessName,
                        mount.GuestMountPoint,
                        ex);
                    RecordRebootPlan9ShareSkippedActivity(oldSession, mount.ConfiguredHostPath ?? mount.HostPath, ex.Message);
                }
            }

            // Transfer pinned read-only virtual Plan 9 handles into a fresh VirtualReadOnlyPlan9Server.
            IReadOnlyList<ActiveVirtualPlan9Mount> previousVirtualMounts = oldSession.GetVirtualPlan9MountsSnapshot();
            List<ActiveVirtualPlan9Mount> reattachedVirtualMounts = [];
            string? aggregatedShareName = null;
            string? aggregatedMountPoint = null;
            if (detachedVirtualEntries is { Count: > 0 } && _guestControlClient.HasVmSessionKey(newVmGuid))
            {
                Guid virtualVmGuid = newVmGuid;
                newVirtualPlan9Server = new VirtualReadOnlyPlan9Server(
                    virtualVmGuid,
                    () => _guestControlClient.TryGetVmSessionKey(virtualVmGuid),
                    _logger);

                for (int i = 0; i < detachedVirtualEntries.Count; i++)
                {
                    newVirtualPlan9Server.AddDetachedEntry(detachedVirtualEntries[i]);
                }

                detachedEntriesTransferred = true;
                newVirtualPlan9Server.Start();

                var attemptedVirtualShares = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var failedVirtualShares = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < previousVirtualMounts.Count; i++)
                {
                    ActiveVirtualPlan9Mount vmMount = previousVirtualMounts[i];
                    if (failedVirtualShares.Contains(vmMount.ShareAccessName))
                    {
                        continue;
                    }

                    if (attemptedVirtualShares.Add(vmMount.ShareAccessName))
                    {
                        try
                        {
                            await _guestControlClient.MountPlan9ShareAsync(
                                newVmGuid,
                                vmMount.ShareAccessName,
                                vmMount.GuestMountPoint,
                                readOnly: true,
                                SandvisorConstants.VirtualPlan9Port,
                                useVirtualPlan9Auth: true,
                                cancellationToken: cancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            throw;
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            failedVirtualShares.Add(vmMount.ShareAccessName);
                            _ = newVirtualPlan9Server.RemoveShare(vmMount.ShareAccessName);
                            LogGuestAgentResyncMountWarning(
                                _logger,
                                oldSession.SandboxId,
                                vmMount.ShareAccessName,
                                vmMount.GuestMountPoint,
                                ex);
                            RecordRebootPlan9ShareSkippedActivity(oldSession, vmMount.HostPath, ex.Message);
                            continue;
                        }
                    }

                    reattachedVirtualMounts.Add(vmMount);
                    if (!vmMount.IsProfileRule
                        && oldSession.TryGetAggregatedMappedFilesMount(out string oldAggShare, out string oldAggMount)
                        && string.Equals(oldAggShare, vmMount.ShareAccessName, StringComparison.OrdinalIgnoreCase))
                    {
                        aggregatedShareName = oldAggShare;
                        aggregatedMountPoint = oldAggMount;
                    }
                }
            }

            // Re-configure telemetry, persistence seeds (for BOTH Persistent AND Ephemeral!), and API hooks.
            string? hookStagingDirectory = oldSession.HookStagingDirectory;
            IReadOnlyList<string> watchLaunchPaths = oldSession.GetWatchLaunchPathsSnapshot();
            List<string> combinedPersistentPaths = [.. oldSession.GetWatchPersistentPathsSnapshot()];
            List<string> combinedServiceNames = [.. oldSession.GetWatchServiceNamesSnapshot()];
            List<string> combinedScheduledTaskNames = [.. oldSession.GetWatchScheduledTaskNamesSnapshot()];

            if (!oldSession.IsTemplateMaintenance)
            {
                PersistentTelemetryWatchSeed? dbSeed = _tryGetPersistentWatchlistSeed?.Invoke(oldSession.SandboxId);
                if (dbSeed is not null)
                {
                    MergeDistinctStrings(combinedPersistentPaths, dbSeed.WatchLaunchPaths);
                    MergeDistinctStrings(combinedServiceNames, dbSeed.WatchServiceNames);
                    MergeDistinctStrings(combinedScheduledTaskNames, dbSeed.WatchScheduledTaskNames);
                }

                if (effectiveApiHookingEnabled)
                {
                    if (!guestAgentUpToDate)
                    {
                        LogHookBinaryDeploySkippedOutdatedAgent(_logger, oldSession.SandboxId, "reboot");
                        effectiveApiHookingEnabled = false;
                    }
                    else
                    {
                        hookStagingDirectory = await ResolveOrAssignHookStagingDirectoryAsync(
                            bootProfile,
                            session: null,
                            cancellationToken).ConfigureAwait(false);
                        await _guestControlClient.DeployHookBinariesBestEffortAsync(
                                newVmGuid,
                                oldSession.SandboxId,
                                hookStagingDirectory,
                                cancellationToken)
                            .ConfigureAwait(false);
                    }
                }

                _ = await _guestControlClient.ConfigureTelemetryAsync(
                    newVmGuid,
                    telemetryEnabled: effectiveTelemetryEnabled,
                    trackInteractiveShellChildren: oldSession.TrackInteractiveShellChildren,
                    watchLaunchPaths: watchLaunchPaths.Count > 0 ? watchLaunchPaths : null,
                    debugLoggingEnabled: IsDebugLoggingEnabled,
                    enableApiHooking: effectiveApiHookingEnabled,
                    watchServiceNames: combinedServiceNames.Count > 0 ? combinedServiceNames : null,
                    watchScheduledTaskNames: combinedScheduledTaskNames.Count > 0 ? combinedScheduledTaskNames : null,
                    watchPersistentPaths: combinedPersistentPaths.Count > 0 ? combinedPersistentPaths : null,
                    resetTelemetry: null,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            bool restrictGuestToHostClipboard = effectiveRedirection.Clipboard == ClipboardMode.HostToGuestOnly;
            bool clipboardConfigured = await _guestControlClient.ConfigureClipboardPolicyAsync(
                newVmGuid,
                restrictGuestToHostClipboard: restrictGuestToHostClipboard,
                cancellationToken).ConfigureAwait(false);
            if (!clipboardConfigured && restrictGuestToHostClipboard)
            {
                LogGuestClipboardPolicyWarning(_logger, oldSession.SandboxId, newVmGuid);
            }

            if (!oldSession.IsTemplateMaintenance)
            {
                bool disableWindowsSecurity = state
                    .GetEffectiveSettingsForUser(oldSession.OwnerSid)
                    .DefaultDisableWindowsSecurity;
                GuestWindowsSecurityPolicyResult winSecResult = await _guestControlClient
                    .ConfigureWindowsSecurityPolicyAsync(
                        newVmGuid,
                        disableWindowsSecurity: disableWindowsSecurity,
                        cancellationToken)
                    .ConfigureAwait(false);
                if (!winSecResult.Success && disableWindowsSecurity)
                {
                    LogGuestWindowsSecurityPolicyWarning(_logger, oldSession.SandboxId, newVmGuid);
                }
                else if (winSecResult.Success
                    && disableWindowsSecurity
                    && winSecResult.TamperProtectionActive == true)
                {
                    LogGuestWindowsSecurityTamperProtectionWarning(_logger, oldSession.SandboxId, newVmGuid);
                }
            }

            if (effectiveNetwork.Mode == NetworkIsolationMode.VpnTunnel)
            {
                newVpnTunnelBridge = await _vpnManager.ConfigureAndStartForBootAsync(
                    newVmGuid,
                    oldSession.SandboxId,
                    effectiveNetwork,
                    template,
                    baseImage,
                    vpnPrewarmed: false,
                    cancellationToken).ConfigureAwait(false);
            }

            // Wait best-effort up to 10s for TermService RDP listener readiness before signaling Running
            // so Sandvisor.App reconnects cleanly on the first attempt without premature disconnect loops.
            _ = await _guestControlClient.WaitForRdpListenerReadyAsync(
                newVmGuid,
                s_rebootRdpReadyTimeout,
                shouldAbort: () => oldSession.IsExternalStopRequested,
                cancellationToken).ConfigureAwait(false);

            bool canSaveVmState = !oldSession.IsTemplateMaintenance
                && oldSession.LifecycleMode == LifecycleMode.Persistent
                && !needsPlan9Device
                && !hasGpuPv
                && effectiveGpu.Mode == GpuMode.Disabled
                && reattachedVirtualMounts.Count == 0
                && HcsComputeManager.CanSaveVmState(bootProfile, nextExtraShares, hasActiveVirtualPlan9Mounts: false);

            (long priorFocusGateLeaseExpiry, bool priorAlwaysKeepInBackground, bool priorFocusGateLeaseWasActive) =
                oldSession.CaptureFocusGateState();
            bool effectiveAlwaysKeepInBackground = !oldSession.IsTemplateMaintenance && priorAlwaysKeepInBackground;
            long postRebootFocusGateLeaseExpiry = 0L;
            if (!oldSession.IsTemplateMaintenance)
            {
                long nowTick = Environment.TickCount64;
                bool leaseArmed = false;
                if (priorFocusGateLeaseExpiry != 0 && unchecked(priorFocusGateLeaseExpiry - nowTick) > 0)
                {
                    long renewed = unchecked(nowTick + (FocusGateSharedSection.DefaultLeaseSeconds * 1000L));
                    postRebootFocusGateLeaseExpiry = unchecked(renewed - priorFocusGateLeaseExpiry) > 0
                        ? renewed
                        : priorFocusGateLeaseExpiry;
                    leaseArmed = true;
                }
                else if (priorFocusGateLeaseWasActive)
                {
                    postRebootFocusGateLeaseExpiry = unchecked(nowTick + (FocusGateSharedSection.DefaultLeaseSeconds * 1000L));
                    leaseArmed = true;
                }

                if (leaseArmed && postRebootFocusGateLeaseExpiry == 0L)
                {
                    postRebootFocusGateLeaseExpiry = 1L;
                }
            }

            newSession = new ActiveSandboxSession(
                sandboxId: oldSession.SandboxId,
                computeSystemId: newComputeSystemId,
                runtimeVmId: newVmGuid,
                name: effectiveName,
                templateId: oldSession.TemplateId,
                lifecycleMode: oldSession.LifecycleMode,
                vhdxPath: oldSession.VhdxPath,
                vmgsPath: oldSession.VmgsPath,
                systemHandle: newSystemHandle,
                rdpTunnel: newRdpTunnel,
                networkEndpoint: newEndpoint,
                effectiveNetwork: effectiveNetwork,
                borderAccentHex: effectiveBorderAccentHex,
                guestUsername: oldSession.GuestUsername,
                protectedPasswordBase64: oldSession.ProtectedPasswordBase64,
                ownerSid: oldSession.OwnerSid,
                isTemplateMaintenance: oldSession.IsTemplateMaintenance,
                maintenanceTemplateId: oldSession.MaintenanceTemplateId,
                hasPlan9Device: needsPlan9Device,
                canSaveVmState: canSaveVmState,
                initialProfileMounts: nextProfileMounts,
                initialExtraShares: nextExtraShares,
                initialState: oldSession.IsTemplateMaintenance
                    ? SandboxInstanceState.Maintenance
                    : SandboxInstanceState.Running,
                startedAtUtc: DateTimeOffset.UtcNow,
                initialLaunchCommand: null,
                guestAgentExecutablePath: oldSession.GuestAgentExecutablePath,
                hasGpuPv: hasGpuPv,
                initialTelemetryEnabled: effectiveTelemetryEnabled,
                vpnTunnelBridge: newVpnTunnelBridge,
                guestRailTrackerPipeName: oldSession.GuestRailTrackerPipeName,
                baseImage: baseImage,
                template: template,
                gpuDriverDiffVhdxPath: newGpuDriverDiffVhdxPath,
                guestUserProfilePath: validatedGuestProfile,
                effectiveRedirection: effectiveRedirection,
                launchTargetPath: oldSession.LaunchTargetPath,
                launchTargetIsDirectory: oldSession.LaunchTargetIsDirectory,
                initialApiHookingEnabled: effectiveApiHookingEnabled,
                supportsTelemetryStream: supportsTelemetryStream,
                isResumingSavedState: false,
                effectiveResources: effectiveResources,
                effectiveGpu: effectiveGpu,
                rdpAuthorizedUserSid: oldSession.RdpAuthorizedUserSid,
                initialSessionStartedAtUtc: oldSession.InitialSessionStartedAtUtc,
                rebootCount: oldSession.RebootCount + 1,
                recentGuestRebootTimestamps: oldSession.GetRecentGuestRebootTimestampsSnapshot(),
                initialDynamicMountIndex: oldSession.CurrentDynamicMountIndex,
                guestInstalledLanguages: identity.GuestInstalledLanguages ?? oldSession.GuestInstalledLanguages,
                guestDefaultKeyboardLayout: identity.GuestDefaultKeyboardLayout ?? oldSession.GuestDefaultKeyboardLayout,
                initialAlwaysKeepInBackground: effectiveAlwaysKeepInBackground,
                initialFocusGateLeaseExpiryTickCount64: postRebootFocusGateLeaseExpiry,
                launchedAppId: oldSession.LaunchedAppId);

            IReadOnlyList<string> preservedAppIds = oldSession.GetActiveAppIdsSnapshot();
            for (int i = 0; i < preservedAppIds.Count; i++)
            {
                newSession.RecordActiveAppId(preservedAppIds[i]);
            }

            newSession.LastKnownAgentInstanceId = initialAgentInstanceId;
            newSession.TrackInteractiveShellChildren = oldSession.TrackInteractiveShellChildren;
            newSession.VirtualPlan9Server = newVirtualPlan9Server;
            newSession.IsGuestAgentUpToDate = guestAgentUpToDate;
            newSession.HookStagingDirectory = hookStagingDirectory;
            if (!oldSession.IsTemplateMaintenance)
            {
                newSession.BaselineGuestNetworkSequence = _getMaxGuestNetworkSequence?.Invoke(oldSession.SandboxId) ?? 0L;
                newSession.BaselineHealthMetricId = _getMaxHealthMetricId?.Invoke(oldSession.SandboxId) ?? 0L;
            }

            if (!string.IsNullOrWhiteSpace(aggregatedShareName) && !string.IsNullOrWhiteSpace(aggregatedMountPoint))
            {
                newSession.SetAggregatedMappedFilesMount(aggregatedShareName, aggregatedMountPoint);
            }

            for (int i = 0; i < nextExtraMounts.Count; i++)
            {
                newSession.RecordExtraPlan9Mount(nextExtraMounts[i]);
            }

            for (int i = 0; i < reattachedVirtualMounts.Count; i++)
            {
                newSession.AddVirtualPlan9Mount(reattachedVirtualMounts[i]);
            }

            IReadOnlyList<string> deliveredDrops = oldSession.GetDeliveredDropPathsSnapshot();
            for (int i = 0; i < deliveredDrops.Count; i++)
            {
                newSession.RecordDeliveredDropPath(deliveredDrops[i]);
            }

            if (watchLaunchPaths.Count > 0)
            {
                newSession.RecordWatchLaunchPaths(watchLaunchPaths);
            }

            if (combinedServiceNames.Count > 0
                || combinedScheduledTaskNames.Count > 0
                || combinedPersistentPaths.Count > 0)
            {
                newSession.RecordWatchPersistenceTargets(
                    combinedServiceNames,
                    combinedScheduledTaskNames,
                    combinedPersistentPaths);
            }

            committed = true;
            return (newSession, detachedEntriesTransferred);
        }
        finally
        {
            if (!committed)
            {
                newSession?.DisposeFocusGateSection();

                if (newVirtualPlan9Server is not null)
                {
                    try
                    {
                        await newVirtualPlan9Server.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, oldSession.SandboxId, ex);
                    }
                }

                if (newVpnTunnelBridge is not null)
                {
                    try
                    {
                        await newVpnTunnelBridge.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, oldSession.SandboxId, ex);
                    }
                }

                if (newRdpTunnel is not null)
                {
                    try
                    {
                        await newRdpTunnel.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, oldSession.SandboxId, ex);
                    }
                }

                _guestControlClient.UnregisterVmSessionKey(newVmGuid);

                if (newSystemHandle is not null)
                {
                    try
                    {
                        if (!newSystemHandle.IsClosed && !newSystemHandle.IsInvalid)
                        {
                            await _hcsComputeManager
                                .TerminateVmAsync(newSystemHandle, newComputeSystemId, CancellationToken.None)
                                .ConfigureAwait(false);
                        }
                    }
                    catch (HcsOperationException ex)
                    {
                        LogLaunchRollbackTerminateWarning(_logger, oldSession.SandboxId, newComputeSystemId, ex);
                    }
                    finally
                    {
                        newSystemHandle.Dispose();
                    }
                }

                if (newEndpoint is not null)
                {
                    await DeleteEndpointBestEffortAsync(newEndpoint.EndpointId).ConfigureAwait(false);
                }

                if (!string.IsNullOrWhiteSpace(newGpuDriverDiffVhdxPath))
                {
                    HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, newGpuDriverDiffVhdxPath, _logger);
                }
            }
        }
    }

    private static List<(ActivePlan9Mount Mount, bool IsExtra)> CollectFolderMountsForReboot(
        ActiveSandboxSession oldSession,
        SandboxProfile? persistedProfile)
    {
        List<(ActivePlan9Mount Mount, bool IsExtra)> result = [];
        IReadOnlyList<ActivePlan9Mount> previousProfileMounts = oldSession.GetProfilePlan9MountsSnapshot();
        IReadOnlyList<ActivePlan9Mount> previousExtraMounts = oldSession.GetExtraPlan9MountsSnapshot();

        if (persistedProfile is not null)
        {
            for (int i = 0; i < persistedProfile.SharedFolders.Count; i++)
            {
                SharedFolderRule rule = persistedProfile.SharedFolders[i];
                if (rule.UseSingleCopy || rule.IsFile || string.IsNullOrWhiteSpace(rule.HostPath))
                {
                    continue;
                }

                ActivePlan9Mount? matchedPrevious = null;
                for (int j = 0; j < previousProfileMounts.Count; j++)
                {
                    if (string.Equals(previousProfileMounts[j].RuleId, rule.Id, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedPrevious = previousProfileMounts[j];
                        break;
                    }
                }

                HcsPlan9Share share = HcsComputeManager.CreatePlan9Share(rule, SandvisorConstants.Plan9Port);
                string guestMountPoint = SandboxDeliveryPlanner.ResolveGuestMountPoint(rule, share);
                result.Add((
                    new ActivePlan9Mount(
                        RuleId: rule.Id,
                        HostPath: share.Path,
                        GuestMountPoint: guestMountPoint,
                        ReadOnly: rule.ReadOnly,
                        Share: share,
                        ConfiguredHostPath: rule.HostPath,
                        MountedAtUtc: matchedPrevious?.MountedAtUtc ?? DateTimeOffset.UtcNow,
                        AuthorizerSid: matchedPrevious?.AuthorizerSid
                            ?? oldSession.GetPendingPlan9RuleAuthorizerSid(rule.Id)
                            ?? oldSession.OwnerSid),
                    IsExtra: false));
            }
        }
        else
        {
            for (int i = 0; i < previousProfileMounts.Count; i++)
            {
                result.Add((previousProfileMounts[i], IsExtra: false));
            }
        }

        for (int i = 0; i < previousExtraMounts.Count; i++)
        {
            result.Add((previousExtraMounts[i], IsExtra: true));
        }

        return result;
    }

    private async Task<HcsPlan9Share?> TryReattachPlan9FolderShareOnRebootAsync(
        ActiveSandboxSession oldSession,
        SafeHcsSystemHandle newSystemHandle,
        string newComputeSystemId,
        ActivePlan9Mount mount,
        string authorizerSid,
        CancellationToken cancellationToken)
    {
        string rawHostPath = mount.ConfiguredHostPath ?? mount.HostPath;
        if (!oldSession.TryGetPlan9AuthorizerToken(authorizerSid, out CachedPlan9AuthorizerToken? cachedToken)
            || cachedToken is null
            || cachedToken.RestrictedToken.IsInvalid
            || cachedToken.RestrictedToken.IsClosed)
        {
            RecordRebootPlan9ShareSkippedActivity(
                oldSession,
                rawHostPath,
                "Cached least-privilege authorizer token was unavailable for re-attaching this folder share.");
            return null;
        }

        try
        {
            var syntheticCaller = new CallerIdentityInfo(ProcessId: 0, Sid: authorizerSid);
            (SafeFileHandle lockedDirHandle, string finalPath) = SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(
                syntheticCaller,
                rawHostPath,
                requireWriteAccess: !mount.ReadOnly,
                callerPrimaryToken: cachedToken.RestrictedToken);

            using (lockedDirHandle)
            {
                HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
                    finalPath,
                    isFile: false,
                    mount.ReadOnly ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.MapReadWrite,
                    dataRootPath: _configStore.DataRootPath,
                    callerUserProfilePath: cachedToken.UserProfilePath);
                if (policy.IsBlocked)
                {
                    RecordRebootPlan9ShareSkippedActivity(
                        oldSession,
                        rawHostPath,
                        policy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalPath));
                    return null;
                }

                HcsPlan9Share lockedShare = mount.Share with { Path = finalPath };
                bool addedRef = false;
                try
                {
                    cachedToken.RestrictedToken.DangerousAddRef(ref addedRef);
                    await _hcsComputeManager.AddPlan9ShareRuntimeAsync(
                        newSystemHandle,
                        lockedShare,
                        newComputeSystemId,
                        identityToken: cachedToken.RestrictedToken.DangerousGetHandle(),
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    if (addedRef)
                    {
                        cachedToken.RestrictedToken.DangerousRelease();
                    }
                }

                return lockedShare;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogGuestAgentResyncMountWarning(
                _logger,
                oldSession.SandboxId,
                mount.Share.AccessName,
                mount.GuestMountPoint,
                ex);
            RecordRebootPlan9ShareSkippedActivity(oldSession, rawHostPath, ex.Message);
            return null;
        }
    }

    private void RecordRebootPlan9ShareSkippedActivity(
        ActiveSandboxSession session,
        string hostPath,
        string reason)
    {
        _activityLog?.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Warning,
            SandvisorLocalizer.Format("Activity.RebootPlan9ShareSkipped", hostPath, session.Name),
            reason,
            session.SandboxId,
            titleKey: "Activity.RebootPlan9ShareSkipped",
            titleArgs: [hostPath, session.Name],
            diagnosticTrace: $"sandboxId={session.SandboxId}\nhostPath={hostPath}\nreason={reason}",
            ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
    }

    private void RecordGuestRebootSucceededActivity(
        ActiveSandboxSession oldSession,
        ActiveSandboxSession newSession)
    {
        if (_activityLog is null)
        {
            return;
        }

        string titleKey = newSession.IsTemplateMaintenance
            ? "Activity.MaintenanceRebooted"
            : "Activity.SandboxRebooted";
        string detailKey = newSession.IsTemplateMaintenance
            ? "Activity.MaintenanceRebootedDetail"
            : "Activity.SandboxRebootedDetail";

        _activityLog.Record(
            newSession.IsTemplateMaintenance ? ActivityCategory.Template : ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            SandvisorLocalizer.Format(titleKey, newSession.Name),
            SandvisorLocalizer.Get(detailKey),
            newSession.SandboxId,
            titleKey: titleKey,
            titleArgs: [newSession.Name],
            detailKey: detailKey,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"oldVmId={oldSession.ComputeSystemId}\nnewVmId={newSession.ComputeSystemId}\nnewRuntimeVmId={newSession.RuntimeVmId:D}\nsandboxId={newSession.SandboxId}\nrebootCount={newSession.RebootCount}\nrdpPort={newSession.RdpTunnel.LocalPort}\ngpu={newSession.HasGpuPv}\nplan9={newSession.HasPlan9Device}"),
            ownerSid: newSession.IsTemplateMaintenance ? null : newSession.OwnerSid);
    }

    private async Task DisposeUncommittedReplacementSessionBestEffortAsync(ActiveSandboxSession session)
    {
        await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
        await SessionVpnManager.DisposeBridgeBestEffortAsync(session).ConfigureAwait(false);
        await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

        try
        {
            if (!session.SystemHandle.IsClosed && !session.SystemHandle.IsInvalid)
            {
                await _hcsComputeManager
                    .TerminateVmAsync(session.SystemHandle, session.ComputeSystemId, CancellationToken.None)
                    .ConfigureAwait(false);
            }
        }
        catch (HcsOperationException)
        {
        }
        finally
        {
            _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);
            session.SystemHandle.Dispose();

            if (!string.IsNullOrWhiteSpace(session.GpuDriverDiffVhdxPath))
            {
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.GpuDriverDiffVhdxPath, _logger);
            }

            if (session.NetworkEndpoint is not null)
            {
                await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
            }

            session.DisposePlan9AuthorizerTokens();
            session.WatcherCts.Dispose();
            session.SessionLock.Dispose();
        }
    }

    private static void DisposeDetachedVirtualPlan9Entries(List<DetachedVirtualPlan9Entry> entries)
    {
        for (int i = 0; i < entries.Count; i++)
        {
            try
            {
                entries[i].Handle.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private static async Task WaitForExclusiveFileAccessBestEffortAsync(
        string filePath,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + timeout;
        while (true)
        {
            try
            {
                using var probe = new FileStream(
                    filePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.None);
                return;
            }
            catch (FileNotFoundException)
            {
                return;
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }

            if (DateTimeOffset.UtcNow >= deadline)
            {
                return;
            }

            await Task.Delay(s_vmgsUnlockPollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    private static void MergeDistinctStrings(List<string> destination, IReadOnlyList<string> incoming)
    {
        if (incoming.Count == 0)
        {
            return;
        }

        var existing = new HashSet<string>(destination, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < incoming.Count; i++)
        {
            string candidate = incoming[i];
            if (!string.IsNullOrWhiteSpace(candidate) && existing.Add(candidate.Trim()))
            {
                destination.Add(candidate.Trim());
            }
        }
    }

    private void InvokeTelemetrySandboxRebootingBestEffort(string sandboxId)
    {
        try
        {
            _onSandboxRebooting?.Invoke(sandboxId);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "rebooting", ex);
        }
    }

    [LoggerMessage(
        EventId = 2063,
        Level = LogLevel.Information,
        Message = "Guest OS reset detected for sandbox {SandboxId} (vm={ComputeSystemId}); starting detached cold re-boot #{RebootCount}.")]
    private static partial void LogGuestRebootDetected(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        int rebootCount);

    [LoggerMessage(
        EventId = 2064,
        Level = LogLevel.Information,
        Message = "Sandbox {SandboxId} completed guest OS restart #{RebootCount} (oldVm={OldComputeSystemId}, newVm={NewComputeSystemId}).")]
    private static partial void LogGuestRebootCompleted(
        ILogger logger,
        string sandboxId,
        string oldComputeSystemId,
        string newComputeSystemId,
        int rebootCount);

    [LoggerMessage(
        EventId = 2065,
        Level = LogLevel.Error,
        Message = "Sandbox {SandboxId} (oldVm={OldComputeSystemId}) failed to restart after guest OS reset.")]
    private static partial void LogGuestRebootFailed(
        ILogger logger,
        string sandboxId,
        string oldComputeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2066,
        Level = LogLevel.Warning,
        Message = "Stopped sandbox {SandboxId} (vm={ComputeSystemId}) after exceeding guest OS reboot rate limit ({RecentReboots} reboots in 5 minutes).")]
    private static partial void LogGuestRebootLoopStopped(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        int recentReboots);

    [LoggerMessage(
        EventId = 2067,
        Level = LogLevel.Warning,
        Message = "Suppressed automatic guest OS reboot for sandbox {SandboxId} because security state is unhealthy (agentHealth={AgentHealth}, forensicHold={ForensicHold}).")]
    private static partial void LogGuestRebootSuppressedSecurity(
        ILogger logger,
        string sandboxId,
        GuestAgentHealth agentHealth,
        bool forensicHold);
}
