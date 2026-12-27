using System.Diagnostics;
using System.Globalization;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;

namespace Sandvisor.Service.Orchestration;

public sealed partial class WarmStandbyPool
{
    private readonly record struct StandbyAgentReadyResult(
        byte[]? SessionKey,
        string? AgentInstanceId,
        string? GuestUserProfilePath,
        bool UpToDate,
        IReadOnlyList<string>? GuestInstalledLanguages,
        string? GuestDefaultKeyboardLayout);

    private readonly record struct StandbyBootOutcome(
        ActiveVmHandle? PreparedHandle,
        string ComputeSystemId,
        Guid RuntimeVmId,
        SafeHcsSystemHandle? SystemHandle,
        HcnEndpointAllocation? Endpoint,
        string EphemeralVhdxPath,
        string VmgsPath,
        string? GpuDriverDiffVhdxPath,
        HcsSystemProperties? Properties,
        bool HasGpuDriversReady,
        bool VpnTunnelPrewarmed,
        bool YieldedToForeground);

    private async Task ReplenishCoreAsync(
        InFlightReplenish inFlight,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        int processorCount,
        int memoryLimitMb,
        long generation,
        CancellationToken cancellationToken)
    {
        Guid vmGuid = Guid.NewGuid();
        string computeSystemId = vmGuid.ToString("D");
        string ephemeralVhdxPath = Path.Combine(
            _configStore.EphemeralDirectory,
            $"standby-{vmGuid.ToString("N")}.vhdx");
        string vmgsPath = Path.Combine(
            _configStore.EphemeralDirectory,
            $"standby-{vmGuid.ToString("N")}.vmgs");

        HcnEndpointAllocation? endpoint = null;
        SafeHcsSystemHandle? systemHandle = null;
        Guid runtimeVmId = Guid.Empty;
        string? gpuDriverDiffVhdxPath = null;
        ActiveVmHandle? preparedHandle = null;
        bool committedToPool = false;
        bool yieldedToForeground = false;
        bool rescheduleForActiveUserSwitch = false;
        bool ownsCtsDisposal = false;
        Exception? replenishFailure = null;
        long standbyOpId = 0;
        string networkKey = ActivityLogStore.GetNetworkKey(networkMode);
        string localizedNetwork = SandvisorLocalizer.Get(networkKey);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsSystemSuspended() && !inFlight.HasAdopter)
            {
                inFlight.MarkDeferredForSystemSleep();
                return;
            }

            if (ShouldYieldToForegroundColdBoot(inFlight))
            {
                yieldedToForeground = true;
                return;
            }

            LogStandbyBootStarting(_logger, computeSystemId, template.Id, networkMode, gpuMode);
            standbyOpId = _activityLog?.StartOperation(
                ActivityCategory.Standby,
                SandvisorLocalizer.Format("Activity.StandbyPrebooting", template.Name),
                SandvisorLocalizer.Format("Activity.StandbyPrebootingDetail", localizedNetwork),
                template.Id,
                titleKey: "Activity.StandbyPrebooting",
                titleArgs: [template.Name],
                detailKey: "Activity.StandbyPrebootingDetail",
                detailArgs: [networkKey],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\ngpu={gpuMode}\ncpu={processorCount}\nmemoryMb={memoryLimitMb}")) ?? 0;

            bool hasGpuDriversReady = false;
            bool vpnTunnelPrewarmed = false;
            int initialMemoryMb = 0;
            HcsSystemProperties? properties = null;

            if (CustomReplenishBootAsync is { } customBoot)
            {
                if (ShouldYieldToForegroundColdBoot(inFlight))
                {
                    yieldedToForeground = true;
                    return;
                }

                preparedHandle = await RunCustomReplenishBootAsync(
                    customBoot,
                    inFlight,
                    template,
                    baseImage,
                    networkMode,
                    gpuMode,
                    processorCount,
                    memoryLimitMb,
                    generation,
                    onHandleCreated: handle =>
                    {
                        preparedHandle = handle;
                        computeSystemId = handle.ComputeSystemId;
                        runtimeVmId = handle.RuntimeVmId;
                        systemHandle = handle.SystemHandle;
                        endpoint = handle.NetworkEndpoint;
                        ephemeralVhdxPath = handle.EphemeralVhdxPath;
                        vmgsPath = handle.VmgsPath;
                        gpuDriverDiffVhdxPath = handle.GpuDriverDiffVhdxPath;
                        hasGpuDriversReady = handle.HasGpuPv;
                        vpnTunnelPrewarmed = handle.VpnTunnelPrewarmed;
                    },
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                StandbyBootOutcome outcome = await BootRealStandbyVmAsync(
                    vmGuid,
                    computeSystemId,
                    ephemeralVhdxPath,
                    vmgsPath,
                    inFlight,
                    template,
                    baseImage,
                    networkMode,
                    gpuMode,
                    processorCount,
                    memoryLimitMb,
                    onResourcesAllocated: (allocatedHandle, allocatedRuntimeVmId, allocatedEndpoint, allocatedGpuDiff) =>
                    {
                        systemHandle = allocatedHandle;
                        runtimeVmId = allocatedRuntimeVmId;
                        endpoint = allocatedEndpoint;
                        gpuDriverDiffVhdxPath = allocatedGpuDiff;
                    },
                    cancellationToken).ConfigureAwait(false);

                systemHandle = outcome.SystemHandle;
                runtimeVmId = outcome.RuntimeVmId;
                endpoint = outcome.Endpoint;
                gpuDriverDiffVhdxPath = outcome.GpuDriverDiffVhdxPath;
                properties = outcome.Properties;
                hasGpuDriversReady = outcome.HasGpuDriversReady;
                vpnTunnelPrewarmed = outcome.VpnTunnelPrewarmed;

                if (outcome.YieldedToForeground)
                {
                    yieldedToForeground = true;
                    return;
                }

                preparedHandle = outcome.PreparedHandle!;
            }

            // If a matching foreground launch adopted this in-flight boot, hand off directly
            // BEFORE pausing so we avoid an unnecessary PauseVmAsync -> ResumeVmAsync round-trip.
            if (inFlight.HasAdopter)
            {
                (bool handedOffDirect, bool claimedCtsOwnership) = await TryHandoffToAdopterAsync(
                    inFlight,
                    preparedHandle,
                    isPaused: false,
                    generation,
                    cancellationToken).ConfigureAwait(false);
                if (claimedCtsOwnership)
                {
                    ownsCtsDisposal = true;
                }

                if (handedOffDirect)
                {
                    // Set synchronously right after TryHandoffToAdopterAsync returns with zero awaits
                    // so finally never tears down or unregisters K_vm for the handed-off VM.
                    committedToPool = true;
                    CompleteStandbyOperationSuccess(
                        standbyOpId,
                        template,
                        computeSystemId,
                        runtimeVmId,
                        networkMode,
                        networkKey,
                        localizedNetwork,
                        vpnTunnelPrewarmed,
                        gpuMode,
                        hasGpuDriversReady,
                        initialMemoryMb,
                        ephemeralVhdxPath);
                    return;
                }
            }

            // Pause immediately once GuestAgent is ready so the idle standby VM consumes 0% CPU,
            // 0 network, and 0 background disk growth while waiting to be claimed.
            if (CustomPauseVmAsync is { } customPause)
            {
                await customPause(preparedHandle, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await _hcsComputeManager
                    .PauseVmAsync(systemHandle!, suspensionLevel: "Suspend", reason: null, cancellationToken)
                    .ConfigureAwait(false);

                int? postPauseMemoryMb = await TryQueryLiveMemoryMbAsync(systemHandle!, cancellationToken)
                    .ConfigureAwait(false);
                initialMemoryMb = postPauseMemoryMb ?? ExtractMemoryMb(properties?.Memory);
            }

            bool handedOffAfterPause = false;
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (Volatile.Read(ref _disposed) != 0
                    || cancellationToken.IsCancellationRequested
                    || Volatile.Read(ref _replenishGeneration) != generation
                    || !_lastKnownEnabled
                    || !_lastKnownTargetEligible
                    || _standby is not null)
                {
                    return;
                }

                // Keep K_vm registered on the shared GuestControlClient across park/handoff:
                // uncommitted aborts clean up in finally, evicted/failed handles clean up in
                // TeardownClaimedHandleAsync, and crashed standbys clean up in HandleUnexpectedStandbyExitAsync.
                // Re-check adopter in case a matching foreground launch attached during PauseVmAsync.
                (bool handedOff, bool claimedCtsOwnershipAfterPause) = TryHandoffToAdopterUnlocked(
                    inFlight,
                    preparedHandle,
                    isPaused: true);
                if (claimedCtsOwnershipAfterPause)
                {
                    ownsCtsDisposal = true;
                }

                if (handedOff)
                {
                    committedToPool = true;
                    handedOffAfterPause = true;
                }
                else
                {
                    // Close the in-flight adopter slot before parking in _standby so no late adopter can attach.
                    inFlight.CloseAndTakeAdopter()?.Completion.TrySetResult(null);

                    // Guard against Fast User Switching mid-prime or after a previous-user adopter detached:
                    // never park a VM primed for a different user when _reconciledSettingsUserSid already
                    // advanced to the new active desktop user (which would otherwise leave an unclaimable standby).
                    string? latestReconciledUserSid = Volatile.Read(ref _reconciledSettingsUserSid);
                    if (!string.IsNullOrWhiteSpace(preparedHandle.PrimedByUserSid)
                        && !string.IsNullOrWhiteSpace(latestReconciledUserSid)
                        && !string.Equals(
                            preparedHandle.PrimedByUserSid,
                            latestReconciledUserSid,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        rescheduleForActiveUserSwitch = true;
                        return;
                    }

                    var monitorCts = CancellationTokenSource.CreateLinkedTokenSource(_poolCts.Token);
                    var entry = new StandbyEntry(preparedHandle, monitorCts);
                    _standby = entry;
                    if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
                    {
                        ownsCtsDisposal = true;
                    }

                    Volatile.Write(ref _isPreparing, 0);
                    Volatile.Write(ref _lastError, null);
                    Volatile.Write(ref _lastFailedTemplateId, null);
                    Interlocked.Exchange(ref _consecutiveFailures, 0);
                    Volatile.Write(ref _estimatedMemoryMb, initialMemoryMb);
                    Volatile.Write(ref _lastMemoryQueryTimestamp, Stopwatch.GetTimestamp());
                    if (CustomReplenishBootAsync is null || CustomWaitForStandbyExitAsync is not null)
                    {
                        entry.MonitorTask = Task.Run(() => MonitorStandbyEntryAsync(entry), CancellationToken.None);
                    }

                    committedToPool = true;
                }
            }
            finally
            {
                _gate.Release();
            }

            if (!handedOffAfterPause)
            {
                LogStandbyReady(_logger, computeSystemId, template.Id, initialMemoryMb, guestAgentReady: true);
            }

            CompleteStandbyOperationSuccess(
                standbyOpId,
                template,
                computeSystemId,
                runtimeVmId,
                networkMode,
                networkKey,
                localizedNetwork,
                vpnTunnelPrewarmed,
                gpuMode,
                hasGpuDriversReady,
                initialMemoryMb,
                ephemeralVhdxPath);
        }
        catch (OperationCanceledException)
        {
            if (standbyOpId != 0)
            {
                string cancelStatus = inFlight.IsDeferredForSystemSleep
                    ? "DeferredForSystemSleep"
                    : "Canceled";
                _activityLog?.CompleteOperation(
                    standbyOpId,
                    ActivitySeverity.Info,
                    SandvisorLocalizer.Format("Activity.StandbyCanceled", template.Name),
                    titleKey: "Activity.StandbyCanceled",
                    titleArgs: [template.Name],
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nstatus={cancelStatus}"));
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            replenishFailure = ex;
            LogReplenishFailed(_logger, ex);
            _activityLog?.CompleteOperation(
                standbyOpId,
                ActivitySeverity.Warning,
                SandvisorLocalizer.Format("Activity.StandbyFailed", template.Name),
                ex.Message,
                titleKey: "Activity.StandbyFailed",
                titleArgs: [template.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nerror={ex.GetType().Name}: {ex.Message}"));
        }
        finally
        {
            // Atomically seal the adopter slot before teardown so no late caller can attach and hang.
            inFlight.CloseAndTakeAdopter()?.Completion.TrySetResult(null);

            if ((yieldedToForeground || rescheduleForActiveUserSwitch) && standbyOpId != 0)
            {
                string cancelStatus = yieldedToForeground
                    ? "DeferredToForegroundColdBoot"
                    : "ActiveUserSwitched";
                _activityLog?.CompleteOperation(
                    standbyOpId,
                    ActivitySeverity.Info,
                    SandvisorLocalizer.Format("Activity.StandbyCanceled", template.Name),
                    titleKey: "Activity.StandbyCanceled",
                    titleArgs: [template.Name],
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"vmId={computeSystemId}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nstatus={cancelStatus}"));
            }

            // Complete VM/endpoint/VHDX teardown BEFORE clearing _isPreparing or arming bounded retry,
            // so retries and sandbox-exit recovery never collide with an in-progress teardown task.
            if (!committedToPool)
            {
                UnregisterPrewarmSessionKeys(runtimeVmId, vmGuid);

                if (preparedHandle is not null && CustomTeardownVmAsync is { } customTeardown)
                {
                    await customTeardown(preparedHandle).ConfigureAwait(false);
                }
                else
                {
                    await TeardownVmResourcesAsync(
                        systemHandle,
                        computeSystemId,
                        endpoint,
                        ephemeralVhdxPath,
                        vmgsPath,
                        gpuDriverDiffVhdxPath).ConfigureAwait(false);
                }
            }

            // Committed paths already updated _isPreparing, _inFlightReplenish, and error state atomically
            // under _gate; only uncommitted exits update generation state here, and clear _inFlightReplenish
            // AFTER all state writes finish so ReconcileCoreAsync cannot spawn gen (N+1) mid-update.
            if (!committedToPool && Volatile.Read(ref _replenishGeneration) == generation)
            {
                if (replenishFailure is not null)
                {
                    Volatile.Write(ref _lastFailedTemplateId, template.Id);
                    Volatile.Write(ref _lastError, FormatConciseStandbyError(replenishFailure));
                    int failureCount = Interlocked.Increment(ref _consecutiveFailures);
                    Interlocked.Exchange(ref _isPreparing, 0);
                    if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
                    {
                        ownsCtsDisposal = true;
                    }

                    ScheduleBoundedRetryIfEligible(generation, failureCount);
                }
                else
                {
                    // Full memory fence (StoreLoad) required for Dekker handoff with EndForegroundColdBoot.
                    Interlocked.Exchange(ref _isPreparing, 0);
                    if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
                    {
                        ownsCtsDisposal = true;
                    }

                    // If this replenish yielded while a foreground cold boot was active, and that cold boot
                    // already completed while we were tearing down (_isPreparing was still 1 so EndForegroundColdBoot
                    // did not schedule reconcile), re-arm replenishment now so the pool never wedges empty.
                    if (yieldedToForeground
                        && Volatile.Read(ref _activeForegroundColdBoots) == 0
                        && Volatile.Read(ref _standby) is null)
                    {
                        ScheduleDeferredReconcileForPostClaim();
                    }
                    else if (inFlight.IsDeferredForSystemSleep
                        && !IsSystemSuspended()
                        && Volatile.Read(ref _standby) is null)
                    {
                        // Dekker handoff: if this replenish self-deferred during a brief sleep flap that
                        // already resumed before _inFlightReplenish cleared, re-arm reconciliation now so
                        // the pool never wedges empty while awake.
                        ScheduleDeferredReconcile(PostResumeReconcileDelay, requireLastKnownEnabled: false);
                    }
                    else if (rescheduleForActiveUserSwitch
                        && !IsSystemSuspended()
                        && Volatile.Read(ref _standby) is null)
                    {
                        // Re-arm replenishment for the newly active desktop user after tearing down
                        // the previous user's primed VM cleanly.
                        ScheduleBackgroundReconcile();
                    }
                }
            }
            else if (ReferenceEquals(Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight), inFlight))
            {
                ownsCtsDisposal = true;
            }

            if (ownsCtsDisposal)
            {
                inFlight.Cts.Dispose();
            }
        }
    }

    private async Task<ActiveVmHandle> RunCustomReplenishBootAsync(
        Func<ReplenishBootContext, CancellationToken, Task<ActiveVmHandle>> customBoot,
        InFlightReplenish inFlight,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        int processorCount,
        int memoryLimitMb,
        long generation,
        Action<ActiveVmHandle> onHandleCreated,
        CancellationToken cancellationToken)
    {
        ActiveVmHandle preparedHandle = await customBoot(
            new ReplenishBootContext(
                template,
                baseImage,
                networkMode,
                gpuMode,
                processorCount,
                memoryLimitMb,
                generation),
            cancellationToken).ConfigureAwait(false);
        onHandleCreated(preparedHandle);

        // Optional test seam for exercising Tier 3 standby session priming state transitions
        // (RAM gate, cross-user SID binding, tainted-VM discard, and adopter Dekker barrier) without Hyper-V.
        if (CustomStandbySessionPrimeAsync is { } customPrime
            && string.IsNullOrWhiteSpace(preparedHandle.PrimedByUserSid))
        {
            SandvisorStateDocument customState = await _configStore
                .GetStateAsync(cancellationToken)
                .ConfigureAwait(false);
            string? customPrimeTargetSid = ResolveEffectivePrimeTargetUserSid(
                ResolveStandbySettingsUserSid(customState));
            StandbyPrimeOutcome customOutcome = await TryRunStandbySessionPrimeWithBarrierAsync(
                inFlight,
                targetUserSid: customPrimeTargetSid,
                computeSystemId: preparedHandle.ComputeSystemId,
                templateId: template.Id,
                executePrimeAsync: async (sid, ct) =>
                {
                    bool primed = await customPrime(preparedHandle, sid, ct).ConfigureAwait(false);
                    return new StandalonePrimeResult(
                        Primed: primed,
                        PrimedByUserSid: primed ? sid : null,
                        ExposedToUser: true);
                },
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (customOutcome.TaintedVm)
            {
                throw new InvalidOperationException(
                    $"Warm standby VM '{preparedHandle.ComputeSystemId}' was discarded after a post-exposure session prime failure.");
            }

            if (!string.IsNullOrWhiteSpace(customOutcome.PrimedByUserSid))
            {
                preparedHandle.PrimedByUserSid = customOutcome.PrimedByUserSid;
            }
        }

        return preparedHandle;
    }

    private async Task<StandbyBootOutcome> BootRealStandbyVmAsync(
        Guid vmGuid,
        string computeSystemId,
        string ephemeralVhdxPath,
        string vmgsPath,
        InFlightReplenish inFlight,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        NetworkIsolationMode networkMode,
        GpuMode gpuMode,
        int processorCount,
        int memoryLimitMb,
        Action<SafeHcsSystemHandle?, Guid, HcnEndpointAllocation?, string?> onResourcesAllocated,
        CancellationToken cancellationToken)
    {
        HcnEndpointAllocation? endpoint = null;
        SafeHcsSystemHandle? systemHandle = null;
        Guid runtimeVmId = Guid.Empty;
        string? gpuDriverDiffVhdxPath = null;

        _configStore.EnsureDirectoryStructure();
        string seedDirectory = Path.Combine(_configStore.CacheDirectory, SeedDirectoryName);
        Directory.CreateDirectory(seedDirectory);

        _vhdxManager.CreateDifferencingVhdx(ephemeralVhdxPath, template.VhdxPath);
        HostEnvironmentService.TryGrantParentVhdxAndAncestorsAccess(_vhdxManager, template.VhdxPath, _logger);

        var networkConfig = new NetworkProfileConfig(networkMode);
        if (networkMode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel))
        {
            endpoint = await _hcnNetworkManager
                .CreateEndpointAsync($"standby-{vmGuid.ToString("N")[..8]}", networkConfig, cancellationToken)
                .ConfigureAwait(false);
            onResourcesAllocated(systemHandle, runtimeVmId, endpoint, gpuDriverDiffVhdxPath);
        }

        // Attach a lightweight read-only seed share on Plan 9 port 50001 so HCS initializes
        // the Plan 9 device at boot and accepts runtime AddPlan9ShareRuntimeAsync upon claim.
        var seedShare = new HcsPlan9Share(
            Name: SeedShareName,
            AccessName: SeedShareAccessName,
            Path: seedDirectory,
            Port: SandvisorConstants.Plan9Port,
            Flags: (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths));

        (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, GpuDriverCacheArtifact? gpuDriverCache, gpuDriverDiffVhdxPath) =
            await PrepareStandbyGpuDriverDiskAsync(computeSystemId, vmGuid, gpuMode, cancellationToken)
                .ConfigureAwait(false);
        onResourcesAllocated(systemHandle, runtimeVmId, endpoint, gpuDriverDiffVhdxPath);

        bool hasGpuDriversReady = gpuDriverCache is not null;
        if (ShouldYieldToForegroundColdBoot(inFlight))
        {
            return new StandbyBootOutcome(
                PreparedHandle: null,
                ComputeSystemId: computeSystemId,
                RuntimeVmId: runtimeVmId,
                SystemHandle: systemHandle,
                Endpoint: endpoint,
                EphemeralVhdxPath: ephemeralVhdxPath,
                VmgsPath: vmgsPath,
                GpuDriverDiffVhdxPath: gpuDriverDiffVhdxPath,
                Properties: null,
                HasGpuDriversReady: hasGpuDriversReady,
                VpnTunnelPrewarmed: false,
                YieldedToForeground: true);
        }

        SandboxProfile standbyProfile = BuildStandbyProfile(
            template.Id,
            ephemeralVhdxPath,
            networkConfig,
            processorCount,
            memoryLimitMb,
            effectiveGpu.Mode) with
        {
            Gpu = effectiveGpu,
        };

        // Option C: Attach a per-VM read-only differencing VHDX (backed by cache\gpu-drivers-<hash>.vhdx)
        // on SCSI LUN 1 at boot and run PrepareGpuDrivers before PauseVmAsync, while deferring
        // UpdateGpuRuntimeAsync until claim so the paused standby VM holds 0 VRAM and 0 host vGPU partitions.
        systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
            computeSystemId: computeSystemId,
            profile: standbyProfile,
            vhdxPath: ephemeralVhdxPath,
            vmgsPath: vmgsPath,
            guestOwnerSid: null,
            endpointId: endpoint?.EndpointId,
            plan9Shares: [seedShare],
            gpuDriverCacheVhdxPath: gpuDriverDiffVhdxPath,
            restoreSaveStatePath: null,
            templateSystemId: null,
            stopOnReset: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        onResourcesAllocated(systemHandle, runtimeVmId, endpoint, gpuDriverDiffVhdxPath);

        HcsSystemProperties properties = await _hcsComputeManager
            .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        runtimeVmId = properties.RuntimeId != Guid.Empty ? properties.RuntimeId : vmGuid;
        onResourcesAllocated(systemHandle, runtimeVmId, endpoint, gpuDriverDiffVhdxPath);

        StandbyAgentReadyResult agentReady = await WaitForStandbyAgentAndUpgradeAsync(
            systemHandle,
            computeSystemId,
            runtimeVmId,
            template,
            baseImage,
            cancellationToken).ConfigureAwait(false);

        if (hasGpuDriversReady && gpuDriverCache is not null)
        {
            await PrepareStandbyGuestGpuDriversAsync(
                computeSystemId,
                runtimeVmId,
                gpuDriverCache,
                agentReady.UpToDate,
                cancellationToken).ConfigureAwait(false);
        }

        // Configure GuestAgent telemetry, debug logging, and clipboard policy aligned to the
        // active user's effective DefaultClipboardMode BEFORE optional Tier 3 RAIL priming
        // so rdpclip.exe starts with the right SCClipLevel policy and default claims skip RPC.
        SandvisorStateDocument currentState = await _configStore
            .GetStateAsync(cancellationToken)
            .ConfigureAwait(false);
        string? settingsUserSid = ResolveStandbySettingsUserSid(currentState);
        SandvisorGlobalSettings currentSettings = currentState.GetEffectiveSettingsForUser(settingsUserSid);
        _ = await _guestControlClient.ConfigureTelemetryAsync(
            runtimeVmId,
            telemetryEnabled: currentSettings.EnableBehaviorMonitoring,
            trackInteractiveShellChildren: false,
            watchLaunchPaths: null,
            debugLoggingEnabled: DiagnosticLogPaths.IsDebugLogLevel(currentSettings.LogLevel),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        bool standbyClipboardRestricted = currentSettings.DefaultClipboardMode == ClipboardMode.HostToGuestOnly;
        bool clipboardConfigured = await _guestControlClient
            .ConfigureClipboardPolicyAsync(
                runtimeVmId,
                restrictGuestToHostClipboard: standbyClipboardRestricted,
                cancellationToken)
            .ConfigureAwait(false);
        bool? configuredClipboardRestricted = clipboardConfigured ? standbyClipboardRestricted : null;

        bool standbyDisableWindowsSecurity = currentSettings.DefaultDisableWindowsSecurity;
        GuestWindowsSecurityPolicyResult standbyWinSecResult = await _guestControlClient
            .ConfigureWindowsSecurityPolicyAsync(
                runtimeVmId,
                disableWindowsSecurity: standbyDisableWindowsSecurity,
                cancellationToken)
            .ConfigureAwait(false);
        bool? configuredWindowsSecurityDisabled = standbyWinSecResult.Success
            ? standbyDisableWindowsSecurity
            : null;
        bool? configuredWindowsSecurityTamperProtectionActive = standbyWinSecResult.Success
            ? standbyWinSecResult.TamperProtectionActive
            : null;

        bool vpnTunnelPrewarmed = networkMode == NetworkIsolationMode.VpnTunnel
            && await PrewarmStandbyVpnAsync(computeSystemId, runtimeVmId, template, baseImage, cancellationToken)
                .ConfigureAwait(false);

        string guestUsername = GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage);
        string protectedPassword = GuestEnvironmentLayout.ResolveProtectedPasswordBase64(template, baseImage);
        string? primedByUserSid = await TryPrimeStandbyRdpSessionAsync(
            inFlight,
            computeSystemId,
            runtimeVmId,
            template,
            agentReady.SessionKey,
            guestUsername,
            protectedPassword,
            agentReady.GuestInstalledLanguages,
            agentReady.GuestDefaultKeyboardLayout,
            cancellationToken).ConfigureAwait(false);

        var preparedHandle = new ActiveVmHandle(
            computeSystemId: computeSystemId,
            runtimeVmId: runtimeVmId,
            systemHandle: systemHandle,
            templateId: template.Id,
            templateName: template.Name,
            baseImageId: baseImage.Id,
            guestUsername: guestUsername,
            protectedPasswordBase64: protectedPassword,
            ephemeralVhdxPath: ephemeralVhdxPath,
            vmgsPath: vmgsPath,
            networkEndpoint: endpoint,
            networkMode: networkMode,
            seedPlan9Share: seedShare,
            bootedAtUtc: DateTimeOffset.UtcNow,
            guestAgentReady: true,
            templateVhdxPath: template.VhdxPath,
            gpuMode: gpuMode,
            hasGpuPv: hasGpuDriversReady,
            processorCount: standbyProfile.Resources.ProcessorCount,
            memoryLimitMb: standbyProfile.Resources.MemoryLimitMb,
            vpnTunnelPrewarmed: vpnTunnelPrewarmed,
            gpuDriverCacheHash: hasGpuDriversReady ? gpuDriverCache?.Hash : null,
            gpuDriverDiffVhdxPath: hasGpuDriversReady ? gpuDriverDiffVhdxPath : null,
            targetHostGpus: hasGpuDriversReady ? effectiveHostGpus : null,
            guestSessionKey: agentReady.SessionKey,
            guestAgentInstanceId: agentReady.AgentInstanceId,
            guestAgentUpToDate: agentReady.UpToDate,
            configuredClipboardRestricted: configuredClipboardRestricted,
            configuredWindowsSecurityDisabled: configuredWindowsSecurityDisabled,
            configuredWindowsSecurityTamperProtectionActive: configuredWindowsSecurityTamperProtectionActive,
            guestUserProfilePath: agentReady.GuestUserProfilePath,
            primedByUserSid: primedByUserSid,
            guestInstalledLanguages: agentReady.GuestInstalledLanguages,
            guestDefaultKeyboardLayout: agentReady.GuestDefaultKeyboardLayout);

        return new StandbyBootOutcome(
            PreparedHandle: preparedHandle,
            ComputeSystemId: computeSystemId,
            RuntimeVmId: runtimeVmId,
            SystemHandle: systemHandle,
            Endpoint: endpoint,
            EphemeralVhdxPath: ephemeralVhdxPath,
            VmgsPath: vmgsPath,
            GpuDriverDiffVhdxPath: gpuDriverDiffVhdxPath,
            Properties: properties,
            HasGpuDriversReady: hasGpuDriversReady,
            VpnTunnelPrewarmed: vpnTunnelPrewarmed,
            YieldedToForeground: false);
    }

    private async Task<(GpuSettings EffectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? EffectiveHostGpus, GpuDriverCacheArtifact? Cache, string? DiffVhdxPath)>
        PrepareStandbyGpuDriverDiskAsync(
            string computeSystemId,
            Guid vmGuid,
            GpuMode gpuMode,
            CancellationToken cancellationToken)
    {
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = gpuMode != GpuMode.Disabled
            ? GpuDiscovery.EnumeratePartitionableGpus()
            : null;
        var requestedGpu = new GpuSettings(gpuMode);
        (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, bool gpuRequested) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(requestedGpu, hostGpus);

        GpuDriverCacheArtifact? gpuDriverCache = null;
        if (gpuRequested && effectiveHostGpus is { Count: > 0 })
        {
            try
            {
                gpuDriverCache = await _gpuDriverCacheManager
                    .EnsureDriverCacheVhdxAsync(effectiveHostGpus, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogStandbyDriverStorePrepFailed(_logger, computeSystemId, "cache-build", ex.Message);
                throw;
            }
        }

        string? gpuDriverDiffVhdxPath = null;
        if (gpuDriverCache is not null)
        {
            gpuDriverDiffVhdxPath = _gpuDriverCacheManager.CreateSessionAttachmentVhdx(
                gpuDriverCache.VhdxPath,
                _configStore.EphemeralDirectory,
                vmGuid);
            HostEnvironmentService.TryGrantParentVhdxAndAncestorsAccess(_vhdxManager, gpuDriverCache.VhdxPath, _logger);
        }

        if (gpuMode != GpuMode.Disabled && gpuDriverCache is null)
        {
            if (gpuRequested)
            {
                throw new InvalidOperationException(
                    $"Warm standby VM '{computeSystemId}' could not build GPU driver cache for host GPU.");
            }

            effectiveGpu = new GpuSettings(GpuMode.Disabled);
            effectiveHostGpus = null;
            LogStandbyGpuDegraded(_logger, computeSystemId, gpuMode);
        }

        return (effectiveGpu, effectiveHostGpus, gpuDriverCache, gpuDriverDiffVhdxPath);
    }

    private async Task<StandbyAgentReadyResult> WaitForStandbyAgentAndUpgradeAsync(
        SafeHcsSystemHandle systemHandle,
        string computeSystemId,
        Guid runtimeVmId,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        CancellationToken cancellationToken)
    {
        using var exitMonitorCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<string?> vmExitTask = _hcsComputeManager.WaitForExitAsync(
            systemHandle,
            computeSystemId: null,
            cancellationToken: exitMonitorCts.Token);

        bool guestReady;
        try
        {
            guestReady = await _guestControlClient
                .WaitForGuestAgentReadyAsync(runtimeVmId, s_guestReadyTimeout, vmExitTask, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            await exitMonitorCts.CancelAsync().ConfigureAwait(false);
            try
            {
                _ = await vmExitTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when canceling the exit monitor after GuestAgent readiness completes.
            }
            catch (HcsOperationException)
            {
                // Standby VM may have already exited.
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (!guestReady)
        {
            throw new InvalidOperationException(
                $"Warm standby VM '{computeSystemId}' failed to reach SandvisorGuestAgent readiness before exit or timeout.");
        }

        // Bootstrap K_vm before guest hot-upgrade so newer GuestAgents enforcing a strict
        // pre-bootstrap allowlist authenticate ReceiveFile/UpgradeAgent; legacy pre-bootstrap
        // GuestAgents return null here and get bootstrapped right after upgrading below.
        byte[]? standbySessionKey = await _guestControlClient
            .TryBootstrapSessionKeyAsync(runtimeVmId, cancellationToken)
            .ConfigureAwait(false);

        // Silently bring older template GuestAgents up to the expected version in the background before pausing standby.
        GuestAgentUpgradeResult upgradeResult = await _guestControlClient
            .TryEnsureGuestAgentUpToDateAsync(
                runtimeVmId,
                template,
                baseImage,
                _activityLog,
                template.Id,
                _logger,
                ownerSid: null,
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        string? guestAgentInstanceId = upgradeResult.AgentInstanceId;
        string? guestUserProfilePath = upgradeResult.GuestUserProfilePath;
        IReadOnlyList<string>? guestInstalledLanguages = upgradeResult.GuestInstalledLanguages;
        string? guestDefaultKeyboardLayout = upgradeResult.GuestDefaultKeyboardLayout;
        bool guestAgentUpToDate = upgradeResult.UpToDate;
        if (!guestAgentUpToDate)
        {
            GuestAgentIdentity fallbackIdentity = await _guestControlClient
                .PingIdentityAsync(runtimeVmId, cancellationToken)
                .ConfigureAwait(false);

            if (!fallbackIdentity.Ready)
            {
                throw new InvalidOperationException(
                    $"Warm standby VM '{computeSystemId}' lost SandvisorGuestAgent responsiveness after upgrade attempt.");
            }

            guestAgentInstanceId = fallbackIdentity.AgentInstanceId ?? guestAgentInstanceId;
            guestUserProfilePath = !string.IsNullOrWhiteSpace(fallbackIdentity.GuestUserProfilePath)
                ? fallbackIdentity.GuestUserProfilePath
                : guestUserProfilePath;
            guestInstalledLanguages = fallbackIdentity.GuestInstalledLanguages ?? guestInstalledLanguages;
            guestDefaultKeyboardLayout = fallbackIdentity.GuestDefaultKeyboardLayout ?? guestDefaultKeyboardLayout;
            guestAgentUpToDate = await _guestControlClient
                .IsIdentityUpToDateAsync(fallbackIdentity, cancellationToken)
                .ConfigureAwait(false);
        }

        // If the pre-upgrade GuestAgent predated K_vm bootstrap, bootstrap now that the
        // updated agent is running so subsequent Control/VPN/RDP channels authenticate mutually.
        standbySessionKey ??= await _guestControlClient
            .TryBootstrapSessionKeyAsync(runtimeVmId, cancellationToken)
            .ConfigureAwait(false);

        return new StandbyAgentReadyResult(
            standbySessionKey,
            guestAgentInstanceId,
            guestUserProfilePath,
            guestAgentUpToDate,
            guestInstalledLanguages,
            guestDefaultKeyboardLayout);
    }

    private async Task PrepareStandbyGuestGpuDriversAsync(
        string computeSystemId,
        Guid runtimeVmId,
        GpuDriverCacheArtifact gpuDriverCache,
        bool guestAgentUpToDate,
        CancellationToken cancellationToken)
    {
        // Prepare native kernel NTFS HostDriverStore + CopyToVm files before pausing standby.
        // Actual GPU-PV attachment (UpdateGpuRuntimeAsync) runs after ResumeVmAsync upon claim.
        if (!guestAgentUpToDate)
        {
            LogStandbyDriverStorePrepFailed(
                _logger,
                computeSystemId,
                gpuDriverCache.Hash,
                "GuestAgent did not upgrade to a version supporting PrepareGpuDrivers.");
            throw new InvalidOperationException(
                $"Warm standby VM '{computeSystemId}' cannot prepare GPU drivers because GuestAgent is outdated.");
        }

        GuestControlResponse prepResp = await _guestControlClient
            .PrepareGpuDriversAsync(runtimeVmId, gpuDriverCache.Hash, cancellationToken)
            .ConfigureAwait(false);

        if (!prepResp.Success)
        {
            string reason = prepResp.ErrorMessage ?? "Unknown GuestAgent error.";
            LogStandbyDriverStorePrepFailed(_logger, computeSystemId, gpuDriverCache.Hash, reason);
            throw new InvalidOperationException(
                $"Warm standby VM '{computeSystemId}' failed PrepareGpuDrivers: {reason}");
        }
    }

    private async Task<bool> PrewarmStandbyVpnAsync(
        string computeSystemId,
        Guid runtimeVmId,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        CancellationToken cancellationToken)
    {
        // Pre-warm guest Wintun adapter, routes, and DNS for VpnTunnel standby VMs before pausing.
        // No HostVpnTunnelBridge is started during standby, keeping the guest 100% kill-switched
        // while eliminating Wintun driver/netsh startup latency on claim.
        try
        {
            await _guestControlClient
                .EnsureVpnRuntimeDeployedAsync(runtimeVmId, template, baseImage, cancellationToken)
                .ConfigureAwait(false);

            bool vpnTunnelPrewarmed = await _guestControlClient
                .ConfigureVpnTunnelAsync(
                    runtimeVmId,
                    enabled: true,
                    SandvisorConstants.GuestVpnMtu,
                    template,
                    baseImage,
                    cancellationToken)
                .ConfigureAwait(false);

            if (vpnTunnelPrewarmed)
            {
                LogStandbyVpnPrewarmed(_logger, computeSystemId, template.Id);
            }

            return vpnTunnelPrewarmed;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogStandbyVpnPrewarmFailed(_logger, computeSystemId, template.Id, ex);
            return false;
        }
    }

    private async Task<string?> TryPrimeStandbyRdpSessionAsync(
        InFlightReplenish inFlight,
        string computeSystemId,
        Guid runtimeVmId,
        SoftwareTemplateRecord template,
        byte[]? standbySessionKey,
        string guestUsername,
        string protectedPassword,
        IReadOnlyList<string>? guestInstalledLanguages,
        string? guestDefaultKeyboardLayout,
        CancellationToken cancellationToken)
    {
        string? primedByUserSid = null;

        // Tier 2.3: Wait for guest TermService TCP 3389 listener readiness (bailing immediately
        // if an adopter attaches or an older GuestAgent does not support RdpListenerReady).
        bool rdpListenerReady = await _guestControlClient.WaitForRdpListenerReadyAsync(
            runtimeVmId,
            s_standbyRdpReadyTimeout,
            shouldAbort: () => inFlight.HasAdopter,
            cancellationToken).ConfigureAwait(false);

        // Tier 3: Pre-warm a headless WTSDisconnected RAIL Session 1 inside the standby VM on
        // >= 12 GiB hosts when an authenticated Sandvisor desktop user is active, so claiming
        // the standby reconnects to a live rdpinit.exe session in ~2s instead of 9-11s.
        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (standbySessionKey is not null && rdpListenerReady && primer is not null)
        {
            SandvisorStateDocument prePrimeState = await _configStore
                .GetStateAsync(cancellationToken)
                .ConfigureAwait(false);
            string? freshPrimeUserSid = ResolveEffectivePrimeTargetUserSid(
                ResolveStandbySettingsUserSid(prePrimeState));
            StandbyPrimeOutcome primeOutcome = await TryRunStandbySessionPrimeWithBarrierAsync(
                inFlight,
                targetUserSid: freshPrimeUserSid,
                computeSystemId: computeSystemId,
                templateId: template.Id,
                executePrimeAsync: async (sid, ct) =>
                {
                    StandalonePrimeResult primeResult = await primer.TryPrimeStandaloneVmAsync(
                        sandboxId: $"standby-{template.Id}",
                        runtimeVmId: runtimeVmId,
                        guestControl: _guestControlClient,
                        sessionKey: standbySessionKey,
                        guestUsername: guestUsername,
                        protectedPasswordBase64: protectedPassword,
                        targetCaller: null,
                        allowedUserSids: [sid],
                        useRailMode: true,
                        postLoginSettleMs: StandbySessionPrimePostLoginSettleMs,
                        timeoutMs: StandbySessionPrimeTimeoutMs,
                        cancellationToken: ct,
                        guestInstalledLanguages: guestInstalledLanguages,
                        guestDefaultKeyboardLayout: guestDefaultKeyboardLayout).ConfigureAwait(false);

                    if (primeResult.Primed && !string.IsNullOrWhiteSpace(primeResult.PrimedByUserSid))
                    {
                        LogStandbySessionPrimed(_logger, computeSystemId, template.Id);
                    }

                    return primeResult;
                },
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (primeOutcome.TaintedVm)
            {
                throw new InvalidOperationException(
                    $"Warm standby VM '{computeSystemId}' was discarded after a post-exposure session prime failure.");
            }

            primedByUserSid = primeOutcome.PrimedByUserSid;
        }

        // Tier 2.3 fallback: when Tier 3 priming did not run, allow Windows boot services
        // (TermService, AppReadiness, UserMgrSvc) 2.5s to finish settling before PauseVm.
        // When Tier 3 priming succeeded, ALWAYS allow a short non-abortable 250ms settle floor
        // so rdpinit.exe finishes processing WTS_SESSION_REMOTE_DISCONNECT even if an adopter
        // attaches immediately, then settle the remainder up to 1.0s before PauseVm.
        if (primedByUserSid is not null)
        {
            await WaitPostPrimeDisconnectSettleAsync(
                inFlight,
                s_standbyPostPrimeAdopterSettleFloor,
                s_standbyPostPrimeDisconnectSettleDelay,
                cancellationToken).ConfigureAwait(false);
        }
        else if (!inFlight.HasAdopter)
        {
            await WaitStandbyBootSettleAsync(inFlight, s_standbyBootSettleDelay, cancellationToken).ConfigureAwait(false);
        }

        return primedByUserSid;
    }

    private async Task<(bool HandedOff, bool ClaimedCtsOwnership)> TryHandoffToAdopterAsync(
        InFlightReplenish inFlight,
        ActiveVmHandle preparedHandle,
        bool isPaused,
        long generation,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0
                || cancellationToken.IsCancellationRequested
                || Volatile.Read(ref _replenishGeneration) != generation
                || !_lastKnownEnabled
                || !_lastKnownTargetEligible
                || _standby is not null)
            {
                return (false, false);
            }

            AdoptionRequest? peeked = inFlight.PeekAdopter();
            if (peeked is null)
            {
                return (false, false);
            }

            bool compatible = IsStandbyConfigurationMatch(
                preparedHandle,
                peeked.TemplateId,
                peeked.NetworkMode,
                peeked.GpuMode,
                peeked.ProcessorCount,
                peeked.MemoryLimitMb,
                peeked.ExpectedGpuDriverCacheHash,
                peeked.CallerSid);

            if (!compatible)
            {
                // Wake the mismatched adopter immediately (e.g., GPU degraded mid-boot) so it falls back to cold boot,
                // while allowing this replenish to continue pausing and parking into _standby if still eligible.
                if (inFlight.TryDetachAdopter(peeked))
                {
                    peeked.Completion.TrySetResult(null);
                }

                return (false, false);
            }

            return TryHandoffToAdopterUnlocked(inFlight, preparedHandle, isPaused);
        }
        finally
        {
            _gate.Release();
        }
    }

    private (bool HandedOff, bool ClaimedCtsOwnership) TryHandoffToAdopterUnlocked(
        InFlightReplenish inFlight,
        ActiveVmHandle preparedHandle,
        bool isPaused)
    {
        AdoptionRequest? peeked = inFlight.PeekAdopter();
        if (peeked is null)
        {
            return (false, false);
        }

        bool compatible = IsStandbyConfigurationMatch(
            preparedHandle,
            peeked.TemplateId,
            peeked.NetworkMode,
            peeked.GpuMode,
            peeked.ProcessorCount,
            peeked.MemoryLimitMb,
            peeked.ExpectedGpuDriverCacheHash,
            peeked.CallerSid);

        if (!compatible)
        {
            if (inFlight.TryDetachAdopter(peeked))
            {
                peeked.Completion.TrySetResult(null);
            }

            return (false, false);
        }

        AdoptionRequest? adopter = inFlight.CloseAndTakeAdopter();
        if (adopter is null)
        {
            return (false, false);
        }

        bool claimedCtsOwnership = ReferenceEquals(
            Interlocked.CompareExchange(ref _inFlightReplenish, null, inFlight),
            inFlight);
        Volatile.Write(ref _isPreparing, 0);
        Volatile.Write(ref _lastError, null);
        Volatile.Write(ref _lastFailedTemplateId, null);
        Interlocked.Exchange(ref _consecutiveFailures, 0);
        ArmPostClaimCooldown();
        adopter.Completion.TrySetResult(new AdoptedVmHandoff(preparedHandle, isPaused));
        return (true, claimedCtsOwnership);
    }

    private string? ResolveStandbySettingsUserSid(
        SandvisorStateDocument? state,
        string? additionalCandidateSid = null)
    {
        if (ActiveSettingsUserSidOverride is { } overrideResolver)
        {
            string? overridden = overrideResolver();
            return !string.IsNullOrWhiteSpace(overridden) && !ProcessTokenHelper.IsSystemAccountSid(overridden)
                ? overridden.Trim()
                : null;
        }

        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (primer is null)
        {
            return null;
        }

        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string sid in _observedInteractiveUserSids.Keys)
        {
            if (!ProcessTokenHelper.IsSystemAccountSid(sid))
            {
                candidates.Add(sid);
            }
        }

        if (state?.UserSettings is { Count: > 0 } userSettings)
        {
            foreach (string sid in userSettings.Keys)
            {
                if (!string.IsNullOrWhiteSpace(sid) && !ProcessTokenHelper.IsSystemAccountSid(sid))
                {
                    candidates.Add(sid.Trim());
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(additionalCandidateSid)
            && !ProcessTokenHelper.IsSystemAccountSid(additionalCandidateSid))
        {
            candidates.Add(additionalCandidateSid.Trim());
        }

        return candidates.Count > 0
            ? primer.TryResolveActiveAllowedUserSid(candidates)
            : null;
    }

    private string? ResolveActiveUserSidForObservation(string? reconciledSid)
    {
        if (ActiveSettingsUserSidOverride is { } overrideResolver)
        {
            string? overridden = overrideResolver();
            return !string.IsNullOrWhiteSpace(overridden) && !ProcessTokenHelper.IsSystemAccountSid(overridden)
                ? overridden.Trim()
                : null;
        }

        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (primer is null)
        {
            return null;
        }

        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string sid in _observedInteractiveUserSids.Keys)
        {
            if (!ProcessTokenHelper.IsSystemAccountSid(sid))
            {
                candidates.Add(sid);
            }
        }

        if (!string.IsNullOrWhiteSpace(reconciledSid) && !ProcessTokenHelper.IsSystemAccountSid(reconciledSid))
        {
            candidates.Add(reconciledSid.Trim());
        }

        return candidates.Count > 0
            ? primer.TryResolveActiveAllowedUserSid(candidates)
            : null;
    }

    private string? ResolveEffectivePrimeTargetUserSid(string? resolvedSettingsUserSid)
    {
        if (!string.IsNullOrWhiteSpace(resolvedSettingsUserSid))
        {
            return _observedInteractiveUserSids.ContainsKey(resolvedSettingsUserSid)
                ? resolvedSettingsUserSid
                : null;
        }

        if (ActiveSettingsUserSidOverride is not null || Volatile.Read(ref _sessionPrimer) is not null)
        {
            return null;
        }

        return ResolveStandbyPrimeTargetUserSid();
    }

    private string? ResolveStandbyPrimeTargetUserSid()
    {
        if (_observedInteractiveUserSids.IsEmpty)
        {
            return null;
        }

        GuestSessionPrimer? primer = Volatile.Read(ref _sessionPrimer);
        if (primer is not null)
        {
            string[] observedSids = [.. _observedInteractiveUserSids.Keys];
            return primer.TryResolveActiveAllowedUserSid(observedSids);
        }

        if (CustomStandbySessionPrimeAsync is not null)
        {
            foreach (string sid in _observedInteractiveUserSids.Keys)
            {
                return sid;
            }
        }

        return null;
    }

    private async Task<StandbyPrimeOutcome> TryRunStandbySessionPrimeWithBarrierAsync(
        InFlightReplenish inFlight,
        string? targetUserSid,
        string computeSystemId,
        string templateId,
        Func<string, CancellationToken, Task<StandalonePrimeResult>> executePrimeAsync,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(targetUserSid)
            || !IsEligibleForStandbySessionPrime()
            || inFlight.HasAdopter
            || IsSystemSuspended())
        {
            return default;
        }

        string trimmedSid = targetUserSid.Trim();
        inFlight.PrimingUserSid = trimmedSid;
        Interlocked.MemoryBarrier();
        if (inFlight.HasAdopter)
        {
            inFlight.PrimingUserSid = null;
            return default;
        }

        try
        {
            StandalonePrimeResult primeResult = await executePrimeAsync(trimmedSid, cancellationToken).ConfigureAwait(false);
            if (primeResult.Primed && !string.IsNullOrWhiteSpace(primeResult.PrimedByUserSid))
            {
                return new StandbyPrimeOutcome(primeResult.PrimedByUserSid.Trim(), TaintedVm: false);
            }

            if (primeResult.ExposedToUser)
            {
                // Fail closed: the VM's RDP tunnel was exposed to trimmedSid during a failed or timed-out
                // prime attempt. Keep PrimingUserSid pinned until finally closes the adopter slot so no
                // cross-user caller can claim or adopt this VM while it is being torn down.
                LogStandbySessionPrimeTainted(_logger, computeSystemId, templateId);
                return new StandbyPrimeOutcome(PrimedByUserSid: null, TaintedVm: true);
            }

            inFlight.PrimingUserSid = null;
            return default;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // ReplenishCoreAsync is aborting and will tear down the VM; keep PrimingUserSid pinned
            // until finally seals the adopter slot so no cross-user adopter can slip in during teardown.
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Conservatively treat unexpected exceptions during prime as tainted so a potentially
            // user-exposed VM is never cleared back to an unprimed cross-user pool entry.
            LogStandbySessionPrimeSkipped(_logger, computeSystemId, templateId, ex.Message);
            return new StandbyPrimeOutcome(PrimedByUserSid: null, TaintedVm: true);
        }
    }

    internal static async Task WaitPostPrimeDisconnectSettleAsync(
        InFlightReplenish inFlight,
        TimeSpan nonAbortableFloor,
        TimeSpan totalSettleDelay,
        CancellationToken cancellationToken)
    {
        if (nonAbortableFloor > TimeSpan.Zero)
        {
            await Task.Delay(nonAbortableFloor, cancellationToken).ConfigureAwait(false);
        }

        TimeSpan remaining = totalSettleDelay - nonAbortableFloor;
        if (remaining > TimeSpan.Zero && !inFlight.HasAdopter)
        {
            await WaitStandbyBootSettleAsync(inFlight, remaining, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task WaitStandbyBootSettleAsync(
        InFlightReplenish inFlight,
        TimeSpan settleDelay,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(startedAt) < settleDelay)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (inFlight.HasAdopter)
            {
                return;
            }

            TimeSpan remaining = settleDelay - Stopwatch.GetElapsedTime(startedAt);
            if (remaining <= TimeSpan.Zero)
            {
                return;
            }

            TimeSpan slice = remaining < s_standbyBootSettleSlice ? remaining : s_standbyBootSettleSlice;
            await Task.Delay(slice, cancellationToken).ConfigureAwait(false);
        }
    }

    private void UnregisterPrewarmSessionKeys(Guid runtimeVmId, Guid vmGuid)
    {
        if (runtimeVmId != Guid.Empty)
        {
            _guestControlClient.UnregisterVmSessionKey(runtimeVmId);
        }

        if (vmGuid != Guid.Empty && vmGuid != runtimeVmId)
        {
            _guestControlClient.UnregisterVmSessionKey(vmGuid);
        }
    }

    private void CompleteStandbyOperationSuccess(
        long standbyOpId,
        SoftwareTemplateRecord template,
        string computeSystemId,
        Guid runtimeVmId,
        NetworkIsolationMode networkMode,
        string networkKey,
        string localizedNetwork,
        bool vpnTunnelPrewarmed,
        GpuMode gpuMode,
        bool hasGpuDriversReady,
        int initialMemoryMb,
        string ephemeralVhdxPath)
    {
        _activityLog?.CompleteOperation(
            standbyOpId,
            ActivitySeverity.Success,
            SandvisorLocalizer.Format("Activity.StandbyReady", template.Name),
            SandvisorLocalizer.Format("Activity.StandbyReadyDetail", localizedNetwork),
            titleKey: "Activity.StandbyReady",
            titleArgs: [template.Name],
            detailKey: "Activity.StandbyReadyDetail",
            detailArgs: [networkKey],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={computeSystemId}\nruntimeVmId={runtimeVmId:D}\ntemplateId={template.Id}\nmode=WarmStandby\nnetwork={networkMode}\nvpnPrewarmed={vpnTunnelPrewarmed}\ngpu={gpuMode}\nhasGpuPv={hasGpuDriversReady}\nmemoryMb={initialMemoryMb}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(ephemeralVhdxPath)}"));
    }
}
