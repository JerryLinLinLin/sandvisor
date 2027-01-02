using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Detection;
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
    private const ulong HealthyHcnTotalBlindnessMinEgressBytes = 256UL * 1024UL;
    private static readonly TimeSpan s_healthyHcnTotalBlindnessMinUptime = TimeSpan.FromSeconds(60);

    private Action<string, string?>? _onForensicHoldActivated;
    private Func<string, bool, bool, CancellationToken, Task>? _onSandboxStoppedAsync;
    private Func<string, string, string?, OfflineDiffResult, CancellationToken, Task>? _onForensicOfflineAuditCompleted;
    private Func<string, string, string?, CancellationToken, Task>? _onForensicHoldFinalizeWithoutOfflineAudit;
    private Action<string>? _onFlushDetectionStateForSaveState;

    /// <summary>
    /// Optional callback invoked on each 10-second HCN stats sample whenever positive incremental
    /// egress bytes are observed (<c>sandboxId, incrementalBytes, totalBytes</c>), enabling
    /// <see cref="SandboxTelemetryCoordinator"/> to feed host-verified egress volume into detection.
    /// </summary>
    internal Action<string, long, long>? OnHostHcnEgressSampled { get; set; }

    internal void AttachDetectionLifecycleHooks(
        Action<string, string?> onForensicHoldActivated,
        Func<string, bool, bool, CancellationToken, Task> onSandboxStoppedAsync,
        Func<string, string, string?, OfflineDiffResult, CancellationToken, Task> onForensicOfflineAuditCompleted,
        Func<string, string, string?, CancellationToken, Task> onForensicHoldFinalizeWithoutOfflineAudit,
        Action<string>? onFlushDetectionStateForSaveState = null)
    {
        ArgumentNullException.ThrowIfNull(onForensicHoldActivated);
        ArgumentNullException.ThrowIfNull(onSandboxStoppedAsync);
        ArgumentNullException.ThrowIfNull(onForensicOfflineAuditCompleted);
        ArgumentNullException.ThrowIfNull(onForensicHoldFinalizeWithoutOfflineAudit);
        _onForensicHoldActivated = onForensicHoldActivated;
        _onSandboxStoppedAsync = onSandboxStoppedAsync;
        _onForensicOfflineAuditCompleted = onForensicOfflineAuditCompleted;
        _onForensicHoldFinalizeWithoutOfflineAudit = onForensicHoldFinalizeWithoutOfflineAudit;
        _onFlushDetectionStateForSaveState = onFlushDetectionStateForSaveState;
    }

    private async Task WatchSessionLifecycleAsync(ActiveSandboxSession session)
    {
        CancellationToken watcherToken = session.WatcherCts.Token;
        using var vmExitCts = CancellationTokenSource.CreateLinkedTokenSource(watcherToken);
        Task<string?> vmExitTask = CreateVmExitMonitorTask(session, vmExitCts.Token);

        async Task ReleaseVmExitCallbackAsync()
        {
            await vmExitCts.CancelAsync().ConfigureAwait(false);
            try
            {
                _ = await vmExitTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when releasing the HCS exit callback before initiating shutdown.
            }
            catch (HcsOperationException)
            {
                // VM may have already exited.
            }
        }

        try
        {
            if (session.IsTemplateMaintenance)
            {
                // Template maintenance runs a full desktop RDP session (not RAIL process tracking).
                // Stay alive until the maintenance VM actually exits so guest-initiated shutdown
                // automatically re-seals the template, while running a lightweight poll strictly
                // to observe advisory OsShutdownPending hints (never marking maintenance unhealthy).
                while (!watcherToken.IsCancellationRequested)
                {
                    Task delayTask = Task.Delay(_processPollInterval, watcherToken);
                    Task completed = await Task.WhenAny(vmExitTask, delayTask).ConfigureAwait(false);

                    if (completed == vmExitTask)
                    {
                        if (!watcherToken.IsCancellationRequested)
                        {
                            string? exitEventData = await vmExitTask.ConfigureAwait(false);
                            await HandleObservedVmExitAsync(session, exitEventData, watcherToken).ConfigureAwait(false);
                        }

                        return;
                    }

                    if (watcherToken.IsCancellationRequested || session.RuntimeVmId == Guid.Empty)
                    {
                        continue;
                    }

                    try
                    {
                        GuestActiveProcessProbeResult probe = await _probeActiveProcessesAsync(session.RuntimeVmId, watcherToken)
                            .ConfigureAwait(false);
                        if (probe.FailureKind == GuestProbeFailureKind.None
                            && probe.Response is { Success: true, OsShutdownPending: true })
                        {
                            _ = session.TryBeginOsShutdownGraceWindow();
                        }
                    }
                    catch (OperationCanceledException) when (watcherToken.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        // Best-effort advisory shutdown probe for maintenance sessions.
                    }
                }

                return;
            }

            string? lastTelemetryPollErrorKey = null;
            long lastNetworkAuditTimestamp = Stopwatch.GetTimestamp();

            if (!watcherToken.IsCancellationRequested
                && session.SupportsTelemetryStream
                && _runTelemetryStreamAsync is not null
                && session.RuntimeVmId != Guid.Empty)
            {
                session.TelemetryStreamTask = Task.Run(
                    () => SuperviseTelemetryStreamAsync(session, watcherToken),
                    CancellationToken.None);
            }

            while (!watcherToken.IsCancellationRequested)
            {
                Task delayTask = Task.Delay(_processPollInterval, watcherToken);
                Task completed = await Task.WhenAny(vmExitTask, delayTask).ConfigureAwait(false);

                if (completed == vmExitTask)
                {
                    if (!watcherToken.IsCancellationRequested)
                    {
                        string? exitEventData = await vmExitTask.ConfigureAwait(false);
                        await HandleObservedVmExitAsync(session, exitEventData, watcherToken).ConfigureAwait(false);
                    }

                    return;
                }

                if (watcherToken.IsCancellationRequested)
                {
                    return;
                }

                try
                {
                    GuestActiveProcessProbeResult probe = await _probeActiveProcessesAsync(session.RuntimeVmId, watcherToken)
                        .ConfigureAwait(false);

                    // Check #2 (periodic): Cross-check Host-observed network telemetry (VPN/WFP/HCN) against guest reports.
                    if (Stopwatch.GetElapsedTime(lastNetworkAuditTimestamp) >= s_networkAuditCheckInterval
                        || (session.AgentHealth != GuestAgentHealth.Healthy && session.HostNetworkObservedCount > 0))
                    {
                        lastNetworkAuditTimestamp = Stopwatch.GetTimestamp();
                        await EvaluateHostNetworkMismatchAuditAsync(session, watcherToken).ConfigureAwait(false);
                    }

                    if (probe.FailureKind == GuestProbeFailureKind.Sva1MacMismatch)
                    {
                        _ = session.IncrementConsecutiveProbeFailures();
                        _ = session.IncrementConsecutiveTamperProbes();
                        HandleTamperDetected(
                            session,
                            signalCode: "GuestAgentAuthTamper",
                            summary: "GuestAgent HvSocket SVA1 authentication mismatch detected",
                            detail: probe.Detail ?? "SVA1 MAC verification failed while VM remained active.",
                            score: 100);
                        continue;
                    }

                    GuestControlResponse? status = probe.Response;
                    bool validInstanceId = probe.FailureKind == GuestProbeFailureKind.None
                        && status is { Success: true }
                        && GuestControlClient.TryNormalizeAgentInstanceId(status.AgentInstanceId, out _);

                    if (probe.FailureKind != GuestProbeFailureKind.None || status is not { Success: true } || !validInstanceId)
                    {
                        if (session.IsOsShutdownGraceActive)
                        {
                            // Guest OS shutdown/reboot is actively tearing down GuestAgent; defer
                            // unresponsive/tamper escalation strictly within the one-shot 45s grace window.
                            continue;
                        }

                        int failures = session.IncrementConsecutiveProbeFailures();
                        int tamperProbes = session.IncrementConsecutiveTamperProbes();
                        if (failures >= _agentUnresponsiveFailureThreshold)
                        {
                            bool vmConfirmedRunning = await IsHcsVmConfirmedRunningAsync(session, watcherToken)
                                .ConfigureAwait(false);
                            if (vmConfirmedRunning)
                            {
                                HandleTamperDetected(
                                    session,
                                    signalCode: "GuestAgentKilledOrUnresponsive",
                                    summary: "GuestAgent unresponsive while VM remains running",
                                    detail: string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"FailureKind={probe.FailureKind}, consecutiveFailures={failures}, tamperProbes={tamperProbes}, detail={probe.Detail ?? "(none)"}"),
                                    score: 95);
                            }
                            else if (session.AgentHealth == GuestAgentHealth.Healthy)
                            {
                                session.AgentHealth = GuestAgentHealth.Unresponsive;
                                LogGuestAgentUnresponsive(_logger, session.SandboxId, session.ComputeSystemId, failures);
                                _activityLog?.Record(
                                    ActivityCategory.Sandbox,
                                    ActivitySeverity.Warning,
                                    SandvisorLocalizer.Format("Activity.GuestAgentUnresponsive", session.Name),
                                    SandvisorLocalizer.Get("Activity.GuestAgentUnresponsiveDetail"),
                                    session.SandboxId,
                                    titleKey: "Activity.GuestAgentUnresponsive",
                                    titleArgs: [session.Name],
                                    detailKey: "Activity.GuestAgentUnresponsiveDetail",
                                    diagnosticTrace: string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\nsandboxId={session.SandboxId}\nconsecutiveProbeFailures={failures}\nthreshold={_agentUnresponsiveFailureThreshold}\nfailureKind={probe.FailureKind}"),
                                    ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
                            }
                        }

                        continue;
                    }

                    session.ConsecutiveProbeFailures = 0;
                    session.ConsecutiveTamperProbes = 0;

                    if (status.OsShutdownPending == true)
                    {
                        _ = session.TryBeginOsShutdownGraceWindow();
                    }

                    _ = GuestControlClient.TryNormalizeAgentInstanceId(status.AgentInstanceId, out string? incomingInstanceId);
                    bool agentRestarted = false;
                    bool restartThrottled = false;
                    if (incomingInstanceId is not null)
                    {
                        string? previousInstanceId = session.LastKnownAgentInstanceId;
                        if (string.IsNullOrWhiteSpace(previousInstanceId))
                        {
                            session.LastKnownAgentInstanceId = incomingInstanceId;
                        }
                        else if (!string.Equals(previousInstanceId, incomingInstanceId, StringComparison.Ordinal))
                        {
                            if (session.TryConsumeAgentRestartBudget(incomingInstanceId))
                            {
                                agentRestarted = true;
                                session.LastKnownAgentInstanceId = incomingInstanceId;
                            }
                            else
                            {
                                restartThrottled = true;
                            }
                        }
                    }

                    if (agentRestarted)
                    {
                        if (session.AgentHealth != GuestAgentHealth.Tampered)
                        {
                            session.AgentHealth = GuestAgentHealth.Healthy;
                        }

                        await ResyncRecoveredGuestAgentAsync(session, incomingInstanceId!, watcherToken)
                            .ConfigureAwait(false);
                    }
                    else if (restartThrottled)
                    {
                        LogGuestAgentRestartThrottled(_logger, session.SandboxId, session.ComputeSystemId, incomingInstanceId!);
                        HandleTamperDetected(
                            session,
                            signalCode: "GuestAgentKillLoop",
                            summary: "GuestAgent rapid restart kill-loop detected",
                            detail: string.Create(
                                CultureInfo.InvariantCulture,
                                $"AgentInstanceId churn exceeded restart rate budget (candidate={incomingInstanceId ?? "(none)"})."),
                            score: 95);
                    }
                    else if (session.AgentHealth == GuestAgentHealth.Unresponsive)
                    {
                        session.AgentHealth = GuestAgentHealth.Healthy;
                        LogGuestAgentRecovered(
                            _logger,
                            session.SandboxId,
                            session.ComputeSystemId,
                            restarted: false,
                            incomingInstanceId ?? string.Empty);
                        RecordGuestAgentRecoveredActivity(session, restarted: false, incomingInstanceId);
                    }

                    if (_pollTelemetryAsync is not null
                        && session.IsTelemetryEnabled
                        && !session.IsTelemetryStreamActive
                        && session.RuntimeVmId != Guid.Empty
                        && !watcherToken.IsCancellationRequested)
                    {
                        try
                        {
                            await _pollTelemetryAsync(session, watcherToken).ConfigureAwait(false);
                            lastTelemetryPollErrorKey = null;
                        }
                        catch (OperationCanceledException) when (watcherToken.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            // Telemetry polling is best-effort and never interrupts lifecycle monitoring.
                            string errorKey = $"{ex.GetType().Name}:{ex.Message}";
                            if (!string.Equals(lastTelemetryPollErrorKey, errorKey, StringComparison.Ordinal))
                            {
                                lastTelemetryPollErrorKey = errorKey;
                                LogTelemetryPollWarning(_logger, session.SandboxId, ex);
                            }
                        }
                    }

                    if (status.ActiveProcessCount.HasValue)
                    {
                        session.ActiveProcessCount = status.ActiveProcessCount.Value;
                        if (status.ActiveProcessCount.Value > 0)
                        {
                            session.HasLaunchedTargetProcess = true;
                        }
                    }

                    if (status.ActiveExecCount.HasValue)
                    {
                        session.ActiveExecCount = status.ActiveExecCount.Value;
                    }

                    if (status.ProcessTreeExited == true)
                    {
                        // Zero-trust rule: NEVER trust ProcessTreeExited == true when GuestAgent health
                        // is degraded/tampered, forensic hold is active, or the one-shot OS shutdown grace window is active.
                        if (session.AgentHealth != GuestAgentHealth.Healthy
                            || session.IsForensicHoldActive
                            || session.IsOsShutdownGraceActive)
                        {
                            LogUntrustedProcessTreeExitIgnored(
                                _logger,
                                session.SandboxId,
                                session.AgentHealth,
                                session.IsForensicHoldActive);
                            continue;
                        }

                        session.HasLaunchedTargetProcess = true;
                        LogProcessTreeExited(_logger, session.SandboxId, session.LifecycleMode);
                        string detailKey = session.LifecycleMode == LifecycleMode.Ephemeral
                            ? "Activity.SandboxAutoCleaning"
                            : "Activity.SandboxGracefulSave";
                        _activityLog?.Record(
                            ActivityCategory.Sandbox,
                            ActivitySeverity.Info,
                            SandvisorLocalizer.Format("Activity.SandboxAppsClosed", session.Name),
                            SandvisorLocalizer.Get(detailKey),
                            session.SandboxId,
                            titleKey: "Activity.SandboxAppsClosed",
                            titleArgs: [session.Name],
                            detailKey: detailKey,
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\ntemplateId={session.TemplateId}\nmode={session.LifecycleMode}"),
                            ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);

                        // Unregister HCS exit callback #1 BEFORE StopSandboxBestEffortAsync initiates graceful shutdown
                        // (which registers callback #2), preventing ClearComputeSystemCallback from clobbering callback #2.
                        await ReleaseVmExitCallbackAsync().ConfigureAwait(false);

                        await StopSandboxBestEffortAsync(
                            session.SandboxId,
                            calledFromWatcher: true,
                            cancellationToken: watcherToken).ConfigureAwait(false);
                        return;
                    }
                }
                catch (OperationCanceledException) when (watcherToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogWatcherIterationWarning(_logger, session.SandboxId, session.ComputeSystemId, ex);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when sandbox is explicitly stopped, restarted, or saved.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogWatcherError(_logger, session.SandboxId, ex);
        }
        finally
        {
            if (!vmExitTask.IsCompleted)
            {
                await ReleaseVmExitCallbackAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task HandleObservedVmExitAsync(
        ActiveSandboxSession session,
        string? exitEventData,
        CancellationToken watcherToken)
    {
        HcsVmExitInfo exitInfo = HcsExitStatusParser.Parse(exitEventData);
        HcsVmExitClassification classification = exitInfo.Classification;
        RecordExternalVmExit(session, exitEventData);

        if (classification == HcsVmExitClassification.GuestReset)
        {
            bool startedDetachedReboot = await TryStartDetachedGuestRebootAsync(session, exitEventData, watcherToken)
                .ConfigureAwait(false);
            if (startedDetachedReboot)
            {
                // Return immediately so WatcherTask ends cleanly before detached reboot runs Phase A/B/C.
                return;
            }
        }
        else if (classification is HcsVmExitClassification.GuestCrash or HcsVmExitClassification.Abnormal)
        {
            _activityLog?.Record(
                session.IsTemplateMaintenance ? ActivityCategory.Template : ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.SandboxGuestCrashed", session.Name),
                SandvisorLocalizer.Get("Activity.SandboxGuestCrashedDetail"),
                session.SandboxId,
                titleKey: "Activity.SandboxGuestCrashed",
                titleArgs: [session.Name],
                detailKey: "Activity.SandboxGuestCrashedDetail",
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\nclassification={classification}\nexitData={DiagnosticExceptionFormatter.TruncateSingleLine(exitEventData ?? "none", 1024)}"),
                ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
        }

        session.CancelExecLifetime();
        await CleanupExitedSessionAsync(session, watcherToken).ConfigureAwait(false);
    }

    private Task<string?> CreateVmExitMonitorTask(ActiveSandboxSession session, CancellationToken exitToken)
    {
        if (_waitForVmExitAsync is not null)
        {
            return _waitForVmExitAsync(session, exitToken);
        }

        if (session.SystemHandle.IsInvalid || session.SystemHandle.IsClosed)
        {
            return WaitUntilCanceledAsync(exitToken);
        }

        return _hcsComputeManager.WaitForExitAsync(
            session.SystemHandle,
            computeSystemId: null,
            cancellationToken: exitToken);
    }

    private static async Task<string?> WaitUntilCanceledAsync(CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
        return null;
    }

    private void RecordSandboxStoppedActivity(ActiveSandboxSession session)
    {
        if (_activityLog is null)
        {
            return;
        }

        string titleKey = session.IsTemplateMaintenance
            ? "Activity.MaintenanceStopped"
            : "Activity.SandboxStopped";
        string detailKey = session.LifecycleMode == LifecycleMode.Ephemeral
            ? "Activity.SandboxStoppedEphemeral"
            : "Activity.SandboxStoppedPersistent";

        _activityLog.Record(
            session.IsTemplateMaintenance ? ActivityCategory.Template : ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            SandvisorLocalizer.Format(titleKey, session.Name),
            SandvisorLocalizer.Get(detailKey),
            session.SandboxId,
            titleKey: titleKey,
            titleArgs: [session.Name],
            detailKey: detailKey,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\ntemplateId={session.TemplateId}\nmode={(session.IsTemplateMaintenance ? "Maintenance" : session.LifecycleMode.ToString())}\nnetwork={session.EffectiveNetwork.Mode}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(session.VhdxPath)}"),
            ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
    }

    private void RecordSandboxStopFailedActivity(LeftoverVm vm)
    {
        _activityLog?.Record(
            vm.IsTemplateMaintenance ? ActivityCategory.Template : ActivityCategory.Sandbox,
            ActivitySeverity.Error,
            SandvisorLocalizer.Format("Activity.SandboxStopFailed", vm.SandboxName),
            SandvisorLocalizer.Format("ServiceErr.SandboxStillUsesMemory", vm.SandboxName),
            vm.SandboxId,
            titleKey: "Activity.SandboxStopFailed",
            titleArgs: [vm.SandboxName],
            detailKey: "ServiceErr.SandboxStillUsesMemory",
            detailArgs: [vm.SandboxName],
            diagnosticTrace: $"vmId={vm.ComputeSystemId}\nsandboxId={vm.SandboxId}",
            ownerSid: vm.IsTemplateMaintenance ? null : vm.OwnerSid);
    }

    internal async Task CleanupExitedSessionAsync(
        ActiveSandboxSession session,
        CancellationToken watcherToken)
    {
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(session.SandboxId, watcherToken)
            .ConfigureAwait(false);
        {
            bool shouldReconcileWarmStandby = await TeardownRunningSessionLockedCoreAsync(
                session,
                calledFromWatcher: true,
                collectDiagnosticsOnTeardown: false,
                captureEmergencyVmrs: false,
                vmAlreadyExited: true,
                reconcileWarmStandby: true,
                sealMaintenanceTemplate: true,
                notifyBackgroundDiskMutation: true,
                lockWaitToken: CancellationToken.None).ConfigureAwait(false);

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
                            LogMaintenanceReconcileWarning(_logger, session.SandboxId, ex);
                        }
                    },
                    CancellationToken.None);
            }
        }
    }

    private async Task ResyncRecoveredGuestAgentAsync(
        ActiveSandboxSession session,
        string newAgentInstanceId,
        CancellationToken cancellationToken)
    {
        // 1. Reset telemetry cursor and mark prior-instance alive processes exited.
        InvokeTelemetryAgentRestartedBestEffort(session.SandboxId, newAgentInstanceId);

        if (session.RuntimeVmId != Guid.Empty)
        {
            // 2. Re-apply hook deployment, telemetry configuration, and watched launch paths.
            if (!session.IsTemplateMaintenance)
            {
                bool effectiveApiHooking = session.IsTelemetryEnabled && session.IsApiHookingEnabled;
                if (effectiveApiHooking)
                {
                    if (!session.IsGuestAgentUpToDate)
                    {
                        LogHookBinaryDeploySkippedOutdatedAgent(_logger, session.SandboxId, "resync");
                        effectiveApiHooking = false;
                    }
                    else
                    {
                        string hookStagingDirectory = await ResolveOrAssignHookStagingDirectoryForSessionAsync(
                            session,
                            cancellationToken).ConfigureAwait(false);
                        await _guestControlClient.DeployHookBinariesBestEffortAsync(
                                session.RuntimeVmId,
                                session.SandboxId,
                                hookStagingDirectory,
                                cancellationToken)
                            .ConfigureAwait(false);
                    }
                }

                IReadOnlyList<string> watchPaths = session.GetWatchLaunchPathsSnapshot();
                IReadOnlyList<string> watchPersistentPaths = session.GetWatchPersistentPathsSnapshot();
                IReadOnlyList<string> watchServiceNames = session.GetWatchServiceNamesSnapshot();
                IReadOnlyList<string> watchScheduledTaskNames = session.GetWatchScheduledTaskNamesSnapshot();
                _ = await _guestControlClient.ConfigureTelemetryAsync(
                    session.RuntimeVmId,
                    telemetryEnabled: session.IsTelemetryEnabled,
                    trackInteractiveShellChildren: session.TrackInteractiveShellChildren,
                    watchLaunchPaths: watchPaths.Count > 0 ? watchPaths : null,
                    debugLoggingEnabled: IsDebugLoggingEnabled,
                    enableApiHooking: effectiveApiHooking,
                    watchServiceNames: watchServiceNames.Count > 0 ? watchServiceNames : null,
                    watchScheduledTaskNames: watchScheduledTaskNames.Count > 0 ? watchScheduledTaskNames : null,
                    watchPersistentPaths: watchPersistentPaths.Count > 0 ? watchPersistentPaths : null,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            // 3. Re-mount Plan 9 shares inside the guest (host HCS shares remain attached).
            await RemountPlan9SharesBestEffortAsync(session, cancellationToken).ConfigureAwait(false);

            // 4. Re-configure guest VPN tunnel and restart HostVpnTunnelBridge if active.
            if (session.EffectiveNetwork.Mode == NetworkIsolationMode.VpnTunnel)
            {
                await _vpnManager.ResyncOnRecoveredSessionBestEffortAsync(session, cancellationToken).ConfigureAwait(false);
            }
        }

        // 5. Log recovery and record activity entry.
        LogGuestAgentRecovered(_logger, session.SandboxId, session.ComputeSystemId, restarted: true, newAgentInstanceId);
        RecordGuestAgentRecoveredActivity(session, restarted: true, newAgentInstanceId);
    }

    private async Task RemountPlan9SharesBestEffortAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<ActivePlan9Mount> profileMounts = session.GetProfilePlan9MountsSnapshot();
        for (int i = 0; i < profileMounts.Count; i++)
        {
            await TryMountPlan9ShareDuringResyncAsync(session, profileMounts[i], cancellationToken).ConfigureAwait(false);
        }

        IReadOnlyList<ActivePlan9Mount> extraMounts = session.GetExtraPlan9MountsSnapshot();
        var mountedAccessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < extraMounts.Count; i++)
        {
            mountedAccessNames.Add(extraMounts[i].Share.AccessName);
            await TryMountPlan9ShareDuringResyncAsync(session, extraMounts[i], cancellationToken).ConfigureAwait(false);
        }

        IReadOnlyList<HcsPlan9Share> extraShares = session.GetExtraPlan9SharesSnapshot();
        for (int i = 0; i < extraShares.Count; i++)
        {
            HcsPlan9Share share = extraShares[i];
            if (!mountedAccessNames.Add(share.AccessName))
            {
                continue;
            }

            bool isReadOnly = (share.Flags & (int)HcsPlan9ShareFlags.ReadOnly) != 0;
            string fallbackMountPoint = $@"{SandvisorConstants.DefaultGuestSharesRoot}\{share.AccessName}";
            var fallbackMount = new ActivePlan9Mount(
                RuleId: share.Name,
                HostPath: share.Path,
                GuestMountPoint: fallbackMountPoint,
                ReadOnly: isReadOnly,
                Share: share);
            await TryMountPlan9ShareDuringResyncAsync(session, fallbackMount, cancellationToken).ConfigureAwait(false);
        }

        // Re-mount T2 authenticated virtual read-only file shares (profile and session mounts).
        IReadOnlyList<ActiveVirtualPlan9Mount> virtualMounts = session.GetVirtualPlan9MountsSnapshot();
        var remountedVirtualShares = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < virtualMounts.Count; i++)
        {
            ActiveVirtualPlan9Mount vmMount = virtualMounts[i];
            if (!remountedVirtualShares.Add(vmMount.ShareAccessName))
            {
                continue;
            }

            try
            {
                await _guestControlClient.MountPlan9ShareAsync(
                    session.RuntimeVmId,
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
                LogGuestAgentResyncMountWarning(
                    _logger,
                    session.SandboxId,
                    vmMount.ShareAccessName,
                    vmMount.GuestMountPoint,
                    ex);
            }
        }
    }

    private async Task TryMountPlan9ShareDuringResyncAsync(
        ActiveSandboxSession session,
        ActivePlan9Mount mount,
        CancellationToken cancellationToken)
    {
        try
        {
            await _guestControlClient.MountPlan9ShareAsync(
                session.RuntimeVmId,
                mount.Share.AccessName,
                mount.GuestMountPoint,
                mount.ReadOnly,
                mount.Share.Port,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogGuestAgentResyncMountWarning(
                _logger,
                session.SandboxId,
                mount.Share.AccessName,
                mount.GuestMountPoint,
                ex);
        }
    }

    private static Func<Guid, CancellationToken, Task<GuestActiveProcessProbeResult>> WrapLegacyProbeDelegate(
        Func<Guid, CancellationToken, Task<GuestControlResponse?>> legacyProbe)
    {
        return async (vmId, ct) =>
        {
            GuestControlResponse? response = await legacyProbe(vmId, ct).ConfigureAwait(false);
            if (response is null)
            {
                return new GuestActiveProcessProbeResult(null, GuestProbeFailureKind.TimeoutOrFrozen, "Legacy probe returned null.");
            }

            if (!response.Success || !GuestControlClient.TryNormalizeAgentInstanceId(response.AgentInstanceId, out _))
            {
                return new GuestActiveProcessProbeResult(response, GuestProbeFailureKind.ProtocolError, response.ErrorMessage);
            }

            return new GuestActiveProcessProbeResult(response, GuestProbeFailureKind.None);
        };
    }

    private async Task SuperviseTelemetryStreamAsync(
        ActiveSandboxSession session,
        CancellationToken watcherToken)
    {
        Func<string, Guid, string, string?, CancellationToken, Task>? streamRunner = _runTelemetryStreamAsync;
        if (streamRunner is null)
        {
            return;
        }

        int consecutiveFailures = 0;
        while (!watcherToken.IsCancellationRequested)
        {
            if (!session.IsTelemetryEnabled || session.RuntimeVmId == Guid.Empty)
            {
                session.IsTelemetryStreamActive = false;
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(1), watcherToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                continue;
            }

            long attemptStart = Stopwatch.GetTimestamp();
            try
            {
                session.IsTelemetryStreamActive = true;
                await streamRunner(
                    session.SandboxId,
                    session.RuntimeVmId,
                    session.Name,
                    session.OwnerSid,
                    watcherToken).ConfigureAwait(false);
                consecutiveFailures = Stopwatch.GetElapsedTime(attemptStart) >= TimeSpan.FromSeconds(3)
                    ? 0
                    : consecutiveFailures + 1;
            }
            catch (OperationCanceledException) when (watcherToken.IsCancellationRequested)
            {
                break;
            }
            catch (UnauthorizedAccessException ex)
            {
                consecutiveFailures++;
                HandleTamperDetected(
                    session,
                    signalCode: "GuestAgentAuthTamper",
                    summary: "Telemetry stream HvSocket SVA1 authentication mismatch detected",
                    detail: ex.Message,
                    score: 100);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                consecutiveFailures++;
                LogTelemetryStreamReconnect(_logger, session.SandboxId, consecutiveFailures, ex.Message);
            }
            finally
            {
                session.IsTelemetryStreamActive = false;
            }

            if (watcherToken.IsCancellationRequested)
            {
                break;
            }

            int delayMs = consecutiveFailures switch
            {
                <= 0 => 500,
                1 => 750,
                2 => 1500,
                3 => 3000,
                _ => 5000,
            };

            try
            {
                await Task.Delay(delayMs, watcherToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    internal void OnHostVpnNetworkEvent(string sandboxId, TelemetryNetworkEvent ev)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || ev is null)
        {
            return;
        }

        // Always drop OS multicast/broadcast/discovery noise (224.0.0.0/4, 239.x, SSDP, LLMNR,
        // mDNS, NetBIOS, DHCP) before persisting so the Behavior Graph and Network tab stay clean.
        if (IsOsDiscoveryOrBroadcastNoiseNetworkEvent(ev))
        {
            return;
        }

        if (!_runningSessions.TryGetValue(sandboxId, out ActiveSandboxSession? session) || session is null)
        {
            return;
        }

        bool isOsBackgroundNoise = IsOsNoiseNetworkEvent(ev);

        // Always persist host-blocked VPN policy drops, and feed non-OS-noise allowed/failed VPN
        // egress into detection regardless of GuestAgentHealth (deduplicated per 5-second window
        // per (protocol, remoteIp, remotePort, domain) to avoid event spam).
        if (ev.IsBlocked)
        {
            InvokeHostNetworkEventSinkBestEffort(sandboxId, ev);
        }
        else if (!isOsBackgroundNoise && session.ShouldEmitAllowedHostVpnEvent(ev))
        {
            InvokeHostNetworkEventSinkBestEffort(sandboxId, ev);
        }

        if (!isOsBackgroundNoise)
        {
            _ = session.IncrementHostNetworkObservedCount();
            bool isUserEgressProtocol = string.Equals(ev.Protocol, "TCP", StringComparison.OrdinalIgnoreCase)
                || string.Equals(ev.Protocol, "UDP", StringComparison.OrdinalIgnoreCase);
            bool isByteUpdateSummary = string.Equals(ev.Outcome, "bytes_update", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(ev.DomainName)
                || (isUserEgressProtocol && !isByteUpdateSummary))
            {
                _ = session.IncrementHostUserDomainNetworkObservedCount();
            }
        }
    }

    internal void OnHostWfpBlockedPacket(Guid endpointId, TelemetryNetworkEvent ev)
    {
        if (endpointId == Guid.Empty || ev is null)
        {
            return;
        }

        ActiveSandboxSession? matchedSession = null;
        foreach (ActiveSandboxSession candidate in _runningSessions.Values)
        {
            if (candidate.NetworkEndpoint?.EndpointId == endpointId)
            {
                matchedSession = candidate;
                break;
            }
        }

        if (matchedSession is null)
        {
            return;
        }

        // Suppress alert spam for Layer-2 vSwitch Ethernet drops whose NetEvent header carries
        // no L3 destination ("unknown"); Guest Kernel-Network 28/58, TCPIP 1021, and VPN Bridge
        // remain responsible for detailed IPv6 destination visibility.
        if (IsUnresolvedL2EthernetEndpoint(ev.RemoteEndpoint))
        {
            return;
        }

        // Drop OS multicast/broadcast/local-discovery noise (224.0.0.0/4, 239.x, subnet broadcast
        // NetBIOS 137/138, DHCP 67/68, mDNS 5353, LLMNR 5355, SSDP 1900, WSD 3702, IGMP) so routine
        // Windows background discovery packets do not flood blocked network alerts or the Behavior Graph.
        string? subnetCidr = _hcnNetworkManager.TryGetManagedEndpointSubnet(endpointId);
        if (IsOsDiscoveryOrBroadcastNoiseNetworkEvent(ev, subnetCidr))
        {
            return;
        }

        if (!IsOsNoiseNetworkEvent(ev, subnetCidr))
        {
            InvokeHostNetworkEventSinkBestEffort(matchedSession.SandboxId, ev);
            _ = matchedSession.IncrementHostNetworkObservedCount();
            EvaluateHostWfpBlockedAlert(matchedSession, ev);
        }
    }

    private void EvaluateHostWfpBlockedAlert(ActiveSandboxSession session, TelemetryNetworkEvent ev)
    {
        if (IsUnresolvedL2EthernetEndpoint(ev.RemoteEndpoint))
        {
            return;
        }

        bool isCloudMetadata = IsCanonicalCloudMetadataEndpoint(ev.RemoteEndpoint);
        bool isPrivateIp = IsPrivateRfc1918Endpoint(ev.RemoteEndpoint);
        session.RecordWfpBlockedPacketAndCheckAlert(
            ev.RemoteEndpoint,
            isPrivateIp,
            ev.BytesSent,
            out bool emitBurstSignal,
            out bool emitBreachSignal);

        if (emitBreachSignal)
        {
            InvokeHostSecuritySignalSinkBestEffort(
                session.SandboxId,
                new TelemetrySecuritySignal(
                    Sequence: 0,
                    TimestampUtc: ev.TimestampUtc == default ? DateTimeOffset.UtcNow : ev.TimestampUtc.ToUniversalTime(),
                    SignalCode: "WfpIsolationBreachAttempt",
                    Category: "Network",
                    Severity: isCloudMetadata ? TelemetrySignalSeverity.Critical : TelemetrySignalSeverity.High,
                    TrustLevel: TelemetryTrustLevel.HostVerified,
                    Score: isCloudMetadata ? 95 : 90,
                    Summary: isCloudMetadata
                        ? "Host WFP intercepted a blocked cloud metadata (IMDS) access attempt"
                        : "Host WFP intercepted a blocked isolation breach or covert exfiltration attempt",
                    Detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"protocol={ev.Protocol}, endpoint={ev.RemoteEndpoint}:{ev.RemotePort}, bytesSent={ev.BytesSent}"),
                    ProcessName: null,
                    ProcessId: 0,
                    ProcessStartKey: 0,
                    Source: TelemetrySource.HostAudit));
        }

        if (emitBurstSignal)
        {
            InvokeHostSecuritySignalSinkBestEffort(
                session.SandboxId,
                new TelemetrySecuritySignal(
                    Sequence: 0,
                    TimestampUtc: ev.TimestampUtc == default ? DateTimeOffset.UtcNow : ev.TimestampUtc.ToUniversalTime(),
                    SignalCode: "WfpBlockedBurst",
                    Category: "Network",
                    Severity: TelemetrySignalSeverity.High,
                    TrustLevel: TelemetryTrustLevel.HostVerified,
                    Score: 80,
                    Summary: "Host WFP intercepted a burst of blocked outbound network connections",
                    Detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"protocol={ev.Protocol}, lastEndpoint={ev.RemoteEndpoint}:{ev.RemotePort}"),
                    ProcessName: null,
                    ProcessId: 0,
                    ProcessStartKey: 0,
                    Source: TelemetrySource.HostAudit));
        }
    }

    private static bool IsUnresolvedL2EthernetEndpoint(string? endpoint) =>
        string.IsNullOrWhiteSpace(endpoint)
        || string.Equals(endpoint.Trim(), "unknown", StringComparison.OrdinalIgnoreCase);

    private static bool IsCanonicalCloudMetadataEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        string trimmed = endpoint.Trim();
        if (TelemetryContextRedactor.IsCloudMetadataEndpoint(trimmed))
        {
            return true;
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? parsed))
        {
            if (parsed.IsIPv4MappedToIPv6)
            {
                parsed = parsed.MapToIPv4();
            }

            return TelemetryContextRedactor.IsCloudMetadataEndpoint(parsed.ToString());
        }

        return false;
    }

    internal static bool IsPrivateRfc1918Endpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint) || !IPAddress.TryParse(endpoint.Trim(), out IPAddress? ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!ip.TryWriteBytes(b, out int written) || written != 4)
            {
                return false;
            }

            return b[0] == 10
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 100 && b[1] is >= 64 and <= 127);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> b = stackalloc byte[16];
            return ip.TryWriteBytes(b, out int written)
                && written == 16
                && (b[0] & 0xFE) == 0xFC;
        }

        return false;
    }

    private async Task<bool> IsHcsVmConfirmedRunningAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        if (_isHcsVmRunningOverrideAsync is not null)
        {
            return await _isHcsVmRunningOverrideAsync(session, cancellationToken).ConfigureAwait(false);
        }

        if (session.SystemHandle.IsInvalid || session.SystemHandle.IsClosed)
        {
            return false;
        }

        try
        {
            HcsSystemProperties props = await _hcsComputeManager
                .QueryPropertiesAsync(session.SystemHandle, propertyTypes: null, cancellationToken)
                .ConfigureAwait(false);
            return string.Equals(props.State, "Running", StringComparison.OrdinalIgnoreCase);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    internal async Task EvaluateHostNetworkMismatchAuditAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        if (!session.IsTelemetryEnabled || session.IsTemplateMaintenance || session.IsOsShutdownGraceActive)
        {
            return;
        }

        ulong hcnEgressDeltaBytes = 0;
        if (session.NetworkEndpoint is not null && session.NetworkEndpoint.EndpointId != Guid.Empty)
        {
            HcnEndpointTrafficStats? stats = await _hcnNetworkManager
                .TryQueryEndpointTrafficStatsAsync(session.NetworkEndpoint.EndpointId, cancellationToken)
                .ConfigureAwait(false);
            if (stats is not null)
            {
                hcnEgressDeltaBytes = session.ComputeHcnEgressDeltaBytes(stats.BytesSent);
                long incrementalHcnBytes = session.ComputeIncrementalHcnEgressBytes(stats.BytesSent);
                if (incrementalHcnBytes > 0)
                {
                    long totalHcnBytes = hcnEgressDeltaBytes > (ulong)long.MaxValue
                        ? long.MaxValue
                        : (long)hcnEgressDeltaBytes;
                    InvokeHostHcnEgressSampledBestEffort(session.SandboxId, incrementalHcnBytes, totalHcnBytes);
                }
            }
        }

        long hostObserved = session.HostNetworkObservedCount;
        long hostUserDomainObserved = session.HostUserDomainNetworkObservedCount;

        if (session.AgentHealth != GuestAgentHealth.Healthy)
        {
            bool hasHostObservedTraffic = hostObserved >= NetworkMismatchMinHostEvents
                || hostUserDomainObserved >= NetworkMismatchMinHostUserDomainEvents
                || hcnEgressDeltaBytes >= NetworkMismatchMinHcnEgressBytes;

            if (!hasHostObservedTraffic)
            {
                _ = session.RecordNetworkMismatchObservation(isMismatch: false);
                return;
            }

            if (session.TryMarkNetworkMismatchSignalEmitted())
            {
                HandleTamperDetected(
                    session,
                    signalCode: "TelemetryMismatchTampering",
                    summary: "Host observed network egress while GuestAgent is unhealthy",
                    detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"HostObservedEvents={hostObserved}, HostUserDomainEvents={hostUserDomainObserved}, HcnEgressDeltaBytes={hcnEgressDeltaBytes}, AgentHealth={session.AgentHealth}."),
                    score: 100);
            }

            return;
        }

        TimeSpan uptime = DateTimeOffset.UtcNow - session.CurrentBootStartedAtUtc;

        // Path 1 (VPN / Host-observed user egress): trigger for a healthy sandbox when
        // HostVpnTunnelBridge observes non-OS user egress (>= 2 events) after boot grace while
        // guest-reported network_events remain 0 and all-process kernel ETW NetObs has stalled.
        if (hostUserDomainObserved >= NetworkMismatchMinHostUserDomainEvents)
        {
            if (uptime < s_networkAuditBootGracePeriod)
            {
                return;
            }

            long baselineSequence = session.BaselineGuestNetworkSequence;
            long guestReportedCount = _countGuestNetworkEventsAfterSequence?.Invoke(session.SandboxId, baselineSequence) ?? 0L;
            session.GuestNetworkReportedCount = guestReportedCount;

            // Also check the all-process kernel ETW network/DNS liveness counter reported in GuestAgent
            // health metrics strictly after this boot's host-monotonic BaselineHealthMetricId. In
            // VpnTunnel mode, untracked Windows background services generate host-visible VPN traffic
            // while tracked-PID network_events legitimately stay at 0. Scoping by SQLite auto-increment
            // id avoids guest-vs-host clock skew (e.g. lagging Warm Standby resume clocks) while still
            // preventing boot-1 counters from leaking across persistent sandbox restarts.
            long latestGuestKernelNetObs =
                _getLatestGuestKernelNetworkObservedCount?.Invoke(session.SandboxId, session.BaselineHealthMetricId) ?? 0L;
            bool guestKernelNetObsStalled =
                session.IsGuestKernelNetObsStalled(hostUserDomainObserved, latestGuestKernelNetObs);

            if (guestReportedCount == 0 && guestKernelNetObsStalled)
            {
                int consecutiveMismatches = session.RecordNetworkMismatchObservation(isMismatch: true);
                if (consecutiveMismatches >= 2 && session.TryMarkNetworkMismatchSignalEmitted())
                {
                    HandleTamperDetected(
                        session,
                        signalCode: "TelemetryMismatchTampering",
                        summary: "Host observed user network traffic unreported by GuestAgent ETW",
                        detail: string.Create(
                            CultureInfo.InvariantCulture,
                            $"HostUserDomainEvents={hostUserDomainObserved}, HostObservedEvents={hostObserved}, BaselineGuestNetworkSeq={baselineSequence}, GuestReportedNetworkEventsAfterBaseline=0, LatestGuestKernelNetObs={latestGuestKernelNetObs}."),
                        score: 100);
                }
            }
            else
            {
                _ = session.RecordNetworkMismatchObservation(isMismatch: false);
            }

            return;
        }

        // Path 2 (HCN endpoint modes: InternetOnly / StandardNat / Transparent): enable healthy-mode
        // TelemetryMismatchTampering ONLY on total-boot blindness (latestGuestKernelNetObs == 0
        // absolutely since boot AND uptime >= 60s AND hcnEgressDeltaBytes >= 256 KiB), avoiding
        // any false positives from routine Windows background HCN traffic when ETW is alive.
        NetworkIsolationMode networkMode = session.EffectiveNetwork.Mode;
        bool isHcnEndpointMode = networkMode is NetworkIsolationMode.InternetOnly
            or NetworkIsolationMode.StandardNat
            or NetworkIsolationMode.Transparent;
        if (isHcnEndpointMode
            && _getLatestGuestKernelNetworkObservedCount is not null
            && uptime >= s_healthyHcnTotalBlindnessMinUptime
            && hcnEgressDeltaBytes >= HealthyHcnTotalBlindnessMinEgressBytes)
        {
            long baselineSequence = session.BaselineGuestNetworkSequence;
            long guestReportedCount = _countGuestNetworkEventsAfterSequence?.Invoke(session.SandboxId, baselineSequence) ?? 0L;
            session.GuestNetworkReportedCount = guestReportedCount;

            long latestGuestKernelNetObs =
                _getLatestGuestKernelNetworkObservedCount(session.SandboxId, session.BaselineHealthMetricId);
            if (latestGuestKernelNetObs == 0 && guestReportedCount == 0)
            {
                int consecutiveMismatches = session.RecordNetworkMismatchObservation(isMismatch: true);
                if (consecutiveMismatches >= 2 && session.TryMarkNetworkMismatchSignalEmitted())
                {
                    HandleTamperDetected(
                        session,
                        signalCode: "TelemetryMismatchTampering",
                        summary: "Host observed substantial HCN egress while GuestAgent kernel network ETW reported zero observations since boot",
                        detail: string.Create(
                            CultureInfo.InvariantCulture,
                            $"NetworkMode={networkMode}, HcnEgressDeltaBytes={hcnEgressDeltaBytes}, UptimeSeconds={(long)uptime.TotalSeconds}, BaselineGuestNetworkSeq={baselineSequence}, GuestReportedNetworkEventsAfterBaseline=0, LatestGuestKernelNetObs=0."),
                        score: 100);
                }

                return;
            }
        }

        _ = session.RecordNetworkMismatchObservation(isMismatch: false);
    }

    private void InvokeHostHcnEgressSampledBestEffort(
        string sandboxId,
        long incrementalBytes,
        long totalBytes)
    {
        Action<string, long, long>? callback = OnHostHcnEgressSampled;
        if (callback is null)
        {
            return;
        }

        try
        {
            callback(sandboxId, incrementalBytes, totalBytes);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "host-hcn-egress", ex);
        }
    }

    private void HandleTamperDetected(
        ActiveSandboxSession session,
        string signalCode,
        string summary,
        string detail,
        int score)
    {
        bool newlyTampered = session.AgentHealth != GuestAgentHealth.Tampered;
        session.AgentHealth = GuestAgentHealth.Tampered;
        bool newlyHeld = session.TryActivateForensicHold(detail);

        InvokeHostSecuritySignalSinkBestEffort(
            session.SandboxId,
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: DateTimeOffset.UtcNow,
                SignalCode: signalCode,
                Category: "Tamper",
                Severity: TelemetrySignalSeverity.Critical,
                TrustLevel: TelemetryTrustLevel.HostVerified,
                Score: Math.Clamp(score, 0, 100),
                Summary: summary,
                Detail: detail,
                ProcessName: null,
                ProcessId: 0,
                ProcessStartKey: 0,
                Source: TelemetrySource.HostAudit));

        if (newlyTampered)
        {
            LogHostTamperDetected(_logger, session.SandboxId, session.ComputeSystemId, signalCode, detail);
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.ApiHookTamperDetected", session.Name),
                SandvisorLocalizer.Format("Activity.ApiHookTamperDetectedDetail", detail),
                session.SandboxId,
                titleKey: "Activity.ApiHookTamperDetected",
                titleArgs: [session.Name],
                detailKey: "Activity.ApiHookTamperDetectedDetail",
                detailArgs: [detail],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\nsandboxId={session.SandboxId}\nsignalCode={signalCode}\ndetail={detail}"),
                ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
        }

        if (newlyHeld)
        {
            InvokeForensicHoldActivatedBestEffort(session.SandboxId, detail);
            LogForensicHoldActivated(_logger, session.SandboxId, session.Name, detail);
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Warning,
                SandvisorLocalizer.Format("Activity.ForensicHoldTriggered", session.Name),
                SandvisorLocalizer.Get("Activity.ForensicHoldTriggeredDetail"),
                session.SandboxId,
                titleKey: "Activity.ForensicHoldTriggered",
                titleArgs: [session.Name],
                detailKey: "Activity.ForensicHoldTriggeredDetail",
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\nreason={detail}"),
                ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
        }
    }

    private async Task<(string? HoldDir, string? EmergencyVmrsPath)> TryCaptureEmergencyForensicVmrsBestEffortAsync(
        ActiveSandboxSession session)
    {
        if (!session.CanSaveVmState
            || !HostEnvironmentService.IsRunningElevated()
            || session.SystemHandle.IsInvalid
            || session.SystemHandle.IsClosed
            || !session.TryMarkEmergencyVmrsCaptured())
        {
            return (null, null);
        }

        try
        {
            GuestControlClient.EnsureHostFreeSpaceReserve(
                _configStore.DataRootPath,
                GuestControlClient.MinHostFreeDiskReserveBytes);

            string holdDir = CreateForensicHoldDirectory(session.SandboxId);
            string vmrsPath = Path.Combine(holdDir, "emergency.vmrs");
            await _hcsComputeManager
                .SaveVmStateAsync(
                    session.SystemHandle,
                    session.ComputeSystemId,
                    vmrsPath,
                    profile: null,
                    CancellationToken.None)
                .ConfigureAwait(false);
            LogEmergencyVmrsCaptured(_logger, session.SandboxId, vmrsPath);
            return (holdDir, vmrsPath);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogForensicHoldOperationWarning(_logger, session.SandboxId, "emergency-vmrs-capture", ex);
            return (null, null);
        }
    }

    private async Task CompleteForensicHoldTeardownBestEffortAsync(
        ActiveSandboxSession session,
        bool preserveEphemeralArtifacts,
        string? existingHoldDir,
        string? emergencyVmrsPath)
    {
        // Flush/close SQLite first (deferring final report and keeping runtime state until after
        // post-exit forensic audit commits) so offline queries see clean state.
        await InvokeTelemetrySandboxStoppedBestEffortAsync(
            session.SandboxId,
            deferFinalReport: true,
            clearRuntimeState: false).ConfigureAwait(false);

        // Run best-effort offline VHDX + pure-C# REGF dirty-hive + GuestAgent binary SHA-256 verification.
        if (!string.IsNullOrWhiteSpace(session.VhdxPath)
            && File.Exists(session.VhdxPath)
            && HostEnvironmentService.IsRunningElevated())
        {
            await RunPostExitForensicOfflineAuditBestEffortAsync(session).ConfigureAwait(false);
        }
        else
        {
            await InvokeForensicHoldFinalizeWithoutOfflineAuditBestEffortAsync(session).ConfigureAwait(false);
        }

        // Final post-audit stop: flush any residual host feed, clear detection runtime state
        // (disposing _hostCoalescers timer and removing _pipelines under _ingestLock), and close
        // SQLite BEFORE File.Copy(telemetryDbPath, destDb) so zero handles/timers leak and zero
        // concurrent async backfills mutate the preserved database.
        await InvokeTelemetrySandboxStoppedBestEffortAsync(
            session.SandboxId,
            deferFinalReport: true,
            clearRuntimeState: true).ConfigureAwait(false);

        if (preserveEphemeralArtifacts)
        {
            await PreserveForensicHoldArtifactsBestEffortAsync(session, existingHoldDir, emergencyVmrsPath)
                .ConfigureAwait(false);
        }
    }

    private async Task PreserveForensicHoldArtifactsBestEffortAsync(
        ActiveSandboxSession session,
        string? existingHoldDir,
        string? emergencyVmrsPath)
    {
        try
        {
            string holdDir = !string.IsNullOrWhiteSpace(existingHoldDir) && Directory.Exists(existingHoldDir)
                ? existingHoldDir
                : CreateForensicHoldDirectory(session.SandboxId);

            if (!string.IsNullOrWhiteSpace(session.VhdxPath) && File.Exists(session.VhdxPath))
            {
                string destVhdx = Path.Combine(holdDir, Path.GetFileName(session.VhdxPath));
                File.Move(session.VhdxPath, destVhdx, overwrite: true);
            }

            if (!string.IsNullOrWhiteSpace(session.VmgsPath) && File.Exists(session.VmgsPath))
            {
                string destVmgs = Path.Combine(holdDir, Path.GetFileName(session.VmgsPath));
                File.Move(session.VmgsPath, destVmgs, overwrite: true);
            }

            string telemetryDbPath = SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, session.SandboxId);
            if (File.Exists(telemetryDbPath))
            {
                string destDb = Path.Combine(holdDir, Path.GetFileName(telemetryDbPath));
                File.Copy(telemetryDbPath, destDb, overwrite: true);
            }

            string manifestPath = Path.Combine(holdDir, "forensic-hold.txt");
            string manifest = string.Create(
                CultureInfo.InvariantCulture,
                $"SandboxId={session.SandboxId}\nSandboxName={session.Name}\nCapturedAtUtc={DateTimeOffset.UtcNow:O}\nReason={session.ForensicHoldReason ?? "Tamper detected"}\nEmergencyVmrs={emergencyVmrsPath ?? "(none)"}\n");
            await File.WriteAllTextAsync(manifestPath, manifest, s_utf8NoBom, CancellationToken.None)
                .ConfigureAwait(false);

            EnforceForensicHoldQuota(Path.Combine(_configStore.DataRootPath, ForensicHoldDirectoryName));
            LogForensicHoldPreserved(_logger, session.SandboxId, holdDir);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogForensicHoldOperationWarning(_logger, session.SandboxId, "preserve-artifacts", ex);
        }
    }

    private async Task RunPostExitForensicOfflineAuditBestEffortAsync(ActiveSandboxSession session)
    {
        try
        {
            string? expectedAgentSha256 = await _guestControlClient
                .TryGetExpectedHostAgentSha256Async(CancellationToken.None)
                .ConfigureAwait(false);
            string guestAgentServiceName = GuestEnvironmentLayout.ResolveGuestAgentServiceName(session.Template, session.BaseImage);
            string? hookStagingDirectory = session.HookStagingDirectory;
            if (string.IsNullOrWhiteSpace(hookStagingDirectory)
                && session.LifecycleMode == LifecycleMode.Persistent)
            {
                SandboxProfile? persistedProfile = await _configStore
                    .GetSandboxAsync(session.SandboxId, CancellationToken.None)
                    .ConfigureAwait(false);
                hookStagingDirectory = persistedProfile?.HookStagingDirectory;
            }

            IReadOnlyList<string> exclusionPrefixes =
                GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                    session.Template,
                    session.BaseImage,
                    hookStagingDirectory);
            Dictionary<string, CopiedInBaselineEntry>? copiedInBaselineFiles =
                _tryGetCopiedInBaselineFiles?.Invoke(session.SandboxId);

            OfflineDiffResult diff = await _vhdxOfflineDiffer.ScanVhdxDiffAsync(
                activeVhdxPath: session.VhdxPath,
                templateVhdxPath: session.Template?.VhdxPath,
                createdAfterUtc: session.StartedAtUtc,
                additionalExcludedPrefixes: exclusionPrefixes,
                copiedInBaselineFiles: copiedInBaselineFiles,
                guestAgentExecutablePath: session.GuestAgentExecutablePath,
                expectedGuestAgentSha256: expectedAgentSha256,
                guestAgentServiceName: guestAgentServiceName,
                includeRegistryDiff: true,
                offlineSignatureInspector: _offlineDiskSignatureInspector,
                offlineStaticInspector: _offlineDiskStaticInspector,
                cancellationToken: CancellationToken.None).ConfigureAwait(false);

            if (diff.GuestAgentBinaryTampered)
            {
                InvokeHostSecuritySignalSinkBestEffort(
                    session.SandboxId,
                    new TelemetrySecuritySignal(
                        Sequence: 0,
                        TimestampUtc: DateTimeOffset.UtcNow,
                        SignalCode: "GuestAgentBinaryTamperedOnDisk",
                        Category: "Tamper",
                        Severity: TelemetrySignalSeverity.Critical,
                        TrustLevel: TelemetryTrustLevel.HostVerified,
                        Score: 100,
                        Summary: "GuestAgent executable tampered or missing on offline sandbox disk",
                        Detail: diff.GuestAgentBinaryTamperDetail,
                        ProcessName: null,
                        ProcessId: 0,
                        ProcessStartKey: 0,
                        Source: TelemetrySource.HostAudit));
            }

            // Emit OfflinePersistenceMismatch strictly for non-agent-service offline persistence
            // mutations that were never reported by live kernel ETW (GuestAgentServiceTampered is
            // already attributed to SV.Host.Agent.ServiceTampered via DetectionEventAdapter).
            if (diff.RegistryChanges is { Count: > 0 })
            {
                List<OfflineRegistryDiffEntry> persistenceEntries = diff.RegistryChanges
                    .Where(static e => e.IsPersistence && !e.IsAgentServiceTamper && e.Action is "Added" or "Modified" or "Deleted")
                    .ToList();
                if (persistenceEntries.Count > 0)
                {
                    int unreportedRegCount = _countUnreportedOfflineRegistryPersistence?.Invoke(session.SandboxId, persistenceEntries)
                        ?? persistenceEntries.Count;
                    if (unreportedRegCount > 0)
                    {
                        string detail = string.Create(
                            CultureInfo.InvariantCulture,
                            $"Detected {unreportedRegCount} unreported offline registry persistence change(s) out of {persistenceEntries.Count} candidate(s) (first: {persistenceEntries[0].Action} {persistenceEntries[0].KeyPath}\\{persistenceEntries[0].ValueName ?? "(Key)"}).");

                        InvokeHostSecuritySignalSinkBestEffort(
                            session.SandboxId,
                            new TelemetrySecuritySignal(
                                Sequence: 0,
                                TimestampUtc: DateTimeOffset.UtcNow,
                                SignalCode: "OfflinePersistenceMismatch",
                                Category: "Persistence",
                                Severity: TelemetrySignalSeverity.High,
                                TrustLevel: TelemetryTrustLevel.HostVerified,
                                Score: 85,
                                Summary: "Offline registry hive audit detected unreported persistence changes",
                                Detail: detail,
                                ProcessName: null,
                                ProcessId: 0,
                                ProcessStartKey: 0,
                                Source: TelemetrySource.HostAudit));
                    }
                }
            }

            if (diff.Files.Count > 0)
            {
                // Restrict SilentArtifactMismatchTampering to high-signal executable, script, or
                // persistence artifacts so routine untracked Windows OS writes (cache/housekeeping
                // files like SA.DAT or AppData\Local\Microsoft) do not fabricate Critical tamper alerts.
                List<TelemetryFileEvent> highSignalFiles = FilterHighSignalOfflineArtifacts(diff.Files);
                if (highSignalFiles.Count > 0)
                {
                    int unreportedCount = _countUnreportedOfflineFiles?.Invoke(session.SandboxId, highSignalFiles)
                        ?? highSignalFiles.Count;
                    if (unreportedCount > 0)
                    {
                        InvokeHostSecuritySignalSinkBestEffort(
                            session.SandboxId,
                            new TelemetrySecuritySignal(
                                Sequence: 0,
                                TimestampUtc: DateTimeOffset.UtcNow,
                                SignalCode: "SilentArtifactMismatchTampering",
                                Category: "Tamper",
                                Severity: TelemetrySignalSeverity.Critical,
                                TrustLevel: TelemetryTrustLevel.HostVerified,
                                Score: 95,
                                Summary: "Offline VHDX diff detected disk artifacts never reported by GuestAgent telemetry",
                                Detail: string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"Offline diff found {unreportedCount} unreported high-signal file(s) out of {highSignalFiles.Count} candidate(s) (sample: {highSignalFiles[0].Path})."),
                                ProcessName: null,
                                ProcessId: 0,
                                ProcessStartKey: 0,
                                Source: TelemetrySource.HostAudit));
                    }
                }
            }

            // Strictly AFTER offline VHDX/Hive audit finishes, feed diff (disk.file + entropy + disk.registry)
            // into Asta/Julius, recompute final_safety_score, and persist the ForensicHoldFinal report.
            if (_onForensicOfflineAuditCompleted is not null)
            {
                await _onForensicOfflineAuditCompleted(
                    session.SandboxId,
                    session.Name,
                    session.IsTemplateMaintenance ? null : session.OwnerSid,
                    diff,
                    CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogForensicHoldOperationWarning(_logger, session.SandboxId, "offline-forensic-audit", ex);
            await InvokeForensicHoldFinalizeWithoutOfflineAuditBestEffortAsync(session).ConfigureAwait(false);
        }
    }

    internal string CreateForensicHoldDirectory(string sandboxId)
    {
        string forensicRoot = Path.Combine(_configStore.DataRootPath, ForensicHoldDirectoryName);
        _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            forensicRoot,
            quarantineUntrustedExisting: false,
            takeOwnershipIfExistingRealDirectory: false);
        Directory.CreateDirectory(forensicRoot);

        EnforceForensicHoldQuota(forensicRoot, reserveSlotForIncoming: true);

        string safeId = DiagnosticLogPaths.SanitizeFileToken(sandboxId, "sandbox");
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        string holdDir = Path.Combine(forensicRoot, $"{safeId}-{stamp}");
        Directory.CreateDirectory(holdDir);
        return holdDir;
    }

    internal static void EnforceForensicHoldQuota(string forensicRoot, bool reserveSlotForIncoming = false)
    {
        if (string.IsNullOrWhiteSpace(forensicRoot) || !Directory.Exists(forensicRoot))
        {
            return;
        }

        int maxAllowedCount = reserveSlotForIncoming ? Math.Max(0, MaxForensicHoldEntries - 1) : MaxForensicHoldEntries;
        try
        {
            var entries = new List<(string DirPath, DateTime CreatedUtc, long SizeBytes)>();
            long totalBytes = 0;

            foreach (string dir in Directory.EnumerateDirectories(forensicRoot))
            {
                if (DirectoryAclHelper.IsDirectoryReparsePoint(dir))
                {
                    continue;
                }

                long dirBytes = ComputeDirectorySizeSafe(dir);
                DateTime createdUtc = Directory.GetCreationTimeUtc(dir);
                entries.Add((dir, createdUtc, dirBytes));
                totalBytes += dirBytes;
            }

            if (entries.Count <= maxAllowedCount && totalBytes <= MaxForensicHoldTotalBytes)
            {
                return;
            }

            // Oldest first eviction.
            entries.Sort(static (left, right) => left.CreatedUtc.CompareTo(right.CreatedUtc));

            int remaining = entries.Count;
            for (int i = 0; i < entries.Count; i++)
            {
                if (remaining <= maxAllowedCount && totalBytes <= MaxForensicHoldTotalBytes)
                {
                    break;
                }

                try
                {
                    Directory.Delete(entries[i].DirPath, recursive: true);
                    totalBytes = Math.Max(0L, totalBytes - entries[i].SizeBytes);
                    remaining--;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Skip locked hold directory; retry on next quota pass.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort forensic hold quota enforcement.
        }
    }

    private static long ComputeDirectorySizeSafe(string dirPath)
    {
        long total = 0;
        try
        {
            var options = new EnumerationOptions
            {
                AttributesToSkip = FileAttributes.ReparsePoint,
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
            };
            foreach (string file in Directory.EnumerateFiles(dirPath, "*", options))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if ((fi.Attributes & FileAttributes.ReparsePoint) == 0)
                    {
                        total += Math.Max(0L, fi.Length);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return total;
    }

    internal static bool IsOsDiscoveryOrBroadcastNoiseNetworkEvent(
        TelemetryNetworkEvent ev,
        string? sandboxSubnetCidr = null)
    {
        if (ev is null)
        {
            return false;
        }

        // Explicitly exempt cloud instance metadata endpoints (169.254.169.254, 169.254.170.2,
        // fd00:ec2::254) from the 169.254.0.0/16 APIPA noise filter so IMDS probes are never dropped.
        if (IsCanonicalCloudMetadataEndpoint(ev.RemoteEndpoint))
        {
            return false;
        }

        if (string.Equals(ev.Protocol, "IGMP", StringComparison.OrdinalIgnoreCase)
            || string.Equals(ev.Protocol, "ICMPv6", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(ev.RemoteEndpoint))
        {
            string ep = ev.RemoteEndpoint.Trim();
            if (IPAddress.TryParse(ep, out IPAddress? ip))
            {
                if (ip.IsIPv4MappedToIPv6)
                {
                    ip = ip.MapToIPv4();
                }

                if (TelemetryContextRedactor.IsCloudMetadataEndpoint(ip.ToString()))
                {
                    return false;
                }

                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    Span<byte> b = stackalloc byte[4];
                    if (ip.TryWriteBytes(b, out int written) && written == 4)
                    {
                        uint addr = BinaryPrimitives.ReadUInt32BigEndian(b);
                        // 0.0.0.0/8, 127.0.0.0/8 (loopback), 169.254.0.0/16 (APIPA),
                        // 224.0.0.0/4 (multicast 224.x-239.x), 240.0.0.0/4 (reserved & 255.255.255.255 broadcast).
                        if (b[0] is 0 or 127
                            || (b[0] == 169 && b[1] == 254)
                            || (b[0] & 0xF0) == 0xE0
                            || (b[0] & 0xF0) == 0xF0)
                        {
                            return true;
                        }

                        if (!string.IsNullOrWhiteSpace(sandboxSubnetCidr)
                            && TryComputeIpv4BroadcastAddress(sandboxSubnetCidr, out uint broadcastAddr)
                            && addr == broadcastAddr)
                        {
                            return true;
                        }
                    }
                }
                else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    if (IPAddress.IPv6Any.Equals(ip)
                        || IPAddress.IPv6Loopback.Equals(ip)
                        || ip.IsIPv6LinkLocal
                        || ip.IsIPv6Multicast)
                    {
                        return true;
                    }
                }
            }
            else if (ep.Equals("255.255.255.255", StringComparison.Ordinal)
                || ep.StartsWith("127.", StringComparison.Ordinal)
                || ep.Equals("::1", StringComparison.Ordinal)
                || ep.StartsWith("169.254.", StringComparison.Ordinal)
                || ep.StartsWith("224.", StringComparison.Ordinal)
                || ep.StartsWith("239.", StringComparison.Ordinal)
                || ep.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase)
                || ep.StartsWith("ff", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsOsNoiseNetworkEvent(
        TelemetryNetworkEvent ev,
        string? sandboxSubnetCidr = null)
    {
        if (IsOsDiscoveryOrBroadcastNoiseNetworkEvent(ev, sandboxSubnetCidr))
        {
            return true;
        }

        // Unicast UDP 123 (Windows NTP time sync) is OS background noise for audit counting,
        // without hiding blocked outbound/LAN probes on port 123 or any TCP traffic.
        if (!ev.IsBlocked
            && string.Equals(ev.Protocol, "UDP", StringComparison.OrdinalIgnoreCase)
            && ev.RemotePort == 123)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(ev.DomainName))
        {
            string domain = ev.DomainName.Trim().TrimEnd('.');
            if (domain.Equals("msftconnecttest.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".msftconnecttest.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("msftncsi.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".msftncsi.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("time.windows.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("windowsupdate.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".windowsupdate.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".update.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".dl.delivery.mp.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("licensing.mp.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("storeedgefd.dsx.mp.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".storeedgefd.dsx.mp.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith(".events.data.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("wdcp.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("wdcpalt.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("oneocsp.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("crl.microsoft.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("ocsp.digicert.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("ocsp.sectigo.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("crt.sectigo.com", StringComparison.OrdinalIgnoreCase)
                || domain.Equals("wpad", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryComputeIpv4BroadcastAddress(string cidr, out uint broadcastAddr)
    {
        broadcastAddr = 0u;
        int slash = cidr.IndexOf('/');
        if (slash <= 0 || slash >= cidr.Length - 1)
        {
            return false;
        }

        if (!IPAddress.TryParse(cidr.AsSpan(0, slash), out IPAddress? networkIp)
            || networkIp.AddressFamily != AddressFamily.InterNetwork
            || !int.TryParse(cidr.AsSpan(slash + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out int prefixLen)
            || prefixLen is < 1 or > 30)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        if (!networkIp.TryWriteBytes(bytes, out int written) || written != 4)
        {
            return false;
        }

        uint ipVal = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        uint hostMask = prefixLen == 32 ? 0u : (0xFFFF_FFFFu >> prefixLen);
        broadcastAddr = ipVal | hostMask;
        return true;
    }

    private static List<TelemetryFileEvent> FilterHighSignalOfflineArtifacts(
        IReadOnlyList<TelemetryFileEvent> files)
    {
        var result = new List<TelemetryFileEvent>();
        for (int i = 0; i < files.Count; i++)
        {
            TelemetryFileEvent file = files[i];
            if (IsHighSignalOfflineArtifactPath(file.Path))
            {
                result.Add(file);
            }
        }

        return result;
    }

    internal static bool IsHighSignalOfflineArtifactPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized = path.Replace('/', '\\').Trim();
        string rooted = normalized.StartsWith('\\') ? normalized : string.Concat(@"\", normalized);
        if (rooted.Contains(@"\Windows\System32\Tasks\", StringComparison.OrdinalIgnoreCase)
            || rooted.Contains(@"\Windows\System32\drivers\", StringComparison.OrdinalIgnoreCase)
            || rooted.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string ext = Path.GetExtension(normalized);
        return ext.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".sys", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".scr", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".com", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".msi", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".vbs", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".js", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".hta", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase);
    }

    private void InvokeHostNetworkEventSinkBestEffort(string sandboxId, TelemetryNetworkEvent ev)
    {
        try
        {
            _recordHostNetworkEvent?.Invoke(sandboxId, ev);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "host-network-event", ex);
        }
    }

    private void InvokeHostSecuritySignalSinkBestEffort(string sandboxId, TelemetrySecuritySignal signal)
    {
        try
        {
            _recordHostSecuritySignal?.Invoke(sandboxId, signal);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "host-security-signal", ex);
        }
    }

    private void RecordGuestAgentRecoveredActivity(
        ActiveSandboxSession session,
        bool restarted,
        string? agentInstanceId)
    {
        _activityLog?.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            SandvisorLocalizer.Format("Activity.GuestAgentRecovered", session.Name),
            SandvisorLocalizer.Get("Activity.GuestAgentRecoveredDetail"),
            session.SandboxId,
            titleKey: "Activity.GuestAgentRecovered",
            titleArgs: [session.Name],
            detailKey: "Activity.GuestAgentRecoveredDetail",
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\nsandboxId={session.SandboxId}\nrestarted={restarted}\nagentInstanceId={agentInstanceId ?? "(none)"}"),
            ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);
    }

    private void InvokeTelemetryCleanupBestEffort(string sandboxId)
    {
        try
        {
            _onSandboxTelemetryCleanup?.Invoke(sandboxId);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Best-effort cleanup of ephemeral telemetry database on teardown.
            LogTelemetryCleanupWarning(_logger, sandboxId, ex);
        }
    }

    private void InvokeTelemetryArchiveBestEffort(ActiveSandboxSession session)
    {
        try
        {
            _onSandboxTelemetryArchive?.Invoke(new TelemetryArchiveMetadata(
                SandboxId: session.SandboxId,
                SandboxName: session.Name,
                LifecycleMode: session.LifecycleMode,
                OwnerSid: session.OwnerSid,
                TemplateName: session.Template?.Name,
                LaunchTargetPath: session.LaunchTargetPath,
                LaunchTargetIsDirectory: session.LaunchTargetIsDirectory == true,
                StartedAtUtc: session.StartedAtUtc,
                ArchivedAtUtc: DateTimeOffset.UtcNow,
                IsMonitoringEnabled: session.IsTelemetryEnabled,
                IsForensicHold: session.IsForensicHoldActive));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, session.SandboxId, "archive", ex);
        }
    }

    private async Task InvokeTelemetrySandboxStoppedBestEffortAsync(
        string sandboxId,
        bool deferFinalReport = false,
        bool clearRuntimeState = true)
    {
        try
        {
            if (_onSandboxStoppedAsync is not null)
            {
                await _onSandboxStoppedAsync(sandboxId, deferFinalReport, clearRuntimeState, CancellationToken.None)
                    .ConfigureAwait(false);
            }
            else
            {
                _onSandboxStopped?.Invoke(sandboxId);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "stopped", ex);
        }
    }

    private void InvokeFlushDetectionStateForSaveStateBestEffort(string sandboxId)
    {
        try
        {
            _onFlushDetectionStateForSaveState?.Invoke(sandboxId);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "flush-save-state", ex);
        }
    }

    private void InvokeForensicHoldActivatedBestEffort(string sandboxId, string? reason)
    {
        try
        {
            _onForensicHoldActivated?.Invoke(sandboxId, reason);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "forensic-hold-activated", ex);
        }
    }

    private async Task InvokeForensicHoldFinalizeWithoutOfflineAuditBestEffortAsync(ActiveSandboxSession session)
    {
        if (_onForensicHoldFinalizeWithoutOfflineAudit is null)
        {
            return;
        }

        try
        {
            await _onForensicHoldFinalizeWithoutOfflineAudit(
                session.SandboxId,
                session.Name,
                session.IsTemplateMaintenance ? null : session.OwnerSid,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, session.SandboxId, "forensic-hold-finalize", ex);
        }
    }

    private void InvokeTelemetryAgentRestartedBestEffort(string sandboxId, string? newAgentInstanceId)
    {
        try
        {
            _onAgentRestarted?.Invoke(sandboxId, newAgentInstanceId);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "agent-restarted", ex);
        }
    }

    private void InvokeTelemetryCopiedInFilesBestEffort(
        string sandboxId,
        string? sandboxName,
        string? ownerSid,
        IReadOnlyList<CopiedInBaselineFile> files)
    {
        try
        {
            _onCopiedInFilesRecorded?.Invoke(sandboxId, sandboxName, ownerSid, files);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "copied-in-files", ex);
        }
    }

    [LoggerMessage(
        EventId = 2008,
        Level = LogLevel.Information,
        Message = "Sandbox {SandboxId} started (vm={ComputeSystemId}, mode={LifecycleMode}, fromStandby={FromStandby}, rdpPort={LocalPort}).")]
    private static partial void LogSandboxStarted(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        LifecycleMode lifecycleMode,
        bool fromStandby,
        int localPort);

    [LoggerMessage(
        EventId = 2009,
        Level = LogLevel.Information,
        Message = "Sandbox {SandboxId} stopped (mode={LifecycleMode}).")]
    private static partial void LogSandboxStopped(ILogger logger, string sandboxId, LifecycleMode lifecycleMode);

    [LoggerMessage(
        EventId = 2010,
        Level = LogLevel.Information,
        Message = "Guest process tree exited in sandbox {SandboxId} (mode={LifecycleMode}); initiating automatic teardown.")]
    private static partial void LogProcessTreeExited(ILogger logger, string sandboxId, LifecycleMode lifecycleMode);

    private void RecordExternalVmExit(ActiveSandboxSession session, string? exitEventData)
    {
        string summary = string.IsNullOrWhiteSpace(exitEventData)
            ? "none"
            : DiagnosticExceptionFormatter.TruncateSingleLine(exitEventData, 1024);

        bool looksAbnormal = !string.IsNullOrWhiteSpace(exitEventData)
            && (exitEventData.Contains("Error", StringComparison.OrdinalIgnoreCase)
                || exitEventData.Contains("Crash", StringComparison.OrdinalIgnoreCase)
                || exitEventData.Contains("Fault", StringComparison.OrdinalIgnoreCase)
                || exitEventData.Contains("Unexpected", StringComparison.OrdinalIgnoreCase));

        if (looksAbnormal)
        {
            LogVmExitedExternallyAbnormal(_logger, session.SandboxId, session.ComputeSystemId, summary);
        }
        else
        {
            LogVmExitedExternally(_logger, session.SandboxId, session.ComputeSystemId, summary);
        }
    }

    [LoggerMessage(
        EventId = 2011,
        Level = LogLevel.Information,
        Message = "Sandbox {SandboxId} VM {ComputeSystemId} exited externally (exitData={ExitData}); cleaning up resources.")]
    private static partial void LogVmExitedExternally(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string exitData);

    [LoggerMessage(
        EventId = 2049,
        Level = LogLevel.Warning,
        Message = "Sandbox {SandboxId} VM {ComputeSystemId} exited externally with abnormal HCS payload (exitData={ExitData}); cleaning up resources.")]
    private static partial void LogVmExitedExternallyAbnormal(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string exitData);

    [LoggerMessage(
        EventId = 2068,
        Level = LogLevel.Information,
        Message = "VM {ComputeSystemId} of sandbox {SandboxId} ended.")]
    private static partial void LogVmEnded(ILogger logger, string computeSystemId, string sandboxId);

    [LoggerMessage(
        EventId = 2069,
        Level = LogLevel.Error,
        Message = "VM {ComputeSystemId} of sandbox {SandboxId} did not end and still uses memory; trying again in the background.")]
    private static partial void LogVmDidNotEnd(
        ILogger logger,
        string computeSystemId,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2012,
        Level = LogLevel.Warning,
        Message = "Graceful shutdown timed out for VM {ComputeSystemId}; terminating compute system.")]
    private static partial void LogGracefulShutdownTimeout(ILogger logger, string computeSystemId);

    [LoggerMessage(
        EventId = 2013,
        Level = LogLevel.Warning,
        Message = "Graceful shutdown failed for VM {ComputeSystemId}; falling back to terminate.")]
    private static partial void LogGracefulShutdownFallback(ILogger logger, string computeSystemId, Exception exception);

    [LoggerMessage(
        EventId = 2014,
        Level = LogLevel.Warning,
        Message = "Lifecycle watcher for sandbox {SandboxId} encountered an error.")]
    private static partial void LogWatcherError(ILogger logger, string sandboxId, Exception exception);

    [LoggerMessage(
        EventId = 2015,
        Level = LogLevel.Warning,
        Message = "Error stopping sandbox {SandboxId} during service shutdown.")]
    private static partial void LogShutdownCleanupError(ILogger logger, string sandboxId, Exception exception);

    [LoggerMessage(
        EventId = 2021,
        Level = LogLevel.Warning,
        Message = "GuestAgent upgrade check did not complete for sandbox {SandboxId} (vm={RuntimeVmId}, target=v{ExpectedVersion}); continuing with existing agent.")]
    private static partial void LogGuestAgentUpgradeIncomplete(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId,
        string expectedVersion);

    [LoggerMessage(
        EventId = 2022,
        Level = LogLevel.Warning,
        Message = "No partitionable host GPUs found for sandbox {SandboxId} (requested={RequestedGpuMode}); degrading to software rendering without GPU-PV.")]
    private static partial void LogColdBootGpuDegraded(
        ILogger logger,
        string sandboxId,
        GpuMode requestedGpuMode);

    [LoggerMessage(
        EventId = 2040,
        Level = LogLevel.Warning,
        Message = "Failed to build shared read-only GPU driver cache VHDX for sandbox {SandboxId}; degrading to software rendering.")]
    private static partial void LogGpuCacheBuildFailed(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2041,
        Level = LogLevel.Information,
        Message = "GPU-PV verified inside sandbox {SandboxId} (vm={ComputeSystemId}): {Detail}.")]
    private static partial void LogGpuPvVerified(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string detail);

    [LoggerMessage(
        EventId = 2042,
        Level = LogLevel.Warning,
        Message = "GPU-PV verification did not confirm ready vrd.inf inside sandbox {SandboxId} (vm={ComputeSystemId}): {Detail}.")]
    private static partial void LogGpuPvVerifyIncomplete(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string detail);

    [LoggerMessage(
        EventId = 2043,
        Level = LogLevel.Warning,
        Message = "GPU-PV runtime bring-up failed for sandbox {SandboxId} (vm={ComputeSystemId}); continuing with software rendering.")]
    private static partial void LogGpuBringUpDegraded(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2044,
        Level = LogLevel.Debug,
        Message = "Best-effort dangling HostDriverStore cleanup skipped for GPU-OFF sandbox {SandboxId}.")]
    private static partial void LogGpuCleanupBestEffortWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2023,
        Level = LogLevel.Warning,
        Message = "Saved-state restore failed for sandbox {SandboxId} (vm={ComputeSystemId}, path={SavedStatePath}); clearing stale saved state and retrying cold boot.")]
    private static partial void LogSavedStateRestoreFallback(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string savedStatePath,
        Exception exception);

    [LoggerMessage(
        EventId = 2024,
        Level = LogLevel.Debug,
        Message = "Booting sandbox {SandboxId} (vm={ComputeSystemId}, fromStandby={FromStandby}, restoreSavedState={RestoreSavedState}, network={NetworkMode}, gpu={EffectiveGpuMode}, hasGpuPv={HasGpuPv}, plan9Mounts={MountCount}, copies={CopyCount}).")]
    private static partial void LogSandboxBootPlan(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        bool fromStandby,
        bool restoreSavedState,
        NetworkIsolationMode networkMode,
        GpuMode effectiveGpuMode,
        bool hasGpuPv,
        int mountCount,
        int copyCount);

    [LoggerMessage(
        EventId = 2025,
        Level = LogLevel.Error,
        Message = "Sandbox launch failed for {SandboxId} ('{SandboxName}', bootPath={BootPath}).")]
    private static partial void LogSandboxLaunchFailed(
        ILogger logger,
        string sandboxId,
        string sandboxName,
        string bootPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2026,
        Level = LogLevel.Error,
        Message = "Template maintenance failed for template {TemplateId} ('{TemplateName}').")]
    private static partial void LogTemplateMaintenanceFailed(
        ILogger logger,
        string templateId,
        string templateName,
        Exception exception);

    [LoggerMessage(
        EventId = 2027,
        Level = LogLevel.Error,
        Message = "Saving VM state failed for sandbox {SandboxId} (path='{SaveStatePath}').")]
    private static partial void LogSaveStateFailed(
        ILogger logger,
        string sandboxId,
        string saveStatePath,
        Exception exception);

    [LoggerMessage(
        EventId = 2028,
        Level = LogLevel.Warning,
        Message = "Failed to terminate VM {ComputeSystemId} during launch rollback for sandbox {SandboxId}.")]
    private static partial void LogLaunchRollbackTerminateWarning(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2029,
        Level = LogLevel.Warning,
        Message = "Warm standby reconciliation after maintenance teardown for '{SandboxId}' failed.")]
    private static partial void LogMaintenanceReconcileWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2030,
        Level = LogLevel.Warning,
        Message = "Best-effort template sealing failed after maintenance stop for '{TemplateId}'.")]
    private static partial void LogMaintenanceSealBestEffortFailed(
        ILogger logger,
        string templateId,
        Exception exception);

    [LoggerMessage(
        EventId = 2070,
        Level = LogLevel.Warning,
        Message = "Reading software from the disk of template '{TemplateId}' failed.")]
    private static partial void LogTemplateDiskCheckFailed(
        ILogger logger,
        string templateId,
        Exception exception);

    [LoggerMessage(
        EventId = 2071,
        Level = LogLevel.Warning,
        Message = "Windows no longer lists VM {ComputeSystemId} of sandbox {SandboxId}, but '{VhdxPath}' is still in use. If this lasts, only a restart of the PC frees it.")]
    private static partial void LogLeftoverVmHoldsDisk(
        ILogger logger,
        string computeSystemId,
        string sandboxId,
        string vhdxPath);

    [LoggerMessage(
        EventId = 2031,
        Level = LogLevel.Warning,
        Message = "Timed out waiting for exclusive VHDX access on '{VhdxPath}' (template='{TemplateName}').{ActiveVmDetail}")]
    private static partial void LogVhdxExclusiveAccessTimedOut(
        ILogger logger,
        string vhdxPath,
        string templateName,
        string activeVmDetail);

    [LoggerMessage(
        EventId = 2032,
        Level = LogLevel.Debug,
        Message = "Failed to enumerate active HCS compute systems while diagnosing lock on '{VhdxPath}'.")]
    private static partial void LogVhdxLockEnumerationFailed(
        ILogger logger,
        string vhdxPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2033,
        Level = LogLevel.Debug,
        Message = "Reused running sandbox {SandboxId} (vm={ComputeSystemId}) for {TargetCount} target(s).")]
    private static partial void LogSessionReused(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        int targetCount);

    [LoggerMessage(
        EventId = 2034,
        Level = LogLevel.Warning,
        Message = "Telemetry poll for running sandbox {SandboxId} failed.")]
    private static partial void LogTelemetryPollWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2035,
        Level = LogLevel.Warning,
        Message = "Ephemeral telemetry cleanup failed for sandbox {SandboxId}.")]
    private static partial void LogTelemetryCleanupWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2073,
        Level = LogLevel.Warning,
        Message = "New sandbox {SandboxId} could not be removed from the list after its app was not found.")]
    private static partial void LogNewSandboxCleanupWarning(
        ILogger logger,
        string sandboxId,
        Exception exception);

    [LoggerMessage(
        EventId = 2036,
        Level = LogLevel.Warning,
        Message = "Best-effort HCN endpoint deletion failed for endpoint {EndpointId}.")]
    private static partial void LogEndpointDeleteWarning(
        ILogger logger,
        Guid endpointId,
        Exception exception);

    [LoggerMessage(
        EventId = 2037,
        Level = LogLevel.Debug,
        Message = "Persisted GuestAgent diagnostics for sandbox {SandboxId} (reason={Reason}, path='{LogPath}', chars={CharCount}).")]
    private static partial void LogGuestDiagnosticsPersisted(
        ILogger logger,
        string sandboxId,
        string reason,
        string logPath,
        int charCount);

    [LoggerMessage(
        EventId = 2038,
        Level = LogLevel.Warning,
        Message = "Failed to pull GuestAgent diagnostics for sandbox {SandboxId} (vm={RuntimeVmId}, reason={Reason}).")]
    private static partial void LogGuestDiagnosticsPullError(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId,
        string reason,
        Exception exception);

    [LoggerMessage(
        EventId = 2039,
        Level = LogLevel.Warning,
        Message = "Failed to persist GuestAgent diagnostics for sandbox {SandboxId} to '{LogPath}'.")]
    private static partial void LogGuestDiagnosticsPersistFailed(
        ILogger logger,
        string sandboxId,
        string logPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2041,
        Level = LogLevel.Warning,
        Message = "GuestAgent inside sandbox {SandboxId} (vm={ComputeSystemId}) became unresponsive after {ConsecutiveFailures} consecutive probe failure(s).")]
    private static partial void LogGuestAgentUnresponsive(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        int consecutiveFailures);

    [LoggerMessage(
        EventId = 2042,
        Level = LogLevel.Information,
        Message = "GuestAgent inside sandbox {SandboxId} (vm={ComputeSystemId}) recovered (restarted={Restarted}, instanceId={AgentInstanceId}).")]
    private static partial void LogGuestAgentRecovered(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        bool restarted,
        string agentInstanceId);

    [LoggerMessage(
        EventId = 2043,
        Level = LogLevel.Warning,
        Message = "Failed to re-mount Plan 9 share '{AccessName}' at '{MountPoint}' during GuestAgent recovery for sandbox {SandboxId}.")]
    private static partial void LogGuestAgentResyncMountWarning(
        ILogger logger,
        string sandboxId,
        string accessName,
        string mountPoint,
        Exception exception);

    [LoggerMessage(
        EventId = 2045,
        Level = LogLevel.Warning,
        Message = "Telemetry lifecycle hook '{HookName}' failed for sandbox {SandboxId}.")]
    private static partial void LogTelemetryLifecycleHookWarning(
        ILogger logger,
        string sandboxId,
        string hookName,
        Exception exception);

    [LoggerMessage(
        EventId = 2046,
        Level = LogLevel.Warning,
        Message = "Ignoring invalid guest-reported user profile path '{ProfilePath}' for sandbox {SandboxId} (vm={RuntimeVmId}).")]
    private static partial void LogRejectedGuestProfilePath(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId,
        string profilePath);

    [LoggerMessage(
        EventId = 2047,
        Level = LogLevel.Warning,
        Message = "Guest-side defense-in-depth clipboard policy (SCClipLevel) failed to apply for sandbox {SandboxId} (vm={RuntimeVmId}); relying on host ManualClipboardSyncEnabled enforcement.")]
    private static partial void LogGuestClipboardPolicyWarning(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId);

    [LoggerMessage(
        EventId = 2048,
        Level = LogLevel.Warning,
        Message = "GuestAgent restart resync throttled for sandbox {SandboxId} (vm={ComputeSystemId}, candidateInstanceId={CandidateInstanceId}); marking agent unresponsive until stabilized or rate window resets.")]
    private static partial void LogGuestAgentRestartThrottled(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string candidateInstanceId);

    [LoggerMessage(
        EventId = 2049,
        Level = LogLevel.Warning,
        Message = "Unhandled error during sandbox {SandboxId} (vm={ComputeSystemId}) lifecycle watcher iteration; continuing monitoring.")]
    private static partial void LogWatcherIterationWarning(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);

    [LoggerMessage(
        EventId = 2050,
        Level = LogLevel.Information,
        Message = "Sandbox startup timing {SandboxId}: fromStandby={FromStandby}, standbySessionPrimed={StandbySessionPrimed}, totalServiceMs={TotalServiceMs}, gpuMs={GpuMs}, copyMs={CopyMs}.")]
    private static partial void LogSandboxStartupTiming(
        ILogger logger,
        string sandboxId,
        bool fromStandby,
        bool standbySessionPrimed,
        long totalServiceMs,
        long gpuMs,
        long copyMs);

    [LoggerMessage(
        EventId = 2051,
        Level = LogLevel.Error,
        Message = "HostVerified tamper signal '{SignalCode}' triggered for sandbox {SandboxId} (vm={ComputeSystemId}): {Detail}")]
    private static partial void LogHostTamperDetected(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        string signalCode,
        string detail);

    [LoggerMessage(
        EventId = 2052,
        Level = LogLevel.Warning,
        Message = "Forensic hold activated for sandbox {SandboxId} ('{SandboxName}'): {Reason}")]
    private static partial void LogForensicHoldActivated(
        ILogger logger,
        string sandboxId,
        string sandboxName,
        string reason);

    [LoggerMessage(
        EventId = 2053,
        Level = LogLevel.Warning,
        Message = "Ignored untrusted ProcessTreeExited signal from sandbox {SandboxId} (agentHealth={AgentHealth}, forensicHold={ForensicHold}).")]
    private static partial void LogUntrustedProcessTreeExitIgnored(
        ILogger logger,
        string sandboxId,
        GuestAgentHealth agentHealth,
        bool forensicHold);

    [LoggerMessage(
        EventId = 2054,
        Level = LogLevel.Debug,
        Message = "Telemetry push stream disconnected for sandbox {SandboxId} (attempt={Attempt}); reconnecting: {Reason}")]
    private static partial void LogTelemetryStreamReconnect(
        ILogger logger,
        string sandboxId,
        int attempt,
        string reason);

    [LoggerMessage(
        EventId = 2057,
        Level = LogLevel.Information,
        Message = "Preserved forensic hold artifacts for sandbox {SandboxId} at '{HoldDirectory}'.")]
    private static partial void LogForensicHoldPreserved(
        ILogger logger,
        string sandboxId,
        string holdDirectory);

    [LoggerMessage(
        EventId = 2058,
        Level = LogLevel.Information,
        Message = "Captured emergency forensic saved-state (.vmrs) for sandbox {SandboxId} at '{VmrsPath}'.")]
    private static partial void LogEmergencyVmrsCaptured(
        ILogger logger,
        string sandboxId,
        string vmrsPath);

    [LoggerMessage(
        EventId = 2059,
        Level = LogLevel.Warning,
        Message = "Forensic hold step '{Step}' failed for sandbox {SandboxId}.")]
    private static partial void LogForensicHoldOperationWarning(
        ILogger logger,
        string sandboxId,
        string step,
        Exception exception);

    [LoggerMessage(
        EventId = 2060,
        Level = LogLevel.Warning,
        Message = "Skipped API hook binary deployment during {Phase} for sandbox {SandboxId} because GuestAgent is outdated and has not been hot-updated.")]
    private static partial void LogHookBinaryDeploySkippedOutdatedAgent(
        ILogger logger,
        string sandboxId,
        string phase);

    [LoggerMessage(
        EventId = 2061,
        Level = LogLevel.Warning,
        Message = "Failed to apply guest Windows Security policy for sandbox {SandboxId} (vm={RuntimeVmId}).")]
    private static partial void LogGuestWindowsSecurityPolicyWarning(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId);

    [LoggerMessage(
        EventId = 2062,
        Level = LogLevel.Warning,
        Message = "Template for sandbox {SandboxId} (vm={RuntimeVmId}) still has Windows Defender Tamper Protection active; SmartScreen policy was applied, but disabling Defender real-time protection requires a template created with offline Tamper Protection unlock.")]
    private static partial void LogGuestWindowsSecurityTamperProtectionWarning(
        ILogger logger,
        string sandboxId,
        Guid runtimeVmId);
}
