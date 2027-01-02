using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Software;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxRuntimeCoordinator
{
    public async Task<IpcResponse> HandleStartTemplateMaintenanceAsync(
        string requestId,
        string? templateId,
        string? installerPath,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedTemplateId = templateId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedTemplateId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedTemplateId);
        }

        string? normalizedInstallerPath = null;
        if (!string.IsNullOrWhiteSpace(installerPath))
        {
            try
            {
                string fullInstallerPath = SafeHostFileAccess.ValidateCallerHostPathSyntax(installerPath.Trim().Trim('"'));
                bool installerExists = ProcessTokenHelper.RunAsCaller(
                    caller,
                    () => File.Exists(fullInstallerPath) || Directory.Exists(fullInstallerPath));
                if (!installerExists)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TargetNotFound", fullInstallerPath));
                }

                normalizedInstallerPath = Path.TrimEndingDirectorySeparator(fullInstallerPath);
            }
            catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }

        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        const int MaxPrimeWaitRetries = 3;

        for (int attempt = 0; ; attempt++)
        {
            (IpcResponse? response, ActiveSandboxSession? sessionToAwaitPrime) =
                await TryStartTemplateMaintenanceUnderLocksAsync(
                    requestId,
                    trimmedTemplateId,
                    maintenanceSandboxId,
                    normalizedInstallerPath,
                    caller,
                    allowPrimeDeferral: attempt < MaxPrimeWaitRetries,
                    cancellationToken).ConfigureAwait(false);

            if (response is not null)
            {
                return response;
            }

            if (sessionToAwaitPrime is not null)
            {
                await sessionToAwaitPrime.RdpPrimeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                sessionToAwaitPrime.RdpPrimeGate.Release();
                continue;
            }

            throw new InvalidOperationException("Unexpected null response from template maintenance startup.");
        }
    }

    private async Task<(IpcResponse? Response, ActiveSandboxSession? SessionToAwaitPrime)>
        TryStartTemplateMaintenanceUnderLocksAsync(
            string requestId,
            string trimmedTemplateId,
            string maintenanceSandboxId,
            string? normalizedInstallerPath,
            CallerIdentityInfo caller,
            bool allowPrimeDeferral,
            CancellationToken cancellationToken)
    {
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            {
                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, trimmedTemplateId);
                if (template is null)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId),
                        ErrorCode: IpcErrorCodes.NotFound), null);
                }

                BaseImageRecord? baseImage = ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId);
                if (baseImage is null)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format(
                            "ServiceErr.TemplateBaseImageNotFound",
                            template.BaseImageId,
                            template.Name),
                        ErrorCode: IpcErrorCodes.NotFound), null);
                }

                if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", template.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed), null);
                }

                if (_runningSessions.TryGetValue(maintenanceSandboxId, out ActiveSandboxSession? existingMaint))
                {
                    if (!existingMaint.IsTemplateMaintenance)
                    {
                        return (ServiceRequestHelpers.InvalidResourceIdResponse(requestId, maintenanceSandboxId), null);
                    }

                    if (!IsAuthorizedForSession(caller, existingMaint))
                    {
                        return (ServiceRequestHelpers.ElevationRequiredResponse(requestId), null);
                    }

                    if (existingMaint.State == SandboxInstanceState.Restarting)
                    {
                        return (ServiceRequestHelpers.SandboxRestartingResponse(requestId, existingMaint.Name), null);
                    }

                    // Release templateLock and sandboxLock BEFORE awaiting RdpPrimeGate so
                    // CleanupExitedSessionAsync / StopSandbox cannot deadlock waiting for sandboxLock.
                    if (allowPrimeDeferral && existingMaint.RdpPrimeGate.CurrentCount == 0)
                    {
                        return (null, existingMaint);
                    }

                    if (caller.ProcessId > 0
                        && !AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath))
                    {
                        existingMaint.RdpTunnel.AllowProcessId(caller.ProcessId);
                    }

                    // A store job can start the VM without a desktop. Once the desktop opens, the user can install anything.
                    if (template.NeedsSoftwareCheck != true)
                    {
                        template = template with { NeedsSoftwareCheck = true };
                        await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);
                    }

                    string? existingMaintVpnWarning = _vpnManager.EvaluateAndLogAvailabilityWarning(
                        existingMaint.SandboxId,
                        existingMaint.Name,
                        existingMaint.EffectiveNetwork,
                        ownerSid: null);

                    return (new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        LaunchedSandbox: existingMaint.ToRunningInfo(),
                        Template: template,
                        WarningMessage: existingMaintVpnWarning), null);
                }

                if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                        ErrorCode: IpcErrorCodes.Conflict), null);
                }

                if (string.IsNullOrWhiteSpace(template.VhdxPath)
                    || !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath)
                    || !File.Exists(template.VhdxPath))
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath)), null);
                }

                IReadOnlyList<string> dependents = GetDependentSandboxNames(state, template.Id);
                if (dependents.Count > 0)
                {
                    return (new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format(
                            "ServiceErr.TemplateDependentSandboxes",
                            template.Name,
                            string.Join(", ", dependents))), null);
                }

                long maintOpId = _activityLog?.StartOperation(
                    ActivityCategory.Template,
                    SandvisorLocalizer.Format("Activity.MaintenanceStarting", template.Name),
                    SandvisorLocalizer.Get("Activity.MaintenanceStartingDetail"),
                    template.Id,
                    titleKey: "Activity.MaintenanceStarting",
                    titleArgs: [template.Name],
                    detailKey: "Activity.MaintenanceStartingDetail",
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"templateId={template.Id}\nbaseImageId={template.BaseImageId}\nmode=Maintenance\nwasSealed={template.IsSealedReadOnly}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(template.VhdxPath)}\nvhdx={template.VhdxPath}")) ?? 0;

                bool wasSealedReadOnly = template.IsSealedReadOnly;
                bool? neededSoftwareCheck = template.NeedsSoftwareCheck;
                bool persistedUnsealed = false;
                bool unlockedDisk = false;

                try
                {
                    // Persist IsSealedReadOnly = false BEFORE invalidating warm standby so concurrent
                    // WarmStandbyPool.ReconcileAsync calls cannot immediately re-boot a standby VM on this template.
                    if (wasSealedReadOnly)
                    {
                        template = template with
                        {
                            IsSealedReadOnly = false,
                            UpdatedAtUtc = DateTimeOffset.UtcNow,
                        };
                        await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);
                        persistedUnsealed = true;
                    }

                    // Invalidate warm standby BEFORE releasing the read-only lock on the template VHDX.
                    await _warmStandbyPool.InvalidateTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);

                    // Wait for Hyper-V vmwp.exe to finish releasing any read-only parent lock after standby termination.
                    await WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken)
                        .ConfigureAwait(false);

                    template = await TakeMissingDiskSnapshotAsync(template, baseImage, cancellationToken)
                        .ConfigureAwait(false);
                    template = template with { NeedsSoftwareCheck = true };
                    await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);

                    _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
                    unlockedDisk = true;

                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    NetworkProfileConfig maintenanceNetwork = ResolveTemplateMaintenanceNetwork(state.Settings);
                    var maintenanceProfile = new SandboxProfile(
                        Id: maintenanceSandboxId,
                        Name: $"{template.Name} (Editor)",
                        TemplateId: template.Id,
                        LifecycleMode: LifecycleMode.Persistent,
                        ActiveVhdxPath: template.VhdxPath,
                        SavedStateFilePath: null,
                        Resources: new ResourceQuotaSettings(
                            ProcessorCount: Math.Clamp(state.Settings.TemplateProcessorCount, 1, Environment.ProcessorCount),
                            MemoryLimitMb: Math.Clamp(state.Settings.TemplateMemoryLimitMb, 2048, 65536),
                            AllowMemoryOvercommit: true,
                            EnableColdDiscardHint: true),
                        Gpu: new GpuSettings(GpuMode.Disabled),
                        Network: maintenanceNetwork,
                        Redirection: new DeviceRedirectionSettings(
                            Clipboard: state.Settings.TemplateClipboardMode,
                            RedirectAudioOutput: true),
                        SharedFolders: [],
                        Snapshots: [],
                        BorderAccentHex: MaintenanceBorderAccentHex,
                        PinnedOnHome: false,
                        CreatedAtUtc: now,
                        LastUsedAtUtc: now);

                    IReadOnlyList<string> maintenanceTargets = string.IsNullOrWhiteSpace(normalizedInstallerPath)
                        ? []
                        : [normalizedInstallerPath];
                    SandvisorGlobalSettings maintCallerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    string guestDropFolder = SandboxDeliveryPlanner.ResolveGuestDropFolder(
                        maintCallerSettings.DefaultDropLocation,
                        GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage));

                    (ActiveSandboxSession session, GuestLaunchDescriptor launchDescriptor, _, _) = await BootNewSessionAsync(
                        profile: maintenanceProfile,
                        template: template,
                        baseImage: baseImage,
                        targetPaths: maintenanceTargets,
                        arguments: null,
                        guestDropFolder: guestDropFolder,
                        caller: caller,
                        isTemplateMaintenance: true,
                        maintenanceTemplateId: template.Id,
                        standbyVm: null,
                        defaultBehaviorMonitoring: false,
                        stopOnReset: true,
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    _activityLog?.CompleteOperation(
                        maintOpId,
                        ActivitySeverity.Success,
                        SandvisorLocalizer.Format("Activity.MaintenanceReady", template.Name),
                        SandvisorLocalizer.Get("Activity.MaintenanceReadyDetail"),
                        titleKey: "Activity.MaintenanceReady",
                        titleArgs: [template.Name],
                        detailKey: "Activity.MaintenanceReadyDetail",
                        diagnosticTrace: string.Create(
                            CultureInfo.InvariantCulture,
                            $"vmId={session.ComputeSystemId}\nruntimeVmId={session.RuntimeVmId:D}\ntemplateId={template.Id}\nmode=Maintenance\nnetwork={session.EffectiveNetwork.Mode}\nrdpPort={session.RdpTunnel.LocalPort}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(template.VhdxPath)}\nvhdx={template.VhdxPath}"));

                    string? maintenanceVpnWarning = _vpnManager.EvaluateAndLogAvailabilityWarning(
                        session.SandboxId,
                        session.Name,
                        session.EffectiveNetwork,
                        ownerSid: null);

                    return (new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        LaunchedSandbox: session.ToRunningInfo(launchDescriptor),
                        Template: template,
                        WarningMessage: maintenanceVpnWarning), null);
                }
                catch (Exception ex)
                {
                    LogTemplateMaintenanceFailed(_logger, template.Id, template.Name, ex);
                    _activityLog?.CompleteOperation(
                        maintOpId,
                        ActivitySeverity.Error,
                        SandvisorLocalizer.Format("Activity.MaintenanceFailed", template.Name),
                        ex.Message,
                        titleKey: "Activity.MaintenanceFailed",
                        titleArgs: [template.Name],
                        diagnosticTrace: string.Create(
                            CultureInfo.InvariantCulture,
                            $"templateId={template.Id}\nmode=Maintenance\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(template.VhdxPath)}\nvhdx={template.VhdxPath}\nerror={ex.GetType().Name}: {ex.Message}"));

                    if (wasSealedReadOnly)
                    {
                        if (unlockedDisk && File.Exists(template.VhdxPath))
                        {
                            _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: true);
                        }

                        if (persistedUnsealed)
                        {
                            await _configStore.UpsertTemplateAsync(
                                template with
                                {
                                    IsSealedReadOnly = true,
                                    NeedsSoftwareCheck = neededSoftwareCheck,
                                    UpdatedAtUtc = DateTimeOffset.UtcNow,
                                },
                                CancellationToken.None).ConfigureAwait(false);
                        }

                        if (HostEnvironmentService.IsRunningElevated())
                        {
                            await _warmStandbyPool.ReconcileAsync(CancellationToken.None).ConfigureAwait(false);
                        }
                    }

                    throw;
                }
            }
        }
    }

    internal async Task<ActiveSandboxSession> EnsureTemplateMaintenanceSessionForSoftwareJobAsync(
        string templateId,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        bool restartMaintenanceForNetwork,
        CancellationToken cancellationToken)
    {
        string trimmedTemplateId = templateId.Trim();
        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            {
                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord template = ServiceRequestHelpers.FindTemplate(state, trimmedTemplateId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId));

                BaseImageRecord baseImage = ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format(
                        "ServiceErr.TemplateBaseImageNotFound",
                        template.BaseImageId,
                        template.Name));

                if (_runningSessions.TryGetValue(maintenanceSandboxId, out ActiveSandboxSession? existingMaint))
                {
                    if (existingMaint.State == SandboxInstanceState.Restarting)
                    {
                        throw new InvalidOperationException(
                            SandvisorLocalizer.Format("ServiceErr.SandboxRestarting", existingMaint.Name));
                    }

                    bool needsNetworkRestart = existingMaint.EffectiveNetwork.Mode == NetworkIsolationMode.AirGapped
                        && temporaryAllowInternet;
                    if (!needsNetworkRestart)
                    {
                        return existingMaint;
                    }

                    if (!restartMaintenanceForNetwork)
                    {
                        throw new InvalidOperationException(SandvisorLocalizer.Get("ServiceErr.MaintenanceAirGappedRestartRequired"));
                    }

                    await StopSandboxLockedAsync(
                        maintenanceSandboxId,
                        caller,
                        cancellationToken,
                        reconcileWarmStandby: false,
                        sealMaintenanceTemplate: false).ConfigureAwait(false);
                }

                return await BootHeadlessMaintenanceLockedAsync(
                    state,
                    template,
                    baseImage,
                    maintenanceSandboxId,
                    caller,
                    temporaryAllowInternet,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    internal async Task<ActiveSandboxSession> BounceTemplateMaintenanceSessionAsync(
        string templateId,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        CancellationToken cancellationToken)
    {
        string trimmedTemplateId = templateId.Trim();
        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockWithRebootDrainAsync(
            maintenanceSandboxId,
            caller,
            cancellationToken)
            .ConfigureAwait(false);
        {
            {
                if (_runningSessions.TryGetValue(maintenanceSandboxId, out ActiveSandboxSession? existingMaint))
                {
                    CancellationToken teardownToken = existingMaint.IsExternalStopRequested
                        ? CancellationToken.None
                        : cancellationToken;
                    await StopSandboxLockedAsync(
                        maintenanceSandboxId,
                        caller,
                        teardownToken,
                        reconcileWarmStandby: false,
                        sealMaintenanceTemplate: false).ConfigureAwait(false);
                }

                cancellationToken.ThrowIfCancellationRequested();

                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord template = ServiceRequestHelpers.FindTemplate(state, trimmedTemplateId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId));

                BaseImageRecord baseImage = ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId)
                    ?? throw new InvalidOperationException(SandvisorLocalizer.Format(
                        "ServiceErr.TemplateBaseImageNotFound",
                        template.BaseImageId,
                        template.Name));

                return await BootHeadlessMaintenanceLockedAsync(
                    state,
                    template,
                    baseImage,
                    maintenanceSandboxId,
                    caller,
                    temporaryAllowInternet,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    internal async Task<SoftwareTemplateRecord?> StopMaintenanceAndSealTemplateAsync(
        string templateId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        string trimmedTemplateId = templateId.Trim();
        string maintenanceSandboxId = GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable sandboxLock = await AcquireSandboxLockWithRebootDrainAsync(
            maintenanceSandboxId,
            caller,
            cancellationToken)
            .ConfigureAwait(false);
        {
            {
                bool stoppedMaintenance = false;
                if (_runningSessions.TryGetValue(maintenanceSandboxId, out ActiveSandboxSession? runningMaint))
                {
                    CancellationToken teardownToken = runningMaint.IsExternalStopRequested
                        ? CancellationToken.None
                        : cancellationToken;
                    await StopSandboxLockedAsync(
                        maintenanceSandboxId,
                        caller,
                        teardownToken,
                        reconcileWarmStandby: false,
                        sealMaintenanceTemplate: false).ConfigureAwait(false);
                    stoppedMaintenance = true;
                }

                cancellationToken.ThrowIfCancellationRequested();

                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, trimmedTemplateId);
                if (template is null)
                {
                    return null;
                }

                if (string.IsNullOrWhiteSpace(template.VhdxPath)
                    || !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath)
                    || !File.Exists(template.VhdxPath))
                {
                    return null;
                }

                SoftwareTemplateRecord sealedTemplate = await FinalizeTemplateDiskLockedAsync(
                    template,
                    forceCompactCheck: stoppedMaintenance,
                    cancellationToken).ConfigureAwait(false);

                SandvisorStateDocument postSealState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? currentDefault = !string.IsNullOrWhiteSpace(postSealState.Settings.DefaultTemplateId)
                    ? ServiceRequestHelpers.FindTemplate(postSealState, postSealState.Settings.DefaultTemplateId)
                    : null;
                if (currentDefault is null || GuestEnvironmentCompatibility.IsTemplateOutdated(postSealState, currentDefault))
                {
                    await _configStore.UpdateSettingsAsync(
                        postSealState.Settings with { DefaultTemplateId = sealedTemplate.Id },
                        cancellationToken).ConfigureAwait(false);
                }

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
                }

                return sealedTemplate;
            }
        }
    }

    private async Task<ActiveSandboxSession> BootHeadlessMaintenanceLockedAsync(
        SandvisorStateDocument state,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        string maintenanceSandboxId,
        CallerIdentityInfo caller,
        bool temporaryAllowInternet,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(template.VhdxPath)
            || !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath)
            || !File.Exists(template.VhdxPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath ?? string.Empty),
                template.VhdxPath);
        }

        IReadOnlyList<string> dependents = GetDependentSandboxNames(state, template.Id);
        if (dependents.Count > 0)
        {
            throw new InvalidOperationException(SandvisorLocalizer.Format(
                "ServiceErr.TemplateDependentSandboxes",
                template.Name,
                string.Join(", ", dependents)));
        }

        bool wasSealedReadOnly = template.IsSealedReadOnly;
        bool persistedUnsealed = false;
        bool unlockedDisk = false;

        try
        {
            if (wasSealedReadOnly)
            {
                template = template with
                {
                    IsSealedReadOnly = false,
                    UpdatedAtUtc = DateTimeOffset.UtcNow,
                };
                await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);
                persistedUnsealed = true;
            }

            await _warmStandbyPool.InvalidateTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);
            await WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken).ConfigureAwait(false);

            if (template.SoftwareDiskSnapshot is null)
            {
                template = await TakeMissingDiskSnapshotAsync(template, baseImage, cancellationToken).ConfigureAwait(false);
                await _configStore.UpsertTemplateAsync(template, cancellationToken).ConfigureAwait(false);
            }

            _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
            unlockedDisk = true;

            DateTimeOffset now = DateTimeOffset.UtcNow;
            NetworkProfileConfig maintenanceNetwork = ResolveTemplateMaintenanceNetwork(state.Settings);
            if (temporaryAllowInternet && maintenanceNetwork.Mode == NetworkIsolationMode.AirGapped)
            {
                maintenanceNetwork = new NetworkProfileConfig(Mode: NetworkIsolationMode.InternetOnly);
            }

            var maintenanceProfile = new SandboxProfile(
                Id: maintenanceSandboxId,
                Name: $"{template.Name} (Editor)",
                TemplateId: template.Id,
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: template.VhdxPath,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(
                    ProcessorCount: Math.Clamp(state.Settings.TemplateProcessorCount, 1, Environment.ProcessorCount),
                    MemoryLimitMb: Math.Clamp(state.Settings.TemplateMemoryLimitMb, 2048, 65536),
                    AllowMemoryOvercommit: true,
                    EnableColdDiscardHint: true),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: maintenanceNetwork,
                Redirection: new DeviceRedirectionSettings(
                    Clipboard: state.Settings.TemplateClipboardMode,
                    RedirectAudioOutput: true),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: MaintenanceBorderAccentHex,
                PinnedOnHome: false,
                CreatedAtUtc: now,
                LastUsedAtUtc: now);

            string guestDropFolder = SandboxDeliveryPlanner.ResolveGuestDropFolder(
                state.Settings.DefaultDropLocation,
                GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage));

            (ActiveSandboxSession session, _, _, _) = await BootNewSessionAsync(
                profile: maintenanceProfile,
                template: template,
                baseImage: baseImage,
                targetPaths: [],
                arguments: null,
                guestDropFolder: guestDropFolder,
                caller: caller,
                isTemplateMaintenance: true,
                maintenanceTemplateId: template.Id,
                standbyVm: null,
                defaultBehaviorMonitoring: false,
                stopOnReset: true,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            return session;
        }
        catch
        {
            if (wasSealedReadOnly)
            {
                if (unlockedDisk && File.Exists(template.VhdxPath))
                {
                    _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: true);
                }

                if (persistedUnsealed)
                {
                    await _configStore.UpsertTemplateAsync(
                        template with { IsSealedReadOnly = true, UpdatedAtUtc = DateTimeOffset.UtcNow },
                        CancellationToken.None).ConfigureAwait(false);
                }

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }

            throw;
        }
    }

    internal async Task<SoftwareTemplateRecord> FinalizeTemplateDiskLockedAsync(
        SoftwareTemplateRecord template,
        bool forceCompactCheck,
        CancellationToken cancellationToken)
    {
        if (!File.Exists(template.VhdxPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath),
                template.VhdxPath);
        }

        SandvisorStateDocument preSealState = await _configStore
            .GetStateAsync(cancellationToken)
            .ConfigureAwait(false);

        if (forceCompactCheck || !template.IsSealedReadOnly)
        {
            await WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken)
                .ConfigureAwait(false);

            // Reclaim deleted installer temporary blocks offline before locking the template read-only.
            bool safeToCompact = GetDependentSandboxNames(preSealState, template.Id).Count == 0;
            if (HostEnvironmentService.IsRunningElevated() && safeToCompact)
            {
                _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: false);
                _ = await _vhdxManager
                    .CompactOfflineAsync(template.VhdxPath, cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        _vhdxManager.SetReadOnlyLock(template.VhdxPath, readOnly: true);
        HostEnvironmentService.TryGrantVmGroupAccess(template.VhdxPath);

        if (forceCompactCheck || !template.IsSealedReadOnly || template.NeedsSoftwareCheck == true)
        {
            try
            {
                template = await CheckTemplateDiskSoftwareAsync(
                    template,
                    ServiceRequestHelpers.FindBaseImage(preSealState, template.BaseImageId),
                    cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException && !cancellationToken.IsCancellationRequested)
            {
                // The template still gets locked. NeedsSoftwareCheck stays set, so the user can retry the check.
                LogTemplateDiskCheckFailed(_logger, template.Id, ex);
            }
        }

        SoftwareTemplateRecord sealedTemplate = template with
        {
            IsSealedReadOnly = true,
            UpdatedAtUtc = DateTimeOffset.UtcNow,
        };

        _ = await _configStore
            .UpdateTemplateSoftwareAsync(sealedTemplate.Id, _ => sealedTemplate, cancellationToken)
            .ConfigureAwait(false);
        return sealedTemplate;
    }

    /// <summary>
    /// Reads the software on a stopped template's disk and returns the template with its inventory brought up to date.
    /// Throws when the disk cannot be read. The caller holds the template lock and saves the returned record.
    /// </summary>
    internal async Task<SoftwareTemplateRecord> CheckTemplateDiskSoftwareAsync(
        SoftwareTemplateRecord template,
        BaseImageRecord? baseImage,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<TemplateSoftwareEntry> onDisk = await ScanTemplateDiskAsync(template, baseImage, cancellationToken)
            .ConfigureAwait(false);
        TemplateDiskMergeResult merged = TemplateSoftwareMerger.MergeDiskScan(
            template.SoftwareInventory,
            onDisk,
            template.SoftwareDiskSnapshot,
            markNewlyFound: template.NeedsSoftwareCheck == true);
        return template with
        {
            InstalledSoftware = TemplateSoftwareMerger.GetInstalledSoftwareNames(merged.Inventory),
            SoftwareInventory = merged.Inventory,
            SoftwareInventoryScannedAtUtc = DateTimeOffset.UtcNow,
            SoftwareDiskSnapshot = merged.DiskSnapshot,
            NeedsSoftwareCheck = null,
        };
    }

    /// <summary>
    /// Records what is on the disk before the first edit, so software installed during the edit can be told apart.
    /// Without this record nothing is reported as new.
    /// </summary>
    private async Task<SoftwareTemplateRecord> TakeMissingDiskSnapshotAsync(
        SoftwareTemplateRecord template,
        BaseImageRecord? baseImage,
        CancellationToken cancellationToken)
    {
        if (template.SoftwareDiskSnapshot is not null)
        {
            return template;
        }

        try
        {
            IReadOnlyList<TemplateSoftwareEntry> onDisk = await ScanTemplateDiskAsync(template, baseImage, cancellationToken)
                .ConfigureAwait(false);
            template = template with { SoftwareDiskSnapshot = [.. onDisk.Select(static entry => entry.DisplayName)] };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !cancellationToken.IsCancellationRequested)
        {
            LogTemplateDiskCheckFailed(_logger, template.Id, ex);
        }

        // The virtual machine opens this disk next, and Windows can hold on to it briefly after it is detached.
        await WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken).ConfigureAwait(false);
        return template;
    }

    private Task<IReadOnlyList<TemplateSoftwareEntry>> ScanTemplateDiskAsync(
        SoftwareTemplateRecord template,
        BaseImageRecord? baseImage,
        CancellationToken cancellationToken) =>
        _templateDiskScan(
            template.VhdxPath,
            GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage),
            GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(template, baseImage),
            cancellationToken);

    private async Task SealMaintenanceTemplateBestEffortAsync(ActiveSandboxSession session)
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(session.MaintenanceTemplateId))
            {
                SoftwareTemplateRecord? template = await _configStore
                    .GetTemplateAsync(session.MaintenanceTemplateId, CancellationToken.None)
                    .ConfigureAwait(false);
                if (template is not null)
                {
                    _ = await FinalizeTemplateDiskLockedAsync(
                        template,
                        forceCompactCheck: true,
                        CancellationToken.None).ConfigureAwait(false);
                    return;
                }
            }

            if (File.Exists(session.VhdxPath))
            {
                await WaitForExclusiveVhdxAccessAsync(session.VhdxPath, session.Name, CancellationToken.None)
                    .ConfigureAwait(false);
                _vhdxManager.SetReadOnlyLock(session.VhdxPath, readOnly: true);
                HostEnvironmentService.TryGrantVmGroupAccess(session.VhdxPath);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Keep shutdown resilient; SealTemplate IPC can still retry explicitly.
            LogMaintenanceSealBestEffortFailed(_logger, session.MaintenanceTemplateId ?? session.SandboxId, ex);
        }
    }

    internal static NetworkProfileConfig ResolveTemplateMaintenanceNetwork(SandvisorGlobalSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        return settings.TemplateNetworkMode is NetworkIsolationMode.StandardNat or NetworkIsolationMode.Transparent or NetworkIsolationMode.VpnTunnel
            && settings.TemplateCustomNetworkProfile is not null
            && settings.TemplateCustomNetworkProfile.Mode == settings.TemplateNetworkMode
            ? settings.TemplateCustomNetworkProfile
            : new NetworkProfileConfig(settings.TemplateNetworkMode);
    }
}
