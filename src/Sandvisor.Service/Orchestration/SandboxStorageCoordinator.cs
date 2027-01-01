using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxStorageCoordinator
{
    private const int CloneCopyBufferSizeBytes = 1024 * 1024;
    internal const int MaxSandboxesPerNonAdminUser = 64;
    internal const int MaxSnapshotsPerSandbox = 32;
    internal const int MaxSharedFoldersPerSandbox = 64;
    internal const int MaxSharedFolderIdChars = 128;
    internal const int MaxSharedFolderGuestMountPathChars = 512;
    internal const int MaxSharedFolderHostPathChars = 1024;
    internal const int MaxGpuDeviceInterfacePathChars = 512;
    internal const int MinSandboxMemoryMb = 512;
    internal const int MaxSandboxMemoryMb = 65536;
    internal const int MinSandboxProcessorCount = 1;
    internal const int MaxSandboxProcessorCount = 256;

    private readonly SandvisorConfigStore _configStore;
    private readonly VhdxManager _vhdxManager;
    private readonly WarmStandbyPool _warmStandbyPool;
    private readonly SandboxRuntimeCoordinator _runtime;
    private readonly TemplateProvisioningService _templateProvisioningService;
    private readonly ActivityLogStore? _activityLog;
    private readonly ILogger _logger;
    private readonly Func<CallerIdentityInfo, bool>? _isEffectiveAdmin;
    private Action<string>? _deleteSandboxTelemetry;
    private Action<TelemetryArchiveMetadata>? _archiveSandboxTelemetry;
    private TemplateSoftwareIconStore? _templateIconStore;
    private Func<string, bool>? _hasActiveSoftwareJob;
    private Func<SoftwareTemplateRecord, ActiveSandboxSession, CancellationToken, Task<SoftwareTemplateRecord>>? _scanInventoryBeforeSealAsync;
    private Action<string, string>? _renameSandboxTelemetry;

    public SandboxStorageCoordinator(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        WarmStandbyPool warmStandbyPool,
        SandboxRuntimeCoordinator runtime,
        TemplateProvisioningService templateProvisioningService,
        ActivityLogStore? activityLog = null,
        ILogger? logger = null,
        Func<CallerIdentityInfo, bool>? isEffectiveAdmin = null)
    {
        _configStore = configStore;
        _vhdxManager = vhdxManager;
        _warmStandbyPool = warmStandbyPool;
        _runtime = runtime;
        _templateProvisioningService = templateProvisioningService;
        _activityLog = activityLog;
        _logger = logger ?? NullLogger.Instance;
        _isEffectiveAdmin = isEffectiveAdmin;
    }

    public void AttachTelemetryCleanup(Action<string> deleteSandboxTelemetry)
    {
        ArgumentNullException.ThrowIfNull(deleteSandboxTelemetry);
        _deleteSandboxTelemetry = deleteSandboxTelemetry;
    }

    internal void AttachTelemetryArchive(Action<TelemetryArchiveMetadata> archiveSandboxTelemetry)
    {
        ArgumentNullException.ThrowIfNull(archiveSandboxTelemetry);
        _archiveSandboxTelemetry = archiveSandboxTelemetry;
    }

    internal void AttachTemplateSoftwareHooks(
        TemplateSoftwareIconStore templateIconStore,
        Func<string, bool> hasActiveSoftwareJob,
        Func<SoftwareTemplateRecord, ActiveSandboxSession, CancellationToken, Task<SoftwareTemplateRecord>> scanInventoryBeforeSealAsync)
    {
        ArgumentNullException.ThrowIfNull(templateIconStore);
        ArgumentNullException.ThrowIfNull(hasActiveSoftwareJob);
        ArgumentNullException.ThrowIfNull(scanInventoryBeforeSealAsync);
        _templateIconStore = templateIconStore;
        _hasActiveSoftwareJob = hasActiveSoftwareJob;
        _scanInventoryBeforeSealAsync = scanInventoryBeforeSealAsync;
    }

    public void AttachTelemetryRename(Action<string, string> renameSandboxTelemetry)
    {
        ArgumentNullException.ThrowIfNull(renameSandboxTelemetry);
        _renameSandboxTelemetry = renameSandboxTelemetry;
    }

    public async Task<IpcResponse> HandleRenameBaseImageAsync(
        string requestId,
        string? baseImageId,
        string? rawName,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(baseImageId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedBaseImageId = baseImageId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedBaseImageId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedBaseImageId);
        }

        if (!ResourceNameValidator.TryNormalize(rawName, out string normalizedName))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        BaseImageRecord? existing = await _configStore
            .GetBaseImageAsync(trimmedBaseImageId, cancellationToken)
            .ConfigureAwait(false);
        if (existing is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (GuestEnvironmentCompatibility.IsBaseImageOutdated(existing))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageOutdated", existing.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        string previousName = existing.Name;
        BaseImageRecord updated;
        if (string.Equals(previousName, normalizedName, StringComparison.Ordinal))
        {
            updated = existing;
        }
        else
        {
            BaseImageRecord? persisted = await _configStore
                .TryUpdateBaseImageAsync(
                    trimmedBaseImageId,
                    current => current with { Name = normalizedName },
                    cancellationToken)
                .ConfigureAwait(false);
            if (persisted is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            updated = persisted;
        }

        if (!string.Equals(previousName, normalizedName, StringComparison.Ordinal))
        {
            _activityLog?.Record(
                ActivityCategory.Image,
                ActivitySeverity.Info,
                SandvisorLocalizer.Format("Activity.BaseImageRenamed", previousName, normalizedName),
                targetId: updated.Id,
                titleKey: "Activity.BaseImageRenamed",
                titleArgs: [previousName, normalizedName],
                diagnosticTrace: $"baseImageId={updated.Id}\noldName={previousName}\nnewName={normalizedName}",
                isPublicSystemEvent: true);
        }

        SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: updatedState,
            BaseImage: updated);
    }

    public async Task<IpcResponse> HandleRenameTemplateAsync(
        string requestId,
        string? templateId,
        string? rawName,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedTemplateId = templateId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedTemplateId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedTemplateId);
        }

        if (!ResourceNameValidator.TryNormalize(rawName, out string normalizedName))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        string maintenanceSandboxId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await _runtime
            .AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable maintenanceLock = await _runtime
            .AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SoftwareTemplateRecord? existing = ServiceRequestHelpers.FindTemplate(state, trimmedTemplateId);
        if (existing is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, existing))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", existing.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        if (_hasActiveSoftwareJob?.Invoke(existing.Id) == true)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", existing.Name),
                ErrorCode: IpcErrorCodes.Conflict);
        }

        if (_runtime.TryGetRunningSession(maintenanceSandboxId, out ActiveSandboxSession? restartingMaint)
            && restartingMaint is not null
            && restartingMaint.State == SandboxInstanceState.Restarting)
        {
            return ServiceRequestHelpers.SandboxRestartingResponse(requestId, restartingMaint.Name);
        }

        string previousName = existing.Name;
        SoftwareTemplateRecord updated = string.Equals(previousName, normalizedName, StringComparison.Ordinal)
            ? existing
            : await _configStore
                .UpsertTemplateAsync(
                    existing with
                    {
                        Name = normalizedName,
                        UpdatedAtUtc = DateTimeOffset.UtcNow,
                    },
                    cancellationToken)
                .ConfigureAwait(false);

        _warmStandbyPool.UpdateTemplateName(updated.Id, normalizedName);

        if (_runtime.TryGetRunningSession(maintenanceSandboxId, out ActiveSandboxSession? maintSession)
            && maintSession is not null)
        {
            await maintSession.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                maintSession.Name = $"{normalizedName} (Editor)";
            }
            finally
            {
                maintSession.SessionLock.Release();
            }
        }

        if (!string.Equals(previousName, normalizedName, StringComparison.Ordinal))
        {
            _activityLog?.Record(
                ActivityCategory.Template,
                ActivitySeverity.Info,
                SandvisorLocalizer.Format("Activity.TemplateRenamed", previousName, normalizedName),
                targetId: updated.Id,
                titleKey: "Activity.TemplateRenamed",
                titleArgs: [previousName, normalizedName],
                diagnosticTrace: $"templateId={updated.Id}\nbaseImageId={updated.BaseImageId}\noldName={previousName}\nnewName={normalizedName}",
                isPublicSystemEvent: true);
        }

        SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: updatedState,
            Template: updated);
    }

    public async Task<IpcResponse> HandleRenameSandboxAsync(
        string requestId,
        string? sandboxId,
        string? rawName,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string trimmedSandboxId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedSandboxId) || IsReservedMaintenanceId(trimmedSandboxId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSandboxId);
        }

        if (!ResourceNameValidator.TryNormalize(rawName, out string normalizedName))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(trimmedSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? existing = ServiceRequestHelpers.FindSandbox(state, trimmedSandboxId);
            bool isRunning = _runtime.TryGetRunningSession(trimmedSandboxId, out ActiveSandboxSession? runningSession)
                && runningSession is not null;

            if (isRunning && runningSession!.IsTemplateMaintenance)
            {
                return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSandboxId);
            }

            if (existing is null && !isRunning)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (isRunning && !IsAuthorizedForSession(caller, runningSession!))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (isRunning && runningSession!.State == SandboxInstanceState.Restarting)
            {
                return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
            }

            if (existing is not null && !IsAuthorizedForSandbox(caller, existing.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (existing is not null && GuestEnvironmentCompatibility.IsSandboxOutdated(state, existing))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", existing.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (existing is null && isRunning)
            {
                bool isTransientOutdated = !string.IsNullOrWhiteSpace(runningSession!.TemplateId)
                    ? GuestEnvironmentCompatibility.IsSandboxOutdated(
                        state,
                        SandboxRuntimeCoordinator.BuildTransientSandboxProfile(runningSession, incomingProfile: null))
                    : !GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(state);
                if (isTransientOutdated)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", runningSession.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }
            }

            string previousName = existing?.Name ?? runningSession!.Name;
            SandboxProfile resultProfile;
            if (existing is not null)
            {
                resultProfile = string.Equals(existing.Name, normalizedName, StringComparison.Ordinal)
                    ? existing
                    : await _configStore
                        .UpsertSandboxAsync(existing with { Name = normalizedName }, cancellationToken)
                        .ConfigureAwait(false);
            }
            else
            {
                resultProfile = SandboxRuntimeCoordinator.BuildTransientSandboxProfile(runningSession!, incomingProfile: null) with
                {
                    Name = normalizedName,
                };
            }

            if (isRunning && runningSession is not null)
            {
                await runningSession.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    runningSession.Name = normalizedName;
                }
                finally
                {
                    runningSession.SessionLock.Release();
                }

                if (existing is null)
                {
                    resultProfile = SandboxRuntimeCoordinator.BuildTransientSandboxProfile(runningSession, incomingProfile: null);
                }
            }

            _renameSandboxTelemetry?.Invoke(trimmedSandboxId, normalizedName);

            if (!string.Equals(previousName, normalizedName, StringComparison.Ordinal))
            {
                _activityLog?.Record(
                    ActivityCategory.Sandbox,
                    ActivitySeverity.Info,
                    SandvisorLocalizer.Format("Activity.SandboxRenamed", previousName, normalizedName),
                    targetId: trimmedSandboxId,
                    titleKey: "Activity.SandboxRenamed",
                    titleArgs: [previousName, normalizedName],
                    diagnosticTrace: $"sandboxId={trimmedSandboxId}\noldName={previousName}\nnewName={normalizedName}\nisRunning={isRunning}\nisTransient={existing is null}",
                    ownerSid: existing?.OwnerSid ?? runningSession?.OwnerSid);
            }

            SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: updatedState,
                Sandbox: resultProfile,
                LiveAppliedChanges: isRunning ? ["Name"] : null);
        }
    }

    public async Task<IpcResponse> HandleDeleteBaseImageAsync(
        string requestId,
        string? baseImageId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(baseImageId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedBaseImageId = baseImageId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedBaseImageId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedBaseImageId);
        }

        using IDisposable? deletionGuard = _templateProvisioningService.TryAcquireBaseImageDeletionGuard(trimmedBaseImageId);
        if (deletionGuard is null)
        {
            BaseImageRecord? busyImage = await _configStore
                .GetBaseImageAsync(trimmedBaseImageId, cancellationToken)
                .ConfigureAwait(false);
            string displayName = busyImage?.Name ?? trimmedBaseImageId;
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format(
                    "ServiceErr.BaseImageInUseByTemplateBuild",
                    displayName),
                ErrorCode: IpcErrorCodes.Conflict);
        }

        SandvisorStateDocument initialState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        BaseImageRecord? initialBaseImage = ServiceRequestHelpers.FindBaseImage(initialState, trimmedBaseImageId);
        if (initialBaseImage is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (!GuestEnvironmentCompatibility.IsBaseImageOutdated(initialBaseImage))
        {
            IReadOnlyList<SoftwareTemplateRecord> compatibleDependents =
                GuestEnvironmentCompatibility.GetDependentTemplatesForBaseImage(initialState, initialBaseImage.Id);
            if (compatibleDependents.Count > 0)
            {
                List<string> dependentNames = new(compatibleDependents.Count);
                for (int i = 0; i < compatibleDependents.Count; i++)
                {
                    dependentNames.Add(compatibleDependents[i].Name);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.BaseImageDeleteDependentTemplates",
                        initialBaseImage.Name,
                        string.Join(", ", dependentNames)),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (IsManagedPath(initialBaseImage.VhdxPath) && File.Exists(initialBaseImage.VhdxPath))
            {
                _vhdxManager.DeleteEphemeralDisk(initialBaseImage.VhdxPath);
            }

            await _configStore.DeleteBaseImageAsync(initialBaseImage.Id, cancellationToken).ConfigureAwait(false);
            SandvisorStateDocument compatibleUpdated = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            return new IpcResponse(requestId, Success: true, State: compatibleUpdated);
        }

        // One-click cascade delete for outdated base images:
        // acquire template locks -> sandbox locks in deterministic ID order, verify nothing is running,
        // then delete dependent sandboxes -> dependent templates -> base image.
        IReadOnlyList<SoftwareTemplateRecord> initialTemplates =
            GuestEnvironmentCompatibility.GetDependentTemplatesForBaseImage(initialState, initialBaseImage.Id);
        IReadOnlyList<SandboxProfile> initialSandboxes =
            GuestEnvironmentCompatibility.GetDependentSandboxesForBaseImage(initialState, initialBaseImage.Id);

        List<string> templateIdsToLock = [];
        for (int i = 0; i < initialTemplates.Count; i++)
        {
            templateIdsToLock.Add(initialTemplates[i].Id);
        }

        templateIdsToLock.Sort(StringComparer.OrdinalIgnoreCase);

        var sandboxIdSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < initialTemplates.Count; i++)
        {
            sandboxIdSet.Add(SandboxRuntimeCoordinator.GetMaintenanceSandboxId(initialTemplates[i].Id));
        }

        for (int i = 0; i < initialSandboxes.Count; i++)
        {
            sandboxIdSet.Add(initialSandboxes[i].Id);
        }

        List<string> sandboxIdsToLock = [.. sandboxIdSet];
        sandboxIdsToLock.Sort(StringComparer.OrdinalIgnoreCase);

        using IDisposable acquiredTemplateLocks = await _runtime
            .AcquireTemplateLocksAsync(templateIdsToLock, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable acquiredSandboxLocks = await _runtime
            .AcquireSandboxLocksAsync(sandboxIdsToLock, cancellationToken)
            .ConfigureAwait(false);
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            BaseImageRecord? baseImage = ServiceRequestHelpers.FindBaseImage(state, trimmedBaseImageId);
            if (baseImage is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", trimmedBaseImageId));
            }

            IReadOnlyList<SoftwareTemplateRecord> dependentTemplates =
                GuestEnvironmentCompatibility.GetDependentTemplatesForBaseImage(state, baseImage.Id);
            IReadOnlyList<SandboxProfile> dependentSandboxes =
                GuestEnvironmentCompatibility.GetDependentSandboxesForBaseImage(state, baseImage.Id);

            List<string> runningNames = CollectRunningDependentNames(dependentTemplates, dependentSandboxes);
            if (runningNames.Count > 0)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.OutdatedDependentRunning",
                        baseImage.Name,
                        string.Join(", ", runningNames)));
            }

            for (int i = 0; i < dependentTemplates.Count; i++)
            {
                await _warmStandbyPool
                    .InvalidateTemplateAsync(dependentTemplates[i].Id, cancellationToken)
                    .ConfigureAwait(false);
            }

            for (int i = 0; i < dependentSandboxes.Count; i++)
            {
                await DeleteStoppedSandboxResourcesAsync(
                    dependentSandboxes[i],
                    waitForExclusiveAccess: false,
                    cancellationToken).ConfigureAwait(false);
            }

            for (int i = 0; i < dependentTemplates.Count; i++)
            {
                SoftwareTemplateRecord dependentTemplate = dependentTemplates[i];
                if (IsManagedPath(dependentTemplate.VhdxPath) && File.Exists(dependentTemplate.VhdxPath))
                {
                    await _runtime
                        .WaitForExclusiveVhdxAccessAsync(dependentTemplate.VhdxPath, dependentTemplate.Name, cancellationToken)
                        .ConfigureAwait(false);
                    _vhdxManager.DeleteEphemeralDisk(dependentTemplate.VhdxPath);
                }

                if (IsManagedPath(dependentTemplate.VhdxPath))
                {
                    HostEnvironmentService.TryDeleteFileBestEffort(
                        Path.ChangeExtension(dependentTemplate.VhdxPath, ".vmgs"),
                        _logger);
                }

                _templateIconStore?.TryDeleteTemplateIconCache(dependentTemplate.Id);
                await _configStore.DeleteTemplateAsync(dependentTemplate.Id, cancellationToken).ConfigureAwait(false);
            }

            if (IsManagedPath(baseImage.VhdxPath) && File.Exists(baseImage.VhdxPath))
            {
                await _runtime
                    .WaitForExclusiveVhdxAccessAsync(baseImage.VhdxPath, baseImage.Name, cancellationToken)
                    .ConfigureAwait(false);
                _vhdxManager.DeleteEphemeralDisk(baseImage.VhdxPath);
            }

            await _configStore.DeleteBaseImageAsync(baseImage.Id, cancellationToken).ConfigureAwait(false);

            if (HostEnvironmentService.IsRunningElevated())
            {
                await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
            }

            SandvisorStateDocument updated = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            return new IpcResponse(requestId, Success: true, State: updated);
        }
    }

    public async Task<IpcResponse> HandleCloneTemplateAsync(
        string requestId,
        string? sourceTemplateId,
        string? requestedName,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sourceTemplateId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedSourceId = sourceTemplateId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedSourceId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSourceId);
        }

        string? normalizedRequestedName = null;
        if (!string.IsNullOrWhiteSpace(requestedName))
        {
            if (!ResourceNameValidator.TryNormalize(requestedName, out string validatedName))
            {
                return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
            }

            normalizedRequestedName = validatedName;
        }

        using IDisposable templateLock = await _runtime
            .AcquireTemplateLockAsync(trimmedSourceId, cancellationToken)
            .ConfigureAwait(false);
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SoftwareTemplateRecord? sourceTemplate = ServiceRequestHelpers.FindTemplate(state, trimmedSourceId);

            if (sourceTemplate is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedSourceId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, sourceTemplate))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", sourceTemplate.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (_runtime.IsTemplateInMaintenance(sourceTemplate.Id))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", sourceTemplate.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (_hasActiveSoftwareJob?.Invoke(sourceTemplate.Id) == true)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", sourceTemplate.Name),
                    ErrorCode: IpcErrorCodes.Conflict);
            }

            if (!sourceTemplate.IsSealedReadOnly)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFinalized", sourceTemplate.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (!IsManagedPath(sourceTemplate.VhdxPath) || !File.Exists(sourceTemplate.VhdxPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", sourceTemplate.VhdxPath ?? string.Empty));
            }

            string clonedName = normalizedRequestedName
                ?? SandvisorLocalizer.Format("Templates.CloneNameFormat", sourceTemplate.Name);

            _configStore.EnsureDirectoriesExist();

            string clonedTemplateId = $"tpl-{Guid.NewGuid().ToString("N")[..12]}";
            string clonedVhdxPath = Path.Combine(_configStore.TemplatesDirectory, $"{clonedTemplateId}.vhdx");

            SoftwareTemplateRecord clonedTemplate;
            try
            {
                await CopyVhdxAsync(sourceTemplate.VhdxPath, clonedVhdxPath, cancellationToken).ConfigureAwait(false);
                _vhdxManager.SetReadOnlyLock(clonedVhdxPath, readOnly: false);
                _ = _vhdxManager.ResolveParentChain(clonedVhdxPath);

                DateTimeOffset now = DateTimeOffset.UtcNow;
                clonedTemplate = new SoftwareTemplateRecord(
                    Id: clonedTemplateId,
                    Name: clonedName,
                    Description: sourceTemplate.Description,
                    BaseImageId: sourceTemplate.BaseImageId,
                    VhdxPath: clonedVhdxPath,
                    InstalledSoftware: [.. sourceTemplate.InstalledSoftware],
                    IsSealedReadOnly: false,
                    CreatedAtUtc: now,
                    UpdatedAtUtc: now,
                    TemplateEnvironmentVersion: sourceTemplate.TemplateEnvironmentVersion,
                    GuestUsername: sourceTemplate.GuestUsername,
                    ProtectedPasswordBase64: sourceTemplate.ProtectedPasswordBase64,
                    GuestAgentExecutablePath: sourceTemplate.GuestAgentExecutablePath,
                    GuestAgentServiceName: sourceTemplate.GuestAgentServiceName,
                    GuestRailTrackerPipeName: sourceTemplate.GuestRailTrackerPipeName,
                    GuestEtwSessionName: sourceTemplate.GuestEtwSessionName,
                    GuestVpnDirectory: sourceTemplate.GuestVpnDirectory,
                    GuestVpnTunnelExecutablePath: sourceTemplate.GuestVpnTunnelExecutablePath,
                    GuestVpnAdapterName: sourceTemplate.GuestVpnAdapterName,
                    GuestWinFspInstallDirectory: sourceTemplate.GuestWinFspInstallDirectory,
                    GuestComputerName: sourceTemplate.GuestComputerName,
                    SoftwareInventory: sourceTemplate.SoftwareInventory is null
                        ? null
                        : [.. sourceTemplate.SoftwareInventory.Select(static entry => entry with { IsNewlyFound = null })],
                    SoftwareInventoryScannedAtUtc: sourceTemplate.SoftwareInventoryScannedAtUtc,
                    SoftwareDiskSnapshot: sourceTemplate.SoftwareDiskSnapshot,
                    NeedsSoftwareCheck: sourceTemplate.NeedsSoftwareCheck);

                _templateIconStore?.CopyTemplateIcons(sourceTemplate.Id, clonedTemplateId);
                await _configStore.UpsertTemplateAsync(clonedTemplate, cancellationToken).ConfigureAwait(false);
                LogTemplateCloned(_logger, clonedTemplateId, sourceTemplate.Id, clonedVhdxPath);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogTemplateCloneFailed(_logger, sourceTemplate.Id, clonedVhdxPath, ex);
                HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, clonedVhdxPath, _logger);
                throw;
            }

            SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            _activityLog?.Record(
                ActivityCategory.Template,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.TemplateCloned", clonedTemplate.Name),
                SandvisorLocalizer.Format("Activity.TemplateClonedDetail", sourceTemplate.Name),
                clonedTemplate.Id,
                titleKey: "Activity.TemplateCloned",
                titleArgs: [clonedTemplate.Name],
                detailKey: "Activity.TemplateClonedDetail",
                detailArgs: [sourceTemplate.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"templateId={clonedTemplate.Id}\nsourceTemplateId={sourceTemplate.Id}\nbaseImageId={clonedTemplate.BaseImageId}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(clonedTemplate.VhdxPath)}\nvhdx={clonedTemplate.VhdxPath}"));

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: updatedState,
                Template: clonedTemplate);
        }
    }

    public async Task<IpcResponse> HandleSealTemplateAsync(
        string requestId,
        string? templateId,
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

        string maintenanceSandboxId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await _runtime
            .AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable maintenanceLock = await _runtime
            .AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            {
                SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(currentState, trimmedTemplateId);

                if (template is null)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId),
                        ErrorCode: IpcErrorCodes.NotFound);
                }

                if (_hasActiveSoftwareJob?.Invoke(template.Id) == true)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                        ErrorCode: IpcErrorCodes.Conflict);
                }

                if (GuestEnvironmentCompatibility.IsTemplateOutdated(currentState, template))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", template.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                bool stoppedMaintenance = false;
                if (_runtime.TryGetRunningSession(maintenanceSandboxId, out ActiveSandboxSession? runningMaint)
                    && runningMaint is not null)
                {
                    if (runningMaint.State == SandboxInstanceState.Restarting)
                    {
                        return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningMaint.Name);
                    }

                    if (_scanInventoryBeforeSealAsync is not null)
                    {
                        template = await _scanInventoryBeforeSealAsync(template, runningMaint, cancellationToken)
                            .ConfigureAwait(false);
                    }

                    await _runtime
                        .StopSandboxLockedAsync(
                            maintenanceSandboxId,
                            caller,
                            cancellationToken,
                            reconcileWarmStandby: false,
                            sealMaintenanceTemplate: false)
                        .ConfigureAwait(false);
                    stoppedMaintenance = true;
                }

                if (!IsManagedPath(template.VhdxPath) || !File.Exists(template.VhdxPath))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath));
                }

                SoftwareTemplateRecord sealedTemplate = await _runtime
                    .FinalizeTemplateDiskLockedAsync(
                        template,
                        forceCompactCheck: stoppedMaintenance,
                        cancellationToken)
                    .ConfigureAwait(false);

                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? currentDefault = !string.IsNullOrWhiteSpace(state.Settings.DefaultTemplateId)
                    ? ServiceRequestHelpers.FindTemplate(state, state.Settings.DefaultTemplateId)
                    : null;
                if (currentDefault is null || GuestEnvironmentCompatibility.IsTemplateOutdated(state, currentDefault))
                {
                    await _configStore.UpdateSettingsAsync(
                        state.Settings with { DefaultTemplateId = sealedTemplate.Id },
                        cancellationToken).ConfigureAwait(false);
                    state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                }

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
                }

                _activityLog?.Record(
                    ActivityCategory.Template,
                    ActivitySeverity.Success,
                    SandvisorLocalizer.Format("Activity.TemplateSealed", sealedTemplate.Name),
                    SandvisorLocalizer.Get("Activity.TemplateSealedDetail"),
                    sealedTemplate.Id,
                    titleKey: "Activity.TemplateSealed",
                    titleArgs: [sealedTemplate.Name],
                    detailKey: "Activity.TemplateSealedDetail",
                    diagnosticTrace: string.Create(
                        CultureInfo.InvariantCulture,
                        $"templateId={sealedTemplate.Id}\nbaseImageId={sealedTemplate.BaseImageId}\ncompacted={stoppedMaintenance}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(sealedTemplate.VhdxPath)}\nvhdx={sealedTemplate.VhdxPath}"));

                return new IpcResponse(
                    RequestId: requestId,
                    Success: true,
                    State: state,
                    Template: sealedTemplate);
            }
        }
    }

    public async Task<IpcResponse> HandleDeleteTemplateAsync(
        string requestId,
        string? templateId,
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

        string maintenanceSandboxId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await _runtime
            .AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        IDisposable? maintenanceLock = await _runtime
            .AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            {
                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, trimmedTemplateId);
                if (template is null)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId),
                        ErrorCode: IpcErrorCodes.NotFound);
                }

                if (_hasActiveSoftwareJob?.Invoke(template.Id) == true)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                        ErrorCode: IpcErrorCodes.Conflict);
                }

                if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
                {
                    IReadOnlyList<SandboxProfile> initialDependents =
                        GuestEnvironmentCompatibility.GetDependentSandboxesForTemplate(state, template.Id);
                    List<string> dependentSandboxIds = new(initialDependents.Count);
                    for (int i = 0; i < initialDependents.Count; i++)
                    {
                        if (!string.Equals(initialDependents[i].Id, maintenanceSandboxId, StringComparison.OrdinalIgnoreCase))
                        {
                            dependentSandboxIds.Add(initialDependents[i].Id);
                        }
                    }

                    using IDisposable acquiredDependentLocks = await _runtime
                        .AcquireSandboxLocksAsync(dependentSandboxIds, cancellationToken)
                        .ConfigureAwait(false);
                    {
                        state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                        template = ServiceRequestHelpers.FindTemplate(state, trimmedTemplateId);
                        if (template is null)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", trimmedTemplateId));
                        }

                        IReadOnlyList<SandboxProfile> dependentSandboxes =
                            GuestEnvironmentCompatibility.GetDependentSandboxesForTemplate(state, template.Id);
                        List<string> runningNames = CollectRunningDependentNames([template], dependentSandboxes);
                        if (runningNames.Count > 0)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Format(
                                    "ServiceErr.OutdatedDependentRunning",
                                    template.Name,
                                    string.Join(", ", runningNames)));
                        }

                        await _warmStandbyPool.InvalidateTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);

                        for (int i = 0; i < dependentSandboxes.Count; i++)
                        {
                            await DeleteStoppedSandboxResourcesAsync(
                                dependentSandboxes[i],
                                waitForExclusiveAccess: false,
                                cancellationToken).ConfigureAwait(false);
                        }

                        if (IsManagedPath(template.VhdxPath) && File.Exists(template.VhdxPath))
                        {
                            await _runtime
                                .WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken)
                                .ConfigureAwait(false);
                            _vhdxManager.DeleteEphemeralDisk(template.VhdxPath);
                        }

                        if (IsManagedPath(template.VhdxPath))
                        {
                            HostEnvironmentService.TryDeleteFileBestEffort(
                                Path.ChangeExtension(template.VhdxPath, ".vmgs"),
                                _logger);
                        }

                        _templateIconStore?.TryDeleteTemplateIconCache(template.Id);
                        await _configStore.DeleteTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);

                        if (HostEnvironmentService.IsRunningElevated())
                        {
                            await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
                        }

                        SandvisorStateDocument cascadeUpdatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                        return new IpcResponse(RequestId: requestId, Success: true, State: cascadeUpdatedState);
                    }
                }

                IReadOnlyList<string> dependents = _runtime.GetDependentSandboxNames(state, template.Id);
                if (dependents.Count > 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format(
                            "ServiceErr.TemplateDeleteDependentSandboxes",
                            template.Name,
                            string.Join(", ", dependents)),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                if (_runtime.IsRunning(maintenanceSandboxId))
                {
                    maintenanceLock.Dispose();
                    maintenanceLock = null;
                    maintenanceLock = await _runtime
                        .AcquireSandboxLockWithRebootDrainAsync(maintenanceSandboxId, caller, cancellationToken)
                        .ConfigureAwait(false);
                    if (_runtime.TryGetRunningSession(maintenanceSandboxId, out ActiveSandboxSession? maintToStop)
                        && maintToStop is not null)
                    {
                        CancellationToken teardownToken = maintToStop.IsExternalStopRequested
                            ? CancellationToken.None
                            : cancellationToken;
                        await _runtime
                            .StopSandboxLockedAsync(
                                maintenanceSandboxId,
                                caller,
                                teardownToken,
                                reconcileWarmStandby: false,
                                sealMaintenanceTemplate: false)
                            .ConfigureAwait(false);
                    }

                    cancellationToken.ThrowIfCancellationRequested();
                }

                await _warmStandbyPool.InvalidateTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);

                if (IsManagedPath(template.VhdxPath) && File.Exists(template.VhdxPath))
                {
                    await _runtime
                        .WaitForExclusiveVhdxAccessAsync(template.VhdxPath, template.Name, cancellationToken)
                        .ConfigureAwait(false);
                    _vhdxManager.DeleteEphemeralDisk(template.VhdxPath);
                }

                if (IsManagedPath(template.VhdxPath))
                {
                    string vmgsPath = Path.ChangeExtension(template.VhdxPath, ".vmgs");
                    HostEnvironmentService.TryDeleteFileBestEffort(vmgsPath, _logger);
                }

                _templateIconStore?.TryDeleteTemplateIconCache(template.Id);
                await _configStore.DeleteTemplateAsync(template.Id, cancellationToken).ConfigureAwait(false);

                if (HostEnvironmentService.IsRunningElevated())
                {
                    await _warmStandbyPool.ReconcileAsync(cancellationToken).ConfigureAwait(false);
                }

                SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                return new IpcResponse(RequestId: requestId, Success: true, State: updatedState);
            }
        }
        finally
        {
            maintenanceLock?.Dispose();
        }
    }

    public async Task<IpcResponse> HandleUpsertSandboxAsync(
        string requestId,
        SandboxProfile? incomingProfile,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (incomingProfile is null || string.IsNullOrWhiteSpace(incomingProfile.Name))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        if (!ResourceNameValidator.TryNormalize(incomingProfile.Name, out string normalizedIncomingName))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        string sandboxId = string.IsNullOrWhiteSpace(incomingProfile.Id)
            ? $"sbx-{Guid.NewGuid().ToString("N")[..12]}"
            : incomingProfile.Id.Trim();

        if (!ResourceIdValidator.IsValidId(sandboxId) || IsReservedMaintenanceId(sandboxId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, sandboxId);
        }

        if (!string.IsNullOrWhiteSpace(incomingProfile.TemplateId)
            && !ResourceIdValidator.IsValidId(incomingProfile.TemplateId.Trim()))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, incomingProfile.TemplateId.Trim());
        }

        if (incomingProfile.Network is not null
            && !NetworkProfilePolicyValidator.TryValidateNetworkProfile(incomingProfile.Network, out string? networkError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: networkError ?? "Invalid network profile configuration.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string? validatedBorderAccentHex = null;
        if (!string.IsNullOrWhiteSpace(incomingProfile.BorderAccentHex))
        {
            if (!SandvisorStateNormalizer.TryNormalizeBorderAccentHex(
                incomingProfile.BorderAccentHex,
                out string normalizedAccent))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: $"Invalid border accent color '{incomingProfile.BorderAccentHex}'. Expected #RRGGBB or #AARRGGBB.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            validatedBorderAccentHex = normalizedAccent;
        }

        if (incomingProfile.Gpu?.DeviceInterfacePath is { Length: > MaxGpuDeviceInterfacePathChars })
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: string.Create(
                    CultureInfo.InvariantCulture,
                    $"GPU device interface path cannot exceed {MaxGpuDeviceInterfacePathChars} characters."),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (incomingProfile.Resources is not null)
        {
            if (incomingProfile.Resources.MemoryLimitMb is < MinSandboxMemoryMb or > MaxSandboxMemoryMb)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Sandbox memory limit must be between {MinSandboxMemoryMb} MB and {MaxSandboxMemoryMb} MB."),
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            if (incomingProfile.Resources.ProcessorCount is < MinSandboxProcessorCount or > MaxSandboxProcessorCount)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Sandbox processor count must be between {MinSandboxProcessorCount} and {MaxSandboxProcessorCount}."),
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }
        }

        if (incomingProfile.SharedFolders is { Count: > MaxSharedFoldersPerSandbox })
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: string.Create(
                    CultureInfo.InvariantCulture,
                    $"A sandbox profile can contain at most {MaxSharedFoldersPerSandbox} shared folder rules."),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (incomingProfile.SharedFolders is { Count: > 0 })
        {
            string? callerProfileDir = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
            for (int i = 0; i < incomingProfile.SharedFolders.Count; i++)
            {
                SharedFolderRule? rule = incomingProfile.SharedFolders[i];
                if (rule is null)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: "Shared folder rule cannot be null.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                if ((rule.Id?.Length ?? 0) > MaxSharedFolderIdChars)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Shared folder rule ID cannot exceed {MaxSharedFolderIdChars} characters."),
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                if ((rule.GuestMountPath?.Length ?? 0) > MaxSharedFolderGuestMountPathChars)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Shared folder guest mount path cannot exceed {MaxSharedFolderGuestMountPathChars} characters."),
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                string? rawHostPath = rule.HostPath;
                if (string.IsNullOrWhiteSpace(rawHostPath))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: "Shared folder rule host path cannot be empty.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                if (rawHostPath.Length > MaxSharedFolderHostPathChars)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Shared folder host path cannot exceed {MaxSharedFolderHostPathChars} characters."),
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                try
                {
                    _ = SafeHostFileAccess.ValidateCallerHostPathSyntax(rawHostPath);
                }
                catch (ArgumentException ex)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: ex.Message,
                        ErrorCode: IpcErrorCodes.AccessDenied);
                }

                bool effectiveIsFile = rule.IsFile;
                try
                {
                    (bool existsAsFile, bool existsAsDir) = ProcessTokenHelper.RunAsCaller(
                        caller,
                        () => (File.Exists(rawHostPath), Directory.Exists(rawHostPath)));
                    if (existsAsFile && !existsAsDir)
                    {
                        effectiveIsFile = true;
                    }
                    else if (existsAsDir && !existsAsFile)
                    {
                        effectiveIsFile = false;
                    }
                }
                catch (UnauthorizedAccessException)
                {
                    // Policy check below still validates syntax/rules; runtime mount enforces caller ACL.
                }

                FileDeliveryMode ruleMode = rule.UseSingleCopy
                    ? FileDeliveryMode.Copy
                    : (rule.ReadOnly ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.MapReadWrite);
                HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
                    rawHostPath,
                    isFile: effectiveIsFile,
                    ruleMode,
                    dataRootPath: _configStore.DataRootPath,
                    callerUserProfilePath: callerProfileDir);
                if (policy.IsBlocked)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: policy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", rawHostPath),
                        ErrorCode: policy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
                }
            }
        }

        // Fast-path for live-updating a running temporary (ephemeral) sandbox that is not persisted
        // in state.Sandboxes: never persist it and never require template resolution.
        if (_runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? peekSession)
            && peekSession is not null
            && !peekSession.IsTemplateMaintenance
            && peekSession.LifecycleMode == LifecycleMode.Ephemeral)
        {
            using IDisposable ephemeralLock = await _runtime
                .AcquireSandboxLockAsync(sandboxId, cancellationToken)
                .ConfigureAwait(false);
            {
                SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                if (ServiceRequestHelpers.FindSandbox(currentState, sandboxId) is null
                    && _runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? liveEphemeral)
                    && liveEphemeral is not null
                    && !liveEphemeral.IsTemplateMaintenance
                    && liveEphemeral.LifecycleMode == LifecycleMode.Ephemeral)
                {
                    if (!IsAuthorizedForSession(caller, liveEphemeral))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }

                    if (liveEphemeral.State == SandboxInstanceState.Restarting)
                    {
                        return ServiceRequestHelpers.SandboxRestartingResponse(requestId, liveEphemeral.Name);
                    }

                    return await _runtime.HandleLiveUpdateTransientSandboxLockedAsync(
                        requestId,
                        liveEphemeral,
                        incomingProfile,
                        currentState,
                        caller,
                        _renameSandboxTelemetry,
                        cancellationToken).ConfigureAwait(false);
                }
            }
        }

        if (IsReservedEphemeralId(sandboxId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, sandboxId);
        }

        // Maintain global lock order: templateLock BEFORE sandboxLock.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? peekExisting = ServiceRequestHelpers.FindSandbox(peekState, sandboxId);
            SoftwareTemplateRecord? peekTemplate = ServiceRequestHelpers.ResolveTemplate(peekState, incomingProfile.TemplateId, caller.Sid);
            string? lockedTemplateId = peekTemplate?.Id ?? peekExisting?.TemplateId;

            using IDisposable? templateLock = lockedTemplateId is not null
                ? await _runtime.AcquireTemplateLockAsync(lockedTemplateId, cancellationToken).ConfigureAwait(false)
                : null;
            using IDisposable sandboxLock = await _runtime
                .AcquireSandboxLockAsync(sandboxId, cancellationToken)
                .ConfigureAwait(false);
            {
                {
                    SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile? existing = ServiceRequestHelpers.FindSandbox(state, sandboxId);
                    bool isRunning = _runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? runningSession)
                        && runningSession is not null;

                    if (isRunning && !IsAuthorizedForSession(caller, runningSession!))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }

                    if (isRunning && runningSession!.State == SandboxInstanceState.Restarting)
                    {
                        return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                    }

                    if (existing is not null && !IsAuthorizedForSandbox(caller, existing.OwnerSid))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }

                    if (existing is null
                        && isRunning
                        && runningSession is not null
                        && runningSession.LifecycleMode == LifecycleMode.Ephemeral)
                    {
                        return await _runtime.HandleLiveUpdateTransientSandboxLockedAsync(
                            requestId,
                            runningSession,
                            incomingProfile,
                            state,
                            caller,
                            _renameSandboxTelemetry,
                            cancellationToken).ConfigureAwait(false);
                    }

                    if (existing is not null && GuestEnvironmentCompatibility.IsSandboxOutdated(state, existing))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", existing.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (existing is null && !IsEffectiveAdmin(caller))
                    {
                        int callerSandboxCount = 0;
                        for (int i = 0; i < state.Sandboxes.Count; i++)
                        {
                            if (string.Equals(state.Sandboxes[i].OwnerSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
                            {
                                callerSandboxCount++;
                            }
                        }

                        if (callerSandboxCount >= MaxSandboxesPerNonAdminUser)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"Maximum sandbox profile limit ({MaxSandboxesPerNonAdminUser}) reached for this user."),
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }
                    }

                    SoftwareTemplateRecord? template = ServiceRequestHelpers.ResolveTemplate(state, incomingProfile.TemplateId, caller.Sid);
                    if (template is null)
                    {
                        bool hasExplicitTemplate = !string.IsNullOrWhiteSpace(incomingProfile.TemplateId);
                        string errorMessage = hasExplicitTemplate
                            ? SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", incomingProfile.TemplateId!)
                            : SandvisorLocalizer.Get("ServiceErr.NoCompatibleTemplate");
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: errorMessage,
                            ErrorCode: hasExplicitTemplate ? IpcErrorCodes.NotFound : IpcErrorCodes.PreconditionFailed);
                    }

                    if (!string.Equals(template.Id, lockedTemplateId, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    bool templateChanged = existing is not null
                        && !string.Equals(existing.TemplateId, template.Id, StringComparison.OrdinalIgnoreCase);

                    if (templateChanged && isRunning)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", existing!.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if ((existing is null || templateChanged) && _runtime.IsTemplateInMaintenance(template.Id))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if ((existing is null || templateChanged) && _hasActiveSoftwareJob?.Invoke(template.Id) == true)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                            ErrorCode: IpcErrorCodes.Conflict);
                    }

                    if ((existing is null || templateChanged) && !template.IsSealedReadOnly)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFinalized", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    // Strictly server-managed state paths and snapshot lists: never trust client-supplied paths.
                    string? resolvedSavedStatePath = existing is not null && IsManagedPath(existing.SavedStateFilePath)
                        ? existing.SavedStateFilePath
                        : null;
                    bool clearedSavedStateForHardwareOrNetwork = false;

                    string canonicalActiveVhdxPath = Path.Combine(_configStore.SandboxesDirectory, sandboxId, "active.vhdx");
                    string activeVhdxPath;
                    if (existing is not null)
                    {
                        activeVhdxPath = IsManagedPath(existing.ActiveVhdxPath)
                            ? existing.ActiveVhdxPath
                            : (incomingProfile.LifecycleMode == LifecycleMode.Persistent
                                ? canonicalActiveVhdxPath
                                : string.Empty);

                        if (templateChanged && incomingProfile.LifecycleMode == LifecycleMode.Persistent)
                        {
                            if (existing.Snapshots.Count > 0)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: "Cannot switch template while snapshots exist for this sandbox. Delete existing snapshots first.");
                            }

                            if (!IsManagedPath(template.VhdxPath) || !File.Exists(template.VhdxPath))
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath));
                            }

                            try
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(
                                    _configStore.DataRootPath,
                                    GuestControlClient.MinHostFreeDiskReserveBytes);
                            }
                            catch (IOException ex)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: ex.Message,
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }

                            EnsureReadOnlyAttributes(template.VhdxPath);

                            if (IsManagedPath(resolvedSavedStatePath))
                            {
                                HostEnvironmentService.TryDeleteFileBestEffort(resolvedSavedStatePath!);
                            }

                            resolvedSavedStatePath = null;

                            if (string.IsNullOrWhiteSpace(activeVhdxPath) || !IsManagedPath(activeVhdxPath))
                            {
                                activeVhdxPath = canonicalActiveVhdxPath;
                            }

                            HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, activeVhdxPath);
                            HostEnvironmentService.TryDeleteFileBestEffort(Path.ChangeExtension(activeVhdxPath, ".vmgs"));
                            _vhdxManager.CreateDifferencingVhdx(activeVhdxPath, template.VhdxPath);
                        }
                        else if (!isRunning
                            && existing.LifecycleMode == LifecycleMode.Persistent
                            && IsManagedPath(resolvedSavedStatePath)
                            && HasSavedStateIncompatibleConfigChange(existing, incomingProfile))
                        {
                            HostEnvironmentService.TryDeleteFileBestEffort(resolvedSavedStatePath!);
                            resolvedSavedStatePath = null;
                            clearedSavedStateForHardwareOrNetwork = true;
                        }
                    }
                    else if (incomingProfile.LifecycleMode == LifecycleMode.Persistent)
                    {
                        activeVhdxPath = canonicalActiveVhdxPath;

                        if (!File.Exists(activeVhdxPath))
                        {
                            if (!IsManagedPath(template.VhdxPath) || !File.Exists(template.VhdxPath))
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath));
                            }

                            try
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(
                                    _configStore.DataRootPath,
                                    GuestControlClient.MinHostFreeDiskReserveBytes);
                            }
                            catch (IOException ex)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: ex.Message,
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }

                            EnsureReadOnlyAttributes(template.VhdxPath);
                            _vhdxManager.CreateDifferencingVhdx(activeVhdxPath, template.VhdxPath);
                        }
                    }
                    else
                    {
                        activeVhdxPath = string.Empty;
                    }

                    SandvisorGlobalSettings callerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    bool resolvedMonitoring = incomingProfile.EnableBehaviorMonitoring
                        ?? existing?.EnableBehaviorMonitoring
                        ?? state.Settings.EnableBehaviorMonitoring;
                    bool resolvedApiHooking = resolvedMonitoring
                        && (incomingProfile.EnableApiHooking
                            ?? existing?.EnableApiHooking
                            ?? state.Settings.EnableApiHooking);

                    string? preservedHookStagingDirectory = null;
                    if (GuestEnvironmentLayoutGenerator.TryNormalizeHookStagingDirectory(
                            existing?.HookStagingDirectory,
                            out string existingHookDir))
                    {
                        preservedHookStagingDirectory = existingHookDir;
                    }
                    else if (!string.IsNullOrWhiteSpace(existing?.HookStagingDirectory))
                    {
                        preservedHookStagingDirectory = existing.HookStagingDirectory.Trim();
                    }
                    else if (GuestEnvironmentLayoutGenerator.TryNormalizeHookStagingDirectory(
                        incomingProfile.HookStagingDirectory,
                        out string incomingHookDir))
                    {
                        preservedHookStagingDirectory = incomingHookDir;
                    }

                    SandboxProfile normalized = incomingProfile with
                    {
                        Id = sandboxId,
                        Name = normalizedIncomingName,
                        TemplateId = template.Id,
                        ActiveVhdxPath = activeVhdxPath,
                        SavedStateFilePath = resolvedSavedStatePath,
                        Snapshots = existing is not null ? existing.Snapshots : [],
                        Resources = incomingProfile.Resources ?? existing?.Resources ?? new ResourceQuotaSettings(),
                        BorderAccentHex = validatedBorderAccentHex ?? callerSettings.DefaultBorderAccentHex,
                        CreatedAtUtc = existing?.CreatedAtUtc ?? now,
                        LastUsedAtUtc = existing?.LastUsedAtUtc ?? now,
                        EnableBehaviorMonitoring = resolvedMonitoring,
                        EnableApiHooking = resolvedApiHooking,
                        OwnerSid = existing is not null
                            ? (string.IsNullOrWhiteSpace(existing.OwnerSid) && IsEffectiveAdmin(caller)
                                ? caller.Sid
                                : existing.OwnerSid)
                            : caller.Sid,
                        LaunchTargetPath = existing?.LaunchTargetPath,
                        LaunchTargetIsDirectory = existing?.LaunchTargetIsDirectory,
                        HookStagingDirectory = preservedHookStagingDirectory,
                    };

                    if (isRunning
                        && runningSession is not null
                        && runningSession.AgentHealth != GuestAgentHealth.Healthy
                        && SandboxRuntimeCoordinator.RequiresLiveGuestAgentUpdate(runningSession, normalized))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", runningSession.Name));
                    }

                    await _configStore.UpsertSandboxAsync(normalized, cancellationToken).ConfigureAwait(false);

                    if (existing is not null && !string.Equals(existing.Name, normalized.Name, StringComparison.Ordinal))
                    {
                        _renameSandboxTelemetry?.Invoke(normalized.Id, normalized.Name);
                    }

                    List<string> liveApplied = [];
                    List<string> restartRequiredFields = [];
                    string? vpnWarning = null;

                    if (isRunning && runningSession is not null)
                    {
                        vpnWarning = await _runtime.ApplyRunningSandboxChangesAsync(
                            runningSession,
                            existing,
                            normalized,
                            caller,
                            liveApplied,
                            restartRequiredFields,
                            cancellationToken).ConfigureAwait(false);

                        _activityLog?.RecordDebug(
                            ActivityCategory.Sandbox,
                            $"Applied running profile update ({normalized.Name})",
                            string.Create(
                                CultureInfo.InvariantCulture,
                                $"live={liveApplied.Count}, restartRequired={restartRequiredFields.Count}"),
                            normalized.Id,
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"sandboxId={normalized.Id}\nvmId={runningSession.ComputeSystemId}\ntemplateId={normalized.TemplateId}\nliveApplied={(liveApplied.Count > 0 ? string.Join(",", liveApplied) : "none")}\nrestartRequired={(restartRequiredFields.Count > 0 ? string.Join(",", restartRequiredFields) : "none")}"),
                            ownerSid: normalized.OwnerSid);
                    }

                    bool requiresRestart = restartRequiredFields.Count > 0;
                    string? warningMessage = requiresRestart
                        ? SandvisorLocalizer.Format(
                            "ServiceErr.SettingsRestartWarning",
                            string.Join(", ", restartRequiredFields))
                        : clearedSavedStateForHardwareOrNetwork
                            ? SandvisorLocalizer.Get("ServiceErr.SavedStateClearedConfigChanged")
                            : null;
                    warningMessage = SandboxRuntimeCoordinator.CombineWarningMessages(warningMessage, vpnWarning);

                    SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile latestSandbox = ServiceRequestHelpers.FindSandbox(updatedState, normalized.Id) ?? normalized;
                    return new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        State: updatedState,
                        Sandbox: latestSandbox,
                        RequiresRestart: requiresRestart,
                        WarningMessage: warningMessage,
                        LiveAppliedChanges: liveApplied.Count > 0 ? liveApplied : null);
                }
            }
        }

        return new IpcResponse(
            requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", incomingProfile.TemplateId));
    }

    public async Task<IpcResponse> HandleDeleteSandboxAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken,
        bool keepTelemetry = false)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockWithRebootDrainAsync(
                trimmedId,
                caller,
                cancellationToken,
                canCancelReboot: session => !(session.IsTemplateMaintenance
                    && !string.IsNullOrWhiteSpace(session.MaintenanceTemplateId)
                    && _hasActiveSoftwareJob?.Invoke(session.MaintenanceTemplateId) == true))
            .ConfigureAwait(false);
        {
            bool wasRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null;
            bool drainedReboot = wasRunning && runningSession!.IsExternalStopRequested;
            SandboxProfile? profile = await _configStore
                .GetSandboxAsync(trimmedId, drainedReboot ? CancellationToken.None : cancellationToken)
                .ConfigureAwait(false);

            if (wasRunning && !IsAuthorizedForSession(caller, runningSession!))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (profile is not null && !IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (wasRunning
                && runningSession!.IsTemplateMaintenance
                && !string.IsNullOrWhiteSpace(runningSession.MaintenanceTemplateId)
                && _hasActiveSoftwareJob?.Invoke(runningSession.MaintenanceTemplateId) == true)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", runningSession.Name),
                    ErrorCode: IpcErrorCodes.Conflict);
            }

            if (wasRunning)
            {
                await _runtime
                    .StopSandboxLockedAsync(
                        trimmedId,
                        caller,
                        drainedReboot ? CancellationToken.None : cancellationToken)
                    .ConfigureAwait(false);
            }

            cancellationToken.ThrowIfCancellationRequested();

            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            await DeleteStoppedSandboxResourcesAsync(
                profile,
                waitForExclusiveAccess: wasRunning,
                cancellationToken,
                keepTelemetry: keepTelemetry).ConfigureAwait(false);
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);

            return new IpcResponse(RequestId: requestId, Success: true, State: state);
        }
    }

    public async Task<IpcResponse> HandleCreateSnapshotAsync(
        string requestId,
        string? sandboxId,
        string? snapshotName,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        string? normalizedSnapshotName = null;
        if (!string.IsNullOrWhiteSpace(snapshotName))
        {
            if (!ResourceNameValidator.TryNormalize(snapshotName, out string validatedSnapshotName))
            {
                return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
            }

            normalizedSnapshotName = validatedSnapshotName;
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(currentState, trimmedId);
            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (GuestEnvironmentCompatibility.IsSandboxOutdated(currentState, profile))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (profile.LifecycleMode != LifecycleMode.Persistent)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxPersistentOnly"),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (!IsManagedPath(profile.ActiveVhdxPath) || !File.Exists(profile.ActiveVhdxPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", profile.ActiveVhdxPath));
            }

            if (profile.Snapshots.Count >= MaxSnapshotsPerSandbox)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Maximum snapshot limit ({MaxSnapshotsPerSandbox}) reached for sandbox '{profile.Name}'."),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            try
            {
                IReadOnlyList<string> parentChain = _vhdxManager.ResolveParentChain(profile.ActiveVhdxPath);
                if (parentChain.Count >= VhdxManager.MaxParentChainDepth - 1)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Maximum VHDX parent chain depth ({VhdxManager.MaxParentChainDepth - 1}) reached for sandbox '{profile.Name}'."),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }
            }
            catch (InvalidOperationException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            try
            {
                GuestControlClient.EnsureHostFreeSpaceReserve(
                    _configStore.DataRootPath,
                    GuestControlClient.MinHostFreeDiskReserveBytes);
            }
            catch (IOException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            // Discard any saved VM memory state since disk chain is branching.
            if (IsManagedPath(profile.SavedStateFilePath))
            {
                await _runtime.EnsureSandboxDiskIsFreeAsync(profile, cancellationToken).ConfigureAwait(false);
                HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath!, _logger);
                await _configStore.UpdateSandboxAsync(
                    profile.Id,
                    p => p with { SavedStateFilePath = null },
                    cancellationToken).ConfigureAwait(false);
            }

            string snapshotId = $"snap-{Guid.NewGuid().ToString("N")[..10]}";
            string effectiveName = normalizedSnapshotName
                ?? string.Create(CultureInfo.InvariantCulture, $"Snapshot {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm}");

            string frozenVhdxPath = Path.Combine(_configStore.SnapshotsDirectory, profile.Id, $"{snapshotId}.vhdx");
            _vhdxManager.CreateSnapshot(profile.ActiveVhdxPath, frozenVhdxPath, profile.ActiveVhdxPath);
            HostEnvironmentService.TryGrantVmGroupAccess(frozenVhdxPath, _logger);
            LogSnapshotCreated(_logger, profile.Id, snapshotId, frozenVhdxPath);

            var snapshotRecord = new SnapshotRecord(
                Id: snapshotId,
                Name: effectiveName,
                FrozenVhdxPath: frozenVhdxPath,
                CreatedAtUtc: DateTimeOffset.UtcNow);

            await _configStore
                .AddSnapshotAsync(profile.Id, snapshotRecord, profile.ActiveVhdxPath, cancellationToken)
                .ConfigureAwait(false);

            SandboxProfile? updatedProfile = await _configStore.GetSandboxAsync(profile.Id, cancellationToken).ConfigureAwait(false);
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.SnapshotCreated", snapshotRecord.Name),
                SandvisorLocalizer.Format("Activity.SnapshotCreatedDetail", profile.Name),
                profile.Id,
                titleKey: "Activity.SnapshotCreated",
                titleArgs: [snapshotRecord.Name],
                detailKey: "Activity.SnapshotCreatedDetail",
                detailArgs: [profile.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={profile.Id}\nsnapshotId={snapshotRecord.Id}\ntemplateId={profile.TemplateId}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(snapshotRecord.FrozenVhdxPath)}\nfrozenVhdx={snapshotRecord.FrozenVhdxPath}"),
                ownerSid: profile.OwnerSid);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: state,
                Sandbox: updatedProfile,
                Snapshot: snapshotRecord);
        }
    }

    public async Task<IpcResponse> HandleRollbackSnapshotAsync(
        string requestId,
        string? sandboxId,
        string? snapshotId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || string.IsNullOrWhiteSpace(snapshotId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedSandboxId = sandboxId.Trim();
        string trimmedSnapshotId = snapshotId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedSandboxId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSandboxId);
        }

        if (!ResourceIdValidator.IsValidId(trimmedSnapshotId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSnapshotId);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(trimmedSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runtime.TryGetRunningSession(trimmedSandboxId, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(currentState, trimmedSandboxId);
            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (GuestEnvironmentCompatibility.IsSandboxOutdated(currentState, profile))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SnapshotRecord? snapshot = await _configStore
                .GetSnapshotAsync(trimmedSandboxId, trimmedSnapshotId, cancellationToken)
                .ConfigureAwait(false);

            if (snapshot is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SnapshotNotFound", trimmedSnapshotId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (!IsManagedPath(profile.ActiveVhdxPath) || !IsManagedPath(snapshot.FrozenVhdxPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", snapshot.FrozenVhdxPath));
            }

            if (IsManagedPath(profile.SavedStateFilePath))
            {
                await _runtime.EnsureSandboxDiskIsFreeAsync(profile, cancellationToken).ConfigureAwait(false);
                HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath!, _logger);
            }

            _vhdxManager.RollbackToSnapshot(
                profile.ActiveVhdxPath,
                snapshot.FrozenVhdxPath,
                profile.ActiveVhdxPath);
            LogSnapshotRolledBack(_logger, profile.Id, snapshot.Id, profile.ActiveVhdxPath);

            SandboxProfile updatedProfile = await _configStore.UpdateSandboxAsync(
                profile.Id,
                p => p with
                {
                    SavedStateFilePath = null,
                    LastUsedAtUtc = DateTimeOffset.UtcNow,
                },
                cancellationToken).ConfigureAwait(false);

            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.SnapshotRolledBack", profile.Name, snapshot.Name),
                null,
                profile.Id,
                titleKey: "Activity.SnapshotRolledBack",
                titleArgs: [profile.Name, snapshot.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={profile.Id}\nsnapshotId={snapshot.Id}\ntemplateId={profile.TemplateId}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(profile.ActiveVhdxPath)}\nactiveVhdx={profile.ActiveVhdxPath}"),
                ownerSid: profile.OwnerSid);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: state,
                Sandbox: updatedProfile,
                Snapshot: snapshot);
        }
    }

    public async Task<IpcResponse> HandleDeleteSnapshotAsync(
        string requestId,
        string? sandboxId,
        string? snapshotId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId) || string.IsNullOrWhiteSpace(snapshotId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedSandboxId = sandboxId.Trim();
        string trimmedSnapshotId = snapshotId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedSandboxId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSandboxId);
        }

        if (!ResourceIdValidator.IsValidId(trimmedSnapshotId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedSnapshotId);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(trimmedSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runtime.TryGetRunningSession(trimmedSandboxId, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(currentState, trimmedSandboxId);
            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (GuestEnvironmentCompatibility.IsSandboxOutdated(currentState, profile))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SnapshotRecord? targetSnapshot = await _configStore
                .GetSnapshotAsync(trimmedSandboxId, trimmedSnapshotId, cancellationToken)
                .ConfigureAwait(false);

            if (targetSnapshot is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SnapshotNotFound", trimmedSnapshotId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            string targetFullPath = Path.GetFullPath(targetSnapshot.FrozenVhdxPath);
            if (!IsManagedPath(targetFullPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }

            // Guard: reject deletion if any other snapshot still derives from this frozen VHDX.
            for (int i = 0; i < profile.Snapshots.Count; i++)
            {
                SnapshotRecord other = profile.Snapshots[i];
                if (string.Equals(other.Id, targetSnapshot.Id, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!IsManagedPath(other.FrozenVhdxPath) || !File.Exists(other.FrozenVhdxPath))
                {
                    continue;
                }

                IReadOnlyList<string> otherChain = _vhdxManager.ResolveParentChain(other.FrozenVhdxPath);
                for (int j = 1; j < otherChain.Count; j++)
                {
                    if (string.Equals(otherChain[j], targetFullPath, StringComparison.OrdinalIgnoreCase))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: $"Cannot delete snapshot '{targetSnapshot.Name}' because snapshot '{other.Name}' depends on it. Delete dependent snapshots first.");
                    }
                }
            }

            bool clearedSavedState = false;
            if (File.Exists(targetFullPath))
            {
                if (IsManagedPath(profile.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath))
                {
                    IReadOnlyList<string> activeChain = _vhdxManager.ResolveParentChain(profile.ActiveVhdxPath);
                    int targetIndexInActive = FindPathIndex(activeChain, targetFullPath);

                    if (targetIndexInActive < 0)
                    {
                        // Orphaned snapshot branch: no active disk or other snapshot depends on it.
                        _vhdxManager.DeleteEphemeralDisk(targetFullPath);
                    }
                    else if (targetIndexInActive == 1)
                    {
                        // Direct parent of active.vhdx: merge active.vhdx down into targetSnapshot,
                        // replace active.vhdx with the merged VHDX, and refresh its parent locator.
                        if (IsManagedPath(profile.SavedStateFilePath))
                        {
                            await _runtime.EnsureSandboxDiskIsFreeAsync(profile, cancellationToken).ConfigureAwait(false);
                            HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath!, _logger);
                            clearedSavedState = true;
                        }

                        MergeDirectParentSnapshotIntoActive(profile.ActiveVhdxPath, targetFullPath);
                    }
                    else
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: $"Cannot delete snapshot '{targetSnapshot.Name}' because the active disk still depends on it through intermediate snapshot layers.");
                    }
                }
                else
                {
                    _vhdxManager.DeleteEphemeralDisk(targetFullPath);
                }
            }

            await _configStore.DeleteSnapshotAsync(profile.Id, targetSnapshot.Id, cancellationToken).ConfigureAwait(false);
            if (clearedSavedState)
            {
                await _configStore.UpdateSandboxAsync(
                    profile.Id,
                    p => p with { SavedStateFilePath = null },
                    cancellationToken).ConfigureAwait(false);
            }

            SandboxProfile? updatedProfile = await _configStore.GetSandboxAsync(profile.Id, cancellationToken).ConfigureAwait(false);
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: state,
                Sandbox: updatedProfile,
                Snapshot: targetSnapshot);
        }
    }

    public async Task<IpcResponse> HandleCompactSandboxDiskAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(currentState, trimmedId);
            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (GuestEnvironmentCompatibility.IsSandboxOutdated(currentState, profile))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (!IsManagedPath(profile.ActiveVhdxPath) || !File.Exists(profile.ActiveVhdxPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", profile.ActiveVhdxPath));
            }

            // Clear any stale saved VM memory state before compacting the backing VHDX.
            if (IsManagedPath(profile.SavedStateFilePath))
            {
                await _runtime.EnsureSandboxDiskIsFreeAsync(profile, cancellationToken).ConfigureAwait(false);
                HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath!, _logger);
                profile = await _configStore.UpdateSandboxAsync(
                    profile.Id,
                    p => p with { SavedStateFilePath = null },
                    cancellationToken).ConfigureAwait(false);
            }

            long savedBytes = await _vhdxManager
                .CompactOfflineAsync(profile.ActiveVhdxPath, cancellationToken)
                .ConfigureAwait(false);
            LogDiskCompacted(_logger, profile.Id, profile.ActiveVhdxPath, savedBytes);

            string reclaimedMb = (savedBytes / (1024 * 1024)).ToString("N0", CultureInfo.InvariantCulture);
            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.DiskCompacted", profile.Name),
                SandvisorLocalizer.Format("Activity.DiskCompactedDetail", reclaimedMb),
                profile.Id,
                titleKey: "Activity.DiskCompacted",
                titleArgs: [profile.Name],
                detailKey: "Activity.DiskCompactedDetail",
                detailArgs: [reclaimedMb],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={profile.Id}\ntemplateId={profile.TemplateId}\nsavedBytes={savedBytes}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(profile.ActiveVhdxPath)}\nactiveVhdx={profile.ActiveVhdxPath}"),
                ownerSid: profile.OwnerSid);

            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: state,
                Sandbox: profile,
                CompactedSavedBytes: savedBytes);
        }
    }

    private void MergeDirectParentSnapshotIntoActive(string activeVhdxPath, string snapshotFullPath)
    {
        string fullActivePath = Path.GetFullPath(activeVhdxPath);

        _vhdxManager.SetReadOnlyLock(snapshotFullPath, readOnly: false);
        try
        {
            // Merge active.vhdx writes down into snapshotFullPath (mergeDepth = 1).
            _vhdxManager.MergeIntoParent(fullActivePath);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogSnapshotMergeFailed(_logger, fullActivePath, snapshotFullPath, ex);
            // Preserve read-only protection if merge failed before modifying active.vhdx.
            if (File.Exists(snapshotFullPath))
            {
                _vhdxManager.SetReadOnlyLock(snapshotFullPath, readOnly: true);
            }

            throw;
        }

        if (File.Exists(fullActivePath))
        {
            FileAttributes activeAttrs = File.GetAttributes(fullActivePath);
            if ((activeAttrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(fullActivePath, activeAttrs & ~FileAttributes.ReadOnly);
            }
        }

        File.Move(snapshotFullPath, fullActivePath, overwrite: true);

        // Validate the merged chain opens cleanly through Windows virtdisk.dll.
        _ = _vhdxManager.ResolveParentChain(fullActivePath);
    }

    private void EnsureReadOnlyAttributes(string vhdxPath)
    {
        _vhdxManager.SetReadOnlyLock(vhdxPath, readOnly: true);
        HostEnvironmentService.TryGrantVmGroupAccess(vhdxPath);
    }

    private static async Task CopyVhdxAsync(
        string sourcePath,
        string destinationPath,
        CancellationToken cancellationToken)
    {
        await using var sourceStream = new FileStream(
            sourcePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite,
            bufferSize: CloneCopyBufferSizeBytes,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        await using var destinationStream = new FileStream(
            destinationPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: CloneCopyBufferSizeBytes,
            FileOptions.Asynchronous);

        await sourceStream
            .CopyToAsync(destinationStream, CloneCopyBufferSizeBytes, cancellationToken)
            .ConfigureAwait(false);
        await destinationStream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static bool HasSavedStateIncompatibleConfigChange(SandboxProfile existing, SandboxProfile incoming)
    {
        if (existing.LifecycleMode != incoming.LifecycleMode)
        {
            return true;
        }

        if (existing.Resources.ProcessorCount != incoming.Resources.ProcessorCount
            || existing.Resources.MemoryLimitMb != incoming.Resources.MemoryLimitMb
            || existing.Resources.AllowMemoryOvercommit != incoming.Resources.AllowMemoryOvercommit
            || existing.Resources.EnableColdDiscardHint != incoming.Resources.EnableColdDiscardHint)
        {
            return true;
        }

        if (existing.Gpu != incoming.Gpu)
        {
            return true;
        }

        if (!SandboxRuntimeCoordinator.ArePlan9SharedFoldersEqual(existing.SharedFolders, incoming.SharedFolders))
        {
            return true;
        }

        return !SandboxRuntimeCoordinator.AreNetworkConfigsEqual(existing.Network, incoming.Network);
    }

    private static int FindPathIndex(IReadOnlyList<string> chain, string fullPath)
    {
        for (int i = 0; i < chain.Count; i++)
        {
            if (string.Equals(chain[i], fullPath, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private async Task DeleteStoppedSandboxResourcesAsync(
        SandboxProfile profile,
        bool waitForExclusiveAccess,
        CancellationToken cancellationToken,
        bool keepTelemetry = false)
    {
        string? templateName = null;
        bool effectiveMonitoring = profile.EnableBehaviorMonitoring ?? true;
        if (keepTelemetry)
        {
            SandvisorStateDocument preDeleteState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            templateName = ServiceRequestHelpers.FindTemplate(preDeleteState, profile.TemplateId)?.Name;
            effectiveMonitoring = profile.EnableBehaviorMonitoring ?? preDeleteState.Settings.EnableBehaviorMonitoring;
        }

        if (IsManagedPath(profile.ActiveVhdxPath))
        {
            if (waitForExclusiveAccess)
            {
                await _runtime.EnsureSandboxDiskIsFreeAsync(profile, cancellationToken).ConfigureAwait(false);
            }

            _vhdxManager.DeleteEphemeralDisk(profile.ActiveVhdxPath);
            HostEnvironmentService.TryDeleteFileBestEffort(
                Path.ChangeExtension(profile.ActiveVhdxPath, ".vmgs"),
                _logger);
        }

        if (IsManagedPath(profile.SavedStateFilePath))
        {
            HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath!, _logger);
        }

        for (int i = 0; i < profile.Snapshots.Count; i++)
        {
            string frozenPath = profile.Snapshots[i].FrozenVhdxPath;
            if (IsManagedPath(frozenPath))
            {
                _vhdxManager.DeleteEphemeralDisk(frozenPath);
            }
        }

        if (ResourceIdValidator.IsValidId(profile.Id))
        {
            string sandboxDir = Path.Combine(_configStore.SandboxesDirectory, profile.Id);
            if (IsManagedPath(sandboxDir))
            {
                HostEnvironmentService.TryDeleteDirectoryBestEffort(sandboxDir, _logger);
            }

            string snapshotsDir = Path.Combine(_configStore.SnapshotsDirectory, profile.Id);
            if (IsManagedPath(snapshotsDir))
            {
                HostEnvironmentService.TryDeleteDirectoryBestEffort(snapshotsDir, _logger);
            }
        }

        await _configStore.DeleteSandboxAsync(profile.Id, cancellationToken).ConfigureAwait(false);
        if (keepTelemetry && _archiveSandboxTelemetry is not null)
        {
            _archiveSandboxTelemetry.Invoke(new TelemetryArchiveMetadata(
                SandboxId: profile.Id,
                SandboxName: profile.Name,
                LifecycleMode: profile.LifecycleMode,
                OwnerSid: profile.OwnerSid,
                TemplateName: templateName,
                LaunchTargetPath: profile.LaunchTargetPath,
                LaunchTargetIsDirectory: profile.LaunchTargetIsDirectory == true,
                StartedAtUtc: profile.CreatedAtUtc,
                ArchivedAtUtc: DateTimeOffset.UtcNow,
                IsMonitoringEnabled: effectiveMonitoring));
        }
        else
        {
            _deleteSandboxTelemetry?.Invoke(profile.Id);
        }
    }

    private bool IsEffectiveAdmin(CallerIdentityInfo caller)
    {
        return caller.IsElevatedAdmin || (_isEffectiveAdmin is not null && _isEffectiveAdmin(caller));
    }

    private bool IsAuthorizedForSandbox(CallerIdentityInfo caller, string? ownerSid)
    {
        return HostEnvironmentService.IsCallerAuthorizedForResource(caller, ownerSid, IsEffectiveAdmin(caller));
    }

    private bool IsAuthorizedForSession(CallerIdentityInfo caller, ActiveSandboxSession session)
    {
        return HostEnvironmentService.IsCallerAuthorizedForSession(caller, session, IsEffectiveAdmin(caller));
    }

    private static bool IsReservedMaintenanceId(string sandboxId)
    {
        return sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsReservedEphemeralId(string sandboxId)
    {
        return sandboxId.StartsWith("eph-", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsManagedPath(string? path)
    {
        return !string.IsNullOrWhiteSpace(path)
            && ResourceIdValidator.IsPathWithinDirectory(path, _configStore.DataRootPath);
    }

    private List<string> CollectRunningDependentNames(
        IReadOnlyList<SoftwareTemplateRecord> dependentTemplates,
        IReadOnlyList<SandboxProfile> dependentSandboxes)
    {
        var templateIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < dependentTemplates.Count; i++)
        {
            templateIds.Add(dependentTemplates[i].Id);
        }

        List<string> runningNames = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        IReadOnlyList<string> activeSessions = _runtime.GetRunningDependentSessionNames(templateIds);
        for (int i = 0; i < activeSessions.Count; i++)
        {
            if (seen.Add(activeSessions[i]))
            {
                runningNames.Add(activeSessions[i]);
            }
        }

        for (int i = 0; i < dependentSandboxes.Count; i++)
        {
            SandboxProfile sandbox = dependentSandboxes[i];
            if (_runtime.IsRunning(sandbox.Id) && seen.Add(sandbox.Name))
            {
                runningNames.Add(sandbox.Name);
            }
        }

        for (int i = 0; i < dependentTemplates.Count; i++)
        {
            SoftwareTemplateRecord template = dependentTemplates[i];
            if (_runtime.IsTemplateInMaintenance(template.Id) && seen.Add(template.Name))
            {
                runningNames.Add(template.Name);
            }
        }

        return runningNames;
    }

    [LoggerMessage(
        EventId = 2202,
        Level = LogLevel.Debug,
        Message = "Cloned template {SourceTemplateId} to {ClonedTemplateId} at '{VhdxPath}'.")]
    private static partial void LogTemplateCloned(
        ILogger logger,
        string clonedTemplateId,
        string sourceTemplateId,
        string vhdxPath);

    [LoggerMessage(
        EventId = 2203,
        Level = LogLevel.Warning,
        Message = "Failed to clone template {SourceTemplateId} to '{ClonedVhdxPath}'; rolling back partial VHDX.")]
    private static partial void LogTemplateCloneFailed(
        ILogger logger,
        string sourceTemplateId,
        string clonedVhdxPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2204,
        Level = LogLevel.Debug,
        Message = "Created snapshot {SnapshotId} for sandbox {SandboxId} at '{FrozenVhdxPath}'.")]
    private static partial void LogSnapshotCreated(
        ILogger logger,
        string sandboxId,
        string snapshotId,
        string frozenVhdxPath);

    [LoggerMessage(
        EventId = 2205,
        Level = LogLevel.Debug,
        Message = "Rolled back sandbox {SandboxId} to snapshot {SnapshotId} ('{ActiveVhdxPath}').")]
    private static partial void LogSnapshotRolledBack(
        ILogger logger,
        string sandboxId,
        string snapshotId,
        string activeVhdxPath);

    [LoggerMessage(
        EventId = 2206,
        Level = LogLevel.Warning,
        Message = "Merging active VHDX '{ActiveVhdxPath}' into snapshot '{SnapshotVhdxPath}' failed.")]
    private static partial void LogSnapshotMergeFailed(
        ILogger logger,
        string activeVhdxPath,
        string snapshotVhdxPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2207,
        Level = LogLevel.Debug,
        Message = "Compacted VHDX '{VhdxPath}' for sandbox {SandboxId}, reclaiming {SavedBytes} bytes.")]
    private static partial void LogDiskCompacted(
        ILogger logger,
        string sandboxId,
        string vhdxPath,
        long savedBytes);
}
