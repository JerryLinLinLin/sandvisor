using System.Globalization;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Networking;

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
    private readonly HcsComputeManager _hcsComputeManager;
    private readonly HcnNetworkManager _hcnNetworkManager;
    private readonly WarmStandbyPool _warmStandbyPool;
    private readonly GuestControlClient _guestControlClient;
    private readonly SandboxRuntimeCoordinator _runtime;
    private readonly TemplateProvisioningService _templateProvisioningService;
    private readonly ActivityLogStore? _activityLog;
    private readonly ILogger _logger;
    private readonly Func<CallerIdentityInfo, bool>? _isEffectiveAdmin;
    private Action<string>? _deleteSandboxTelemetry;
    private TemplateSoftwareIconStore? _templateIconStore;
    private Func<string, bool>? _hasActiveSoftwareJob;
    private Func<SoftwareTemplateRecord, ActiveSandboxSession, CancellationToken, Task<SoftwareTemplateRecord>>? _scanInventoryBeforeSealAsync;
    private Action<string, string>? _renameSandboxTelemetry;

    public SandboxStorageCoordinator(
        SandvisorConfigStore configStore,
        VhdxManager vhdxManager,
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        WarmStandbyPool warmStandbyPool,
        GuestControlClient guestControlClient,
        SandboxRuntimeCoordinator runtime,
        TemplateProvisioningService templateProvisioningService,
        ActivityLogStore? activityLog = null,
        ILogger? logger = null,
        Func<CallerIdentityInfo, bool>? isEffectiveAdmin = null)
    {
        _configStore = configStore;
        _vhdxManager = vhdxManager;
        _hcsComputeManager = hcsComputeManager;
        _hcnNetworkManager = hcnNetworkManager;
        _warmStandbyPool = warmStandbyPool;
        _guestControlClient = guestControlClient;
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
            return InvalidResourceIdResponse(requestId, trimmedBaseImageId);
        }

        if (!ResourceNameValidator.TryNormalize(rawName, out string normalizedName))
        {
            return InvalidResourceNameResponse(requestId);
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
            return InvalidResourceIdResponse(requestId, trimmedTemplateId);
        }

        if (!ResourceNameValidator.TryNormalize(rawName, out string normalizedName))
        {
            return InvalidResourceNameResponse(requestId);
        }

        string maintenanceSandboxId = SandboxRuntimeCoordinator.GetMaintenanceSandboxId(trimmedTemplateId);
        using IDisposable templateLock = await _runtime
            .AcquireTemplateLockAsync(trimmedTemplateId, cancellationToken)
            .ConfigureAwait(false);
        using IDisposable maintenanceLock = await _runtime
            .AcquireSandboxLockAsync(maintenanceSandboxId, cancellationToken)
            .ConfigureAwait(false);

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SoftwareTemplateRecord? existing = FindTemplate(state, trimmedTemplateId);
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
            return InvalidResourceIdResponse(requestId, trimmedSandboxId);
        }

        if (!ResourceNameValidator.TryNormalize(rawName, out string normalizedName))
        {
            return InvalidResourceNameResponse(requestId);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(trimmedSandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? existing = FindSandbox(state, trimmedSandboxId);
            bool isRunning = _runtime.TryGetRunningSession(trimmedSandboxId, out ActiveSandboxSession? runningSession)
                && runningSession is not null;

            if (isRunning && runningSession!.IsTemplateMaintenance)
            {
                return InvalidResourceIdResponse(requestId, trimmedSandboxId);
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
                return ElevationRequiredResponse(requestId);
            }

            if (existing is not null && !IsAuthorizedForSandbox(caller, existing.OwnerSid))
            {
                return ElevationRequiredResponse(requestId);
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
                        BuildTransientSandboxProfile(runningSession, incomingProfile: null))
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
                resultProfile = BuildTransientSandboxProfile(runningSession!, incomingProfile: null) with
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
                    resultProfile = BuildTransientSandboxProfile(runningSession, incomingProfile: null);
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
            return InvalidResourceIdResponse(requestId, trimmedBaseImageId);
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
        BaseImageRecord? initialBaseImage = FindBaseImage(initialState, trimmedBaseImageId);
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
            BaseImageRecord? baseImage = FindBaseImage(state, trimmedBaseImageId);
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
            return InvalidResourceIdResponse(requestId, trimmedSourceId);
        }

        string? normalizedRequestedName = null;
        if (!string.IsNullOrWhiteSpace(requestedName))
        {
            if (!ResourceNameValidator.TryNormalize(requestedName, out string validatedName))
            {
                return InvalidResourceNameResponse(requestId);
            }

            normalizedRequestedName = validatedName;
        }

        using IDisposable templateLock = await _runtime
            .AcquireTemplateLockAsync(trimmedSourceId, cancellationToken)
            .ConfigureAwait(false);
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SoftwareTemplateRecord? sourceTemplate = FindTemplate(state, trimmedSourceId);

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

            _configStore.EnsureDirectoryStructure();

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
                    SoftwareInventory: sourceTemplate.SoftwareInventory is null ? null : [.. sourceTemplate.SoftwareInventory],
                    SoftwareInventoryScannedAtUtc: sourceTemplate.SoftwareInventoryScannedAtUtc);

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
            return InvalidResourceIdResponse(requestId, trimmedTemplateId);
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
                SoftwareTemplateRecord? template = FindTemplate(currentState, trimmedTemplateId);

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
                    ? FindTemplate(state, state.Settings.DefaultTemplateId)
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
            return InvalidResourceIdResponse(requestId, trimmedTemplateId);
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
                SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? template = FindTemplate(state, trimmedTemplateId);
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
                        template = FindTemplate(state, trimmedTemplateId);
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
                    await _runtime
                        .StopSandboxLockedAsync(
                            maintenanceSandboxId,
                            caller,
                            cancellationToken,
                            reconcileWarmStandby: false,
                            sealMaintenanceTemplate: false)
                        .ConfigureAwait(false);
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
            return InvalidResourceNameResponse(requestId);
        }

        string sandboxId = string.IsNullOrWhiteSpace(incomingProfile.Id)
            ? $"sbx-{Guid.NewGuid().ToString("N")[..12]}"
            : incomingProfile.Id.Trim();

        if (!ResourceIdValidator.IsValidId(sandboxId) || IsReservedMaintenanceId(sandboxId))
        {
            return InvalidResourceIdResponse(requestId, sandboxId);
        }

        if (!string.IsNullOrWhiteSpace(incomingProfile.TemplateId)
            && !ResourceIdValidator.IsValidId(incomingProfile.TemplateId.Trim()))
        {
            return InvalidResourceIdResponse(requestId, incomingProfile.TemplateId.Trim());
        }

        if (incomingProfile.Network is not null
            && !WfpIsolationManager.TryValidateNetworkProfile(incomingProfile.Network, out string? networkError))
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
            if (!SandvisorConfigStore.TryNormalizeBorderAccentHex(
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
            string? callerProfileDir = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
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
                    _ = PipeSecurityHelper.ValidateCallerHostPathSyntax(rawHostPath);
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
                    (bool existsAsFile, bool existsAsDir) = PipeSecurityHelper.RunAsCaller(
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
                if (FindSandbox(currentState, sandboxId) is null
                    && _runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? liveEphemeral)
                    && liveEphemeral is not null
                    && !liveEphemeral.IsTemplateMaintenance
                    && liveEphemeral.LifecycleMode == LifecycleMode.Ephemeral)
                {
                    if (!IsAuthorizedForSession(caller, liveEphemeral))
                    {
                        return ElevationRequiredResponse(requestId);
                    }

                    return await HandleLiveUpdateTransientSandboxLockedAsync(
                        requestId,
                        liveEphemeral,
                        incomingProfile,
                        currentState,
                        caller,
                        cancellationToken).ConfigureAwait(false);
                }
            }
        }

        if (IsReservedEphemeralId(sandboxId))
        {
            return InvalidResourceIdResponse(requestId, sandboxId);
        }

        // Maintain global lock order: templateLock BEFORE sandboxLock.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? peekExisting = FindSandbox(peekState, sandboxId);
            SoftwareTemplateRecord? peekTemplate = ResolveTemplate(peekState, incomingProfile.TemplateId, caller.Sid);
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
                    SandboxProfile? existing = FindSandbox(state, sandboxId);
                    bool isRunning = _runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? runningSession)
                        && runningSession is not null;

                    if (isRunning && !IsAuthorizedForSession(caller, runningSession!))
                    {
                        return ElevationRequiredResponse(requestId);
                    }

                    if (existing is not null && !IsAuthorizedForSandbox(caller, existing.OwnerSid))
                    {
                        return ElevationRequiredResponse(requestId);
                    }

                    if (existing is null
                        && isRunning
                        && runningSession is not null
                        && runningSession.LifecycleMode == LifecycleMode.Ephemeral)
                    {
                        return await HandleLiveUpdateTransientSandboxLockedAsync(
                            requestId,
                            runningSession,
                            incomingProfile,
                            state,
                            caller,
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

                    SoftwareTemplateRecord? template = ResolveTemplate(state, incomingProfile.TemplateId, caller.Sid);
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
                        && RequiresLiveGuestAgentUpdate(runningSession, normalized))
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
                        vpnWarning = await ApplyRunningSandboxChangesAsync(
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
                    SandboxProfile latestSandbox = FindSandbox(updatedState, normalized.Id) ?? normalized;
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
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            bool wasRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null;
            SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

            if (wasRunning && !IsAuthorizedForSession(caller, runningSession!))
            {
                return ElevationRequiredResponse(requestId);
            }

            if (profile is not null && !IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }

            if (wasRunning)
            {
                await _runtime.StopSandboxLockedAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
            }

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
                cancellationToken).ConfigureAwait(false);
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
            return InvalidResourceIdResponse(requestId, trimmedId);
        }

        string? normalizedSnapshotName = null;
        if (!string.IsNullOrWhiteSpace(snapshotName))
        {
            if (!ResourceNameValidator.TryNormalize(snapshotName, out string validatedSnapshotName))
            {
                return InvalidResourceNameResponse(requestId);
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
                    return ElevationRequiredResponse(requestId);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = FindSandbox(currentState, trimmedId);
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
                return ElevationRequiredResponse(requestId);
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
            return InvalidResourceIdResponse(requestId, trimmedSandboxId);
        }

        if (!ResourceIdValidator.IsValidId(trimmedSnapshotId))
        {
            return InvalidResourceIdResponse(requestId, trimmedSnapshotId);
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
                    return ElevationRequiredResponse(requestId);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = FindSandbox(currentState, trimmedSandboxId);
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
                return ElevationRequiredResponse(requestId);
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
            return InvalidResourceIdResponse(requestId, trimmedSandboxId);
        }

        if (!ResourceIdValidator.IsValidId(trimmedSnapshotId))
        {
            return InvalidResourceIdResponse(requestId, trimmedSnapshotId);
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
                    return ElevationRequiredResponse(requestId);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedSandboxId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = FindSandbox(currentState, trimmedSandboxId);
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
                return ElevationRequiredResponse(requestId);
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
            return InvalidResourceIdResponse(requestId, trimmedId);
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
                    return ElevationRequiredResponse(requestId);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRunningStopFirst", trimmedId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = FindSandbox(currentState, trimmedId);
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
                return ElevationRequiredResponse(requestId);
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

    public async Task<IpcResponse> HandleUpdateNetworkAclAsync(
        string requestId,
        UpdateNetworkAclRequest? aclRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (aclRequest is null || string.IsNullOrWhiteSpace(aclRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string sandboxId = aclRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(sandboxId))
        {
            return InvalidResourceIdResponse(requestId, sandboxId);
        }

        if (!WfpIsolationManager.TryValidateNetworkProfile(aclRequest.Network, out string? networkError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: networkError ?? "Invalid network profile configuration.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        using IDisposable sandboxLock = await _runtime
            .AcquireSandboxLockAsync(sandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runtime.TryGetRunningSession(sandboxId, out ActiveSandboxSession? runningSession)
                && runningSession is not null
                && !IsAuthorizedForSession(caller, runningSession))
            {
                return ElevationRequiredResponse(requestId);
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? existingProfile = FindSandbox(currentState, sandboxId);

            if (existingProfile is not null && !IsAuthorizedForSandbox(caller, existingProfile.OwnerSid))
            {
                return ElevationRequiredResponse(requestId);
            }

            if (existingProfile is null && runningSession is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", sandboxId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (existingProfile is not null
                && GuestEnvironmentCompatibility.IsSandboxOutdated(currentState, existingProfile))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", existingProfile.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (existingProfile is null && runningSession is not null)
            {
                SoftwareTemplateRecord? runningTemplate = !string.IsNullOrWhiteSpace(runningSession.TemplateId)
                    ? FindTemplate(currentState, runningSession.TemplateId)
                    : null;
                if (runningTemplate is not null
                    && GuestEnvironmentCompatibility.IsTemplateOutdated(currentState, runningTemplate))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", runningSession.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }
            }

            SandboxProfile? persistedProfile = null;
            List<string> liveApplied = [];
            bool requiresRestart = false;
            string? warningMessage = null;

            if (existingProfile is not null)
            {
                bool clearStaleSavedState = runningSession is null
                    && existingProfile.LifecycleMode == LifecycleMode.Persistent
                    && IsManagedPath(existingProfile.SavedStateFilePath)
                    && !AreNetworkConfigsEqual(existingProfile.Network, aclRequest.Network);

                if (clearStaleSavedState)
                {
                    HostEnvironmentService.TryDeleteSavedStateBestEffort(existingProfile.SavedStateFilePath!, _logger);
                    warningMessage = SandvisorLocalizer.Get("ServiceErr.SavedStateClearedConfigChanged");
                }

                persistedProfile = await _configStore.UpdateSandboxAsync(
                    sandboxId,
                    p => clearStaleSavedState
                        ? p with { Network = aclRequest.Network, SavedStateFilePath = null }
                        : p with { Network = aclRequest.Network },
                    cancellationToken).ConfigureAwait(false);
            }

            if (runningSession is not null)
            {
                string? vpnWarning;
                await runningSession.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    vpnWarning = await ApplyNetworkChangeOnRunningSessionAsync(
                        runningSession,
                        aclRequest.Network,
                        liveApplied,
                        restartReason =>
                        {
                            requiresRestart = true;
                            warningMessage = restartReason;
                            if (existingProfile is not null)
                            {
                                runningSession.HasPendingHardwareRestart = true;
                            }
                        },
                        cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    runningSession.SessionLock.Release();
                }

                warningMessage = SandboxRuntimeCoordinator.CombineWarningMessages(warningMessage, vpnWarning);

                if (existingProfile is null
                    && (requiresRestart || !AreNetworkConfigsEqual(runningSession.EffectiveNetwork, aclRequest.Network)))
                {
                    string reason = !string.IsNullOrWhiteSpace(warningMessage)
                        ? warningMessage
                        : $"Requested network configuration ('{aclRequest.Network.Mode}') cannot be applied live to running ephemeral sandbox '{runningSession.Name}'.";
                    return new IpcResponse(
                        RequestId: requestId,
                        Success: false,
                        ErrorMessage: reason,
                        RequiresRestart: true,
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }
            }

            SandboxProfile updatedProfile = persistedProfile
                ?? BuildTransientSandboxProfile(runningSession!, incomingProfile: null);

            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            string networkKey = ActivityLogStore.GetNetworkKey(updatedProfile.Network.Mode);
            string detailKey = requiresRestart ? "Activity.NetworkUpdatedRestart" : "Activity.NetworkUpdatedLive";
            _activityLog?.Record(
                ActivityCategory.Network,
                ActivitySeverity.Info,
                SandvisorLocalizer.Format("Activity.NetworkUpdated", updatedProfile.Name),
                SandvisorLocalizer.Format(detailKey, SandvisorLocalizer.Get(networkKey)),
                updatedProfile.Id,
                titleKey: "Activity.NetworkUpdated",
                titleArgs: [updatedProfile.Name],
                detailKey: detailKey,
                detailArgs: [networkKey],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={updatedProfile.Id}\nvmId={runningSession?.ComputeSystemId ?? "stopped"}\ntemplateId={updatedProfile.TemplateId}\nmode={updatedProfile.LifecycleMode}\nnetwork={updatedProfile.Network.Mode}\nwhitelistRules={updatedProfile.Network.WhitelistRules?.Count ?? 0}\nportMappings={updatedProfile.Network.PortMappings?.Count ?? 0}\nrequiresRestart={requiresRestart}"),
                ownerSid: runningSession?.OwnerSid ?? existingProfile?.OwnerSid);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                State: state,
                Sandbox: updatedProfile,
                RequiresRestart: requiresRestart,
                WarningMessage: warningMessage,
                LiveAppliedChanges: liveApplied.Count > 0 ? liveApplied : null);
        }
    }

    private async Task<IpcResponse> HandleLiveUpdateTransientSandboxLockedAsync(
        string requestId,
        ActiveSandboxSession runningSession,
        SandboxProfile incomingProfile,
        SandvisorStateDocument state,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        HostEnvironmentService.EnforceCallerAuthorizedForSession(caller, runningSession, IsEffectiveAdmin(caller));

        string nextTransientName = ResourceNameValidator.TryNormalize(incomingProfile.Name, out string normalizedTransientName)
            ? normalizedTransientName
            : runningSession.Name;

        bool targetMonitoring = incomingProfile.EnableBehaviorMonitoring
            ?? runningSession.IsTelemetryEnabled;
        bool targetApiHooking = targetMonitoring
            && (incomingProfile.EnableApiHooking ?? runningSession.IsApiHookingEnabled);

        SandboxProfile targetProfile = incomingProfile with
        {
            Id = runningSession.SandboxId,
            Name = nextTransientName,
            TemplateId = runningSession.TemplateId,
            LifecycleMode = runningSession.LifecycleMode,
            BorderAccentHex = string.IsNullOrWhiteSpace(incomingProfile.BorderAccentHex)
                ? runningSession.BorderAccentHex
                : SandvisorConfigStore.NormalizeBorderAccentHex(incomingProfile.BorderAccentHex),
            EnableBehaviorMonitoring = targetMonitoring,
            EnableApiHooking = targetApiHooking,
            Network = incomingProfile.Network ?? runningSession.EffectiveNetwork,
            Redirection = incomingProfile.Redirection ?? runningSession.EffectiveRedirection,
            SharedFolders = incomingProfile.SharedFolders ?? [],
        };

        if (!WfpIsolationManager.TryValidateNetworkProfile(targetProfile.Network, out string? targetNetworkError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: targetNetworkError ?? "Invalid network profile configuration.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        List<string> liveApplied = [];
        List<string> ignoredRestartFields = [];

        string previousTransientName = runningSession.Name;
        string? vpnWarning = await ApplyRunningSandboxChangesAsync(
            runningSession,
            previousProfile: null,
            targetProfile,
            caller,
            liveApplied,
            ignoredRestartFields,
            cancellationToken).ConfigureAwait(false);

        if (!string.Equals(previousTransientName, runningSession.Name, StringComparison.Ordinal))
        {
            _renameSandboxTelemetry?.Invoke(runningSession.SandboxId, runningSession.Name);
        }

        _activityLog?.RecordDebug(
            ActivityCategory.Sandbox,
            $"Applied transient running update ({runningSession.Name})",
            string.Create(CultureInfo.InvariantCulture, $"live={liveApplied.Count}"),
            runningSession.SandboxId,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={runningSession.SandboxId}\nvmId={runningSession.ComputeSystemId}\ntemplateId={runningSession.TemplateId}\nmode={runningSession.LifecycleMode}\nliveApplied={(liveApplied.Count > 0 ? string.Join(",", liveApplied) : "none")}"),
            ownerSid: runningSession.OwnerSid);

        if (ignoredRestartFields.Count > 0)
        {
            return new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: string.Create(
                    CultureInfo.InvariantCulture,
                    $"Cannot apply non-live setting change(s) ({string.Join(", ", ignoredRestartFields)}) to running ephemeral sandbox '{runningSession.Name}'. Ephemeral sandboxes cannot restart to apply hardware, topology, or non-Plan-9 folder share changes."),
                State: state,
                Sandbox: BuildTransientSandboxProfile(runningSession, incomingProfile),
                RequiresRestart: true,
                WarningMessage: vpnWarning,
                LiveAppliedChanges: liveApplied.Count > 0 ? liveApplied : null,
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            State: state,
            Sandbox: BuildTransientSandboxProfile(runningSession, incomingProfile),
            RequiresRestart: false,
            WarningMessage: vpnWarning,
            LiveAppliedChanges: liveApplied.Count > 0 ? liveApplied : null);
    }

    private static SandboxProfile BuildTransientSandboxProfile(
        ActiveSandboxSession session,
        SandboxProfile? incomingProfile)
    {
        IReadOnlyList<ActivePlan9Mount> mounts = session.GetProfilePlan9MountsSnapshot();
        IReadOnlyList<ActiveVirtualPlan9Mount> virtualMounts = session.GetVirtualPlan9MountsSnapshot();
        List<SharedFolderRule> activeSharedFolders = new(mounts.Count + virtualMounts.Count);
        for (int i = 0; i < mounts.Count; i++)
        {
            ActivePlan9Mount mount = mounts[i];
            activeSharedFolders.Add(new SharedFolderRule(
                Id: mount.RuleId,
                HostPath: mount.ConfiguredHostPath ?? mount.HostPath,
                GuestMountPath: mount.GuestMountPoint,
                ReadOnly: mount.ReadOnly,
                UseSingleCopy: false));
        }

        for (int i = 0; i < virtualMounts.Count; i++)
        {
            ActiveVirtualPlan9Mount vm = virtualMounts[i];
            if (vm.IsProfileRule)
            {
                activeSharedFolders.Add(new SharedFolderRule(
                    Id: vm.ShareId,
                    HostPath: vm.ConfiguredHostPath ?? vm.HostPath,
                    GuestMountPath: vm.GuestMountPoint,
                    ReadOnly: true,
                    UseSingleCopy: false,
                    IsFile: true));
            }
        }

        return new SandboxProfile(
            Id: session.SandboxId,
            Name: session.Name,
            TemplateId: session.TemplateId,
            LifecycleMode: session.LifecycleMode,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: incomingProfile?.Resources ?? new ResourceQuotaSettings(),
            Gpu: incomingProfile?.Gpu ?? new GpuSettings(session.HasGpuPv ? GpuMode.Default : GpuMode.Disabled),
            Network: session.EffectiveNetwork,
            Redirection: session.EffectiveRedirection,
            SharedFolders: activeSharedFolders,
            Snapshots: [],
            BorderAccentHex: session.BorderAccentHex,
            PinnedOnHome: false,
            CreatedAtUtc: session.StartedAtUtc,
            LastUsedAtUtc: DateTimeOffset.UtcNow,
            EnableBehaviorMonitoring: session.IsTelemetryEnabled,
            EnableApiHooking: session.IsApiHookingEnabled,
            HookStagingDirectory: session.HookStagingDirectory);
    }

    private async Task<string?> ApplyRunningSandboxChangesAsync(
        ActiveSandboxSession session,
        SandboxProfile? previousProfile,
        SandboxProfile updatedProfile,
        CallerIdentityInfo caller,
        List<string> liveApplied,
        List<string> restartRequiredFields,
        CancellationToken cancellationToken)
    {
        await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // 0. Name -> always live-applicable.
            if (!string.IsNullOrWhiteSpace(updatedProfile.Name)
                && !string.Equals(session.Name, updatedProfile.Name, StringComparison.Ordinal))
            {
                session.Name = updatedProfile.Name;
                liveApplied.Add("Name");
            }

            // 1. BorderAccentHex -> always live-applicable.
            if (!string.Equals(session.BorderAccentHex, updatedProfile.BorderAccentHex, StringComparison.OrdinalIgnoreCase))
            {
                session.BorderAccentHex = updatedProfile.BorderAccentHex;
                liveApplied.Add("BorderAccent");
            }

            // 2. Network -> live-apply compatible NAT ACL changes; flag restart for NIC topology changes.
            string? vpnWarning = null;
            if (!AreNetworkConfigsEqual(session.EffectiveNetwork, updatedProfile.Network))
            {
                vpnWarning = await ApplyNetworkChangeOnRunningSessionAsync(
                    session,
                    updatedProfile.Network,
                    liveApplied,
                    _ => restartRequiredFields.Add("Network"),
                    cancellationToken).ConfigureAwait(false);
            }

            // 3. SharedFolders -> live-diff Plan 9 shares when Plan 9 device is present; otherwise flag restart.
            await ApplySharedFolderChangesOnRunningSessionAsync(
                session,
                previousProfile,
                updatedProfile,
                caller,
                liveApplied,
                restartRequiredFields,
                cancellationToken).ConfigureAwait(false);

            // 4. BehaviorMonitoring -> live-apply per-sandbox ETW telemetry toggle on running session.
            bool desiredMonitoring = updatedProfile.EnableBehaviorMonitoring ?? true;
            bool wasApiHookingEnabled = session.IsApiHookingEnabled;
            if (session.IsTelemetryEnabled != desiredMonitoring)
            {
                await _runtime
                    .SetRunningSessionTelemetryEnabledAsync(session, desiredMonitoring, cancellationToken)
                    .ConfigureAwait(false);
                liveApplied.Add("BehaviorMonitoring");
                if (!desiredMonitoring && wasApiHookingEnabled && !session.IsApiHookingEnabled)
                {
                    liveApplied.Add("ApiHooking");
                }
            }

            // 4b. ApiHooking -> live-apply opt-in user-mode API hooking toggle on running session (gated behind monitoring).
            bool desiredApiHooking = desiredMonitoring && (updatedProfile.EnableApiHooking ?? false);
            if (session.IsApiHookingEnabled != desiredApiHooking)
            {
                bool appliedApiHooking = await _runtime
                    .SetRunningSessionApiHookingEnabledAsync(session, desiredApiHooking, cancellationToken)
                    .ConfigureAwait(false);
                if (appliedApiHooking)
                {
                    liveApplied.Add("ApiHooking");
                }
            }

            // 5. Hardware/VM-boot fields that require restart to take effect.
            if (session.EffectiveRedirection != updatedProfile.Redirection)
            {
                restartRequiredFields.Add("Redirection");
            }

            if (previousProfile is not null)
            {
                if (previousProfile.Resources != updatedProfile.Resources)
                {
                    restartRequiredFields.Add("Resources");
                }

                if (previousProfile.Gpu != updatedProfile.Gpu)
                {
                    restartRequiredFields.Add("Gpu");
                }

                if (previousProfile.LifecycleMode != updatedProfile.LifecycleMode)
                {
                    restartRequiredFields.Add("LifecycleMode");
                }
            }

            // Latch monotonic pending-hardware-restart on VM topology changes (excluding RDP-only Redirection)
            // so Hibernate (.vmrs) is blocked until the sandbox restarts cleanly with the new hardware config.
            for (int i = 0; i < restartRequiredFields.Count; i++)
            {
                if (!string.Equals(restartRequiredFields[i], "Redirection", StringComparison.OrdinalIgnoreCase))
                {
                    session.HasPendingHardwareRestart = true;
                    break;
                }
            }

            return vpnWarning;
        }
        finally
        {
            session.SessionLock.Release();
        }
    }

    private async Task<string?> ApplyNetworkChangeOnRunningSessionAsync(
        ActiveSandboxSession session,
        NetworkProfileConfig nextNetwork,
        List<string> liveApplied,
        Action<string> reportRestartNeeded,
        CancellationToken cancellationToken)
    {
        NetworkProfileConfig currentNetwork = session.EffectiveNetwork;
        if (AreNetworkConfigsEqual(currentNetwork, nextNetwork))
        {
            return null;
        }

        if (currentNetwork.Mode == NetworkIsolationMode.VpnTunnel
            && nextNetwork.Mode == NetworkIsolationMode.VpnTunnel)
        {
            if (session.VpnTunnelBridge is not null)
            {
                session.VpnTunnelBridge.UpdateTargetAdapter(nextNetwork.VpnAdapterId, nextNetwork.VpnAdapterName);
            }
            else if (session.RuntimeVmId != Guid.Empty)
            {
                if (session.AgentHealth != GuestAgentHealth.Healthy)
                {
                    throw new InvalidOperationException(
                        SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
                }

                await EnableVpnTunnelOnRunningSessionAsync(session, nextNetwork, cancellationToken)
                    .ConfigureAwait(false);
            }

            session.EffectiveNetwork = nextNetwork;
            liveApplied.Add("NetworkAcl");
            if (_logger.IsEnabled(LogLevel.Information))
            {
                string targetLabel = nextNetwork.VpnAdapterName ?? nextNetwork.VpnAdapterId ?? "(none)";
                LogLiveVpnAdapterSwitched(_logger, session.SandboxId, targetLabel);
            }

            return _runtime.EvaluateAndLogVpnAvailabilityWarning(
                session.SandboxId,
                session.Name,
                session.EffectiveNetwork,
                _activityLog,
                ownerSid: session.OwnerSid);
        }

        if (currentNetwork.Mode == NetworkIsolationMode.AirGapped
            && nextNetwork.Mode == NetworkIsolationMode.VpnTunnel)
        {
            if (session.RuntimeVmId != Guid.Empty)
            {
                if (session.AgentHealth != GuestAgentHealth.Healthy)
                {
                    throw new InvalidOperationException(
                        SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
                }

                await EnableVpnTunnelOnRunningSessionAsync(session, nextNetwork, cancellationToken)
                    .ConfigureAwait(false);
            }

            session.EffectiveNetwork = nextNetwork;
            liveApplied.Add("NetworkAcl");
            if (_logger.IsEnabled(LogLevel.Information))
            {
                string targetLabel = nextNetwork.VpnAdapterName ?? nextNetwork.VpnAdapterId ?? "(none)";
                LogLiveVpnTunnelEnabled(_logger, session.SandboxId, targetLabel);
            }

            return _runtime.EvaluateAndLogVpnAvailabilityWarning(
                session.SandboxId,
                session.Name,
                session.EffectiveNetwork,
                _activityLog,
                ownerSid: session.OwnerSid);
        }

        if (currentNetwork.Mode == NetworkIsolationMode.VpnTunnel
            && nextNetwork.Mode == NetworkIsolationMode.AirGapped)
        {
            HostVpnTunnelBridge? existingBridge = session.VpnTunnelBridge;
            session.VpnTunnelBridge = null;
            if (existingBridge is not null)
            {
                await existingBridge.DisposeAsync().ConfigureAwait(false);
            }

            if (session.RuntimeVmId != Guid.Empty && session.AgentHealth == GuestAgentHealth.Healthy)
            {
                _ = await _guestControlClient
                    .ConfigureVpnTunnelAsync(session.RuntimeVmId, enabled: false, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }

            session.EffectiveNetwork = nextNetwork;
            liveApplied.Add("NetworkAcl");
            LogLiveVpnTunnelDisabled(_logger, session.SandboxId);
            return null;
        }

        bool topologyCompatible = CanUpdateEndpointAclLive(currentNetwork, nextNetwork)
            && session.NetworkEndpoint is not null
            && session.NetworkEndpoint.EndpointId != Guid.Empty;

        if (!topologyCompatible)
        {
            reportRestartNeeded(
                SandvisorLocalizer.Format("ServiceErr.SettingsRestartWarning", "Network"));
            return null;
        }

        bool portMappingsChanged = !ArePortMappingsEqual(currentNetwork.PortMappings, nextNetwork.PortMappings);
        bool aclOrModeChanged = currentNetwork.Mode != nextNetwork.Mode
            || !AreWhitelistRulesEqual(currentNetwork.WhitelistRules, nextNetwork.WhitelistRules);

        if (aclOrModeChanged && currentNetwork.Mode != NetworkIsolationMode.Transparent)
        {
            // Keep currently attached PortMappings unchanged during live HcnModifyEndpoint because
            // Windows HCN rejects dynamic PortMapping mutations on attached ICS endpoints (0xC000000D);
            // any PortMapping change is reported as restart-required below.
            NetworkProfileConfig liveUpdateNetwork = portMappingsChanged
                ? nextNetwork with { PortMappings = currentNetwork.PortMappings }
                : nextNetwork;

            await _hcnNetworkManager.UpdateEndpointAclAsync(
                session.NetworkEndpoint!.EndpointId,
                liveUpdateNetwork,
                cancellationToken).ConfigureAwait(false);
            session.EffectiveNetwork = liveUpdateNetwork;
            liveApplied.Add("NetworkAcl");
            LogLiveNetworkAclApplied(
                _logger,
                session.SandboxId,
                session.NetworkEndpoint.EndpointId,
                liveUpdateNetwork.Mode,
                liveUpdateNetwork.WhitelistRules?.Count ?? 0);
        }

        if (portMappingsChanged)
        {
            reportRestartNeeded(
                SandvisorLocalizer.Format("ServiceErr.SettingsRestartWarning", "PortMappings"));
        }

        return null;
    }

    private async Task ApplySharedFolderChangesOnRunningSessionAsync(
        ActiveSandboxSession session,
        SandboxProfile? previousProfile,
        SandboxProfile updatedProfile,
        CallerIdentityInfo caller,
        List<string> liveApplied,
        List<string> restartRequiredFields,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<ActivePlan9Mount> activeMounts = session.GetProfilePlan9MountsSnapshot();
        List<SharedFolderRule> nextPlan9FolderRules = [];
        List<SharedFolderRule> nextVirtualFileRules = [];
        for (int i = 0; i < updatedProfile.SharedFolders.Count; i++)
        {
            SharedFolderRule rule = updatedProfile.SharedFolders[i];
            if (!rule.UseSingleCopy && !string.IsNullOrWhiteSpace(rule.HostPath))
            {
                if (rule.IsFile)
                {
                    nextVirtualFileRules.Add(rule);
                }
                else
                {
                    nextPlan9FolderRules.Add(rule);
                }
            }
        }

        List<ActivePlan9Mount> toRemove = [];
        for (int i = 0; i < activeMounts.Count; i++)
        {
            ActivePlan9Mount active = activeMounts[i];
            if (!ContainsMatchingRule(nextPlan9FolderRules, active))
            {
                toRemove.Add(active);
            }
        }

        List<SharedFolderRule> toAdd = [];
        for (int i = 0; i < nextPlan9FolderRules.Count; i++)
        {
            SharedFolderRule next = nextPlan9FolderRules[i];
            if (!ContainsMatchingMount(activeMounts, next))
            {
                toAdd.Add(next);
            }
        }

        bool anySharedFolderLiveApplied = false;

        if (toRemove.Count > 0 || toAdd.Count > 0)
        {
            if (!session.HasPlan9Device)
            {
                restartRequiredFields.Add("SharedFolders");
            }
            else if (session.AgentHealth != GuestAgentHealth.Healthy)
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
            }
            else
            {
                for (int i = 0; i < toRemove.Count; i++)
                {
                    ActivePlan9Mount mount = toRemove[i];
                    await _guestControlClient
                        .UnmountPlan9ShareAsync(session.RuntimeVmId, mount.GuestMountPoint, cancellationToken)
                        .ConfigureAwait(false);
                    await _hcsComputeManager.RemovePlan9ShareRuntimeAsync(
                        session.SystemHandle,
                        mount.Share,
                        session.ComputeSystemId,
                        cancellationToken).ConfigureAwait(false);
                    session.RemoveProfilePlan9Mount(mount);
                }

                List<string>? addedMountPoints = null;
                for (int i = 0; i < toAdd.Count; i++)
                {
                    SharedFolderRule rule = toAdd[i];
                    bool hostDirExists = PipeSecurityHelper.RunAsCaller(caller, () => Directory.Exists(rule.HostPath));
                    if (!hostDirExists)
                    {
                        LogMissingSharedFolderHostPath(_logger, session.SandboxId, rule.HostPath);
                        continue;
                    }

                    HcsPlan9Share share = HcsComputeManager.CreatePlan9Share(rule, SandvisorConstants.Plan9Port);
                    string mountPoint = SandboxRuntimeCoordinator.ResolveGuestMountPoint(rule, share);

                    HcsPlan9Share lockedShare = await _runtime.AddUserPlan9ShareWithCallerLockAsync(
                        session.SystemHandle,
                        session.ComputeSystemId,
                        share,
                        caller,
                        cancellationToken).ConfigureAwait(false);
                    try
                    {
                        await _guestControlClient.MountPlan9ShareAsync(
                            session.RuntimeVmId,
                            lockedShare.AccessName,
                            mountPoint,
                            rule.ReadOnly,
                            lockedShare.Port,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch
                    {
                        try
                        {
                            await _hcsComputeManager.RemovePlan9ShareRuntimeAsync(
                                session.SystemHandle,
                                lockedShare,
                                session.ComputeSystemId,
                                CancellationToken.None).ConfigureAwait(false);
                        }
                        catch
                        {
                            // Best-effort rollback of unmounted HCS share.
                        }

                        throw;
                    }

                    session.AddProfilePlan9Mount(new ActivePlan9Mount(
                        RuleId: rule.Id,
                        HostPath: lockedShare.Path,
                        GuestMountPoint: mountPoint,
                        ReadOnly: rule.ReadOnly,
                        Share: lockedShare,
                        ConfiguredHostPath: rule.HostPath,
                        MountedAtUtc: DateTimeOffset.UtcNow));
                    addedMountPoints ??= [];
                    addedMountPoints.Add(mountPoint);
                    LogLivePlan9MountAdded(_logger, session.SandboxId, lockedShare.AccessName, mountPoint, rule.ReadOnly);
                }

                if (addedMountPoints is { Count: > 0 } && !session.IsTemplateMaintenance)
                {
                    session.RecordWatchLaunchPaths(addedMountPoints);
                    if (session.RuntimeVmId != Guid.Empty)
                    {
                        _ = await _guestControlClient.ConfigureTelemetryAsync(
                            session.RuntimeVmId,
                            telemetryEnabled: null,
                            trackInteractiveShellChildren: null,
                            watchLaunchPaths: addedMountPoints,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                }

                anySharedFolderLiveApplied = true;
            }
        }

        // Handle persisted live single-file rules via T2 authenticated virtual 9P independently of HasPlan9Device.
        IReadOnlyList<ActiveVirtualPlan9Mount> allVirtualMounts = session.GetVirtualPlan9MountsSnapshot();
        List<ActiveVirtualPlan9Mount> activeProfileVirtualMounts = [];
        for (int i = 0; i < allVirtualMounts.Count; i++)
        {
            if (allVirtualMounts[i].IsProfileRule)
            {
                activeProfileVirtualMounts.Add(allVirtualMounts[i]);
            }
        }

        List<ActiveVirtualPlan9Mount> virtualToRemove = [];
        for (int i = 0; i < activeProfileVirtualMounts.Count; i++)
        {
            ActiveVirtualPlan9Mount vmMount = activeProfileVirtualMounts[i];
            bool stillPresent = false;
            for (int j = 0; j < nextVirtualFileRules.Count; j++)
            {
                if (IsVirtualMountMatchingRule(vmMount, nextVirtualFileRules[j]))
                {
                    stillPresent = true;
                    break;
                }
            }

            if (!stillPresent)
            {
                virtualToRemove.Add(vmMount);
            }
        }

        List<SharedFolderRule> virtualToAdd = [];
        for (int i = 0; i < nextVirtualFileRules.Count; i++)
        {
            SharedFolderRule next = nextVirtualFileRules[i];
            bool alreadyActive = false;
            for (int j = 0; j < activeProfileVirtualMounts.Count; j++)
            {
                if (IsVirtualMountMatchingRule(activeProfileVirtualMounts[j], next))
                {
                    alreadyActive = true;
                    break;
                }
            }

            if (!alreadyActive)
            {
                virtualToAdd.Add(next);
            }
        }

        if (virtualToRemove.Count > 0 || virtualToAdd.Count > 0)
        {
            if (session.AgentHealth != GuestAgentHealth.Healthy)
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
            }

            for (int i = 0; i < virtualToRemove.Count; i++)
            {
                await _runtime.UnmountVirtualPlan9EntryOnSessionAsync(session, virtualToRemove[i], cancellationToken)
                    .ConfigureAwait(false);
            }

            List<string>? addedVirtualMountPoints = null;
            for (int i = 0; i < virtualToAdd.Count; i++)
            {
                SharedFolderRule rule = virtualToAdd[i];
                bool hostFileExists = PipeSecurityHelper.RunAsCaller(caller, () => File.Exists(rule.HostPath));
                if (!hostFileExists)
                {
                    LogMissingSharedFolderHostPath(_logger, session.SandboxId, rule.HostPath);
                    continue;
                }

                string shareId = string.IsNullOrWhiteSpace(rule.Id) ? $"vprof-{Guid.NewGuid().ToString("N")[..8]}" : rule.Id;
                string accessName = $"vprof-{Guid.NewGuid().ToString("N")[..8]}";
                string fileName = Path.GetFileName(rule.HostPath);
                string mountPoint = SandboxRuntimeCoordinator.ResolveVirtualFileProfileMountPoint(rule, accessName);

                _ = await _runtime.MountVirtualPlan9FileOnSessionAsync(
                    session,
                    shareId,
                    accessName,
                    fileName,
                    rule.HostPath,
                    mountPoint,
                    isProfileRule: true,
                    shareAlreadyMountedInGuest: false,
                    caller,
                    cancellationToken).ConfigureAwait(false);

                addedVirtualMountPoints ??= [];
                addedVirtualMountPoints.Add(mountPoint);
                LogLivePlan9MountAdded(_logger, session.SandboxId, accessName, mountPoint, readOnly: true);
            }

            if (addedVirtualMountPoints is { Count: > 0 } && !session.IsTemplateMaintenance)
            {
                session.RecordWatchLaunchPaths(addedVirtualMountPoints);
                if (session.RuntimeVmId != Guid.Empty)
                {
                    _ = await _guestControlClient.ConfigureTelemetryAsync(
                        session.RuntimeVmId,
                        telemetryEnabled: null,
                        trackInteractiveShellChildren: null,
                        watchLaunchPaths: addedVirtualMountPoints,
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }
            }

            anySharedFolderLiveApplied = true;
        }

        if (anySharedFolderLiveApplied)
        {
            liveApplied.Add("SharedFolders");
        }

        if (previousProfile is not null
            && !AreSingleCopyRulesEqual(previousProfile.SharedFolders, updatedProfile.SharedFolders)
            && !restartRequiredFields.Contains("SharedFolders", StringComparer.Ordinal))
        {
            restartRequiredFields.Add("SharedFolders");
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

    private async Task EnableVpnTunnelOnRunningSessionAsync(
        ActiveSandboxSession session,
        NetworkProfileConfig vpnNetwork,
        CancellationToken cancellationToken)
    {
        HostVpnTunnelBridge? previousBridge = session.VpnTunnelBridge;
        session.VpnTunnelBridge = null;
        if (previousBridge is not null)
        {
            await previousBridge.DisposeAsync().ConfigureAwait(false);
        }

        SoftwareTemplateRecord? template = session.Template;
        BaseImageRecord? baseImage = session.BaseImage;
        if ((template is null || baseImage is null) && !string.IsNullOrWhiteSpace(session.TemplateId))
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            template ??= FindTemplate(state, session.TemplateId);
            if (baseImage is null && template is not null)
            {
                baseImage = FindBaseImage(state, template.BaseImageId);
            }
        }

        HostVpnTunnelBridge? newBridge = null;
        bool guestEnabled = false;
        try
        {
            await _guestControlClient
                .EnsureVpnRuntimeDeployedAsync(session.RuntimeVmId, template, baseImage, cancellationToken)
                .ConfigureAwait(false);

            _ = await _guestControlClient
                .ConfigureVpnTunnelAsync(
                    session.RuntimeVmId,
                    enabled: true,
                    SandvisorConstants.GuestVpnMtu,
                    template,
                    baseImage,
                    cancellationToken)
                .ConfigureAwait(false);
            guestEnabled = true;

            Guid vpnVmGuid = session.RuntimeVmId;
            string vpnSandboxId = session.SandboxId;
            newBridge = new HostVpnTunnelBridge(
                runtimeVmId: session.RuntimeVmId,
                vpnAdapterId: vpnNetwork.VpnAdapterId,
                vpnAdapterName: vpnNetwork.VpnAdapterName,
                logger: _logger,
                sessionKeyProvider: () => _guestControlClient.TryGetVmSessionKey(vpnVmGuid),
                onHostNetworkEvent: ev => _runtime.OnHostVpnNetworkEvent(vpnSandboxId, ev));
            newBridge.Start();
            session.VpnTunnelBridge = newBridge;
            newBridge = null;
        }
        catch
        {
            if (newBridge is not null)
            {
                await newBridge.DisposeAsync().ConfigureAwait(false);
            }

            if (guestEnabled)
            {
                try
                {
                    _ = await _guestControlClient
                        .ConfigureVpnTunnelAsync(session.RuntimeVmId, enabled: false, cancellationToken: CancellationToken.None)
                        .ConfigureAwait(false);
                }
                catch (Exception rollbackEx) when (rollbackEx is InvalidOperationException or TimeoutException or SocketException or IOException)
                {
                    // Best-effort guest VPN rollback after live-switch failure.
                }
            }

            throw;
        }
    }

    private static bool RequiresLiveGuestAgentUpdate(ActiveSandboxSession session, SandboxProfile nextProfile)
    {
        bool desiredMonitoring = nextProfile.EnableBehaviorMonitoring ?? true;
        if (session.IsTelemetryEnabled != desiredMonitoring)
        {
            return true;
        }

        bool desiredApiHooking = desiredMonitoring && (nextProfile.EnableApiHooking ?? false);
        if (session.IsApiHookingEnabled != desiredApiHooking)
        {
            return true;
        }

        if (session.HasPlan9Device)
        {
            IReadOnlyList<ActivePlan9Mount> activeMounts = session.GetProfilePlan9MountsSnapshot();
            List<SharedFolderRule> nextPlan9Rules = [];
            for (int i = 0; i < nextProfile.SharedFolders.Count; i++)
            {
                SharedFolderRule rule = nextProfile.SharedFolders[i];
                if (!rule.UseSingleCopy && !rule.IsFile && !string.IsNullOrWhiteSpace(rule.HostPath))
                {
                    nextPlan9Rules.Add(rule);
                }
            }

            for (int i = 0; i < activeMounts.Count; i++)
            {
                if (!ContainsMatchingRule(nextPlan9Rules, activeMounts[i]))
                {
                    return true;
                }
            }

            for (int i = 0; i < nextPlan9Rules.Count; i++)
            {
                if (!ContainsMatchingMount(activeMounts, nextPlan9Rules[i]))
                {
                    return true;
                }
            }
        }

        // Single-file live T2 mounts apply live even when HasPlan9Device is false.
        IReadOnlyList<ActiveVirtualPlan9Mount> activeVirtual = session.GetVirtualPlan9MountsSnapshot();
        List<ActiveVirtualPlan9Mount> profileVirtual = [];
        for (int i = 0; i < activeVirtual.Count; i++)
        {
            if (activeVirtual[i].IsProfileRule)
            {
                profileVirtual.Add(activeVirtual[i]);
            }
        }

        List<SharedFolderRule> nextVirtualRules = [];
        for (int i = 0; i < nextProfile.SharedFolders.Count; i++)
        {
            SharedFolderRule rule = nextProfile.SharedFolders[i];
            if (!rule.UseSingleCopy && rule.IsFile && !string.IsNullOrWhiteSpace(rule.HostPath))
            {
                nextVirtualRules.Add(rule);
            }
        }

        if (profileVirtual.Count != nextVirtualRules.Count)
        {
            return true;
        }

        for (int i = 0; i < profileVirtual.Count; i++)
        {
            bool found = false;
            for (int j = 0; j < nextVirtualRules.Count; j++)
            {
                if (IsVirtualMountMatchingRule(profileVirtual[i], nextVirtualRules[j]))
                {
                    found = true;
                    break;
                }
            }

            if (!found)
            {
                return true;
            }
        }

        NetworkProfileConfig currentNetwork = session.EffectiveNetwork;
        if (!AreNetworkConfigsEqual(currentNetwork, nextProfile.Network) && session.RuntimeVmId != Guid.Empty)
        {
            if (currentNetwork.Mode == NetworkIsolationMode.AirGapped
                && nextProfile.Network.Mode == NetworkIsolationMode.VpnTunnel)
            {
                return true;
            }

            if (currentNetwork.Mode == NetworkIsolationMode.VpnTunnel
                && nextProfile.Network.Mode == NetworkIsolationMode.VpnTunnel
                && session.VpnTunnelBridge is null)
            {
                return true;
            }
        }

        return false;
    }

    private static bool CanUpdateEndpointAclLive(
        NetworkProfileConfig current,
        NetworkProfileConfig next)
    {
        if (current.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel
            || next.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel)
        {
            return false;
        }

        bool currentIsNat = current.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat;
        bool nextIsNat = next.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat;
        if (currentIsNat != nextIsNat)
        {
            return false;
        }

        if (current.Mode == NetworkIsolationMode.Transparent
            && !string.Equals(
                current.ExternalAdapterName?.Trim() ?? string.Empty,
                next.ExternalAdapterName?.Trim() ?? string.Empty,
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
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

        if (!ArePlan9SharedFoldersEqual(existing.SharedFolders, incoming.SharedFolders))
        {
            return true;
        }

        return !AreNetworkConfigsEqual(existing.Network, incoming.Network);
    }

    private static bool ArePlan9SharedFoldersEqual(
        IReadOnlyList<SharedFolderRule>? left,
        IReadOnlyList<SharedFolderRule>? right)
    {
        List<SharedFolderRule> leftLive = CollectPlan9Rules(left);
        List<SharedFolderRule> rightLive = CollectPlan9Rules(right);
        if (leftLive.Count != rightLive.Count)
        {
            return false;
        }

        for (int i = 0; i < leftLive.Count; i++)
        {
            SharedFolderRule a = leftLive[i];
            SharedFolderRule b = rightLive[i];
            if (!string.Equals(a.HostPath?.Trim(), b.HostPath?.Trim(), StringComparison.OrdinalIgnoreCase)
                || !string.Equals(a.GuestMountPath?.Trim(), b.GuestMountPath?.Trim(), StringComparison.OrdinalIgnoreCase)
                || a.ReadOnly != b.ReadOnly
                || a.IsFile != b.IsFile)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsVirtualMountMatchingRule(ActiveVirtualPlan9Mount mount, SharedFolderRule rule)
    {
        string configuredHost = mount.ConfiguredHostPath ?? mount.HostPath;
        if (!string.Equals(configuredHost.Trim(), rule.HostPath.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(rule.GuestMountPath))
        {
            return string.Equals(
                Path.TrimEndingDirectorySeparator(mount.GuestMountPoint.Trim()),
                Path.TrimEndingDirectorySeparator(rule.GuestMountPath.Trim()),
                StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private static List<SharedFolderRule> CollectPlan9Rules(IReadOnlyList<SharedFolderRule>? rules)
    {
        List<SharedFolderRule> live = [];
        if (rules is null)
        {
            return live;
        }

        for (int i = 0; i < rules.Count; i++)
        {
            if (!rules[i].UseSingleCopy)
            {
                live.Add(rules[i]);
            }
        }

        return live;
    }

    internal static bool AreNetworkConfigsEqual(NetworkProfileConfig? left, NetworkProfileConfig? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        return left.Mode == right.Mode
            && string.Equals(
                left.ExternalAdapterName?.Trim() ?? string.Empty,
                right.ExternalAdapterName?.Trim() ?? string.Empty,
                StringComparison.OrdinalIgnoreCase)
            && string.Equals(
                left.VpnAdapterId?.Trim() ?? string.Empty,
                right.VpnAdapterId?.Trim() ?? string.Empty,
                StringComparison.OrdinalIgnoreCase)
            && string.Equals(
                left.VpnAdapterName?.Trim() ?? string.Empty,
                right.VpnAdapterName?.Trim() ?? string.Empty,
                StringComparison.OrdinalIgnoreCase)
            && AreWhitelistRulesEqual(left.WhitelistRules, right.WhitelistRules)
            && ArePortMappingsEqual(left.PortMappings, right.PortMappings);
    }

    private static bool AreWhitelistRulesEqual(
        IReadOnlyList<NetworkWhitelistRule>? left,
        IReadOnlyList<NetworkWhitelistRule>? right)
    {
        int leftCount = left?.Count ?? 0;
        int rightCount = right?.Count ?? 0;
        if (leftCount != rightCount)
        {
            return false;
        }

        for (int i = 0; i < leftCount; i++)
        {
            if (left![i] != right![i])
            {
                return false;
            }
        }

        return true;
    }

    private static bool ArePortMappingsEqual(
        IReadOnlyList<PortMappingRule>? left,
        IReadOnlyList<PortMappingRule>? right)
    {
        int leftCount = left?.Count ?? 0;
        int rightCount = right?.Count ?? 0;
        if (leftCount != rightCount)
        {
            return false;
        }

        for (int i = 0; i < leftCount; i++)
        {
            if (left![i] != right![i])
            {
                return false;
            }
        }

        return true;
    }

    private static bool AreSingleCopyRulesEqual(
        IReadOnlyList<SharedFolderRule> left,
        IReadOnlyList<SharedFolderRule> right)
    {
        List<SharedFolderRule> leftSingle = [];
        for (int i = 0; i < left.Count; i++)
        {
            if (left[i].UseSingleCopy)
            {
                leftSingle.Add(left[i]);
            }
        }

        List<SharedFolderRule> rightSingle = [];
        for (int i = 0; i < right.Count; i++)
        {
            if (right[i].UseSingleCopy)
            {
                rightSingle.Add(right[i]);
            }
        }

        if (leftSingle.Count != rightSingle.Count)
        {
            return false;
        }

        for (int i = 0; i < leftSingle.Count; i++)
        {
            if (leftSingle[i] != rightSingle[i])
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsMatchingRule(List<SharedFolderRule> rules, ActivePlan9Mount mount)
    {
        string normalizedMountHost = NormalizePathForCompare(mount.ConfiguredHostPath ?? mount.HostPath);
        string normalizedMountGuest = mount.GuestMountPoint.Trim();

        for (int i = 0; i < rules.Count; i++)
        {
            SharedFolderRule rule = rules[i];
            HcsPlan9Share planned = HcsComputeManager.CreatePlan9Share(rule, SandvisorConstants.Plan9Port);
            string guestPoint = SandboxRuntimeCoordinator.ResolveGuestMountPoint(rule, planned);
            if (string.Equals(NormalizePathForCompare(rule.HostPath), normalizedMountHost, StringComparison.OrdinalIgnoreCase)
                && string.Equals(guestPoint, normalizedMountGuest, StringComparison.OrdinalIgnoreCase)
                && rule.ReadOnly == mount.ReadOnly)
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsMatchingMount(IReadOnlyList<ActivePlan9Mount> mounts, SharedFolderRule rule)
    {
        string normalizedRuleHost = NormalizePathForCompare(rule.HostPath);
        HcsPlan9Share planned = HcsComputeManager.CreatePlan9Share(rule, SandvisorConstants.Plan9Port);
        string ruleGuestPoint = SandboxRuntimeCoordinator.ResolveGuestMountPoint(rule, planned);

        for (int i = 0; i < mounts.Count; i++)
        {
            ActivePlan9Mount mount = mounts[i];
            if (string.Equals(
                    NormalizePathForCompare(mount.ConfiguredHostPath ?? mount.HostPath),
                    normalizedRuleHost,
                    StringComparison.OrdinalIgnoreCase)
                && string.Equals(mount.GuestMountPoint.Trim(), ruleGuestPoint, StringComparison.OrdinalIgnoreCase)
                && mount.ReadOnly == rule.ReadOnly)
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizePathForCompare(string rawPath)
    {
        string trimmed = rawPath.Trim().Trim('"');
        return string.IsNullOrWhiteSpace(trimmed)
            ? string.Empty
            : Path.TrimEndingDirectorySeparator(Path.GetFullPath(trimmed));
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

    private static BaseImageRecord? FindBaseImage(SandvisorStateDocument state, string baseImageId)
    {
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            if (string.Equals(state.BaseImages[i].Id, baseImageId, StringComparison.OrdinalIgnoreCase))
            {
                return state.BaseImages[i];
            }
        }

        return null;
    }

    private static SoftwareTemplateRecord? FindTemplate(SandvisorStateDocument state, string templateId)
    {
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Templates[i];
            }
        }

        return null;
    }

    private async Task DeleteStoppedSandboxResourcesAsync(
        SandboxProfile profile,
        bool waitForExclusiveAccess,
        CancellationToken cancellationToken)
    {
        if (IsManagedPath(profile.ActiveVhdxPath))
        {
            if (waitForExclusiveAccess && File.Exists(profile.ActiveVhdxPath))
            {
                await _runtime
                    .WaitForExclusiveVhdxAccessAsync(profile.ActiveVhdxPath, profile.Name, cancellationToken)
                    .ConfigureAwait(false);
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
        _deleteSandboxTelemetry?.Invoke(profile.Id);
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

    private static IpcResponse InvalidResourceNameResponse(string requestId)
    {
        return new IpcResponse(
            requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceName", ResourceNameValidator.MaxLength),
            ErrorCode: IpcErrorCodes.InvalidArgument);
    }

    private static IpcResponse ElevationRequiredResponse(string requestId)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
            ErrorCode: IpcErrorCodes.ElevationRequired);
    }

    private static IpcResponse InvalidResourceIdResponse(string requestId, string id)
    {
        return new IpcResponse(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", id),
            ErrorCode: IpcErrorCodes.AccessDenied);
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

    private static SoftwareTemplateRecord? ResolveTemplate(
        SandvisorStateDocument state,
        string? requestedTemplateId,
        string? callerSid = null)
    {
        if (!string.IsNullOrWhiteSpace(requestedTemplateId))
        {
            return FindTemplate(state, requestedTemplateId);
        }

        IReadOnlyList<SoftwareTemplateRecord> compatibleSealed =
            GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
        if (compatibleSealed.Count == 0)
        {
            return null;
        }

        SandvisorGlobalSettings effectiveSettings = state.GetEffectiveSettingsForUser(callerSid);
        if (!string.IsNullOrWhiteSpace(effectiveSettings.DefaultTemplateId))
        {
            for (int i = 0; i < compatibleSealed.Count; i++)
            {
                if (string.Equals(
                    compatibleSealed[i].Id,
                    effectiveSettings.DefaultTemplateId,
                    StringComparison.OrdinalIgnoreCase))
                {
                    return compatibleSealed[i];
                }
            }
        }

        return compatibleSealed[0];
    }

    private static SandboxProfile? FindSandbox(SandvisorStateDocument state, string sandboxId)
    {
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            if (string.Equals(state.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return state.Sandboxes[i];
            }
        }

        return null;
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

    [LoggerMessage(
        EventId = 2208,
        Level = LogLevel.Debug,
        Message = "Applied live HCN ACL update on sandbox {SandboxId} (endpoint={EndpointId}, mode={NetworkMode}, rules={WhitelistCount}).")]
    private static partial void LogLiveNetworkAclApplied(
        ILogger logger,
        string sandboxId,
        Guid endpointId,
        NetworkIsolationMode networkMode,
        int whitelistCount);

    [LoggerMessage(
        EventId = 2209,
        Level = LogLevel.Warning,
        Message = "Skipped live Plan 9 shared folder mount for sandbox {SandboxId}: host directory '{HostPath}' does not exist.")]
    private static partial void LogMissingSharedFolderHostPath(
        ILogger logger,
        string sandboxId,
        string hostPath);

    [LoggerMessage(
        EventId = 2210,
        Level = LogLevel.Debug,
        Message = "Hot-mounted Plan 9 share '{AccessName}' at '{MountPoint}' (readOnly={ReadOnly}) on sandbox {SandboxId}.")]
    private static partial void LogLivePlan9MountAdded(
        ILogger logger,
        string sandboxId,
        string accessName,
        string mountPoint,
        bool readOnly);

    [LoggerMessage(
        EventId = 2211,
        Level = LogLevel.Information,
        Message = "Switched live VPN tunnel adapter on sandbox {SandboxId} to '{Adapter}'.")]
    private static partial void LogLiveVpnAdapterSwitched(
        ILogger logger,
        string sandboxId,
        string adapter);

    [LoggerMessage(
        EventId = 2212,
        Level = LogLevel.Information,
        Message = "Live-enabled VPN tunnel on sandbox {SandboxId} (adapter='{Adapter}').")]
    private static partial void LogLiveVpnTunnelEnabled(
        ILogger logger,
        string sandboxId,
        string adapter);

    [LoggerMessage(
        EventId = 2213,
        Level = LogLevel.Information,
        Message = "Live-disabled VPN tunnel on sandbox {SandboxId} (switched to AirGapped).")]
    private static partial void LogLiveVpnTunnelDisabled(
        ILogger logger,
        string sandboxId);
}
