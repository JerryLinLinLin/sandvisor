using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Shared state-document lookups, standard IPC error responses, caller export path resolution,
/// and running-session / K_vm channel authorization helpers used across Service coordinators.
/// </summary>
internal static class ServiceRequestHelpers
{
    public static BaseImageRecord? FindBaseImage(SandvisorStateDocument state, string baseImageId)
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

    public static SoftwareTemplateRecord? FindTemplate(SandvisorStateDocument state, string templateId)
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

    public static SoftwareTemplateRecord? ResolveTemplate(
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

    /// <summary>
    /// Explains why <see cref="ResolveTemplate"/> found nothing. A running software job unlocks its template, so it is
    /// named as the reason instead of reporting that no template exists.
    /// </summary>
    public static IpcResponse TemplateNotResolvedResponse(
        string requestId,
        SandvisorStateDocument state,
        string? requestedTemplateId,
        Func<string, bool>? hasActiveSoftwareJob)
    {
        if (!string.IsNullOrWhiteSpace(requestedTemplateId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", requestedTemplateId),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        SoftwareTemplateRecord? updating = state.Templates.FirstOrDefault(
            template => hasActiveSoftwareJob?.Invoke(template.Id) == true);
        return updating is not null
            ? new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", updating.Name),
                ErrorCode: IpcErrorCodes.Conflict)
            : new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.NoCompatibleTemplate"),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
    }

    public static SandboxProfile? FindSandbox(SandvisorStateDocument state, string sandboxId)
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

    public static IpcResponse ElevationRequiredResponse(string requestId) =>
        new(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
            ErrorCode: IpcErrorCodes.ElevationRequired);

    public static IpcResponse InvalidResourceIdResponse(string requestId, string id) =>
        new(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceId", id),
            ErrorCode: IpcErrorCodes.AccessDenied);

    public static IpcResponse InvalidResourceNameResponse(string requestId) =>
        new(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.InvalidResourceName", ResourceNameValidator.MaxLength),
            ErrorCode: IpcErrorCodes.InvalidArgument);

    public static IpcResponse SandboxRestartingResponse(string requestId, string sandboxName) =>
        new(
            RequestId: requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxRestarting", sandboxName),
            ErrorCode: IpcErrorCodes.SandboxRestarting);

    public static (string OutputPath, bool WriteAsCaller) ResolveCallerExportOutputPath(
        string dataRootPath,
        string adminSubdirectoryName,
        string defaultFileName,
        string expectedExtension,
        string? requestedPath,
        CallerIdentityInfo caller)
    {
        string cleaned = string.IsNullOrWhiteSpace(requestedPath)
            ? string.Empty
            : requestedPath.Trim().Trim('"');

        if (string.IsNullOrWhiteSpace(cleaned))
        {
            if (caller.IsElevatedAdmin)
            {
                return (Path.Combine(dataRootPath, adminSubdirectoryName, defaultFileName), WriteAsCaller: false);
            }

            string callerDir = HostEnvironmentService.ResolveCallerDefaultExportDirectory(caller);
            return (Path.Combine(callerDir, defaultFileName), WriteAsCaller: true);
        }

        string fullPath = SafeHostFileAccess.ValidateCallerHostPathSyntax(cleaned);
        bool endsWithSeparator = cleaned.EndsWith(Path.DirectorySeparatorChar)
            || cleaned.EndsWith(Path.AltDirectorySeparatorChar);
        bool lacksExpectedExtension = !string.Equals(
            Path.GetExtension(fullPath),
            expectedExtension,
            StringComparison.OrdinalIgnoreCase);
        bool isExistingDirectory = ProcessTokenHelper.RunAsCaller(caller, () => Directory.Exists(fullPath));

        string resolvedPath = isExistingDirectory || endsWithSeparator || lacksExpectedExtension
            ? Path.Combine(fullPath, defaultFileName)
            : fullPath;

        return (resolvedPath, WriteAsCaller: true);
    }

    public static async Task<(ActiveSandboxSession? Session, IpcResponse? ErrorResponse)> TryResolveAuthorizedRunningSessionAsync(
        SandvisorConfigStore configStore,
        SandboxRuntimeCoordinator runtimeCoordinator,
        Func<CallerIdentityInfo, bool> isEffectiveAdmin,
        string requestId,
        string sandboxId,
        CallerIdentityInfo caller,
        bool validateResourceId,
        CancellationToken cancellationToken)
    {
        if (validateResourceId && !ResourceIdValidator.IsValidId(sandboxId))
        {
            return (null, InvalidResourceIdResponse(requestId, sandboxId));
        }

        if (!runtimeCoordinator.TryGetRunningSession(sandboxId, out ActiveSandboxSession? session) || session is null)
        {
            SandvisorStateDocument state = await configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? persisted = FindSandbox(state, sandboxId);

            if (persisted is not null)
            {
                if (!HostEnvironmentService.IsCallerAuthorizedForResource(caller, persisted.OwnerSid, isEffectiveAdmin(caller)))
                {
                    return (null, ElevationRequiredResponse(requestId));
                }

                return (null, new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", persisted.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed));
            }

            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", sandboxId),
                ErrorCode: IpcErrorCodes.NotFound));
        }

        if (!runtimeCoordinator.IsAuthorizedForSessionInternal(caller, session))
        {
            if (!isEffectiveAdmin(caller))
            {
                return (null, ElevationRequiredResponse(requestId));
            }

            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied));
        }

        if (session.State == SandboxInstanceState.Restarting)
        {
            return (null, SandboxRestartingResponse(requestId, session.Name));
        }

        if (session.AgentHealth != GuestAgentHealth.Healthy)
        {
            return (null, new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed));
        }

        return (session, null);
    }

    public static async Task<IpcResponse?> EnsureVmSessionKeyBootstrappedAsync(
        GuestControlClient guestControlClient,
        string requestId,
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        if (guestControlClient.HasVmSessionKey(session.RuntimeVmId))
        {
            return null;
        }

        byte[]? bootstrapped = await guestControlClient
            .TryBootstrapSessionKeyAsync(session.RuntimeVmId, cancellationToken)
            .ConfigureAwait(false);
        if (bootstrapped is null && !guestControlClient.HasVmSessionKey(session.RuntimeVmId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestSessionKeyRequired", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        return null;
    }
}
