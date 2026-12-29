using System.Globalization;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxStorageCoordinator
{
    internal const int MaxAppsPerUser = 256;

    public async Task<IpcResponse> HandleUpsertSandboxAppAsync(
        string requestId,
        SandboxAppEntry? incoming,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (incoming is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string callerSid = caller.Sid?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(callerSid))
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        string appId = string.IsNullOrWhiteSpace(incoming.Id)
            ? $"app-{Guid.NewGuid().ToString("N")[..12]}"
            : incoming.Id.Trim();
        if (!ResourceIdValidator.IsValidId(appId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, appId);
        }

        string templateId = incoming.TemplateId?.Trim() ?? string.Empty;
        if (!ResourceIdValidator.IsValidId(templateId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, templateId);
        }

        if (!ResourceNameValidator.TryNormalize(incoming.DisplayName, out string displayName))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        if (!Enum.IsDefined(incoming.LaunchMode) || !Enum.IsDefined(incoming.ReclickMode))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Invalid launch or re-click preference.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (incoming.Clipboard.HasValue && !Enum.IsDefined(incoming.Clipboard.Value))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Invalid clipboard mode.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (incoming.Network is not null
            && !NetworkProfilePolicyValidator.TryValidateNetworkProfile(incoming.Network, out string? netError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: netError ?? "Invalid network profile configuration.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (!GuestAppLaunchTargetValidator.TrySanitize(
            incoming.LaunchTarget,
            out GuestAppLaunchTarget? sanitizedLaunchTarget,
            out string? launchTargetError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: launchTargetError ?? "Invalid LaunchTarget.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        GpuSettings? normalizedGpu = null;
        if (incoming.Gpu is not null)
        {
            if (!Enum.IsDefined(incoming.Gpu.Mode))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: "Invalid GPU mode.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            if (incoming.Gpu.Mode == GpuMode.SpecificDevice)
            {
                string? devPath = string.IsNullOrWhiteSpace(incoming.Gpu.DeviceInterfacePath)
                    ? null
                    : incoming.Gpu.DeviceInterfacePath.Trim();
                if (devPath is not null
                    && (devPath.Length > GuestAppLaunchTargetValidator.MaxGpuDeviceInterfacePathChars
                        || GuestAppLaunchTargetValidator.ContainsControlChars(devPath)))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: "Invalid GPU device interface path.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                normalizedGpu = new GpuSettings(GpuMode.SpecificDevice, devPath);
            }
            else if (incoming.Gpu.Mode == GpuMode.MirrorAll)
            {
                normalizedGpu = new GpuSettings(GpuMode.Default);
            }
            else
            {
                normalizedGpu = new GpuSettings(incoming.Gpu.Mode);
            }
        }

        string? normalizedWingetId = null;
        if (!string.IsNullOrWhiteSpace(incoming.WingetId))
        {
            if (!WingetIdValidator.TryNormalize(incoming.WingetId, out string validWinget))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: "Invalid WingetId format.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }

            normalizedWingetId = validWinget;
        }

        string? normalizedIconKey = null;
        if (!string.IsNullOrWhiteSpace(incoming.IconKey))
        {
            string safeIcon = WingetIdValidator.SanitizeIconKey(incoming.IconKey);
            if (!string.IsNullOrEmpty(safeIcon))
            {
                normalizedIconKey = safeIcon;
            }
        }

        string rawAppKey = string.IsNullOrWhiteSpace(incoming.AppKey)
            ? GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(normalizedWingetId, displayName)
            : incoming.AppKey.Trim();
        if (GuestAppLaunchTargetValidator.ContainsControlChars(rawAppKey)
            || rawAppKey.Length > GuestAppLaunchTargetValidator.MaxAppKeyLength)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Invalid AppKey.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string? boundSandboxId = null;
        if (incoming.LaunchMode == AppLaunchModePreference.Persistent
            && !string.IsNullOrWhiteSpace(incoming.BoundPersistentSandboxId))
        {
            boundSandboxId = incoming.BoundPersistentSandboxId.Trim();
            if (!ResourceIdValidator.IsValidId(boundSandboxId))
            {
                return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, boundSandboxId);
            }
        }

        string? normalizedAccent = string.IsNullOrWhiteSpace(incoming.BorderAccentHex)
            ? null
            : SandvisorStateNormalizer.NormalizeBorderAccentHex(incoming.BorderAccentHex);

        bool callerIsEffectiveAdmin = _isEffectiveAdmin?.Invoke(caller) ?? false;

        // Perform template check, cross-user ownership check, quota enforcement, bound-sandbox check,
        // and persistence atomically under SandvisorConfigStore's mutation lock (zero TOCTOU).
        return await _configStore.MutateAppStateAsync(
            state =>
            {
                SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, templateId);
                if (template is null)
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", templateId),
                        ErrorCode: IpcErrorCodes.NotFound));
                }

                if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", template.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed));
                }

                List<SandboxAppEntry> apps = state.Apps is { Count: > 0 } ? [.. state.Apps] : [];
                int existingIndex = -1;
                SandboxAppEntry? existing = null;
                int callerAppCount = 0;

                for (int i = 0; i < apps.Count; i++)
                {
                    SandboxAppEntry candidate = apps[i];
                    if (string.Equals(candidate.Id, appId, StringComparison.OrdinalIgnoreCase))
                    {
                        existingIndex = i;
                        existing = candidate;
                    }

                    if (HostEnvironmentService.IsOwnedByCaller(candidate.OwnerSid, callerSid))
                    {
                        callerAppCount++;
                    }
                }

                if (existing is not null && !HostEnvironmentService.IsOwnedByCaller(existing.OwnerSid, callerSid))
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                        ErrorCode: IpcErrorCodes.AccessDenied));
                }

                if (existing is null && callerAppCount >= MaxAppsPerUser)
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Maximum saved app limit ({MaxAppsPerUser}) reached for this user."),
                        ErrorCode: IpcErrorCodes.PreconditionFailed));
                }

                if (boundSandboxId is not null)
                {
                    SandboxProfile? boundSandbox = ServiceRequestHelpers.FindSandbox(state, boundSandboxId);
                    if (boundSandbox is null
                        || boundSandbox.LifecycleMode != LifecycleMode.Persistent
                        || !string.Equals(boundSandbox.TemplateId, templateId, StringComparison.OrdinalIgnoreCase)
                        || (!HostEnvironmentService.IsOwnedByCaller(boundSandbox.OwnerSid, callerSid)
                            && !callerIsEffectiveAdmin))
                    {
                        return (null, new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", boundSandboxId),
                            ErrorCode: IpcErrorCodes.NotFound));
                    }
                }

                DateTimeOffset now = DateTimeOffset.UtcNow;
                var sanitized = new SandboxAppEntry(
                    Id: appId,
                    OwnerSid: callerSid,
                    DisplayName: displayName,
                    TemplateId: templateId,
                    AppKey: rawAppKey,
                    WingetId: normalizedWingetId,
                    IconKey: normalizedIconKey,
                    NeedsLightBackdrop: incoming.NeedsLightBackdrop,
                    LaunchTarget: sanitizedLaunchTarget,
                    LaunchMode: incoming.LaunchMode,
                    BoundPersistentSandboxId: boundSandboxId,
                    ReclickMode: incoming.ReclickMode,
                    Network: incoming.Network,
                    EnableBehaviorMonitoring: incoming.EnableBehaviorMonitoring,
                    Gpu: normalizedGpu,
                    Clipboard: incoming.Clipboard,
                    BorderAccentHex: normalizedAccent,
                    IsHidden: incoming.IsHidden,
                    CreatedAtUtc: existing?.CreatedAtUtc is { } created && created != default ? created : now,
                    UpdatedAtUtc: now);

                if (existingIndex >= 0)
                {
                    apps[existingIndex] = sanitized;
                }
                else
                {
                    apps.Add(sanitized);
                }

                return (state with { Apps = apps }, new IpcResponse(
                    RequestId: requestId,
                    Success: true,
                    AppEntry: sanitized));
            },
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<IpcResponse> HandleDeleteSandboxAppAsync(
        string requestId,
        string? appId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string callerSid = caller.Sid?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(callerSid))
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        string trimmedId = appId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        return await _configStore.MutateAppStateAsync(
            state =>
            {
                if (state.Apps is not { Count: > 0 })
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.NotFound", trimmedId),
                        ErrorCode: IpcErrorCodes.NotFound));
                }

                List<SandboxAppEntry> apps = [.. state.Apps];
                int existingIndex = -1;
                for (int i = 0; i < apps.Count; i++)
                {
                    if (string.Equals(apps[i].Id, trimmedId, StringComparison.OrdinalIgnoreCase))
                    {
                        existingIndex = i;
                        break;
                    }
                }

                if (existingIndex < 0)
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.NotFound", trimmedId),
                        ErrorCode: IpcErrorCodes.NotFound));
                }

                if (!HostEnvironmentService.IsOwnedByCaller(apps[existingIndex].OwnerSid, callerSid))
                {
                    return (null, new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                        ErrorCode: IpcErrorCodes.AccessDenied));
                }

                apps.RemoveAt(existingIndex);
                return (state with { Apps = apps }, new IpcResponse(RequestId: requestId, Success: true));
            },
            cancellationToken).ConfigureAwait(false);
    }
}
