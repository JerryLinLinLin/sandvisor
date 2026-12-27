using System.Globalization;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxRuntimeCoordinator
{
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
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, sandboxId);
        }

        if (!NetworkProfilePolicyValidator.TryValidateNetworkProfile(aclRequest.Network, out string? networkError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: networkError ?? "Invalid network profile configuration.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        using IDisposable sandboxLock = await AcquireSandboxLockAsync(sandboxId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (TryGetRunningSession(sandboxId, out ActiveSandboxSession? runningSession)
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
            }

            SandvisorStateDocument currentState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? existingProfile = ServiceRequestHelpers.FindSandbox(currentState, sandboxId);

            if (existingProfile is not null && !IsAuthorizedForSandbox(caller, existingProfile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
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
                    ? ServiceRequestHelpers.FindTemplate(currentState, runningSession.TemplateId)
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
                    && !string.IsNullOrWhiteSpace(existingProfile.SavedStateFilePath)
                    && ResourceIdValidator.IsPathWithinDirectory(existingProfile.SavedStateFilePath, _configStore.DataRootPath)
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

                warningMessage = CombineWarningMessages(warningMessage, vpnWarning);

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

    internal async Task<IpcResponse> HandleLiveUpdateTransientSandboxLockedAsync(
        string requestId,
        ActiveSandboxSession runningSession,
        SandboxProfile incomingProfile,
        SandvisorStateDocument state,
        CallerIdentityInfo caller,
        Action<string, string>? onRenameSandboxTelemetry,
        CancellationToken cancellationToken)
    {
        HostEnvironmentService.EnforceCallerAuthorizedForSession(caller, runningSession, IsEffectiveAdmin(caller));

        if (runningSession.State == SandboxInstanceState.Restarting)
        {
            return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
        }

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
                : SandvisorStateNormalizer.NormalizeBorderAccentHex(incomingProfile.BorderAccentHex),
            EnableBehaviorMonitoring = targetMonitoring,
            EnableApiHooking = targetApiHooking,
            Network = incomingProfile.Network ?? runningSession.EffectiveNetwork,
            Redirection = incomingProfile.Redirection ?? runningSession.EffectiveRedirection,
            SharedFolders = incomingProfile.SharedFolders ?? [],
        };

        if (!NetworkProfilePolicyValidator.TryValidateNetworkProfile(targetProfile.Network, out string? targetNetworkError))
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
            onRenameSandboxTelemetry?.Invoke(runningSession.SandboxId, runningSession.Name);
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

    internal async Task<string?> ApplyRunningSandboxChangesAsync(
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
                await SetRunningSessionTelemetryEnabledAsync(session, desiredMonitoring, cancellationToken)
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
                bool appliedApiHooking = await SetRunningSessionApiHookingEnabledAsync(
                    session,
                    desiredApiHooking,
                    cancellationToken).ConfigureAwait(false);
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

    internal static bool RequiresLiveGuestAgentUpdate(ActiveSandboxSession session, SandboxProfile nextProfile)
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

    internal static bool ArePlan9SharedFoldersEqual(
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

    internal static SandboxProfile BuildTransientSandboxProfile(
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
            Resources: incomingProfile?.Resources ?? session.EffectiveResources,
            Gpu: incomingProfile?.Gpu ?? session.EffectiveGpu,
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

                await _vpnManager.EnableOnRunningSessionAsync(session, nextNetwork, cancellationToken)
                    .ConfigureAwait(false);
            }

            session.EffectiveNetwork = nextNetwork;
            liveApplied.Add("NetworkAcl");
            if (_logger.IsEnabled(LogLevel.Information))
            {
                string targetLabel = nextNetwork.VpnAdapterName ?? nextNetwork.VpnAdapterId ?? "(none)";
                LogLiveVpnAdapterSwitched(_logger, session.SandboxId, targetLabel);
            }

            return _vpnManager.EvaluateAndLogAvailabilityWarning(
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

                await _vpnManager.EnableOnRunningSessionAsync(session, nextNetwork, cancellationToken)
                    .ConfigureAwait(false);
            }

            session.EffectiveNetwork = nextNetwork;
            liveApplied.Add("NetworkAcl");
            if (_logger.IsEnabled(LogLevel.Information))
            {
                string targetLabel = nextNetwork.VpnAdapterName ?? nextNetwork.VpnAdapterId ?? "(none)";
                LogLiveVpnTunnelEnabled(_logger, session.SandboxId, targetLabel);
            }

            return _vpnManager.EvaluateAndLogAvailabilityWarning(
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
                if (toAdd.Count > 0)
                {
                    TryCachePlan9AuthorizerTokenBestEffort(session, caller);
                    for (int i = 0; i < toAdd.Count; i++)
                    {
                        session.SetPendingPlan9RuleAuthorizerSid(toAdd[i].Id, caller.Sid);
                    }
                }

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
                    bool hostDirExists = ProcessTokenHelper.RunAsCaller(caller, () => Directory.Exists(rule.HostPath));
                    if (!hostDirExists)
                    {
                        LogMissingSharedFolderHostPath(_logger, session.SandboxId, rule.HostPath);
                        continue;
                    }

                    HcsPlan9Share share = HcsComputeManager.CreatePlan9Share(rule, SandvisorConstants.Plan9Port);
                    string mountPoint = SandboxDeliveryPlanner.ResolveGuestMountPoint(rule, share);

                    HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                        session.SystemHandle,
                        session.ComputeSystemId,
                        share,
                        caller,
                        cancellationToken,
                        session.CachePlan9AuthorizerToken).ConfigureAwait(false);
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
                        MountedAtUtc: DateTimeOffset.UtcNow,
                        AuthorizerSid: caller.Sid));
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
                await UnmountVirtualPlan9EntryOnSessionAsync(session, virtualToRemove[i], cancellationToken)
                    .ConfigureAwait(false);
            }

            List<string>? addedVirtualMountPoints = null;
            for (int i = 0; i < virtualToAdd.Count; i++)
            {
                SharedFolderRule rule = virtualToAdd[i];
                bool hostFileExists = ProcessTokenHelper.RunAsCaller(caller, () => File.Exists(rule.HostPath));
                if (!hostFileExists)
                {
                    LogMissingSharedFolderHostPath(_logger, session.SandboxId, rule.HostPath);
                    continue;
                }

                string shareId = string.IsNullOrWhiteSpace(rule.Id) ? $"vprof-{Guid.NewGuid().ToString("N")[..8]}" : rule.Id;
                string accessName = $"vprof-{Guid.NewGuid().ToString("N")[..8]}";
                string fileName = Path.GetFileName(rule.HostPath);
                string mountPoint = SandboxDeliveryPlanner.ResolveVirtualFileProfileMountPoint(rule, accessName);

                _ = await MountVirtualPlan9FileOnSessionAsync(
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
            string guestPoint = SandboxDeliveryPlanner.ResolveGuestMountPoint(rule, planned);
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
        string ruleGuestPoint = SandboxDeliveryPlanner.ResolveGuestMountPoint(rule, planned);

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
