using System.Globalization;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Manages per-sandbox VPN tunnel lifecycle across cold/standby boot, GuestAgent recovery resync,
/// live network-mode switching, teardown cleanup, and host adapter availability warnings.
/// </summary>
internal sealed partial class SessionVpnManager
{
    private readonly record struct VpnAvailabilityWarningResult(
        string Message,
        string ResourceKey,
        IReadOnlyList<string>? ResourceArgs);

    private const string VpnNotConfiguredWarningKey = "ServiceWarn.VpnNotConfiguredBlocked";
    private const string VpnUnavailableWarningKey = "ServiceWarn.VpnUnavailableBlocked";

    private readonly SandvisorConfigStore _configStore;
    private readonly GuestControlClient _guestControlClient;
    private readonly Func<string?, string?, ResolvedHostVpnAdapter?> _vpnAdapterResolver;
    private readonly Action<string, TelemetryNetworkEvent> _onHostVpnNetworkEvent;
    private readonly ActivityLogStore? _activityLog;
    private readonly ILogger _logger;
    private int _activeVpnSetupCount;

    public SessionVpnManager(
        SandvisorConfigStore configStore,
        GuestControlClient guestControlClient,
        Func<string?, string?, ResolvedHostVpnAdapter?> vpnAdapterResolver,
        Action<string, TelemetryNetworkEvent> onHostVpnNetworkEvent,
        ActivityLogStore? activityLog,
        ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(configStore);
        ArgumentNullException.ThrowIfNull(guestControlClient);
        ArgumentNullException.ThrowIfNull(vpnAdapterResolver);
        ArgumentNullException.ThrowIfNull(onHostVpnNetworkEvent);
        ArgumentNullException.ThrowIfNull(logger);

        _configStore = configStore;
        _guestControlClient = guestControlClient;
        _vpnAdapterResolver = vpnAdapterResolver;
        _onHostVpnNetworkEvent = onHostVpnNetworkEvent;
        _activityLog = activityLog;
        _logger = logger;
    }

    public bool HasActiveSetup => Volatile.Read(ref _activeVpnSetupCount) > 0;

    public async Task<HostVpnTunnelBridge> ConfigureAndStartForBootAsync(
        Guid runtimeVmId,
        string sandboxId,
        NetworkProfileConfig network,
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage,
        bool vpnPrewarmed,
        CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _activeVpnSetupCount);
        try
        {
            return await ConfigureAndStartBridgeCoreAsync(
                runtimeVmId,
                sandboxId,
                network,
                template,
                baseImage,
                deployRuntime: !vpnPrewarmed,
                rollbackGuestOnFailure: false,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _activeVpnSetupCount);
        }
    }

    public async Task EnableOnRunningSessionAsync(
        ActiveSandboxSession session,
        NetworkProfileConfig vpnNetwork,
        CancellationToken cancellationToken)
    {
        await DisposeBridgeBestEffortAsync(session).ConfigureAwait(false);

        SoftwareTemplateRecord? template = session.Template;
        BaseImageRecord? baseImage = session.BaseImage;
        if ((template is null || baseImage is null) && !string.IsNullOrWhiteSpace(session.TemplateId))
        {
            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            template ??= ServiceRequestHelpers.FindTemplate(state, session.TemplateId);
            if (baseImage is null && template is not null)
            {
                baseImage = ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId);
            }
        }

        HostVpnTunnelBridge bridge = await ConfigureAndStartBridgeCoreAsync(
            session.RuntimeVmId,
            session.SandboxId,
            vpnNetwork,
            template,
            baseImage,
            deployRuntime: true,
            rollbackGuestOnFailure: true,
            cancellationToken).ConfigureAwait(false);
        session.VpnTunnelBridge = bridge;
    }

    public async Task ResyncOnRecoveredSessionBestEffortAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (session.State is not (SandboxInstanceState.Running or SandboxInstanceState.Maintenance))
            {
                return;
            }

            NetworkProfileConfig effectiveNetwork = session.EffectiveNetwork;
            if (effectiveNetwork.Mode != NetworkIsolationMode.VpnTunnel)
            {
                return;
            }

            await DisposeBridgeBestEffortAsync(session).ConfigureAwait(false);

            try
            {
                HostVpnTunnelBridge bridge = await ConfigureAndStartBridgeCoreAsync(
                    session.RuntimeVmId,
                    session.SandboxId,
                    effectiveNetwork,
                    session.Template,
                    session.BaseImage,
                    deployRuntime: false,
                    rollbackGuestOnFailure: false,
                    cancellationToken).ConfigureAwait(false);
                session.VpnTunnelBridge = bridge;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogGuestAgentResyncVpnWarning(_logger, session.SandboxId, session.ComputeSystemId, ex);
            }
        }
        finally
        {
            session.SessionLock.Release();
        }
    }

    public static async Task DisposeBridgeBestEffortAsync(ActiveSandboxSession session)
    {
        HostVpnTunnelBridge? bridge = session.VpnTunnelBridge;
        session.VpnTunnelBridge = null;
        if (bridge is not null)
        {
            try
            {
                await bridge.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Best-effort cleanup so VM termination and endpoint teardown always run.
            }
        }
    }

    public async Task TryDisableGuestTunnelBestEffortAsync(Guid runtimeVmId)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return;
        }

        try
        {
            _ = await _guestControlClient
                .ConfigureVpnTunnelAsync(runtimeVmId, enabled: false, cancellationToken: CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or SocketException or IOException)
        {
            // Best-effort guest VPN tunnel shutdown.
        }
    }

    public static string? EvaluateAvailabilityWarning(
        NetworkProfileConfig? network,
        Func<string?, string?, ResolvedHostVpnAdapter?>? adapterResolver = null)
    {
        return EvaluateAvailabilityWarningDetails(network, adapterResolver)?.Message;
    }

    public string? EvaluateAndLogAvailabilityWarning(
        string sandboxId,
        string sandboxName,
        NetworkProfileConfig? network,
        ActivityLogStore? activityLogOverride = null,
        string? ownerSid = null)
    {
        if (network is null
            || EvaluateAvailabilityWarningDetails(network, _vpnAdapterResolver) is not VpnAvailabilityWarningResult warning)
        {
            return null;
        }

        string displaySandboxName = string.IsNullOrWhiteSpace(sandboxName) ? sandboxId : sandboxName.Trim();
        LogVpnAvailabilityWarning(_logger, sandboxId, displaySandboxName, warning.Message);

        ActivityLogStore? activityLog = activityLogOverride ?? _activityLog;
        activityLog?.Record(
            ActivityCategory.Network,
            ActivitySeverity.Warning,
            warning.Message,
            displaySandboxName,
            sandboxId,
            titleKey: warning.ResourceKey,
            titleArgs: warning.ResourceArgs,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={sandboxId}\nnetwork={network.Mode}\nvpnAdapterId={network.VpnAdapterId ?? "(none)"}\nvpnAdapterName={network.VpnAdapterName ?? "(none)"}"),
            ownerSid: ownerSid);

        return warning.Message;
    }

    private async Task<HostVpnTunnelBridge> ConfigureAndStartBridgeCoreAsync(
        Guid runtimeVmId,
        string sandboxId,
        NetworkProfileConfig network,
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage,
        bool deployRuntime,
        bool rollbackGuestOnFailure,
        CancellationToken cancellationToken)
    {
        HostVpnTunnelBridge? bridge = null;
        bool guestEnabled = false;
        try
        {
            if (deployRuntime)
            {
                await _guestControlClient
                    .EnsureVpnRuntimeDeployedAsync(runtimeVmId, template, baseImage, cancellationToken)
                    .ConfigureAwait(false);
            }

            _ = await _guestControlClient
                .ConfigureVpnTunnelAsync(
                    runtimeVmId,
                    enabled: true,
                    SandvisorConstants.GuestVpnMtu,
                    template,
                    baseImage,
                    cancellationToken)
                .ConfigureAwait(false);
            guestEnabled = true;

            cancellationToken.ThrowIfCancellationRequested();

            bridge = new HostVpnTunnelBridge(
                runtimeVmId: runtimeVmId,
                vpnAdapterId: network.VpnAdapterId,
                vpnAdapterName: network.VpnAdapterName,
                logger: _logger,
                sessionKeyProvider: () => _guestControlClient.TryGetVmSessionKey(runtimeVmId),
                onHostNetworkEvent: ev => _onHostVpnNetworkEvent(sandboxId, ev));
            bridge.Start();
            HostVpnTunnelBridge started = bridge;
            bridge = null;
            return started;
        }
        catch
        {
            if (bridge is not null)
            {
                await bridge.DisposeAsync().ConfigureAwait(false);
            }

            if (rollbackGuestOnFailure && guestEnabled)
            {
                await TryDisableGuestTunnelBestEffortAsync(runtimeVmId).ConfigureAwait(false);
            }

            throw;
        }
    }

    private static VpnAvailabilityWarningResult? EvaluateAvailabilityWarningDetails(
        NetworkProfileConfig? network,
        Func<string?, string?, ResolvedHostVpnAdapter?>? adapterResolver)
    {
        if (network is null || network.Mode != NetworkIsolationMode.VpnTunnel)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(network.VpnAdapterId)
            && string.IsNullOrWhiteSpace(network.VpnAdapterName))
        {
            return new VpnAvailabilityWarningResult(
                Message: SandvisorLocalizer.Get(VpnNotConfiguredWarningKey),
                ResourceKey: VpnNotConfiguredWarningKey,
                ResourceArgs: null);
        }

        Func<string?, string?, ResolvedHostVpnAdapter?> resolver =
            adapterResolver ?? HostVpnAdapterDiscovery.ResolveAdapterBinding;
        ResolvedHostVpnAdapter? resolved = resolver(network.VpnAdapterId, network.VpnAdapterName);
        if (resolved is { IsUp: true })
        {
            return null;
        }

        string? resolvedName = resolved?.Name;
        string displayName = !string.IsNullOrWhiteSpace(network.VpnAdapterName)
            ? network.VpnAdapterName.Trim()
            : !string.IsNullOrWhiteSpace(resolvedName)
                ? resolvedName.Trim()
                : network.VpnAdapterId!.Trim();

        return new VpnAvailabilityWarningResult(
            Message: SandvisorLocalizer.Format(VpnUnavailableWarningKey, displayName),
            ResourceKey: VpnUnavailableWarningKey,
            ResourceArgs: [displayName]);
    }

    [LoggerMessage(
        EventId = 2041,
        Level = LogLevel.Warning,
        Message = "VPN availability warning for sandbox {SandboxId} ({SandboxName}): {WarningMessage}")]
    private static partial void LogVpnAvailabilityWarning(
        ILogger logger,
        string sandboxId,
        string sandboxName,
        string warningMessage);

    [LoggerMessage(
        EventId = 2045,
        Level = LogLevel.Warning,
        Message = "Failed to resync VPN tunnel for sandbox {SandboxId} (vm={ComputeSystemId}) after GuestAgent recovery.")]
    private static partial void LogGuestAgentResyncVpnWarning(
        ILogger logger,
        string sandboxId,
        string computeSystemId,
        Exception exception);
}
