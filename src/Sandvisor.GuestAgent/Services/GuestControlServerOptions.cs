using Microsoft.Extensions.Logging;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Gui;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.WinFsp;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Consolidated dependency and test-hook configuration for <see cref="GuestControlServer"/>,
/// replacing the 30-parameter internal constructor chain.
/// </summary>
internal sealed record GuestControlServerOptions
{
    public Plan9MountManager? MountManager { get; init; }

    public bool OwnsMountManager { get; init; } = true;

    public Func<CancellationToken, Task>? ShutdownAction { get; init; }

    public ILogger<GuestControlServer>? Logger { get; init; }

    public string? RailTrackerPipeName { get; init; }

    public KernelTelemetryCollector? TelemetryCollector { get; init; }

    public bool OwnsTelemetryCollector { get; init; } = true;

    public Action<string>? ScheduleServiceRestartAction { get; init; }

    public bool ApplyGuestSessionHardening { get; init; }

    public GuestDiagnosticRingBuffer? DiagnosticRingBuffer { get; init; }

    public GuestVpnTunnelService? VpnTunnelService { get; init; }

    public bool OwnsVpnTunnelService { get; init; } = true;

    public string? AgentInstanceId { get; init; }

    public GuestSessionKeyStore? SessionKeyStore { get; init; }

    public bool EnforceRailCallerImagePath { get; init; }

    public string? VpnExecutablePathForAcl { get; init; }

    public string? AllowedUpgradeDirectory { get; init; }

    public bool LaunchProcessesWithoutWindow { get; init; }

    public Func<string, GuestProfileEnsureResult>? EnsureUserProfileForPathOverride { get; init; }

    public Func<string?>? ResolveGuestUserProfilePathOverride { get; init; }

    public string? ServiceName { get; init; }

    public string GuestUsername { get; init; } = SandvisorConstants.DefaultGuestUsername;

    public Func<ActiveInteractiveSessionInfo?>? GuiSessionDiscoveryOverride { get; init; }

    public Func<GuiHelperRequest, CancellationToken, Task<GuiHelperResponse>>? GuiHelperDispatchOverride { get; init; }

    public TimeSpan? GuiLeaseTtlOverride { get; init; }

    public Func<bool?>? InteractiveSessionProbeOverride { get; init; }

    public Func<uint, IReadOnlyList<int>>? GuiConsentPidDiscoveryOverride { get; init; }

    public int RdpTargetPort { get; init; } = GuestRdpBridge.DefaultRdpPort;

    public GuestApiHookManager? ApiHookManager { get; init; }

    public bool OwnsApiHookManager { get; init; } = true;
}
