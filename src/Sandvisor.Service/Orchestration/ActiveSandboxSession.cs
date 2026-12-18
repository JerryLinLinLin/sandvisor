using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed record ActivePlan9Mount(
    string RuleId,
    string HostPath,
    string GuestMountPoint,
    bool ReadOnly,
    HcsPlan9Share Share,
    string? ConfiguredHostPath = null);

internal sealed class ActiveSandboxSession
{
    private readonly Lock _stateLock = new();
    private readonly List<HcsPlan9Share> _extraPlan9Shares = [];
    private readonly List<ActivePlan9Mount> _extraPlan9Mounts = [];
    private readonly List<ActivePlan9Mount> _profilePlan9Mounts = [];
    private readonly HashSet<string> _occupiedGuestMountPoints = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _deliveredDropPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _watchLaunchPaths = [];
    private readonly HashSet<string> _watchLaunchPathSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly bool _canSaveVmState;

    private SandboxInstanceState _state;
    private GuestAgentHealth _agentHealth = GuestAgentHealth.Healthy;
    private string? _lastKnownAgentInstanceId;
    private int _consecutiveProbeFailures;
    private bool _trackInteractiveShellChildren;
    private bool _hasPendingHardwareRestart;
    private int _isTelemetryEnabled;
    private int _activeWindowCount;
    private int _activeProcessCount;
    private int _nextDynamicMountIndex;
    private bool _hasLaunchedTargetProcess;
    private NetworkProfileConfig _effectiveNetwork;
    private HostVpnTunnelBridge? _vpnTunnelBridge;
    private string _borderAccentHex;
    private GuestLaunchDescriptor? _lastLaunchCommand;

    public ActiveSandboxSession(
        string sandboxId,
        string computeSystemId,
        Guid runtimeVmId,
        string name,
        string templateId,
        LifecycleMode lifecycleMode,
        string vhdxPath,
        string vmgsPath,
        SafeHcsSystemHandle systemHandle,
        LoopbackHvSocketTunnel rdpTunnel,
        HcnEndpointAllocation? networkEndpoint,
        NetworkProfileConfig effectiveNetwork,
        string borderAccentHex,
        string guestUsername,
        string protectedPasswordBase64,
        string ownerSid,
        bool isTemplateMaintenance,
        string? maintenanceTemplateId,
        bool hasPlan9Device,
        bool canSaveVmState,
        IReadOnlyList<ActivePlan9Mount>? initialProfileMounts,
        IReadOnlyList<HcsPlan9Share>? initialExtraShares,
        SandboxInstanceState initialState,
        DateTimeOffset startedAtUtc,
        GuestLaunchDescriptor? initialLaunchCommand = null,
        string? guestAgentExecutablePath = null,
        bool hasGpuPv = false,
        bool initialTelemetryEnabled = true,
        HostVpnTunnelBridge? vpnTunnelBridge = null,
        string? guestRailTrackerPipeName = null,
        BaseImageRecord? baseImage = null,
        SoftwareTemplateRecord? template = null,
        string? gpuDriverDiffVhdxPath = null)
    {
        SandboxId = sandboxId;
        ComputeSystemId = computeSystemId;
        RuntimeVmId = runtimeVmId;
        Name = name;
        TemplateId = templateId;
        LifecycleMode = lifecycleMode;
        VhdxPath = vhdxPath;
        VmgsPath = vmgsPath;
        GpuDriverDiffVhdxPath = gpuDriverDiffVhdxPath;
        SystemHandle = systemHandle;
        RdpTunnel = rdpTunnel;
        NetworkEndpoint = networkEndpoint;
        _effectiveNetwork = effectiveNetwork;
        _vpnTunnelBridge = vpnTunnelBridge;
        _borderAccentHex = borderAccentHex;
        GuestUsername = guestUsername;
        ProtectedPasswordBase64 = protectedPasswordBase64;
        OwnerSid = ownerSid;
        IsTemplateMaintenance = isTemplateMaintenance;
        MaintenanceTemplateId = maintenanceTemplateId;
        HasPlan9Device = hasPlan9Device;
        HasGpuPv = hasGpuPv;
        _canSaveVmState = canSaveVmState;
        _state = initialState;
        _isTelemetryEnabled = initialTelemetryEnabled ? 1 : 0;
        StartedAtUtc = startedAtUtc;
        _lastLaunchCommand = initialLaunchCommand;
        GuestAgentExecutablePath = guestAgentExecutablePath;
        GuestRailTrackerPipeName = guestRailTrackerPipeName;
        BaseImage = baseImage;
        Template = template;
        WatcherCts = new CancellationTokenSource();
        SessionLock = new SemaphoreSlim(1, 1);

        if (initialProfileMounts is { Count: > 0 })
        {
            _profilePlan9Mounts.AddRange(initialProfileMounts);
            for (int i = 0; i < initialProfileMounts.Count; i++)
            {
                if (!string.IsNullOrWhiteSpace(initialProfileMounts[i].GuestMountPoint))
                {
                    _occupiedGuestMountPoints.Add(Path.TrimEndingDirectorySeparator(initialProfileMounts[i].GuestMountPoint.Trim()));
                }
            }
        }

        if (initialExtraShares is { Count: > 0 })
        {
            _extraPlan9Shares.AddRange(initialExtraShares);
            _nextDynamicMountIndex = initialExtraShares.Count;
        }
    }

    public string SandboxId { get; }

    public string ComputeSystemId { get; }

    public Guid RuntimeVmId { get; }

    public string Name { get; }

    public string TemplateId { get; }

    public LifecycleMode LifecycleMode { get; }

    public string VhdxPath { get; }

    public string VmgsPath { get; }

    public string? GpuDriverDiffVhdxPath { get; }

    public SafeHcsSystemHandle SystemHandle { get; }

    public LoopbackHvSocketTunnel RdpTunnel { get; }

    public HcnEndpointAllocation? NetworkEndpoint { get; }

    public string GuestUsername { get; }

    public string ProtectedPasswordBase64 { get; }

    public string? GuestAgentExecutablePath { get; }

    public string? GuestRailTrackerPipeName { get; }

    public BaseImageRecord? BaseImage { get; }

    public SoftwareTemplateRecord? Template { get; }

    public string OwnerSid { get; }

    public bool IsTemplateMaintenance { get; }

    public string? MaintenanceTemplateId { get; }

    public bool HasPlan9Device { get; }

    public bool HasGpuPv { get; }

    public bool IsTelemetryEnabled
    {
        get => Volatile.Read(ref _isTelemetryEnabled) != 0;
        set => Volatile.Write(ref _isTelemetryEnabled, value ? 1 : 0);
    }

    public bool HasPendingHardwareRestart
    {
        get
        {
            lock (_stateLock)
            {
                return _hasPendingHardwareRestart;
            }
        }
        set
        {
            lock (_stateLock)
            {
                if (value)
                {
                    _hasPendingHardwareRestart = true;
                }
            }
        }
    }

    public bool CanSaveVmState
    {
        get
        {
            lock (_stateLock)
            {
                return _canSaveVmState
                    && !HasGpuPv
                    && !HasPlan9Device
                    && _extraPlan9Shares.Count == 0
                    && !_hasPendingHardwareRestart;
            }
        }
    }

    public DateTimeOffset StartedAtUtc { get; }

    public CancellationTokenSource WatcherCts { get; }

    public SemaphoreSlim SessionLock { get; }

    public Task? WatcherTask { get; set; }

    public string BorderAccentHex
    {
        get
        {
            lock (_stateLock)
            {
                return _borderAccentHex;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _borderAccentHex = value;
            }
        }
    }

    public SandboxInstanceState State
    {
        get
        {
            lock (_stateLock)
            {
                return _state;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _state = value;
            }
        }
    }

    public GuestAgentHealth AgentHealth
    {
        get
        {
            lock (_stateLock)
            {
                return _agentHealth;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _agentHealth = value;
            }
        }
    }

    public string? LastKnownAgentInstanceId
    {
        get
        {
            lock (_stateLock)
            {
                return _lastKnownAgentInstanceId;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _lastKnownAgentInstanceId = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
            }
        }
    }

    public int ConsecutiveProbeFailures
    {
        get
        {
            lock (_stateLock)
            {
                return _consecutiveProbeFailures;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _consecutiveProbeFailures = Math.Max(0, value);
            }
        }
    }

    public bool TrackInteractiveShellChildren
    {
        get
        {
            lock (_stateLock)
            {
                return _trackInteractiveShellChildren;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _trackInteractiveShellChildren = value;
            }
        }
    }

    public int IncrementConsecutiveProbeFailures()
    {
        lock (_stateLock)
        {
            _consecutiveProbeFailures++;
            return _consecutiveProbeFailures;
        }
    }

    public int ActiveWindowCount
    {
        get
        {
            lock (_stateLock)
            {
                return _activeWindowCount;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _activeWindowCount = Math.Max(0, value);
            }
        }
    }

    public int ActiveProcessCount
    {
        get
        {
            lock (_stateLock)
            {
                return _activeProcessCount;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _activeProcessCount = Math.Max(0, value);
            }
        }
    }

    public bool HasLaunchedTargetProcess
    {
        get
        {
            lock (_stateLock)
            {
                return _hasLaunchedTargetProcess;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _hasLaunchedTargetProcess = value;
            }
        }
    }

    public NetworkProfileConfig EffectiveNetwork
    {
        get
        {
            lock (_stateLock)
            {
                return _effectiveNetwork;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _effectiveNetwork = value;
            }
        }
    }

    public HostVpnTunnelBridge? VpnTunnelBridge
    {
        get
        {
            lock (_stateLock)
            {
                return _vpnTunnelBridge;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _vpnTunnelBridge = value;
            }
        }
    }

    public GuestLaunchDescriptor? LastLaunchCommand
    {
        get
        {
            lock (_stateLock)
            {
                return _lastLaunchCommand;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _lastLaunchCommand = value;
            }
        }
    }

    public IReadOnlyList<HcsPlan9Share> GetExtraPlan9SharesSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _extraPlan9Shares];
        }
    }

    public void RecordExtraPlan9Share(
        HcsPlan9Share share,
        string? guestMountPoint = null,
        bool readOnly = true)
    {
        ArgumentNullException.ThrowIfNull(share);

        lock (_stateLock)
        {
            _extraPlan9Shares.Add(share);
            if (!string.IsNullOrWhiteSpace(guestMountPoint))
            {
                string trimmedMountPoint = Path.TrimEndingDirectorySeparator(guestMountPoint.Trim());
                _extraPlan9Mounts.Add(new ActivePlan9Mount(
                    RuleId: share.Name,
                    HostPath: share.Path,
                    GuestMountPoint: trimmedMountPoint,
                    ReadOnly: readOnly,
                    Share: share));
                _occupiedGuestMountPoints.Add(trimmedMountPoint);
            }
        }
    }

    public void RecordExtraPlan9Mount(ActivePlan9Mount mount)
    {
        ArgumentNullException.ThrowIfNull(mount);

        lock (_stateLock)
        {
            _extraPlan9Mounts.Add(mount);
            if (!string.IsNullOrWhiteSpace(mount.GuestMountPoint))
            {
                _occupiedGuestMountPoints.Add(Path.TrimEndingDirectorySeparator(mount.GuestMountPoint.Trim()));
            }
        }
    }

    public IReadOnlyList<ActivePlan9Mount> GetExtraPlan9MountsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _extraPlan9Mounts];
        }
    }

    public IReadOnlyList<ActivePlan9Mount> GetProfilePlan9MountsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _profilePlan9Mounts];
        }
    }

    public void AddProfilePlan9Mount(ActivePlan9Mount mount)
    {
        lock (_stateLock)
        {
            _profilePlan9Mounts.Add(mount);
            if (!string.IsNullOrWhiteSpace(mount.GuestMountPoint))
            {
                _occupiedGuestMountPoints.Add(Path.TrimEndingDirectorySeparator(mount.GuestMountPoint.Trim()));
            }
        }
    }

    public void RemoveProfilePlan9Mount(ActivePlan9Mount mount)
    {
        lock (_stateLock)
        {
            _profilePlan9Mounts.Remove(mount);
            if (!string.IsNullOrWhiteSpace(mount.GuestMountPoint))
            {
                _occupiedGuestMountPoints.Remove(Path.TrimEndingDirectorySeparator(mount.GuestMountPoint.Trim()));
            }
        }
    }

    public void RecordOccupiedGuestMountPoint(string guestMountPoint)
    {
        if (string.IsNullOrWhiteSpace(guestMountPoint))
        {
            return;
        }

        lock (_stateLock)
        {
            _occupiedGuestMountPoints.Add(Path.TrimEndingDirectorySeparator(guestMountPoint.Trim()));
        }
    }

    public IReadOnlyList<string> GetOccupiedGuestMountPointsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _occupiedGuestMountPoints];
        }
    }

    public int AllocateDynamicMountIndex()
    {
        lock (_stateLock)
        {
            _nextDynamicMountIndex++;
            return _nextDynamicMountIndex;
        }
    }

    public void RecordDeliveredDropPath(string guestPath)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return;
        }

        lock (_stateLock)
        {
            _deliveredDropPaths.Add(Path.TrimEndingDirectorySeparator(guestPath.Trim()));
        }
    }

    public IReadOnlyList<string> GetDeliveredDropPathsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _deliveredDropPaths];
        }
    }

    public void RecordWatchLaunchPaths(IEnumerable<string>? paths)
    {
        if (paths is null)
        {
            return;
        }

        lock (_stateLock)
        {
            foreach (string rawPath in paths)
            {
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    continue;
                }

                string cleaned = rawPath.Trim().Trim('"');
                if (cleaned.Length > 0 && _watchLaunchPathSet.Add(cleaned))
                {
                    _watchLaunchPaths.Add(cleaned);
                }
            }
        }
    }

    public IReadOnlyList<string> GetWatchLaunchPathsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _watchLaunchPaths];
        }
    }

    public RunningSandboxInfo ToRunningInfo(GuestLaunchDescriptor? launchCommandOverride = null)
    {
        lock (_stateLock)
        {
            List<SharedFolderRule> activeSharedFolders = new(_profilePlan9Mounts.Count);
            for (int i = 0; i < _profilePlan9Mounts.Count; i++)
            {
                ActivePlan9Mount mount = _profilePlan9Mounts[i];
                activeSharedFolders.Add(new SharedFolderRule(
                    Id: mount.RuleId,
                    HostPath: mount.ConfiguredHostPath ?? mount.HostPath,
                    GuestMountPath: mount.GuestMountPoint,
                    ReadOnly: mount.ReadOnly,
                    UseSingleCopy: false));
            }

            return new RunningSandboxInfo(
                SandboxId: SandboxId,
                ComputeSystemId: ComputeSystemId,
                Name: Name,
                LifecycleMode: LifecycleMode,
                State: _state,
                ActiveWindowCount: _activeWindowCount,
                ActiveProcessCount: _activeProcessCount,
                LocalRdpTunnelPort: RdpTunnel.LocalPort,
                BorderAccentHex: _borderAccentHex,
                GuestUsername: GuestUsername,
                ProtectedPasswordBase64: ProtectedPasswordBase64,
                StartedAtUtc: StartedAtUtc,
                LaunchCommand: launchCommandOverride ?? _lastLaunchCommand,
                UseFullDesktopRdp: IsTemplateMaintenance,
                NetworkMode: _effectiveNetwork.Mode,
                MaintenanceTemplateId: MaintenanceTemplateId,
                TemplateId: TemplateId,
                CanSaveState: _canSaveVmState
                    && !HasGpuPv
                    && !HasPlan9Device
                    && _extraPlan9Shares.Count == 0
                    && !_hasPendingHardwareRestart,
                GuestAgentExecutablePath: GuestAgentExecutablePath,
                HasPlan9Device: HasPlan9Device,
                IsTelemetryEnabled: IsTelemetryEnabled,
                EffectiveNetwork: _effectiveNetwork,
                ActiveSharedFolders: activeSharedFolders,
                GuestRailTrackerPipeName: GuestRailTrackerPipeName,
                AgentHealth: _agentHealth,
                HasGpuPv: HasGpuPv,
                HasPendingHardwareRestart: _hasPendingHardwareRestart);
        }
    }
}
