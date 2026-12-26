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
    string? ConfiguredHostPath = null,
    DateTimeOffset? MountedAtUtc = null);

internal sealed record ActiveVirtualPlan9Mount(
    string ShareId,
    string ShareAccessName,
    string VirtualFileName,
    string HostPath,
    string GuestMountPoint,
    bool IsProfileRule,
    DateTimeOffset MountedAtUtc,
    string? ConfiguredHostPath = null);

internal sealed class SessionExecScope : IDisposable
{
    private readonly ActiveSandboxSession _session;
    private readonly Lock _disposeLock = new();
    private readonly CancellationTokenSource _linkedCts;
    private bool _disposed;

    internal SessionExecScope(ActiveSandboxSession session, CancellationTokenSource linkedCts)
    {
        _session = session;
        _linkedCts = linkedCts;
    }

    public CancellationToken Token => _linkedCts.Token;

    internal void CancelFromSession()
    {
        lock (_disposeLock)
        {
            if (_disposed)
            {
                return;
            }

            _linkedCts.Cancel();
        }
    }

    public void Dispose()
    {
        _session.ReleaseExecScope(this);

        lock (_disposeLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _linkedCts.Dispose();
        }
    }
}

internal sealed class ActiveSandboxSession
{
    private static readonly TimeSpan s_agentRestartCooldown = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_agentRestartWindow = TimeSpan.FromMinutes(5);
    private const int MaxAgentRestartsPerWindow = 5;

    private readonly Lock _stateLock = new();
    private readonly Lock _execLifetimeLock = new();
    private readonly List<HcsPlan9Share> _extraPlan9Shares = [];
    private readonly List<ActivePlan9Mount> _extraPlan9Mounts = [];
    private readonly List<ActivePlan9Mount> _profilePlan9Mounts = [];
    private readonly List<ActiveVirtualPlan9Mount> _virtualPlan9Mounts = [];
    private readonly HashSet<string> _occupiedGuestMountPoints = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _deliveredDropPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _watchLaunchPaths = [];
    private readonly HashSet<string> _watchLaunchPathSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _watchPersistentPaths = [];
    private readonly HashSet<string> _watchPersistentPathSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _watchServiceNames = [];
    private readonly HashSet<string> _watchServiceNameSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _watchScheduledTaskNames = [];
    private readonly HashSet<string> _watchScheduledTaskNameSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<DateTimeOffset> _recentAgentRestartTimestamps = new();
    private readonly bool _canSaveVmState;

    private SandboxInstanceState _state;
    private GuestAgentHealth _agentHealth = GuestAgentHealth.Healthy;
    private string? _lastKnownAgentInstanceId;
    private bool? _cachedSupportsGuiAutomation;
    private string? _cachedGuiCapabilityInstanceId;
    private string? _lastAdmittedRestartInstanceId;
    private DateTimeOffset? _lastAdmittedRestartUtc;
    private int _consecutiveProbeFailures;
    private int _consecutiveTamperProbes;
    private bool _trackInteractiveShellChildren;
    private bool _hasPendingHardwareRestart;
    private int _isTelemetryEnabled;
    private int _isApiHookingEnabled;
    private int _isGuestAgentUpToDate;
    private int _isForensicHoldActive;
    private string? _hookStagingDirectory;
    private int _supportsTelemetryStream;
    private int _isTelemetryStreamActive;
    private long _hostNetworkObservedCount;
    private long _hostUserDomainNetworkObservedCount;
    private long _baselineGuestNetworkSequence;
    private long _baselineHealthMetricId;
    private long _lastAuditHostUserDomainCount;
    private long _lastAuditGuestKernelNetObs;
    private long _guestNetworkReportedCount;
    private Task? _telemetryStreamTask;
    private string? _forensicHoldReason;
    private bool _hasHcnTrafficBaseline;
    private ulong _hcnBaselineBytesSent;
    private int _consecutiveNetworkMismatchChecks;
    private int _networkMismatchSignalEmitted;
    private int _emergencyVmrsCaptured;
    private int _activeWindowCount;
    private int _activeProcessCount;
    private int _activeExecCount;
    private int _nextDynamicMountIndex;
    private readonly List<SessionExecScope> _activeExecScopes = [];
    private bool _execLifetimeEnded;
    private bool _hasLaunchedTargetProcess;
    private NetworkProfileConfig _effectiveNetwork;
    private HostVpnTunnelBridge? _vpnTunnelBridge;
    private VirtualReadOnlyPlan9Server? _virtualPlan9Server;
    private string? _aggregatedMappedFilesShareAccessName;
    private string? _aggregatedMappedFilesGuestMountPoint;
    private string _name;
    private string _borderAccentHex;
    private GuestLaunchDescriptor? _lastLaunchCommand;
    private string? _launchTargetPath;
    private bool? _launchTargetIsDirectory;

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
        string? gpuDriverDiffVhdxPath = null,
        string? guestUserProfilePath = null,
        DeviceRedirectionSettings? effectiveRedirection = null,
        string? launchTargetPath = null,
        bool? launchTargetIsDirectory = null,
        bool initialApiHookingEnabled = false,
        bool supportsTelemetryStream = false,
        bool isResumingSavedState = false)
    {
        SandboxId = sandboxId;
        ComputeSystemId = computeSystemId;
        RuntimeVmId = runtimeVmId;
        _name = name;
        TemplateId = templateId;
        LifecycleMode = lifecycleMode;
        VhdxPath = vhdxPath;
        VmgsPath = vmgsPath;
        GpuDriverDiffVhdxPath = gpuDriverDiffVhdxPath;
        SystemHandle = systemHandle;
        RdpTunnel = rdpTunnel;
        NetworkEndpoint = networkEndpoint;
        _effectiveNetwork = effectiveNetwork;
        EffectiveRedirection = effectiveRedirection ?? new DeviceRedirectionSettings();
        _vpnTunnelBridge = vpnTunnelBridge;
        _borderAccentHex = borderAccentHex;
        GuestUsername = guestUsername;
        GuestUserProfilePath = string.IsNullOrWhiteSpace(guestUserProfilePath)
            ? null
            : Path.TrimEndingDirectorySeparator(guestUserProfilePath.Trim());
        ProtectedPasswordBase64 = protectedPasswordBase64;
        OwnerSid = ownerSid;
        IsTemplateMaintenance = isTemplateMaintenance;
        MaintenanceTemplateId = maintenanceTemplateId;
        HasPlan9Device = hasPlan9Device;
        HasGpuPv = hasGpuPv;
        IsResumingSavedState = isResumingSavedState;
        _canSaveVmState = canSaveVmState;
        _state = initialState;
        _isTelemetryEnabled = initialTelemetryEnabled ? 1 : 0;
        _isApiHookingEnabled = initialApiHookingEnabled ? 1 : 0;
        _supportsTelemetryStream = supportsTelemetryStream ? 1 : 0;
        StartedAtUtc = startedAtUtc;
        _lastLaunchCommand = initialLaunchCommand;
        _launchTargetPath = string.IsNullOrWhiteSpace(launchTargetPath) ? null : launchTargetPath.Trim();
        _launchTargetIsDirectory = _launchTargetPath is not null ? launchTargetIsDirectory : null;
        GuestAgentExecutablePath = guestAgentExecutablePath;
        GuestRailTrackerPipeName = guestRailTrackerPipeName;
        BaseImage = baseImage;
        Template = template;
        WatcherCts = new CancellationTokenSource();
        SessionLock = new SemaphoreSlim(1, 1);
        GuiActionGate = new SemaphoreSlim(1, 1);
        RdpPrimeGate = new SemaphoreSlim(1, 1);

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

    public string? LaunchTargetPath
    {
        get
        {
            lock (_stateLock)
            {
                return _launchTargetPath;
            }
        }
    }

    public bool? LaunchTargetIsDirectory
    {
        get
        {
            lock (_stateLock)
            {
                return _launchTargetIsDirectory;
            }
        }
    }

    public bool TrySetLaunchTargetIfUnset(string? hostPath, bool isDirectory)
    {
        if (string.IsNullOrWhiteSpace(hostPath))
        {
            return false;
        }

        string trimmed = hostPath.Trim();
        lock (_stateLock)
        {
            if (!string.IsNullOrWhiteSpace(_launchTargetPath))
            {
                return false;
            }

            _launchTargetPath = trimmed;
            _launchTargetIsDirectory = isDirectory;
            return true;
        }
    }

    public string Name
    {
        get => Volatile.Read(ref _name);
        set
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(value);
            Volatile.Write(ref _name, value.Trim());
        }
    }

    public string TemplateId { get; }

    public LifecycleMode LifecycleMode { get; }

    public string VhdxPath { get; }

    public string VmgsPath { get; }

    public string? GpuDriverDiffVhdxPath { get; }

    public SafeHcsSystemHandle SystemHandle { get; }

    public LoopbackHvSocketTunnel RdpTunnel { get; }

    public HcnEndpointAllocation? NetworkEndpoint { get; }

    public DeviceRedirectionSettings EffectiveRedirection { get; }

    public string GuestUsername { get; }

    public string? GuestUserProfilePath { get; }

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

    public bool IsResumingSavedState { get; }

    public bool IsTelemetryEnabled
    {
        get => Volatile.Read(ref _isTelemetryEnabled) != 0;
        set => Volatile.Write(ref _isTelemetryEnabled, value ? 1 : 0);
    }

    public bool IsApiHookingEnabled
    {
        get => Volatile.Read(ref _isApiHookingEnabled) != 0;
        set => Volatile.Write(ref _isApiHookingEnabled, value ? 1 : 0);
    }

    public string? HookStagingDirectory
    {
        get => Volatile.Read(ref _hookStagingDirectory);
        set => Volatile.Write(ref _hookStagingDirectory, string.IsNullOrWhiteSpace(value) ? null : value.Trim());
    }

    public bool IsGuestAgentUpToDate
    {
        get => Volatile.Read(ref _isGuestAgentUpToDate) != 0;
        set => Volatile.Write(ref _isGuestAgentUpToDate, value ? 1 : 0);
    }

    public bool IsForensicHoldActive
    {
        get => Volatile.Read(ref _isForensicHoldActive) != 0;
        set => Volatile.Write(ref _isForensicHoldActive, value ? 1 : 0);
    }

    public string? ForensicHoldReason
    {
        get
        {
            lock (_stateLock)
            {
                return _forensicHoldReason;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _forensicHoldReason = value;
            }
        }
    }

    public bool SupportsTelemetryStream
    {
        get => Volatile.Read(ref _supportsTelemetryStream) != 0;
        set => Volatile.Write(ref _supportsTelemetryStream, value ? 1 : 0);
    }

    public bool IsTelemetryStreamActive
    {
        get => Volatile.Read(ref _isTelemetryStreamActive) != 0;
        set => Volatile.Write(ref _isTelemetryStreamActive, value ? 1 : 0);
    }

    public long HostNetworkObservedCount => Interlocked.Read(ref _hostNetworkObservedCount);

    public long HostUserDomainNetworkObservedCount => Interlocked.Read(ref _hostUserDomainNetworkObservedCount);

    public long BaselineGuestNetworkSequence
    {
        get => Interlocked.Read(ref _baselineGuestNetworkSequence);
        set => Interlocked.Exchange(ref _baselineGuestNetworkSequence, Math.Max(0L, value));
    }

    public long BaselineHealthMetricId
    {
        get => Interlocked.Read(ref _baselineHealthMetricId);
        set => Interlocked.Exchange(ref _baselineHealthMetricId, Math.Max(0L, value));
    }

    /// <summary>
    /// Tracks progression of GuestAgent's all-process kernel ETW network/DNS observation counter
    /// alongside host-observed user-domain VPN traffic so both warm-standby claims and delayed
    /// mid-session ETW blinding are detected accurately without false positives on idle apps.
    /// </summary>
    public bool IsGuestKernelNetObsStalled(long hostUserDomainObserved, long latestGuestKernelNetObs)
    {
        lock (_stateLock)
        {
            if (latestGuestKernelNetObs > 0 && latestGuestKernelNetObs != _lastAuditGuestKernelNetObs)
            {
                _lastAuditGuestKernelNetObs = latestGuestKernelNetObs;
                if (hostUserDomainObserved > _lastAuditHostUserDomainCount)
                {
                    _lastAuditHostUserDomainCount = hostUserDomainObserved;
                }

                return false;
            }

            // No new host user-domain traffic since last healthy observation -> not stalled.
            return hostUserDomainObserved > _lastAuditHostUserDomainCount;
        }
    }

    public long GuestNetworkReportedCount
    {
        get => Interlocked.Read(ref _guestNetworkReportedCount);
        set => Interlocked.Exchange(ref _guestNetworkReportedCount, Math.Max(0L, value));
    }

    public long IncrementHostNetworkObservedCount() => Interlocked.Increment(ref _hostNetworkObservedCount);

    public long IncrementHostUserDomainNetworkObservedCount() =>
        Interlocked.Increment(ref _hostUserDomainNetworkObservedCount);

    public int ConsecutiveTamperProbes
    {
        get
        {
            lock (_stateLock)
            {
                return _consecutiveTamperProbes;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _consecutiveTamperProbes = Math.Max(0, value);
            }
        }
    }

    public int IncrementConsecutiveTamperProbes()
    {
        lock (_stateLock)
        {
            _consecutiveTamperProbes++;
            return _consecutiveTamperProbes;
        }
    }

    public bool TryActivateForensicHold(string reason)
    {
        lock (_stateLock)
        {
            if (string.IsNullOrWhiteSpace(_forensicHoldReason) && !string.IsNullOrWhiteSpace(reason))
            {
                _forensicHoldReason = reason;
            }
        }

        return Interlocked.Exchange(ref _isForensicHoldActive, 1) == 0;
    }

    public bool TryMarkNetworkMismatchSignalEmitted() =>
        Interlocked.Exchange(ref _networkMismatchSignalEmitted, 1) == 0;

    public bool TryMarkEmergencyVmrsCaptured() =>
        Interlocked.Exchange(ref _emergencyVmrsCaptured, 1) == 0;

    public int RecordNetworkMismatchObservation(bool isMismatch)
    {
        lock (_stateLock)
        {
            if (isMismatch)
            {
                _consecutiveNetworkMismatchChecks++;
                return _consecutiveNetworkMismatchChecks;
            }

            _consecutiveNetworkMismatchChecks = 0;
            return 0;
        }
    }

    public ulong ComputeHcnEgressDeltaBytes(ulong currentBytesSent)
    {
        lock (_stateLock)
        {
            if (!_hasHcnTrafficBaseline)
            {
                _hasHcnTrafficBaseline = true;
                _hcnBaselineBytesSent = currentBytesSent;
                return 0;
            }

            return currentBytesSent >= _hcnBaselineBytesSent
                ? currentBytesSent - _hcnBaselineBytesSent
                : currentBytesSent;
        }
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
                    && _virtualPlan9Mounts.Count == 0
                    && !_hasPendingHardwareRestart;
            }
        }
    }

    public DateTimeOffset StartedAtUtc { get; }

    public CancellationTokenSource WatcherCts { get; }

    public SemaphoreSlim SessionLock { get; }

    public SemaphoreSlim GuiActionGate { get; }

    public SemaphoreSlim RdpPrimeGate { get; }

    public Task? WatcherTask { get; set; }

    public Task? TelemetryStreamTask
    {
        get => Volatile.Read(ref _telemetryStreamTask);
        set => Volatile.Write(ref _telemetryStreamTask, value);
    }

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
                string? normalized = GuestControlClient.TryNormalizeAgentInstanceId(value, out string? n)
                    ? n
                    : null;
                if (!string.Equals(_lastKnownAgentInstanceId, normalized, StringComparison.Ordinal))
                {
                    _lastKnownAgentInstanceId = normalized;
                    _cachedSupportsGuiAutomation = null;
                    _cachedGuiCapabilityInstanceId = null;
                }
            }
        }
    }

    public bool? TryGetCachedSupportsGuiAutomation()
    {
        lock (_stateLock)
        {
            if (_cachedSupportsGuiAutomation.HasValue
                && string.Equals(_cachedGuiCapabilityInstanceId, _lastKnownAgentInstanceId, StringComparison.Ordinal))
            {
                return _cachedSupportsGuiAutomation;
            }

            return null;
        }
    }

    public void CacheSupportsGuiAutomation(string? agentInstanceId, bool supported)
    {
        lock (_stateLock)
        {
            string? normalized = GuestControlClient.TryNormalizeAgentInstanceId(agentInstanceId, out string? n)
                ? n
                : null;

            // Never mutate _lastKnownAgentInstanceId here; SandboxRuntimeCoordinator owns instance-ID
            // transitions so GuestAgent restart detection and ResyncRecoveredGuestAgentAsync are never bypassed.
            if (string.Equals(_lastKnownAgentInstanceId, normalized, StringComparison.Ordinal))
            {
                _cachedGuiCapabilityInstanceId = normalized;
                _cachedSupportsGuiAutomation = supported;
            }
        }
    }

    /// <summary>
    /// Enforces a per-session GuestAgent restart rate limit shared across both the lifecycle watcher
    /// and telemetry polling: first restart is immediate, subsequent restarts require a 15s cooldown
    /// and at most 5 executed resyncs within any rolling 5-minute window.
    /// </summary>
    public bool TryConsumeAgentRestartBudget(string candidateInstanceId, DateTimeOffset? utcNow = null)
    {
        if (!GuestControlClient.TryNormalizeAgentInstanceId(candidateInstanceId, out string? normalized)
            || string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        DateTimeOffset now = utcNow ?? DateTimeOffset.UtcNow;
        lock (_stateLock)
        {
            // If another subsystem (watcher vs telemetry poller) already admitted this exact instance
            // transition, let the companion subsystem observe it without consuming a second slot.
            if (string.Equals(_lastAdmittedRestartInstanceId, normalized, StringComparison.Ordinal))
            {
                return true;
            }

            if (_lastAdmittedRestartUtc.HasValue && (now - _lastAdmittedRestartUtc.Value) < s_agentRestartCooldown)
            {
                return false;
            }

            DateTimeOffset windowStart = now - s_agentRestartWindow;
            while (_recentAgentRestartTimestamps.Count > 0 && _recentAgentRestartTimestamps.Peek() <= windowStart)
            {
                _recentAgentRestartTimestamps.Dequeue();
            }

            if (_recentAgentRestartTimestamps.Count >= MaxAgentRestartsPerWindow)
            {
                return false;
            }

            _recentAgentRestartTimestamps.Enqueue(now);
            _lastAdmittedRestartUtc = now;
            _lastAdmittedRestartInstanceId = normalized;
            return true;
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

    public int ActiveExecCount
    {
        get
        {
            lock (_stateLock)
            {
                return _activeExecCount;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _activeExecCount = Math.Max(0, value);
            }
        }
    }

    public bool TryAcquireExecScope(CancellationToken callerToken, out SessionExecScope? scope)
    {
        lock (_execLifetimeLock)
        {
            if (_execLifetimeEnded)
            {
                scope = null;
                return false;
            }

            var linked = CancellationTokenSource.CreateLinkedTokenSource(callerToken);
            var created = new SessionExecScope(this, linked);
            _activeExecScopes.Add(created);
            scope = created;
            return true;
        }
    }

    internal void ReleaseExecScope(SessionExecScope scope)
    {
        lock (_execLifetimeLock)
        {
            _activeExecScopes.Remove(scope);
        }
    }

    public void CancelExecLifetime()
    {
        SessionExecScope[] toCancel;
        lock (_execLifetimeLock)
        {
            _execLifetimeEnded = true;
            if (_activeExecScopes.Count == 0)
            {
                return;
            }

            toCancel = [.. _activeExecScopes];
            _activeExecScopes.Clear();
        }

        for (int i = 0; i < toCancel.Length; i++)
        {
            toCancel[i].CancelFromSession();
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

    public VirtualReadOnlyPlan9Server? VirtualPlan9Server
    {
        get
        {
            lock (_stateLock)
            {
                return _virtualPlan9Server;
            }
        }
        set
        {
            lock (_stateLock)
            {
                _virtualPlan9Server = value;
            }
        }
    }

    public bool TryGetAggregatedMappedFilesMount(out string shareAccessName, out string guestMountPoint)
    {
        lock (_stateLock)
        {
            if (!string.IsNullOrWhiteSpace(_aggregatedMappedFilesShareAccessName)
                && !string.IsNullOrWhiteSpace(_aggregatedMappedFilesGuestMountPoint))
            {
                shareAccessName = _aggregatedMappedFilesShareAccessName;
                guestMountPoint = _aggregatedMappedFilesGuestMountPoint;
                return true;
            }

            shareAccessName = string.Empty;
            guestMountPoint = string.Empty;
            return false;
        }
    }

    public void SetAggregatedMappedFilesMount(string? shareAccessName, string? guestMountPoint)
    {
        lock (_stateLock)
        {
            _aggregatedMappedFilesShareAccessName = string.IsNullOrWhiteSpace(shareAccessName) ? null : shareAccessName;
            _aggregatedMappedFilesGuestMountPoint = string.IsNullOrWhiteSpace(guestMountPoint) ? null : guestMountPoint;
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

    public void RemoveExtraPlan9Share(string shareName)
    {
        if (string.IsNullOrWhiteSpace(shareName))
        {
            return;
        }

        lock (_stateLock)
        {
            for (int i = _extraPlan9Shares.Count - 1; i >= 0; i--)
            {
                if (string.Equals(_extraPlan9Shares[i].Name, shareName, StringComparison.OrdinalIgnoreCase))
                {
                    _extraPlan9Shares.RemoveAt(i);
                }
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

    public ActivePlan9Mount? RemoveExtraPlan9Mount(string shareId)
    {
        if (string.IsNullOrWhiteSpace(shareId))
        {
            return null;
        }

        lock (_stateLock)
        {
            int index = -1;
            for (int i = 0; i < _extraPlan9Mounts.Count; i++)
            {
                if (string.Equals(_extraPlan9Mounts[i].RuleId, shareId, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(_extraPlan9Mounts[i].Share.Name, shareId, StringComparison.OrdinalIgnoreCase))
                {
                    index = i;
                    break;
                }
            }

            if (index < 0)
            {
                return null;
            }

            ActivePlan9Mount removed = _extraPlan9Mounts[index];
            _extraPlan9Mounts.RemoveAt(index);

            for (int i = _extraPlan9Shares.Count - 1; i >= 0; i--)
            {
                if (string.Equals(_extraPlan9Shares[i].Name, removed.Share.Name, StringComparison.OrdinalIgnoreCase))
                {
                    _extraPlan9Shares.RemoveAt(i);
                }
            }

            ReleaseOccupiedMountPointIfUnusedLocked(removed.GuestMountPoint);
            return removed;
        }
    }

    public IReadOnlyList<ActiveVirtualPlan9Mount> GetVirtualPlan9MountsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _virtualPlan9Mounts];
        }
    }

    public void AddVirtualPlan9Mount(ActiveVirtualPlan9Mount mount)
    {
        ArgumentNullException.ThrowIfNull(mount);

        lock (_stateLock)
        {
            _virtualPlan9Mounts.Add(mount);
            if (!string.IsNullOrWhiteSpace(mount.GuestMountPoint))
            {
                _occupiedGuestMountPoints.Add(Path.TrimEndingDirectorySeparator(mount.GuestMountPoint.Trim()));
            }
        }
    }

    public ActiveVirtualPlan9Mount? RemoveVirtualPlan9Mount(string shareId)
    {
        if (string.IsNullOrWhiteSpace(shareId))
        {
            return null;
        }

        lock (_stateLock)
        {
            int index = -1;
            for (int i = 0; i < _virtualPlan9Mounts.Count; i++)
            {
                if (string.Equals(_virtualPlan9Mounts[i].ShareId, shareId, StringComparison.OrdinalIgnoreCase))
                {
                    index = i;
                    break;
                }
            }

            if (index < 0)
            {
                return null;
            }

            ActiveVirtualPlan9Mount removed = _virtualPlan9Mounts[index];
            _virtualPlan9Mounts.RemoveAt(index);
            ReleaseOccupiedMountPointIfUnusedLocked(removed.GuestMountPoint);
            return removed;
        }
    }

    private void ReleaseOccupiedMountPointIfUnusedLocked(string guestMountPoint)
    {
        if (string.IsNullOrWhiteSpace(guestMountPoint))
        {
            return;
        }

        string trimmed = Path.TrimEndingDirectorySeparator(guestMountPoint.Trim());
        for (int i = 0; i < _profilePlan9Mounts.Count; i++)
        {
            if (string.Equals(Path.TrimEndingDirectorySeparator(_profilePlan9Mounts[i].GuestMountPoint.Trim()), trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        for (int i = 0; i < _extraPlan9Mounts.Count; i++)
        {
            if (string.Equals(Path.TrimEndingDirectorySeparator(_extraPlan9Mounts[i].GuestMountPoint.Trim()), trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        for (int i = 0; i < _virtualPlan9Mounts.Count; i++)
        {
            if (string.Equals(Path.TrimEndingDirectorySeparator(_virtualPlan9Mounts[i].GuestMountPoint.Trim()), trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        _occupiedGuestMountPoints.Remove(trimmed);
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

    public void RecordWatchPersistenceTargets(
        IEnumerable<string>? serviceNames,
        IEnumerable<string>? scheduledTaskNames,
        IEnumerable<string>? persistentPaths = null)
    {
        if (serviceNames is null && scheduledTaskNames is null && persistentPaths is null)
        {
            return;
        }

        lock (_stateLock)
        {
            if (persistentPaths is not null)
            {
                foreach (string rawPath in persistentPaths)
                {
                    if (string.IsNullOrWhiteSpace(rawPath))
                    {
                        continue;
                    }

                    string cleaned = rawPath.Trim().Trim('"');
                    if (cleaned.Length > 0 && _watchPersistentPathSet.Add(cleaned))
                    {
                        _watchPersistentPaths.Add(cleaned);
                    }
                }
            }

            if (serviceNames is not null)
            {
                foreach (string rawService in serviceNames)
                {
                    if (string.IsNullOrWhiteSpace(rawService))
                    {
                        continue;
                    }

                    string cleaned = rawService.Trim();
                    if (cleaned.Length > 0 && _watchServiceNameSet.Add(cleaned))
                    {
                        _watchServiceNames.Add(cleaned);
                    }
                }
            }

            if (scheduledTaskNames is not null)
            {
                foreach (string rawTask in scheduledTaskNames)
                {
                    if (string.IsNullOrWhiteSpace(rawTask))
                    {
                        continue;
                    }

                    string cleaned = rawTask.Trim();
                    if (cleaned.Length > 0 && _watchScheduledTaskNameSet.Add(cleaned))
                    {
                        _watchScheduledTaskNames.Add(cleaned);
                    }
                }
            }
        }
    }

    public IReadOnlyList<string> GetWatchPersistentPathsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _watchPersistentPaths];
        }
    }

    public IReadOnlyList<string> GetWatchServiceNamesSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _watchServiceNames];
        }
    }

    public IReadOnlyList<string> GetWatchScheduledTaskNamesSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _watchScheduledTaskNames];
        }
    }

    public RunningSandboxInfo ToRunningInfo(GuestLaunchDescriptor? launchCommandOverride = null)
    {
        lock (_stateLock)
        {
            List<SharedFolderRule> activeSharedFolders = new(_profilePlan9Mounts.Count + _virtualPlan9Mounts.Count);
            for (int i = 0; i < _profilePlan9Mounts.Count; i++)
            {
                ActivePlan9Mount mount = _profilePlan9Mounts[i];
                activeSharedFolders.Add(new SharedFolderRule(
                    Id: mount.RuleId,
                    HostPath: mount.ConfiguredHostPath ?? mount.HostPath,
                    GuestMountPath: mount.GuestMountPoint,
                    ReadOnly: mount.ReadOnly,
                    UseSingleCopy: false,
                    IsFile: false));
            }

            List<SessionMountInfo> activeSessionMounts = new(_extraPlan9Mounts.Count + _virtualPlan9Mounts.Count);
            for (int i = 0; i < _extraPlan9Mounts.Count; i++)
            {
                ActivePlan9Mount extra = _extraPlan9Mounts[i];
                activeSessionMounts.Add(new SessionMountInfo(
                    ShareId: extra.RuleId,
                    HostPath: extra.ConfiguredHostPath ?? extra.HostPath,
                    GuestMountPath: extra.GuestMountPoint,
                    ReadOnly: extra.ReadOnly,
                    IsFile: false,
                    MountedAtUtc: extra.MountedAtUtc ?? StartedAtUtc));
            }

            for (int i = 0; i < _virtualPlan9Mounts.Count; i++)
            {
                ActiveVirtualPlan9Mount vm = _virtualPlan9Mounts[i];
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
                else
                {
                    string guestDisplayPath = Path.Combine(vm.GuestMountPoint, vm.VirtualFileName);
                    activeSessionMounts.Add(new SessionMountInfo(
                        ShareId: vm.ShareId,
                        HostPath: vm.ConfiguredHostPath ?? vm.HostPath,
                        GuestMountPath: guestDisplayPath,
                        ReadOnly: true,
                        IsFile: true,
                        MountedAtUtc: vm.MountedAtUtc));
                }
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
                    && _virtualPlan9Mounts.Count == 0
                    && !_hasPendingHardwareRestart,
                GuestAgentExecutablePath: GuestAgentExecutablePath,
                HasPlan9Device: HasPlan9Device,
                IsTelemetryEnabled: IsTelemetryEnabled,
                EffectiveNetwork: _effectiveNetwork,
                ActiveSharedFolders: activeSharedFolders,
                GuestRailTrackerPipeName: GuestRailTrackerPipeName,
                AgentHealth: _agentHealth,
                HasGpuPv: HasGpuPv,
                HasPendingHardwareRestart: _hasPendingHardwareRestart,
                ActiveSessionMounts: activeSessionMounts.Count > 0 ? activeSessionMounts : null,
                GuestUserProfilePath: GuestUserProfilePath,
                CopiedGuestPaths: _deliveredDropPaths.Count > 0 ? [.. _deliveredDropPaths] : null,
                ActiveExecCount: _activeExecCount,
                EffectiveRedirection: EffectiveRedirection,
                LaunchTargetPath: _launchTargetPath,
                LaunchTargetIsDirectory: _launchTargetIsDirectory,
                IsApiHookingEnabled: IsApiHookingEnabled,
                IsForensicHoldActive: IsForensicHoldActive);
        }
    }
}
