using System.Diagnostics;
using System.Net;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal enum SandboxExecCancelReason
{
    None = 0,
    Stopping = 1,
    GuestRebooting = 2,
}

internal sealed class CachedPlan9AuthorizerToken : IDisposable
{
    private int _disposed;

    public CachedPlan9AuthorizerToken(SafeKernelHandle restrictedToken, string? userProfilePath)
    {
        ArgumentNullException.ThrowIfNull(restrictedToken);
        RestrictedToken = restrictedToken;
        UserProfilePath = string.IsNullOrWhiteSpace(userProfilePath) ? null : userProfilePath.Trim();
    }

    public SafeKernelHandle RestrictedToken { get; }

    public string? UserProfilePath { get; }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            RestrictedToken.Dispose();
        }
    }
}

internal sealed record ActivePlan9Mount(
    string RuleId,
    string HostPath,
    string GuestMountPoint,
    bool ReadOnly,
    HcsPlan9Share Share,
    string? ConfiguredHostPath = null,
    DateTimeOffset? MountedAtUtc = null,
    string? AuthorizerSid = null);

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
    private readonly record struct AllowedVpnDedupKey(
        string Protocol,
        string RemoteEndpoint,
        ushort RemotePort,
        string DomainName,
        bool IsFailedOutcome)
    {
        public bool Equals(AllowedVpnDedupKey other) =>
            RemotePort == other.RemotePort
            && IsFailedOutcome == other.IsFailedOutcome
            && string.Equals(Protocol, other.Protocol, StringComparison.OrdinalIgnoreCase)
            && string.Equals(RemoteEndpoint, other.RemoteEndpoint, StringComparison.OrdinalIgnoreCase)
            && string.Equals(DomainName, other.DomainName, StringComparison.OrdinalIgnoreCase);

        public override int GetHashCode()
        {
            var hash = new HashCode();
            hash.Add(Protocol, StringComparer.OrdinalIgnoreCase);
            hash.Add(RemoteEndpoint, StringComparer.OrdinalIgnoreCase);
            hash.Add(RemotePort);
            hash.Add(DomainName, StringComparer.OrdinalIgnoreCase);
            hash.Add(IsFailedOutcome);
            return hash.ToHashCode();
        }
    }

    private readonly record struct AllowedVpnDedupEntry(
        long LastEmitTimestamp,
        long HighestEmittedBytes);

    private static readonly TimeSpan s_agentRestartCooldown = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan s_agentRestartWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan s_allowedVpnDedupWindow = TimeSpan.FromSeconds(5);
    private const int MaxAgentRestartsPerWindow = 5;
    private const int MaxAllowedVpnDedupEntries = 512;
    private const long AllowedVpnHighBytesBypassThreshold = 65_536L;
    internal static readonly TimeSpan DefaultOsShutdownGraceDuration = TimeSpan.FromSeconds(45);
    internal static readonly TimeSpan GuestRebootRateWindow = TimeSpan.FromMinutes(5);
    internal const int MaxGuestRebootsPerWindow = 3;

    private readonly Lock _stateLock = new();
    private readonly Lock _execLifetimeLock = new();
    private readonly List<HcsPlan9Share> _extraPlan9Shares = [];
    private readonly List<ActivePlan9Mount> _extraPlan9Mounts = [];
    private readonly List<ActivePlan9Mount> _profilePlan9Mounts = [];
    private readonly List<ActiveVirtualPlan9Mount> _virtualPlan9Mounts = [];
    private readonly Dictionary<string, CachedPlan9AuthorizerToken> _plan9AuthorizerTokens =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _pendingPlan9RuleAuthorizerSids =
        new(StringComparer.OrdinalIgnoreCase);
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
    private readonly List<DateTimeOffset> _recentGuestRebootTimestamps = [];
    private readonly Queue<(long Timestamp, string Endpoint, bool IsPrivateIp)> _recentWfpBlockedPackets = new();
    private readonly Dictionary<AllowedVpnDedupKey, AllowedVpnDedupEntry> _recentAllowedVpnEvents = [];
    private long _lastWfpBurstSignalTimestamp;
    private long _lastWfpBreachSignalTimestamp;
    private long _lastWfpImdsSignalTimestamp;
    private readonly bool _canSaveVmState;

    private SandboxInstanceState _state;
    private GuestAgentHealth _agentHealth = GuestAgentHealth.Healthy;
    private string? _lastKnownAgentInstanceId;
    private bool? _cachedSupportsGuiAutomation;
    private string? _cachedGuiCapabilityInstanceId;
    private bool? _cachedSupportsRuntimeMetrics;
    private string? _cachedRuntimeMetricsCapabilityInstanceId;
    private readonly Lock _runtimeMetricsLock = new();
    private RuntimeMetricsSampleState? _runtimeMetricsState;
    private Task<SandboxRuntimeMetrics>? _inFlightRuntimeMetricsTask;
    private SandboxRuntimeMetrics? _cachedRuntimeMetrics;
    private long _cachedRuntimeMetricsTimestamp;
    private int _hcnDetailedFallbackUnavailable;
    private string? _lastAdmittedRestartInstanceId;
    private DateTimeOffset? _lastAdmittedRestartUtc;
    private int _consecutiveProbeFailures;
    private int _consecutiveTamperProbes;
    private bool _trackInteractiveShellChildren;
    private bool _hasPendingHardwareRestart;
    private bool _plan9AuthorizerTokensDisposed;
    private int _osShutdownGraceArmed;
    private long _osShutdownGraceStartedTimestamp;
    private long _osShutdownGraceDurationTicks = DefaultOsShutdownGraceDuration.Ticks;
    private int _externalStopRequested;
    private int _hasReleasedOldRuntimeHandles;
    private int _isOldVmLeftOver;
    private CancellationTokenSource? _rebootCts;
    private Task? _rebootTask;
    private SandboxExecCancelReason _execCancelReason;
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
    private bool _hasLastFedHcnBytesSent;
    private ulong _lastFedHcnCumulativeBytesSent;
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
    private string? _launchedAppId;
    private readonly List<string> _activeAppIds = [];
    private readonly HashSet<string> _activeAppIdSet = new(StringComparer.OrdinalIgnoreCase);
    private FocusGateSharedSection? _focusGateSection;
    private long _lastFocusGateLeaseExpiryTickCount64;
    private int _lastAlwaysKeepInBackground;
    private int _focusGateLeaseWasActiveAtDispose;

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
        bool isResumingSavedState = false,
        ResourceQuotaSettings? effectiveResources = null,
        GpuSettings? effectiveGpu = null,
        string? rdpAuthorizedUserSid = null,
        DateTimeOffset? initialSessionStartedAtUtc = null,
        int rebootCount = 0,
        IReadOnlyList<DateTimeOffset>? recentGuestRebootTimestamps = null,
        Dictionary<string, CachedPlan9AuthorizerToken>? initialPlan9AuthorizerTokens = null,
        int initialDynamicMountIndex = 0,
        IReadOnlyList<string>? guestInstalledLanguages = null,
        string? guestDefaultKeyboardLayout = null,
        bool initialAlwaysKeepInBackground = false,
        long initialFocusGateLeaseExpiryTickCount64 = 0,
        string? launchedAppId = null)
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
        EffectiveResources = effectiveResources ?? new ResourceQuotaSettings();
        EffectiveGpu = effectiveGpu ?? new GpuSettings(hasGpuPv ? GpuMode.Default : GpuMode.Disabled);
        EffectiveRedirection = effectiveRedirection ?? new DeviceRedirectionSettings();
        _vpnTunnelBridge = vpnTunnelBridge;
        _borderAccentHex = borderAccentHex;
        GuestUsername = guestUsername;
        GuestUserProfilePath = string.IsNullOrWhiteSpace(guestUserProfilePath)
            ? null
            : Path.TrimEndingDirectorySeparator(guestUserProfilePath.Trim());
        GuestInstalledLanguages = guestInstalledLanguages is { Count: > 0 } ? [.. guestInstalledLanguages] : null;
        GuestDefaultKeyboardLayout = string.IsNullOrWhiteSpace(guestDefaultKeyboardLayout)
            ? null
            : guestDefaultKeyboardLayout.Trim();
        ProtectedPasswordBase64 = protectedPasswordBase64;
        OwnerSid = ownerSid;
        RdpAuthorizedUserSid = string.IsNullOrWhiteSpace(rdpAuthorizedUserSid) ? ownerSid : rdpAuthorizedUserSid.Trim();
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
        InitialSessionStartedAtUtc = initialSessionStartedAtUtc ?? startedAtUtc;
        CurrentBootStartedAtUtc = startedAtUtc;
        RebootCount = Math.Max(0, rebootCount);
        _lastLaunchCommand = initialLaunchCommand;
        _launchTargetPath = string.IsNullOrWhiteSpace(launchTargetPath) ? null : launchTargetPath.Trim();
        _launchTargetIsDirectory = _launchTargetPath is not null ? launchTargetIsDirectory : null;
        if (!string.IsNullOrWhiteSpace(launchedAppId))
        {
            string trimmedAppId = launchedAppId.Trim();
            _launchedAppId = trimmedAppId;
            if (_activeAppIdSet.Add(trimmedAppId))
            {
                _activeAppIds.Add(trimmedAppId);
            }
        }
        GuestAgentExecutablePath = guestAgentExecutablePath;
        GuestRailTrackerPipeName = guestRailTrackerPipeName;
        BaseImage = baseImage;
        Template = template;
        WatcherCts = new CancellationTokenSource();
        SessionLock = new SemaphoreSlim(1, 1);
        GuiActionGate = new SemaphoreSlim(1, 1);
        RdpPrimeGate = new SemaphoreSlim(1, 1);

        if (recentGuestRebootTimestamps is { Count: > 0 })
        {
            _recentGuestRebootTimestamps.AddRange(recentGuestRebootTimestamps);
        }

        if (initialPlan9AuthorizerTokens is { Count: > 0 })
        {
            foreach (KeyValuePair<string, CachedPlan9AuthorizerToken> kvp in initialPlan9AuthorizerTokens)
            {
                _plan9AuthorizerTokens[kvp.Key] = kvp.Value;
            }
        }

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
        }

        _nextDynamicMountIndex = Math.Max(initialExtraShares?.Count ?? 0, Math.Max(0, initialDynamicMountIndex));

        _lastFocusGateLeaseExpiryTickCount64 = initialFocusGateLeaseExpiryTickCount64;
        _lastAlwaysKeepInBackground = initialAlwaysKeepInBackground ? 1 : 0;

        if (!isTemplateMaintenance)
        {
            try
            {
                _focusGateSection = FocusGateSharedSection.CreateServer(
                    RdpAuthorizedUserSid,
                    initialAlwaysKeepInBackground: initialAlwaysKeepInBackground,
                    initialLeaseExpiryTickCount64: initialFocusGateLeaseExpiryTickCount64);
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or ArgumentException)
            {
                _focusGateSection = null;
            }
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

    public ResourceQuotaSettings EffectiveResources { get; }

    public GpuSettings EffectiveGpu { get; }

    public DeviceRedirectionSettings EffectiveRedirection { get; }

    public string GuestUsername { get; }

    public string? GuestUserProfilePath { get; }

    public IReadOnlyList<string>? GuestInstalledLanguages { get; }

    public string? GuestDefaultKeyboardLayout { get; }

    public string ProtectedPasswordBase64 { get; }

    public string? GuestAgentExecutablePath { get; }

    public string? GuestRailTrackerPipeName { get; }

    public BaseImageRecord? BaseImage { get; }

    public SoftwareTemplateRecord? Template { get; }

    public string OwnerSid { get; }

    public string RdpAuthorizedUserSid { get; }

    public int RebootCount { get; }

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

    /// <summary>
    /// Computes strictly incremental HCN egress bytes since the previous 10s sample, advancing
    /// the cumulative watermark so downstream detection pipelines never double-count boot totals.
    /// </summary>
    public long ComputeIncrementalHcnEgressBytes(ulong currentBytesSent)
    {
        lock (_stateLock)
        {
            if (!_hasLastFedHcnBytesSent)
            {
                _hasLastFedHcnBytesSent = true;
                _lastFedHcnCumulativeBytesSent = currentBytesSent;
                return 0L;
            }

            ulong incremental = currentBytesSent >= _lastFedHcnCumulativeBytesSent
                ? currentBytesSent - _lastFedHcnCumulativeBytesSent
                : currentBytesSent;
            _lastFedHcnCumulativeBytesSent = currentBytesSent;
            return incremental > (ulong)long.MaxValue ? long.MaxValue : (long)incremental;
        }
    }

    /// <summary>
    /// Deduplicates allowed host VPN egress events per <c>(protocol, remoteIp, remotePort, domain)</c>
    /// within a 5-second window while letting the first high-volume byte update (<c>&gt;= 64 KiB</c>)
    /// through once per window so exfiltration volume signals are never suppressed by connect dedup.
    /// </summary>
    public bool ShouldEmitAllowedHostVpnEvent(TelemetryNetworkEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);

        string protocol = string.IsNullOrWhiteSpace(ev.Protocol) ? "TCP" : ev.Protocol.Trim();
        string remoteIp = string.IsNullOrWhiteSpace(ev.RemoteEndpoint) ? string.Empty : ev.RemoteEndpoint.Trim();
        string domain = string.IsNullOrWhiteSpace(ev.DomainName) ? string.Empty : ev.DomainName.Trim();
        bool isFailed = string.Equals(ev.Outcome, "failed", StringComparison.OrdinalIgnoreCase);
        bool isBytesUpdate = string.Equals(ev.Outcome, "bytes_update", StringComparison.OrdinalIgnoreCase);
        bool isHighBytes = ev.BytesSent >= AllowedVpnHighBytesBypassThreshold;
        var key = new AllowedVpnDedupKey(protocol, remoteIp, ev.RemotePort, domain, isFailed);
        long now = Stopwatch.GetTimestamp();

        lock (_stateLock)
        {
            if (_recentAllowedVpnEvents.TryGetValue(key, out AllowedVpnDedupEntry existing)
                && Stopwatch.GetElapsedTime(existing.LastEmitTimestamp, now) < s_allowedVpnDedupWindow)
            {
                if (isHighBytes
                    && ((isBytesUpdate && ev.BytesSent > existing.HighestEmittedBytes)
                        || existing.HighestEmittedBytes < AllowedVpnHighBytesBypassThreshold))
                {
                    _recentAllowedVpnEvents[key] = existing with { HighestEmittedBytes = Math.Max(existing.HighestEmittedBytes, ev.BytesSent) };
                    return true;
                }

                return false;
            }

            if (_recentAllowedVpnEvents.Count >= MaxAllowedVpnDedupEntries)
            {
                PruneExpiredAllowedVpnEventsLocked(now);
            }

            _recentAllowedVpnEvents[key] = new AllowedVpnDedupEntry(now, Math.Max(0L, ev.BytesSent));
            return true;
        }
    }

    private void PruneExpiredAllowedVpnEventsLocked(long now)
    {
        List<AllowedVpnDedupKey>? expired = null;
        foreach (KeyValuePair<AllowedVpnDedupKey, AllowedVpnDedupEntry> entry in _recentAllowedVpnEvents)
        {
            if (Stopwatch.GetElapsedTime(entry.Value.LastEmitTimestamp, now) >= s_allowedVpnDedupWindow)
            {
                expired ??= [];
                expired.Add(entry.Key);
            }
        }

        if (expired is not null)
        {
            for (int i = 0; i < expired.Count; i++)
            {
                _ = _recentAllowedVpnEvents.Remove(expired[i]);
            }
        }

        if (_recentAllowedVpnEvents.Count >= MaxAllowedVpnDedupEntries)
        {
            _recentAllowedVpnEvents.Clear();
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
                    && _state != SandboxInstanceState.Restarting
                    && !HasGpuPv
                    && !HasPlan9Device
                    && _extraPlan9Shares.Count == 0
                    && _virtualPlan9Mounts.Count == 0
                    && !_hasPendingHardwareRestart;
            }
        }
    }

    public DateTimeOffset StartedAtUtc => InitialSessionStartedAtUtc;

    public DateTimeOffset InitialSessionStartedAtUtc { get; }

    public DateTimeOffset CurrentBootStartedAtUtc { get; }

    public TimeSpan OsShutdownGraceDuration
    {
        get => TimeSpan.FromTicks(Volatile.Read(ref _osShutdownGraceDurationTicks));
        set => Volatile.Write(ref _osShutdownGraceDurationTicks, Math.Max(TimeSpan.FromMilliseconds(50).Ticks, value.Ticks));
    }

    public bool IsOsShutdownGraceActive
    {
        get
        {
            if (Volatile.Read(ref _osShutdownGraceArmed) == 0)
            {
                return false;
            }

            long startedAt = Volatile.Read(ref _osShutdownGraceStartedTimestamp);
            if (startedAt == 0)
            {
                return false;
            }

            return Stopwatch.GetElapsedTime(startedAt) < OsShutdownGraceDuration;
        }
    }

    public bool TryBeginOsShutdownGraceWindow()
    {
        if (Interlocked.CompareExchange(ref _osShutdownGraceArmed, 1, 0) != 0)
        {
            return false;
        }

        Volatile.Write(ref _osShutdownGraceStartedTimestamp, Stopwatch.GetTimestamp());
        return true;
    }

    public bool IsExternalStopRequested => Volatile.Read(ref _externalStopRequested) != 0;

    /// <summary>
    /// Whether the virtual machine did not end in time when Windows in the sandbox restarted.
    /// </summary>
    public bool IsOldVmLeftOver
    {
        get => Volatile.Read(ref _isOldVmLeftOver) != 0;
        set => Volatile.Write(ref _isOldVmLeftOver, value ? 1 : 0);
    }

    public bool HasReleasedOldRuntimeHandles
    {
        get => Volatile.Read(ref _hasReleasedOldRuntimeHandles) != 0;
        set => Volatile.Write(ref _hasReleasedOldRuntimeHandles, value ? 1 : 0);
    }

    public void MarkExternalStopRequested()
    {
        Volatile.Write(ref _externalStopRequested, 1);
        CancellationTokenSource? rebootCts;
        lock (_stateLock)
        {
            rebootCts = _rebootCts;
        }

        if (rebootCts is not null)
        {
            try
            {
                rebootCts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public bool TryReserveGuestRebootSlot(DateTimeOffset utcNow, out int recentRebootCount)
    {
        lock (_stateLock)
        {
            DateTimeOffset windowStart = utcNow - GuestRebootRateWindow;
            for (int i = _recentGuestRebootTimestamps.Count - 1; i >= 0; i--)
            {
                if (_recentGuestRebootTimestamps[i] <= windowStart)
                {
                    _recentGuestRebootTimestamps.RemoveAt(i);
                }
            }

            if (_recentGuestRebootTimestamps.Count >= MaxGuestRebootsPerWindow)
            {
                recentRebootCount = _recentGuestRebootTimestamps.Count;
                return false;
            }

            _recentGuestRebootTimestamps.Add(utcNow);
            recentRebootCount = _recentGuestRebootTimestamps.Count;
            return true;
        }
    }

    public IReadOnlyList<DateTimeOffset> GetRecentGuestRebootTimestampsSnapshot()
    {
        lock (_stateLock)
        {
            return [.. _recentGuestRebootTimestamps];
        }
    }

    public bool TryBeginDetachedReboot(out CancellationTokenSource rebootCts)
    {
        lock (_stateLock)
        {
            if (IsExternalStopRequested
                || _state == SandboxInstanceState.Restarting
                || _rebootTask is not null)
            {
                rebootCts = null!;
                return false;
            }

            _state = SandboxInstanceState.Restarting;
            rebootCts = new CancellationTokenSource();
            _rebootCts = rebootCts;
            return true;
        }
    }

    public void SetPendingRebootTask(Task rebootTask)
    {
        ArgumentNullException.ThrowIfNull(rebootTask);
        lock (_stateLock)
        {
            _rebootTask = rebootTask;
        }
    }

    public bool TryGetPendingReboot(out Task? rebootTask, out CancellationTokenSource? rebootCts)
    {
        lock (_stateLock)
        {
            rebootTask = _rebootTask;
            rebootCts = _rebootCts;
            return rebootTask is not null;
        }
    }

    public void ClearPendingReboot(CancellationTokenSource expectedCts)
    {
        lock (_stateLock)
        {
            if (ReferenceEquals(_rebootCts, expectedCts))
            {
                _rebootCts = null;
                _rebootTask = null;
            }
        }
    }

    public void CachePlan9AuthorizerToken(
        string authorizerSid,
        SafeKernelHandle restrictedToken,
        string? userProfilePath)
    {
        ArgumentNullException.ThrowIfNull(restrictedToken);

        if (string.IsNullOrWhiteSpace(authorizerSid) || restrictedToken.IsInvalid || restrictedToken.IsClosed)
        {
            restrictedToken.Dispose();
            return;
        }

        string trimmedSid = authorizerSid.Trim();
        CachedPlan9AuthorizerToken? replaced = null;
        var next = new CachedPlan9AuthorizerToken(restrictedToken, userProfilePath);
        lock (_stateLock)
        {
            if (_plan9AuthorizerTokensDisposed)
            {
                replaced = next;
            }
            else
            {
                _plan9AuthorizerTokens.TryGetValue(trimmedSid, out replaced);
                _plan9AuthorizerTokens[trimmedSid] = next;
            }
        }

        replaced?.Dispose();
    }

    public bool TryGetPlan9AuthorizerToken(string authorizerSid, out CachedPlan9AuthorizerToken? token)
    {
        if (string.IsNullOrWhiteSpace(authorizerSid))
        {
            token = null;
            return false;
        }

        lock (_stateLock)
        {
            if (_plan9AuthorizerTokensDisposed)
            {
                token = null;
                return false;
            }

            return _plan9AuthorizerTokens.TryGetValue(authorizerSid.Trim(), out token);
        }
    }

    public Dictionary<string, CachedPlan9AuthorizerToken> DetachPlan9AuthorizerTokens()
    {
        lock (_stateLock)
        {
            var detached = new Dictionary<string, CachedPlan9AuthorizerToken>(
                _plan9AuthorizerTokens,
                StringComparer.OrdinalIgnoreCase);
            _plan9AuthorizerTokens.Clear();
            return detached;
        }
    }

    public void AdoptPlan9AuthorizerTokens(Dictionary<string, CachedPlan9AuthorizerToken> tokens)
    {
        ArgumentNullException.ThrowIfNull(tokens);
        List<CachedPlan9AuthorizerToken>? toDispose = null;
        lock (_stateLock)
        {
            if (_plan9AuthorizerTokensDisposed)
            {
                toDispose = [.. tokens.Values];
            }
            else
            {
                foreach (KeyValuePair<string, CachedPlan9AuthorizerToken> kvp in tokens)
                {
                    if (_plan9AuthorizerTokens.TryGetValue(kvp.Key, out CachedPlan9AuthorizerToken? existing)
                        && !ReferenceEquals(existing, kvp.Value))
                    {
                        toDispose ??= [];
                        toDispose.Add(existing);
                    }

                    _plan9AuthorizerTokens[kvp.Key] = kvp.Value;
                }
            }
        }

        if (toDispose is not null)
        {
            for (int i = 0; i < toDispose.Count; i++)
            {
                toDispose[i].Dispose();
            }
        }
    }

    public void DisposePlan9AuthorizerTokens()
    {
        List<CachedPlan9AuthorizerToken> toDispose;
        lock (_stateLock)
        {
            _plan9AuthorizerTokensDisposed = true;
            if (_plan9AuthorizerTokens.Count == 0)
            {
                return;
            }

            toDispose = [.. _plan9AuthorizerTokens.Values];
            _plan9AuthorizerTokens.Clear();
        }

        for (int i = 0; i < toDispose.Count; i++)
        {
            toDispose[i].Dispose();
        }
    }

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
                    _cachedSupportsRuntimeMetrics = null;
                    _cachedRuntimeMetricsCapabilityInstanceId = null;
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

    public bool? TryGetCachedSupportsRuntimeMetrics()
    {
        lock (_stateLock)
        {
            if (_cachedSupportsRuntimeMetrics.HasValue
                && string.Equals(_cachedRuntimeMetricsCapabilityInstanceId, _lastKnownAgentInstanceId, StringComparison.Ordinal))
            {
                return _cachedSupportsRuntimeMetrics;
            }

            return null;
        }
    }

    public void CacheSupportsRuntimeMetrics(string? agentInstanceId, bool supported)
    {
        lock (_stateLock)
        {
            string? normalized = GuestControlClient.TryNormalizeAgentInstanceId(agentInstanceId, out string? n)
                ? n
                : null;

            if (string.Equals(_lastKnownAgentInstanceId, normalized, StringComparison.Ordinal))
            {
                _cachedRuntimeMetricsCapabilityInstanceId = normalized;
                _cachedSupportsRuntimeMetrics = supported;
            }
        }
    }

    public bool IsHcnDetailedFallbackUnavailable => Volatile.Read(ref _hcnDetailedFallbackUnavailable) != 0;

    public void MarkHcnDetailedFallbackUnavailable() => Volatile.Write(ref _hcnDetailedFallbackUnavailable, 1);

    public async Task<SandboxRuntimeMetrics> GetOrSampleRuntimeMetricsAsync(
        Func<Task<SandboxRuntimeMetrics>> sampleFactory,
        CancellationToken callerCancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sampleFactory);

        Task<SandboxRuntimeMetrics> taskToAwait;
        TaskCompletionSource<SandboxRuntimeMetrics>? leaderTcs = null;

        lock (_runtimeMetricsLock)
        {
            if (_cachedRuntimeMetrics is not null)
            {
                TimeSpan age = Stopwatch.GetElapsedTime(_cachedRuntimeMetricsTimestamp);
                bool canBypassForInitialDelta = !_cachedRuntimeMetrics.CpuPercent.HasValue
                    && _cachedRuntimeMetrics.HasGuestMetrics
                    && age >= TimeSpan.FromMilliseconds(500);
                if (age < TimeSpan.FromMilliseconds(1000) && !canBypassForInitialDelta)
                {
                    return _cachedRuntimeMetrics;
                }
            }

            if (_inFlightRuntimeMetricsTask is { IsCompleted: false } existing)
            {
                taskToAwait = existing;
            }
            else
            {
                leaderTcs = new TaskCompletionSource<SandboxRuntimeMetrics>(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                taskToAwait = leaderTcs.Task;
                _inFlightRuntimeMetricsTask = taskToAwait;
            }
        }

        if (leaderTcs is not null)
        {
            // Observe any fault so cancelled callers exiting WaitAsync never leak UnobservedTaskException.
            _ = taskToAwait.ContinueWith(
                static t => _ = t.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

            _ = RunAndCacheRuntimeMetricsAsync(sampleFactory, leaderTcs);
        }

        return await taskToAwait.WaitAsync(callerCancellationToken).ConfigureAwait(false);
    }

    private async Task RunAndCacheRuntimeMetricsAsync(
        Func<Task<SandboxRuntimeMetrics>> sampleFactory,
        TaskCompletionSource<SandboxRuntimeMetrics> leaderTcs)
    {
        try
        {
            SandboxRuntimeMetrics metrics = await sampleFactory().ConfigureAwait(false);
            lock (_runtimeMetricsLock)
            {
                _cachedRuntimeMetrics = metrics;
                _cachedRuntimeMetricsTimestamp = Stopwatch.GetTimestamp();
                if (ReferenceEquals(_inFlightRuntimeMetricsTask, leaderTcs.Task))
                {
                    _inFlightRuntimeMetricsTask = null;
                }
            }

            leaderTcs.TrySetResult(metrics);
        }
        catch (Exception ex)
        {
            lock (_runtimeMetricsLock)
            {
                if (ReferenceEquals(_inFlightRuntimeMetricsTask, leaderTcs.Task))
                {
                    _inFlightRuntimeMetricsTask = null;
                }
            }

            leaderTcs.TrySetException(ex);
        }
    }

    public RuntimeMetricsDeltas ComputeAndUpdateRuntimeMetricsDeltas(
        string? agentInstanceId,
        GuestRuntimeMetricsSnapshot? guestSnapshot,
        NetworkIsolationMode networkMode,
        HostVpnTunnelBridge? vpnBridge,
        bool hasNetworkCounters,
        ulong networkRxBytesTotal,
        ulong networkTxBytesTotal)
    {
        long nowTs = Stopwatch.GetTimestamp();
        lock (_runtimeMetricsLock)
        {
            _runtimeMetricsState ??= new RuntimeMetricsSampleState();
            RuntimeMetricsSampleState state = _runtimeMetricsState;

            double? cpuPercent = null;
            double? diskReadPerSec = null;
            double? diskWritePerSec = null;

            if (guestSnapshot is not null)
            {
                bool sameAgent = state.HasGuestBaseline
                    && string.Equals(state.LastGuestAgentInstanceId, agentInstanceId, StringComparison.Ordinal);

                if (sameAgent)
                {
                    double elapsedSec = Stopwatch.GetElapsedTime(state.LastGuestTimestamp, nowTs).TotalSeconds;
                    if (elapsedSec >= 0.1)
                    {
                        if (guestSnapshot.CpuKernelTicks >= state.LastCpuKernelTicks
                            && guestSnapshot.CpuUserTicks >= state.LastCpuUserTicks
                            && guestSnapshot.CpuIdleTicks >= state.LastCpuIdleTicks)
                        {
                            ulong kernelDelta = guestSnapshot.CpuKernelTicks - state.LastCpuKernelTicks;
                            ulong userDelta = guestSnapshot.CpuUserTicks - state.LastCpuUserTicks;
                            ulong idleDelta = guestSnapshot.CpuIdleTicks - state.LastCpuIdleTicks;
                            ulong totalDelta = kernelDelta + userDelta;
                            if (totalDelta == 0 || idleDelta > kernelDelta)
                            {
                                cpuPercent = 0.0;
                            }
                            else
                            {
                                ulong busyDelta = (kernelDelta - idleDelta) + userDelta;
                                double rawCpu = ((double)busyDelta / totalDelta) * 100.0;
                                cpuPercent = double.IsFinite(rawCpu) ? Math.Clamp(rawCpu, 0.0, 100.0) : 0.0;
                            }
                        }
                        else
                        {
                            cpuPercent = 0.0;
                        }

                        ulong readDelta = guestSnapshot.DiskReadBytesTotal >= state.LastDiskReadBytesTotal
                            ? guestSnapshot.DiskReadBytesTotal - state.LastDiskReadBytesTotal
                            : 0UL;
                        ulong writeDelta = guestSnapshot.DiskWriteBytesTotal >= state.LastDiskWriteBytesTotal
                            ? guestSnapshot.DiskWriteBytesTotal - state.LastDiskWriteBytesTotal
                            : 0UL;

                        double rawReadRate = readDelta / elapsedSec;
                        double rawWriteRate = writeDelta / elapsedSec;
                        diskReadPerSec = double.IsFinite(rawReadRate) && rawReadRate >= 0.0 ? rawReadRate : 0.0;
                        diskWritePerSec = double.IsFinite(rawWriteRate) && rawWriteRate >= 0.0 ? rawWriteRate : 0.0;
                    }
                }

                state.HasGuestBaseline = true;
                state.LastGuestTimestamp = nowTs;
                state.LastGuestAgentInstanceId = agentInstanceId;
                state.LastCpuIdleTicks = guestSnapshot.CpuIdleTicks;
                state.LastCpuKernelTicks = guestSnapshot.CpuKernelTicks;
                state.LastCpuUserTicks = guestSnapshot.CpuUserTicks;
                state.LastDiskReadBytesTotal = guestSnapshot.DiskReadBytesTotal;
                state.LastDiskWriteBytesTotal = guestSnapshot.DiskWriteBytesTotal;
            }

            double? netRxPerSec = null;
            double? netTxPerSec = null;
            if (hasNetworkCounters)
            {
                bool sameNetSource = state.HasNetworkBaseline
                    && state.LastNetworkMode == networkMode
                    && ReferenceEquals(state.LastVpnBridge, vpnBridge);

                if (sameNetSource)
                {
                    double elapsedSec = Stopwatch.GetElapsedTime(state.LastNetworkTimestamp, nowTs).TotalSeconds;
                    if (elapsedSec >= 0.1)
                    {
                        ulong rxDelta = networkRxBytesTotal >= state.LastNetworkRxBytesTotal
                            ? networkRxBytesTotal - state.LastNetworkRxBytesTotal
                            : 0UL;
                        ulong txDelta = networkTxBytesTotal >= state.LastNetworkTxBytesTotal
                            ? networkTxBytesTotal - state.LastNetworkTxBytesTotal
                            : 0UL;

                        double rawRxRate = rxDelta / elapsedSec;
                        double rawTxRate = txDelta / elapsedSec;
                        netRxPerSec = double.IsFinite(rawRxRate) && rawRxRate >= 0.0 ? rawRxRate : 0.0;
                        netTxPerSec = double.IsFinite(rawTxRate) && rawTxRate >= 0.0 ? rawTxRate : 0.0;
                    }
                }
                else if (networkMode == NetworkIsolationMode.AirGapped)
                {
                    netRxPerSec = 0.0;
                    netTxPerSec = 0.0;
                }

                state.HasNetworkBaseline = true;
                state.LastNetworkTimestamp = nowTs;
                state.LastNetworkMode = networkMode;
                state.LastVpnBridge = vpnBridge;
                state.LastNetworkRxBytesTotal = networkRxBytesTotal;
                state.LastNetworkTxBytesTotal = networkTxBytesTotal;
            }

            return new RuntimeMetricsDeltas(cpuPercent, netRxPerSec, netTxPerSec, diskReadPerSec, diskWritePerSec);
        }
    }

    internal readonly record struct RuntimeMetricsDeltas(
        double? CpuPercent,
        double? NetworkRxBytesPerSec,
        double? NetworkTxBytesPerSec,
        double? DiskReadBytesPerSec,
        double? DiskWriteBytesPerSec);

    private sealed class RuntimeMetricsSampleState
    {
        public bool HasGuestBaseline;
        public long LastGuestTimestamp;
        public string? LastGuestAgentInstanceId;
        public ulong LastCpuIdleTicks;
        public ulong LastCpuKernelTicks;
        public ulong LastCpuUserTicks;
        public ulong LastDiskReadBytesTotal;
        public ulong LastDiskWriteBytesTotal;

        public bool HasNetworkBaseline;
        public long LastNetworkTimestamp;
        public NetworkIsolationMode LastNetworkMode;
        public HostVpnTunnelBridge? LastVpnBridge;
        public ulong LastNetworkRxBytesTotal;
        public ulong LastNetworkTxBytesTotal;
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

    public SandboxExecCancelReason ExecCancelReason
    {
        get
        {
            lock (_execLifetimeLock)
            {
                return _execCancelReason;
            }
        }
    }

    public void CancelExecLifetime(SandboxExecCancelReason reason = SandboxExecCancelReason.Stopping)
    {
        SessionExecScope[] toCancel;
        lock (_execLifetimeLock)
        {
            _execLifetimeEnded = true;
            if (_execCancelReason == SandboxExecCancelReason.None || reason == SandboxExecCancelReason.Stopping)
            {
                _execCancelReason = reason;
            }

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

    public int CurrentDynamicMountIndex
    {
        get
        {
            lock (_stateLock)
            {
                return _nextDynamicMountIndex;
            }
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

    public void SetPendingPlan9RuleAuthorizerSid(string ruleId, string? authorizerSid)
    {
        if (string.IsNullOrWhiteSpace(ruleId) || string.IsNullOrWhiteSpace(authorizerSid))
        {
            return;
        }

        lock (_stateLock)
        {
            _pendingPlan9RuleAuthorizerSids[ruleId.Trim()] = authorizerSid.Trim();
        }
    }

    public string? GetPendingPlan9RuleAuthorizerSid(string ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return null;
        }

        lock (_stateLock)
        {
            return _pendingPlan9RuleAuthorizerSids.TryGetValue(ruleId.Trim(), out string? sid)
                ? sid
                : null;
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

    public void RecordWfpBlockedPacketAndCheckAlert(
        string? remoteEndpoint,
        bool isPrivateIp,
        long bytesSent,
        out bool emitBurstSignal,
        out bool emitBreachSignal)
    {
        const int BurstCountThreshold = 10;
        const int BurstDistinctEndpointThreshold = 5;
        const int LanBreachThreshold = 5;
        const long ExfilBytesThreshold = 65_536L;
        const int MaxWindowEntries = 512;

        emitBurstSignal = false;
        emitBreachSignal = false;

        long now = Stopwatch.GetTimestamp();
        TimeSpan window = TimeSpan.FromSeconds(60);
        string normalizedEndpoint = string.IsNullOrWhiteSpace(remoteEndpoint) ? string.Empty : remoteEndpoint.Trim();

        lock (_stateLock)
        {
            while (_recentWfpBlockedPackets.Count > 0
                && Stopwatch.GetElapsedTime(_recentWfpBlockedPackets.Peek().Timestamp, now) > window)
            {
                _ = _recentWfpBlockedPackets.Dequeue();
            }

            if (_recentWfpBlockedPackets.Count >= MaxWindowEntries)
            {
                _ = _recentWfpBlockedPackets.Dequeue();
            }

            _recentWfpBlockedPackets.Enqueue((now, normalizedEndpoint, isPrivateIp));

            var distinctPrivateIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var distinctEndpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach ((_, string ep, bool priv) in _recentWfpBlockedPackets)
            {
                if (ep.Length > 0)
                {
                    distinctEndpoints.Add(ep);
                    if (priv)
                    {
                        distinctPrivateIps.Add(ep);
                    }
                }
            }

            bool isCloudMetadata = IsCanonicalCloudMetadataEndpoint(normalizedEndpoint);
            if (isCloudMetadata)
            {
                if (_lastWfpImdsSignalTimestamp == 0
                    || Stopwatch.GetElapsedTime(_lastWfpImdsSignalTimestamp, now) >= window)
                {
                    _lastWfpImdsSignalTimestamp = now;
                    _lastWfpBreachSignalTimestamp = now;
                    emitBreachSignal = true;
                }
            }
            else
            {
                bool breachTriggered = bytesSent >= ExfilBytesThreshold
                    || distinctPrivateIps.Count >= LanBreachThreshold;
                if (breachTriggered
                    && (_lastWfpBreachSignalTimestamp == 0
                        || Stopwatch.GetElapsedTime(_lastWfpBreachSignalTimestamp, now) >= window))
                {
                    _lastWfpBreachSignalTimestamp = now;
                    emitBreachSignal = true;
                }
            }

            bool burstTriggered = _recentWfpBlockedPackets.Count >= BurstCountThreshold
                || distinctEndpoints.Count >= BurstDistinctEndpointThreshold;
            if (burstTriggered
                && (_lastWfpBurstSignalTimestamp == 0
                    || Stopwatch.GetElapsedTime(_lastWfpBurstSignalTimestamp, now) >= window))
            {
                _lastWfpBurstSignalTimestamp = now;
                emitBurstSignal = true;
            }
        }
    }

    private static bool IsCanonicalCloudMetadataEndpoint(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        if (TelemetryContextRedactor.IsCloudMetadataEndpoint(endpoint))
        {
            return true;
        }

        if (IPAddress.TryParse(endpoint, out IPAddress? parsed))
        {
            if (parsed.IsIPv4MappedToIPv6)
            {
                parsed = parsed.MapToIPv4();
            }

            return TelemetryContextRedactor.IsCloudMetadataEndpoint(parsed.ToString());
        }

        return false;
    }

    public string? LaunchedAppId
    {
        get
        {
            lock (_stateLock)
            {
                return _launchedAppId;
            }
        }
    }

    public IReadOnlyList<string> GetActiveAppIdsSnapshot()
    {
        lock (_stateLock)
        {
            return _activeAppIds.Count > 0 ? [.. _activeAppIds] : [];
        }
    }

    public void RecordActiveAppId(string? appId)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return;
        }

        string trimmed = appId.Trim();
        lock (_stateLock)
        {
            _launchedAppId ??= trimmed;
            if (_activeAppIdSet.Add(trimmed))
            {
                _activeAppIds.Add(trimmed);
            }
        }
    }

    public string? FocusGateSectionName => Volatile.Read(ref _focusGateSection)?.SectionName;

    public void RefreshFocusGateLease(TimeSpan duration)
    {
        FocusGateSharedSection? section = Volatile.Read(ref _focusGateSection);
        if (section is not null)
        {
            section.RefreshLease(duration);
            Volatile.Write(ref _lastFocusGateLeaseExpiryTickCount64, section.ReadLeaseExpiryTickCount64());
        }
    }

    public void SetAlwaysKeepInBackground(bool enabled)
    {
        Volatile.Write(ref _lastAlwaysKeepInBackground, enabled ? 1 : 0);
        Volatile.Read(ref _focusGateSection)?.SetAlwaysKeepInBackground(enabled);
    }

    public (long LeaseExpiryTickCount64, bool AlwaysKeepInBackground, bool LeaseWasActive) CaptureFocusGateState()
    {
        FocusGateSharedSection? section = Volatile.Read(ref _focusGateSection);
        if (section is null)
        {
            return (
                Volatile.Read(ref _lastFocusGateLeaseExpiryTickCount64),
                Volatile.Read(ref _lastAlwaysKeepInBackground) != 0,
                Volatile.Read(ref _focusGateLeaseWasActiveAtDispose) != 0);
        }

        long expiry = section.ReadLeaseExpiryTickCount64();
        bool alwaysBg = (section.ReadPolicyFlags() & FocusGatePolicyFlags.AlwaysKeepInBackground) != 0;
        bool leaseActive = expiry != 0 && unchecked(expiry - Environment.TickCount64) > 0;
        return (expiry, alwaysBg, leaseActive);
    }

    public void DisposeFocusGateSection()
    {
        FocusGateSharedSection? section = Interlocked.Exchange(ref _focusGateSection, null);
        if (section is not null)
        {
            long expiry = section.ReadLeaseExpiryTickCount64();
            bool alwaysBg = (section.ReadPolicyFlags() & FocusGatePolicyFlags.AlwaysKeepInBackground) != 0;
            bool leaseActive = expiry != 0 && unchecked(expiry - Environment.TickCount64) > 0;
            Volatile.Write(ref _lastFocusGateLeaseExpiryTickCount64, expiry);
            Volatile.Write(ref _lastAlwaysKeepInBackground, alwaysBg ? 1 : 0);
            Volatile.Write(ref _focusGateLeaseWasActiveAtDispose, leaseActive ? 1 : 0);
            section.Dispose();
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
                    && _state != SandboxInstanceState.Restarting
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
                IsForensicHoldActive: IsForensicHoldActive,
                IsOsShutdownPending: IsOsShutdownGraceActive,
                GuestInstalledLanguages: GuestInstalledLanguages,
                GuestDefaultKeyboardLayout: GuestDefaultKeyboardLayout,
                FocusGateSectionName: FocusGateSectionName,
                LaunchedAppId: _launchedAppId,
                ActiveAppIds: _activeAppIds.Count > 0 ? [.. _activeAppIds] : null);
        }
    }
}
