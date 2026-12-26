using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.GuestAgent.Gui;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.WinFsp;

namespace Sandvisor.GuestAgent.Services;

public sealed class GuestControlServer : IAsyncDisposable
{
    private sealed class OwnedControlTcpStream : Stream
    {
        private readonly TcpClient _client;
        private readonly NetworkStream _inner;
        private int _disposed;

        public OwnedControlTcpStream(TcpClient client)
        {
            _client = client;
            _inner = client.GetStream();
        }

        public override bool CanRead => _inner.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => _inner.CanWrite;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) =>
            _inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) =>
            _inner.Read(buffer, offset, count);

        public override int Read(Span<byte> buffer) =>
            _inner.Read(buffer);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) =>
            _inner.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) =>
            _inner.Write(buffer);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.WriteAsync(buffer, offset, count, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.WriteAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) =>
            throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0 && disposing)
            {
                _inner.Dispose();
                _client.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class InteractiveRailSession
    {
        public InteractiveRailSession(int activeProcessCount, TimeSpan gracePeriod)
        {
            ActiveProcessCount = Math.Max(1, activeProcessCount);
            GracePeriod = gracePeriod;
        }

        public int ActiveProcessCount { get; set; }

        public TimeSpan GracePeriod { get; set; }
    }

    private const string FallbackAgentVersion = "1.4.0";
    private const int MaxReadFileChunkBytes = 1024 * 1024;
    private const int MaxDiagnosticsPayloadBytes = 1024 * 1024;
    private const uint TokenQuery = 0x0008u;
    private const uint TokenAdjustPrivileges = 0x0020u;
    private const uint SePrivilegeEnabled = 0x00000002u;
    private const uint ShutdownReasonPlannedApplication = 0x80040000u;
    private const int ErrorAccessDenied = 5;
    private const int ErrorNotAllAssigned = 1300;
    private const string SeShutdownPrivilegeName = "SeShutdownPrivilege";
    private const string SeDebugPrivilegeName = "SeDebugPrivilege";
    private const string TerminalServicesPoliciesSubKey = GuestBackgroundOptimizationPolicy.TerminalServicesPoliciesSubKey;

    private static readonly TimeSpan s_telemetryExitSafetyTimeout = TimeSpan.FromSeconds(2);
    private static readonly SecurityIdentifier s_builtinUsersSid = new(
        WellKnownSidType.BuiltinUsersSid,
        domainSid: null);

    private readonly Plan9MountManager _mountManager;
    private readonly bool _ownsMountManager;
    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly bool _ownsTelemetryCollector;
    private readonly GuestApiHookManager _apiHookManager;
    private readonly bool _ownsApiHookManager;
    private readonly GuestVpnTunnelService _vpnTunnelService;
    private readonly bool _ownsVpnTunnelService;
    private readonly GuestPathInspector _pathInspector;
    private readonly GuestCommandExecutor _commandExecutor;
    private readonly GuestSoftwareManager _softwareManager;
    private readonly GuestGuiBroker _guiBroker;
    private readonly GuestSessionKeyStore? _sessionKeyStore;
    private readonly bool _enforceRailCallerImagePath;
    private readonly string? _vpnExecutablePathForAcl;
    private readonly string? _serviceName;
    private readonly string? _allowedUpgradeDirectory;
    private readonly Func<CancellationToken, Task> _shutdownAction;
    private readonly Action<string> _scheduleServiceRestartAction;
    private readonly Func<CancellationToken, Task<Stream?>>? _customAcceptAsync;
    private readonly Action? _customStop;
    private readonly Func<string, GuestProfileEnsureResult>? _ensureUserProfileForPathOverride;
    private readonly Func<string?>? _resolveGuestUserProfilePathOverride;
    private readonly Func<bool?>? _interactiveSessionProbeOverride;
    private readonly string? _railTrackerPipeName;
    private readonly bool _applyGuestSessionHardening;
    private readonly bool _launchProcessesWithoutWindow;
    private readonly int _rdpTargetPort;
    private readonly GuestDiagnosticRingBuffer? _diagnosticRingBuffer;
    private readonly ILogger<GuestControlServer>? _logger;
    private readonly string _agentInstanceId;
    private readonly DateTimeOffset _startedAtUtc = DateTimeOffset.UtcNow;
    private readonly CancellationTokenSource _shutdownCts = new();
    private readonly ConcurrentDictionary<long, Task> _activeClients = new();
    private readonly ConcurrentDictionary<long, Task> _activeRailPipeClients = new();
    private readonly Dictionary<string, InteractiveRailSession> _interactiveRailSessions =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _railSessionOwners =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _processLock = new();

    private HvSocketListener? _hvSocketListener;
    private TcpListener? _tcpListener;
    private bool _ownsTcpListener;
    private Task? _acceptLoopTask;
    private Task? _railTrackerAcceptLoopTask;
    private Task? _backgroundHardeningTask;
    private ProcessTreeJobTracker? _jobTracker;
    private ProcessTreeJobTracker? _monitoredJobTracker;
    private TimeSpan _latestJobGracePeriod = TimeSpan.FromSeconds(30);
    private CancellationTokenSource? _monitorCts;
    private Task? _monitorTask;
    private CancellationTokenSource? _exitGraceCts;
    private Task? _exitGraceTask;
    private long _monitorGeneration;
    private long _exitGraceGeneration;
    private bool _hasLaunchedProcess;
    private bool _processTreeExited;
    private long _nextClientId;
    private int _started;
    private int _disposed;

    public GuestControlServer(
        Plan9MountManager? mountManager = null,
        bool ownsMountManager = true,
        Func<CancellationToken, Task>? shutdownAction = null,
        ILogger<GuestControlServer>? logger = null,
        string? railTrackerPipeName = SandvisorConstants.GuestRailTrackerPipeName,
        KernelTelemetryCollector? telemetryCollector = null,
        bool ownsTelemetryCollector = true,
        Action<string>? scheduleServiceRestartAction = null,
        bool applyGuestSessionHardening = false,
        GuestDiagnosticRingBuffer? diagnosticRingBuffer = null,
        GuestVpnTunnelService? vpnTunnelService = null,
        bool ownsVpnTunnelService = true,
        string? agentInstanceId = null,
        GuestSessionKeyStore? sessionKeyStore = null,
        bool enforceRailCallerImagePath = false,
        string? vpnExecutablePathForAcl = null,
        string? allowedUpgradeDirectory = null,
        bool launchProcessesWithoutWindow = false,
        string? serviceName = null,
        int rdpTargetPort = GuestRdpBridge.DefaultRdpPort,
        GuestApiHookManager? apiHookManager = null,
        bool ownsApiHookManager = true)
        : this(
            mountManager,
            ownsMountManager,
            shutdownAction,
            logger,
            railTrackerPipeName,
            telemetryCollector,
            ownsTelemetryCollector,
            scheduleServiceRestartAction,
            applyGuestSessionHardening,
            diagnosticRingBuffer,
            vpnTunnelService,
            ownsVpnTunnelService,
            agentInstanceId,
            sessionKeyStore,
            enforceRailCallerImagePath,
            vpnExecutablePathForAcl,
            allowedUpgradeDirectory,
            launchProcessesWithoutWindow,
            ensureUserProfileForPathOverride: null,
            resolveGuestUserProfilePathOverride: null,
            serviceName: serviceName,
            rdpTargetPort: rdpTargetPort,
            apiHookManager: apiHookManager,
            ownsApiHookManager: ownsApiHookManager)
    {
    }

    internal GuestControlServer(
        TcpListener tcpListener,
        Func<string, GuestProfileEnsureResult>? ensureUserProfileForPathOverride,
        Func<string?>? resolveGuestUserProfilePathOverride,
        Plan9MountManager? mountManager = null,
        bool ownsListener = true,
        bool ownsMountManager = true,
        ILogger<GuestControlServer>? logger = null,
        GuestSessionKeyStore? sessionKeyStore = null,
        KernelTelemetryCollector? telemetryCollector = null,
        bool ownsTelemetryCollector = true)
        : this(
            mountManager,
            ownsMountManager,
            shutdownAction: null,
            logger: logger,
            railTrackerPipeName: null,
            telemetryCollector: telemetryCollector ?? new KernelTelemetryCollector(enableEtwSession: false),
            ownsTelemetryCollector: telemetryCollector is null || ownsTelemetryCollector,
            scheduleServiceRestartAction: null,
            applyGuestSessionHardening: false,
            diagnosticRingBuffer: null,
            vpnTunnelService: null,
            ownsVpnTunnelService: true,
            agentInstanceId: null,
            sessionKeyStore: sessionKeyStore,
            enforceRailCallerImagePath: false,
            vpnExecutablePathForAcl: null,
            allowedUpgradeDirectory: null,
            launchProcessesWithoutWindow: false,
            ensureUserProfileForPathOverride: ensureUserProfileForPathOverride,
            resolveGuestUserProfilePathOverride: resolveGuestUserProfilePathOverride)
    {
        ArgumentNullException.ThrowIfNull(tcpListener);
        _tcpListener = tcpListener;
        _ownsTcpListener = ownsListener;
    }

    private GuestControlServer(
        Plan9MountManager? mountManager,
        bool ownsMountManager,
        Func<CancellationToken, Task>? shutdownAction,
        ILogger<GuestControlServer>? logger,
        string? railTrackerPipeName,
        KernelTelemetryCollector? telemetryCollector,
        bool ownsTelemetryCollector,
        Action<string>? scheduleServiceRestartAction,
        bool applyGuestSessionHardening,
        GuestDiagnosticRingBuffer? diagnosticRingBuffer,
        GuestVpnTunnelService? vpnTunnelService,
        bool ownsVpnTunnelService,
        string? agentInstanceId,
        GuestSessionKeyStore? sessionKeyStore,
        bool enforceRailCallerImagePath,
        string? vpnExecutablePathForAcl,
        string? allowedUpgradeDirectory,
        bool launchProcessesWithoutWindow,
        Func<string, GuestProfileEnsureResult>? ensureUserProfileForPathOverride,
        Func<string?>? resolveGuestUserProfilePathOverride,
        string? serviceName = null,
        Func<ActiveInteractiveSessionInfo?>? guiSessionDiscoveryOverride = null,
        Func<GuiHelperRequest, CancellationToken, Task<GuiHelperResponse>>? guiHelperDispatchOverride = null,
        TimeSpan? guiLeaseTtlOverride = null,
        Func<bool?>? interactiveSessionProbeOverride = null,
        Func<uint, IReadOnlyList<int>>? guiConsentPidDiscoveryOverride = null,
        int rdpTargetPort = GuestRdpBridge.DefaultRdpPort,
        GuestApiHookManager? apiHookManager = null,
        bool ownsApiHookManager = true)
    {
        _mountManager = mountManager ?? new Plan9MountManager();
        _ownsMountManager = mountManager is null || ownsMountManager;
        _telemetryCollector = telemetryCollector ?? new KernelTelemetryCollector();
        _ownsTelemetryCollector = telemetryCollector is null || ownsTelemetryCollector;
        _apiHookManager = apiHookManager ?? new GuestApiHookManager(_telemetryCollector);
        _ownsApiHookManager = apiHookManager is null || ownsApiHookManager;
        _vpnTunnelService = vpnTunnelService ?? new GuestVpnTunnelService(_telemetryCollector, sessionKeyStore: sessionKeyStore);
        _ownsVpnTunnelService = vpnTunnelService is null || ownsVpnTunnelService;
        _sessionKeyStore = sessionKeyStore;
        _enforceRailCallerImagePath = enforceRailCallerImagePath;
        _vpnExecutablePathForAcl = vpnExecutablePathForAcl;
        _serviceName = string.IsNullOrWhiteSpace(serviceName)
            ? SandvisorConstants.GuestAgentServiceName
            : serviceName.Trim();
        _allowedUpgradeDirectory = string.IsNullOrWhiteSpace(allowedUpgradeDirectory)
            ? null
            : Path.GetFullPath(allowedUpgradeDirectory);
        _shutdownAction = shutdownAction ?? InitiateWindowsShutdownAsync;
        _scheduleServiceRestartAction = scheduleServiceRestartAction ?? ScheduleDetachedServiceRestart;
        _ensureUserProfileForPathOverride = ensureUserProfileForPathOverride;
        _resolveGuestUserProfilePathOverride = resolveGuestUserProfilePathOverride;
        _interactiveSessionProbeOverride = interactiveSessionProbeOverride;
        _logger = logger;
        _applyGuestSessionHardening = applyGuestSessionHardening;
        _launchProcessesWithoutWindow = launchProcessesWithoutWindow;
        _rdpTargetPort = rdpTargetPort is > 0 and <= ushort.MaxValue
            ? rdpTargetPort
            : GuestRdpBridge.DefaultRdpPort;
        _diagnosticRingBuffer = diagnosticRingBuffer;
        _agentInstanceId = string.IsNullOrWhiteSpace(agentInstanceId)
            ? Guid.NewGuid().ToString("N")
            : agentInstanceId.Trim();
        _railTrackerPipeName = string.IsNullOrWhiteSpace(railTrackerPipeName)
            ? null
            : railTrackerPipeName.Trim();
        string? agentDir = !string.IsNullOrWhiteSpace(Environment.ProcessPath)
            ? Path.GetDirectoryName(Environment.ProcessPath)
            : null;
        string? vpnDir = !string.IsNullOrWhiteSpace(_vpnExecutablePathForAcl)
            ? Path.GetDirectoryName(Path.GetFullPath(_vpnExecutablePathForAcl.Trim().Trim('"')))
            : null;
        _telemetryCollector.ConfigureReverseMonitoringIdentity(
            _serviceName,
            _railTrackerPipeName,
            agentDir,
            guestVpnDirectory: vpnDir);
        _pathInspector = new GuestPathInspector(
            guestAgentExecutablePath: Environment.ProcessPath,
            guestVpnExecutablePath: _vpnExecutablePathForAcl);
        _pathInspector.AddExcludedInfrastructureDirectory(_apiHookManager.ActiveHookStagingDirectory);
        _commandExecutor = new GuestCommandExecutor(
            _telemetryCollector,
            _pathInspector,
            () => IsGuestServiceRuntime,
            ResolveGuestUserProfilePathForPing,
            OnActiveExecCountBecameZero,
            _logger,
            _apiHookManager);
        _softwareManager = new GuestSoftwareManager(
            _commandExecutor,
            () => IsGuestServiceRuntime,
            _logger);
        _guiBroker = new GuestGuiBroker(
            OnGuiAutomationLeaseExpired,
            AttachGuiLaunchedProcessToBusinessJob,
            _pathInspector,
            _railTrackerPipeName,
            _logger,
            guiSessionDiscoveryOverride,
            guiHelperDispatchOverride,
            guiLeaseTtlOverride,
            OnGuiAutomationLeaseRefreshed,
            guiConsentPidDiscoveryOverride);
    }

    internal static GuestControlServer CreateForGuiAutomationTests(
        TcpListener tcpListener,
        Func<ActiveInteractiveSessionInfo?> sessionDiscoveryOverride,
        Func<GuiHelperRequest, CancellationToken, Task<GuiHelperResponse>> helperDispatchOverride,
        TimeSpan? leaseTtlOverride = null,
        GuestSessionKeyStore? sessionKeyStore = null,
        string? railTrackerPipeName = null,
        string? allowedUpgradeDirectory = null,
        Action<string>? scheduleServiceRestartAction = null,
        Func<uint, IReadOnlyList<int>>? consentPidDiscoveryOverride = null)
    {
        ArgumentNullException.ThrowIfNull(tcpListener);
        var server = new GuestControlServer(
            mountManager: null,
            ownsMountManager: true,
            shutdownAction: null,
            logger: null,
            railTrackerPipeName: railTrackerPipeName,
            telemetryCollector: new KernelTelemetryCollector(enableEtwSession: false),
            ownsTelemetryCollector: true,
            scheduleServiceRestartAction: scheduleServiceRestartAction,
            applyGuestSessionHardening: false,
            diagnosticRingBuffer: null,
            vpnTunnelService: null,
            ownsVpnTunnelService: true,
            agentInstanceId: null,
            sessionKeyStore: sessionKeyStore,
            enforceRailCallerImagePath: false,
            vpnExecutablePathForAcl: null,
            allowedUpgradeDirectory: allowedUpgradeDirectory,
            launchProcessesWithoutWindow: false,
            ensureUserProfileForPathOverride: null,
            resolveGuestUserProfilePathOverride: null,
            serviceName: null,
            guiSessionDiscoveryOverride: sessionDiscoveryOverride,
            guiHelperDispatchOverride: helperDispatchOverride,
            guiLeaseTtlOverride: leaseTtlOverride,
            guiConsentPidDiscoveryOverride: consentPidDiscoveryOverride);
        server._tcpListener = tcpListener;
        server._ownsTcpListener = true;
        return server;
    }

    public GuestControlServer(
        TcpListener tcpListener,
        Plan9MountManager? mountManager = null,
        bool ownsListener = true,
        bool ownsMountManager = true,
        Func<CancellationToken, Task>? shutdownAction = null,
        ILogger<GuestControlServer>? logger = null,
        string? railTrackerPipeName = null,
        KernelTelemetryCollector? telemetryCollector = null,
        bool ownsTelemetryCollector = true,
        Action<string>? scheduleServiceRestartAction = null,
        GuestDiagnosticRingBuffer? diagnosticRingBuffer = null,
        GuestVpnTunnelService? vpnTunnelService = null,
        bool ownsVpnTunnelService = true,
        string? agentInstanceId = null,
        GuestSessionKeyStore? sessionKeyStore = null,
        bool enforceRailCallerImagePath = false,
        string? allowedUpgradeDirectory = null,
        bool launchProcessesWithoutWindow = false,
        GuestApiHookManager? apiHookManager = null,
        bool ownsApiHookManager = true)
        : this(
            mountManager,
            ownsMountManager,
            shutdownAction,
            logger,
            railTrackerPipeName,
            telemetryCollector ?? new KernelTelemetryCollector(enableEtwSession: false),
            telemetryCollector is null || ownsTelemetryCollector,
            scheduleServiceRestartAction,
            applyGuestSessionHardening: false,
            diagnosticRingBuffer: diagnosticRingBuffer,
            vpnTunnelService: vpnTunnelService,
            ownsVpnTunnelService: ownsVpnTunnelService,
            agentInstanceId: agentInstanceId,
            sessionKeyStore: sessionKeyStore,
            enforceRailCallerImagePath: enforceRailCallerImagePath,
            allowedUpgradeDirectory: allowedUpgradeDirectory,
            launchProcessesWithoutWindow: launchProcessesWithoutWindow,
            apiHookManager: apiHookManager,
            ownsApiHookManager: ownsApiHookManager)
    {
        ArgumentNullException.ThrowIfNull(tcpListener);
        _tcpListener = tcpListener;
        _ownsTcpListener = ownsListener;
    }

    public GuestControlServer(
        Func<CancellationToken, Task<Stream?>> acceptClientStreamAsync,
        Plan9MountManager? mountManager = null,
        Action? onStop = null,
        bool ownsMountManager = true,
        Func<CancellationToken, Task>? shutdownAction = null,
        ILogger<GuestControlServer>? logger = null,
        string? railTrackerPipeName = null,
        KernelTelemetryCollector? telemetryCollector = null,
        bool ownsTelemetryCollector = true,
        Action<string>? scheduleServiceRestartAction = null,
        GuestDiagnosticRingBuffer? diagnosticRingBuffer = null,
        GuestVpnTunnelService? vpnTunnelService = null,
        bool ownsVpnTunnelService = true,
        string? agentInstanceId = null,
        GuestSessionKeyStore? sessionKeyStore = null,
        bool enforceRailCallerImagePath = false,
        string? allowedUpgradeDirectory = null,
        bool launchProcessesWithoutWindow = false)
        : this(
            mountManager,
            ownsMountManager,
            shutdownAction,
            logger,
            railTrackerPipeName,
            telemetryCollector ?? new KernelTelemetryCollector(enableEtwSession: false),
            telemetryCollector is null || ownsTelemetryCollector,
            scheduleServiceRestartAction,
            applyGuestSessionHardening: false,
            diagnosticRingBuffer: diagnosticRingBuffer,
            vpnTunnelService: vpnTunnelService,
            ownsVpnTunnelService: ownsVpnTunnelService,
            agentInstanceId: agentInstanceId,
            sessionKeyStore: sessionKeyStore,
            enforceRailCallerImagePath: enforceRailCallerImagePath,
            allowedUpgradeDirectory: allowedUpgradeDirectory,
            launchProcessesWithoutWindow: launchProcessesWithoutWindow)
    {
        ArgumentNullException.ThrowIfNull(acceptClientStreamAsync);
        _customAcceptAsync = acceptClientStreamAsync;
        _customStop = onStop;
    }

    public static string AgentVersion { get; } = ResolveAgentVersion();

    public static string AgentSha256 { get; } = ComputeCurrentExecutableSha256BestEffort();

    public string AgentInstanceId => _agentInstanceId;

    public Plan9MountManager MountManager => _mountManager;

    public KernelTelemetryCollector TelemetryCollector => _telemetryCollector;

    public GuestApiHookManager ApiHookManager => _apiHookManager;

    public int? LocalListenPort { get; private set; }

    public string? RailTrackerPipeName => _railTrackerPipeName;

    public bool IsRunning => Volatile.Read(ref _started) != 0 && Volatile.Read(ref _disposed) == 0;

    public int ActiveClientCount => _activeClients.Count;

    internal Func<bool?>? RdpListenerProbeOverride { get; set; }

    internal Func<bool?>? InteractiveSessionProbeOverride { get; set; }

    internal Func<bool?>? InteractiveSessionDisconnectedProbeOverride { get; set; }

    private bool IsGuestServiceRuntime =>
        _applyGuestSessionHardening
        && OperatingSystem.IsWindows()
        && WindowsServiceHelpers.IsWindowsService();

    public static GuestControlServer CreateForTcpLoopback(
        int listenPort = 0,
        Plan9MountManager? mountManager = null,
        bool ownsMountManager = true,
        Func<CancellationToken, Task>? shutdownAction = null,
        ILogger<GuestControlServer>? logger = null,
        string? railTrackerPipeName = null,
        KernelTelemetryCollector? telemetryCollector = null,
        bool ownsTelemetryCollector = true,
        Action<string>? scheduleServiceRestartAction = null,
        GuestDiagnosticRingBuffer? diagnosticRingBuffer = null,
        GuestVpnTunnelService? vpnTunnelService = null,
        bool ownsVpnTunnelService = true,
        string? agentInstanceId = null,
        GuestSessionKeyStore? sessionKeyStore = null,
        bool enforceRailCallerImagePath = false,
        string? allowedUpgradeDirectory = null,
        bool launchProcessesWithoutWindow = false,
        GuestApiHookManager? apiHookManager = null,
        bool ownsApiHookManager = true)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(listenPort);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(listenPort, ushort.MaxValue);

        var listener = new TcpListener(IPAddress.Loopback, listenPort);
        return new GuestControlServer(
            listener,
            mountManager,
            ownsListener: true,
            ownsMountManager: ownsMountManager,
            shutdownAction: shutdownAction,
            logger: logger,
            railTrackerPipeName: railTrackerPipeName,
            telemetryCollector: telemetryCollector,
            ownsTelemetryCollector: ownsTelemetryCollector,
            scheduleServiceRestartAction: scheduleServiceRestartAction,
            diagnosticRingBuffer: diagnosticRingBuffer,
            vpnTunnelService: vpnTunnelService,
            ownsVpnTunnelService: ownsVpnTunnelService,
            agentInstanceId: agentInstanceId,
            sessionKeyStore: sessionKeyStore,
            enforceRailCallerImagePath: enforceRailCallerImagePath,
            allowedUpgradeDirectory: allowedUpgradeDirectory,
            launchProcessesWithoutWindow: launchProcessesWithoutWindow,
            apiHookManager: apiHookManager,
            ownsApiHookManager: ownsApiHookManager);
    }

    internal static bool ApplyGuestSessionHardeningBestEffort(
        ILogger? logger = null,
        string? vpnExecutablePath = null,
        string? serviceName = null)
    {
        if (!OperatingSystem.IsWindows() || !WindowsServiceHelpers.IsWindowsService())
        {
            return false;
        }

        bool needsDeferredBaseline = false;
        try
        {
            string setupCompletePath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "Setup",
                "Scripts",
                "SetupComplete.cmd");
            TryDeleteFileBestEffort(setupCompletePath);

            needsDeferredBaseline = GuestBackgroundHardening.ApplyFastSynchronousHardeningBestEffort(
                serviceName,
                SandvisorConstants.DefaultGuestUsername);
            HardenGuestBinaryDirectoriesBestEffort(Environment.ProcessPath, vpnExecutablePath);
            if (logger is not null)
            {
                GuestControlServerLog.GuestSessionHardeningApplied(logger);
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort guest policy hardening.
        }
        catch (SecurityException)
        {
            // Best-effort guest policy hardening.
        }
        catch (IOException)
        {
            // Best-effort guest policy hardening.
        }

        return needsDeferredBaseline;
    }

    internal static void HardenGuestBinaryDirectoriesBestEffort(
        string? guestAgentExecutablePath,
        string? guestVpnExecutablePath)
    {
        // GuestAgent directory retains Users:ReadAndExecute so interactive Medium-Integrity
        // "--rail-exec" launches continue working, while stripping Users write/create rights
        // (especially under C:\ProgramData) to block staging or DLL-hijack tampering.
        string? agentDirectory = !string.IsNullOrWhiteSpace(guestAgentExecutablePath)
            ? Path.GetDirectoryName(Path.GetFullPath(guestAgentExecutablePath.Trim().Trim('"')))
            : null;
        if (!string.IsNullOrWhiteSpace(agentDirectory) && Directory.Exists(agentDirectory))
        {
            ApplyRestrictedDirectoryAclBestEffort(agentDirectory, allowUsersReadAndExecute: true);
        }

        // VPN runtime binaries (hev-socks5-tunnel + wintun.dll) are launched exclusively by
        // LocalSystem Session 0, so non-elevated Users need zero directory access.
        string? vpnDirectory = !string.IsNullOrWhiteSpace(guestVpnExecutablePath)
            ? Path.GetDirectoryName(Path.GetFullPath(guestVpnExecutablePath.Trim().Trim('"')))
            : null;
        if (!string.IsNullOrWhiteSpace(vpnDirectory)
            && Directory.Exists(vpnDirectory)
            && !string.Equals(vpnDirectory, agentDirectory, StringComparison.OrdinalIgnoreCase))
        {
            ApplyRestrictedDirectoryAclBestEffort(vpnDirectory, allowUsersReadAndExecute: false);
        }
    }

    internal static bool ApplyClipboardPolicyToHive(RegistryKey rootHive, bool restrictGuestToHostClipboard)
    {
        ArgumentNullException.ThrowIfNull(rootHive);

        if (restrictGuestToHostClipboard)
        {
            // Windows 11 22H2+ native RDS policy: SCClipLevel = 0 disables server (guest) -> client (host)
            // clipboard transfer while keeping host -> guest copy/paste active.
            return GuestBackgroundHardening.EnsureRegistryDwordBestEffort(
                rootHive,
                TerminalServicesPoliciesSubKey,
                "SCClipLevel",
                0);
        }

        try
        {
            using RegistryKey? key = rootHive.OpenSubKey(TerminalServicesPoliciesSubKey, writable: true);
            if (key is null || key.GetValue("SCClipLevel") is null)
            {
                return false;
            }

            key.DeleteValue("SCClipLevel", throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort cleanup of guest-to-host clipboard restriction.
            return false;
        }
    }

    private static void ApplyRestrictedDirectoryAclBestEffort(
        string directoryPath,
        bool allowUsersReadAndExecute)
    {
        try
        {
            var dirInfo = new DirectoryInfo(directoryPath);
            if (!dirInfo.Exists || (dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            DirectorySecurity security = new();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            if (allowUsersReadAndExecute)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    s_builtinUsersSid,
                    FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
            or IOException
            or IdentityNotMappedException
            or InvalidOperationException
            or PlatformNotSupportedException)
        {
            // Best-effort guest directory ACL hardening.
        }
    }

    internal static void ApplyGuestSessionHardeningToHive(RegistryKey rootHive)
    {
        ArgumentNullException.ThrowIfNull(rootHive);
        _ = GuestBackgroundHardening.ApplyMachineHiveHardening(rootHive);
    }

    internal static void TryDeletePreviousBinaryLeftover(string? currentExecutablePath = null)
    {
        string? exePath = string.IsNullOrWhiteSpace(currentExecutablePath)
            ? Environment.ProcessPath
            : currentExecutablePath.Trim();

        if (string.IsNullOrWhiteSpace(exePath))
        {
            return;
        }

        string directPrev = $"{exePath}.prev";
        string changedPrev = Path.ChangeExtension(exePath, ".exe.prev");

        TryDeleteFileBestEffort(directPrev);
        if (!string.Equals(changedPrev, directPrev, StringComparison.OrdinalIgnoreCase))
        {
            TryDeleteFileBestEffort(changedPrev);
        }
    }

    internal static void TryResetToInheritedAcl(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return;
        }

        try
        {
            var fileInfo = new FileInfo(filePath);
            FileSecurity security = fileInfo.GetAccessControl(AccessControlSections.Access);
            security.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);

            AuthorizationRuleCollection explicitRules = security.GetAccessRules(
                includeExplicit: true,
                includeInherited: false,
                typeof(SecurityIdentifier));

            foreach (AuthorizationRule rule in explicitRules)
            {
                security.PurgeAccessRules(rule.IdentityReference);
            }

            fileInfo.SetAccessControl(security);
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort ACL reset to inherited parent directory DACL.
        }
        catch (IOException)
        {
            // Best-effort ACL reset to inherited parent directory DACL.
        }
        catch (IdentityNotMappedException)
        {
            // Best-effort ACL reset to inherited parent directory DACL.
        }
        catch (InvalidOperationException)
        {
            // Best-effort ACL reset to inherited parent directory DACL.
        }
        catch (PlatformNotSupportedException)
        {
            // Best-effort ACL reset to inherited parent directory DACL.
        }
    }

    internal static bool IsAllowedTempDumpDeletionPath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return false;
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(fullPath);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }

        if (!normalizedPath.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Reject NTFS Alternate Data Streams (e.g., "file.txt:stream.dmp").
        if (normalizedPath.IndexOf(':', 2) >= 0)
        {
            return false;
        }

        if (IsPathWithinDirectory(normalizedPath, Path.GetTempPath()))
        {
            return true;
        }

        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string windowsTempDir = string.IsNullOrWhiteSpace(windowsDir)
            ? @"C:\Windows\Temp"
            : Path.Combine(windowsDir, "Temp");

        return IsPathWithinDirectory(normalizedPath, windowsTempDir);
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            throw new InvalidOperationException("GuestControlServer has already been started.");
        }

        NamedPipeServerStream? initialRailPipe = null;
        try
        {
            bool needsDeferredBaseline = false;
            if (IsGuestServiceRuntime)
            {
                needsDeferredBaseline = ApplyGuestSessionHardeningBestEffort(_logger, _vpnExecutablePathForAcl, _serviceName);
                _ = GuestProfileInitializer.EnsureUserProfileInitialized(
                    SandvisorConstants.DefaultGuestUsername,
                    _logger);
            }

            if (_tcpListener is not null)
            {
                _tcpListener.Start();
                if (_tcpListener.LocalEndpoint is IPEndPoint endPoint)
                {
                    LocalListenPort = endPoint.Port;
                }

                if (_logger is not null)
                {
                    GuestControlServerLog.StartedTcpListener(_logger, LocalListenPort ?? 0);
                }
            }
            else if (_customAcceptAsync is null)
            {
                _hvSocketListener = new HvSocketListener(
                    HvSocket.HvGuidParent,
                    SandvisorConstants.ControlChannelServiceId,
                    rejectLoopbackPeers: true);

                if (_logger is not null)
                {
                    GuestControlServerLog.StartedHvSocketListener(_logger, SandvisorConstants.ControlChannelServiceId);
                }
            }

            if (!string.IsNullOrWhiteSpace(_railTrackerPipeName))
            {
                initialRailPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
                    _railTrackerPipeName,
                    allowedUserSid: null);

                if (_logger is not null)
                {
                    GuestControlServerLog.StartedRailTrackerPipe(_logger, _railTrackerPipeName);
                }

                NamedPipeServerStream firstPipe = initialRailPipe;
                initialRailPipe = null;
                _railTrackerAcceptLoopTask = Task.Run(
                    () => AcceptRailTrackerPipeLoopAsync(firstPipe, _shutdownCts.Token),
                    CancellationToken.None);
            }

            _telemetryCollector.Start();
            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_shutdownCts.Token), CancellationToken.None);

            if (needsDeferredBaseline)
            {
                _backgroundHardeningTask = Task.Run(
                    () => GuestBackgroundHardening.RunDeferredBaselinePassBestEffort(
                        _serviceName,
                        SandvisorConstants.DefaultGuestUsername,
                        _telemetryCollector,
                        _shutdownCts.Token),
                    CancellationToken.None);
            }
        }
        catch
        {
            initialRailPipe?.Dispose();
            _hvSocketListener?.Dispose();
            _hvSocketListener = null;
            Volatile.Write(ref _started, 0);
            throw;
        }
    }

    public async Task ServeClientStreamAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token, cancellationToken);
        CancellationToken effectiveToken = linkedCts.Token;

        bool connectionAuthenticated = false;
        if (_sessionKeyStore is not null && _sessionKeyStore.TryGetKey(out byte[]? initialSessionKey))
        {
            bool authenticated = await HvSocketChannelAuth.AuthenticateServerAsync(
                stream,
                initialSessionKey,
                HvSocketAuthChannel.Control,
                cancellationToken: effectiveToken).ConfigureAwait(false);
            if (!authenticated)
            {
                return;
            }

            connectionAuthenticated = true;
        }

        var openReceiveStreams = new Dictionary<string, FileStream>(StringComparer.OrdinalIgnoreCase);
        var openHardenedReceiveSessions = new Dictionary<string, SafeGuestWriteFileSession>(StringComparer.OrdinalIgnoreCase);
        try
        {
            while (!effectiveToken.IsCancellationRequested)
            {
                // If another connection bootstrapped and locked K_vm while this unauthenticated
                // connection was open, terminate immediately so no unauthenticated command executes.
                if (!connectionAuthenticated && _sessionKeyStore is { IsInitialized: true })
                {
                    break;
                }

                GuestControlRequest? request = await IpcFraming.ReceiveAsync(
                    stream,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    effectiveToken).ConfigureAwait(false);

                if (request is null)
                {
                    break;
                }

                if (!connectionAuthenticated && _sessionKeyStore is { IsInitialized: true })
                {
                    break;
                }

                string incomingCommand = request.Command?.Trim() ?? string.Empty;
                bool requiresAuthenticatedSession =
                    incomingCommand.Equals(GuestControlCommands.ExecCommandStream, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.TelemetryStream, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.ExecJobControl, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.InspectPath, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.EnsureWinGetReady, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.RunWinGetPackageOp, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.ScanInstalledSoftware, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.GuiCommand, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.PrepareForSaveState, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.DeployHookBinaries, StringComparison.OrdinalIgnoreCase);

                if (requiresAuthenticatedSession
                    && !connectionAuthenticated
                    && _sessionKeyStore is { RequireAuthenticatedChannelsForVpnAndRdp: true })
                {
                    if (incomingCommand.Equals(GuestControlCommands.ExecCommandStream, StringComparison.OrdinalIgnoreCase))
                    {
                        await IpcFraming.SendAsync(
                            stream,
                            new ExecStreamFrame(
                                ExecStreamFrameTypes.Error,
                                ErrorCode: IpcErrorCodes.AccessDenied,
                                ErrorMessage: "Authenticated HvSocket session key is required before executing commands."),
                            SandvisorIpcJsonContext.Default.ExecStreamFrame,
                            effectiveToken).ConfigureAwait(false);
                        break;
                    }

                    await IpcFraming.SendAsync(
                        stream,
                        new GuestControlResponse(
                            request.RequestId ?? string.Empty,
                            Success: false,
                            ErrorMessage: "Authenticated HvSocket session key is required.",
                            ErrorCode: IpcErrorCodes.AccessDenied),
                        SandvisorIpcJsonContext.Default.GuestControlResponse,
                        effectiveToken).ConfigureAwait(false);
                    break;
                }

                if (incomingCommand.Equals(GuestControlCommands.ExecCommandStream, StringComparison.OrdinalIgnoreCase))
                {
                    await _commandExecutor.HandleExecStreamAsync(request, stream, effectiveToken).ConfigureAwait(false);
                    break;
                }

                if (incomingCommand.Equals(GuestControlCommands.TelemetryStream, StringComparison.OrdinalIgnoreCase))
                {
                    await HandleTelemetryStreamAsync(request, stream, effectiveToken).ConfigureAwait(false);
                    break;
                }

                bool isCancelableOneShotSoftwareOp =
                    incomingCommand.Equals(GuestControlCommands.EnsureWinGetReady, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.RunWinGetPackageOp, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.ScanInstalledSoftware, StringComparison.OrdinalIgnoreCase);

                GuestControlResponse response;
                if (isCancelableOneShotSoftwareOp)
                {
                    using var opCts = CancellationTokenSource.CreateLinkedTokenSource(effectiveToken);
                    using var watchStopCts = CancellationTokenSource.CreateLinkedTokenSource(effectiveToken);
                    int opFinished = 0;
                    _ = WatchClientDisconnectAsync(
                        stream,
                        () =>
                        {
                            if (Volatile.Read(ref opFinished) == 0)
                            {
                                try
                                {
                                    opCts.Cancel();
                                }
                                catch (ObjectDisposedException)
                                {
                                }
                            }
                        },
                        watchStopCts.Token);

                    try
                    {
                        response = await HandleRequestCoreAsync(
                            request,
                            openReceiveStreams,
                            openHardenedReceiveSessions,
                            opCts.Token).ConfigureAwait(false);
                    }
                    finally
                    {
                        Volatile.Write(ref opFinished, 1);
                        await watchStopCts.CancelAsync().ConfigureAwait(false);
                    }

                    if (!opCts.IsCancellationRequested)
                    {
                        await IpcFraming.SendAsync(
                            stream,
                            response,
                            SandvisorIpcJsonContext.Default.GuestControlResponse,
                            effectiveToken).ConfigureAwait(false);
                    }

                    // Dedicated one-shot software RPC stream closes on return, unblocking any pending ReadAsync.
                    break;
                }

                response = await HandleRequestCoreAsync(
                    request,
                    openReceiveStreams,
                    openHardenedReceiveSessions,
                    effectiveToken).ConfigureAwait(false);

                await IpcFraming.SendAsync(
                    stream,
                    response,
                    SandvisorIpcJsonContext.Default.GuestControlResponse,
                    effectiveToken).ConfigureAwait(false);

                if (!connectionAuthenticated
                    && incomingCommand.Equals(GuestControlCommands.BootstrapSessionKey, StringComparison.OrdinalIgnoreCase)
                    && response.Success)
                {
                    // Close the one-shot bootstrap stream immediately so all subsequent requests
                    // authenticate via HvSocketChannelAuth with K_vm.
                    break;
                }
            }
        }
        finally
        {
            foreach (SafeGuestWriteFileSession hardenedSession in openHardenedReceiveSessions.Values)
            {
                await hardenedSession.DisposeAsync().ConfigureAwait(false);
            }

            openHardenedReceiveSessions.Clear();

            foreach (FileStream openStream in openReceiveStreams.Values)
            {
                await openStream.DisposeAsync().ConfigureAwait(false);
            }

            openReceiveStreams.Clear();
        }
    }

    public Task<GuestControlResponse> HandleRequestAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken = default)
    {
        return HandleRequestCoreAsync(request, openReceiveStreams: null, openHardenedReceiveSessions: null, cancellationToken);
    }

    private async Task<GuestControlResponse> HandleRequestCoreAsync(
        GuestControlRequest request,
        Dictionary<string, FileStream>? openReceiveStreams,
        Dictionary<string, SafeGuestWriteFileSession>? openHardenedReceiveSessions,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        string requestId = request.RequestId ?? string.Empty;
        string command = request.Command?.Trim() ?? string.Empty;

        if (_logger is not null)
        {
            GuestControlServerLog.HandlingCommand(_logger, command, requestId);
        }

        try
        {
            return command switch
            {
                string c when c.Equals(GuestControlCommands.Ping, StringComparison.OrdinalIgnoreCase) =>
                    HandlePing(requestId),
                string c when c.Equals(GuestControlCommands.MountPlan9Share, StringComparison.OrdinalIgnoreCase) =>
                    await HandleMountPlan9ShareAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.UnmountPlan9Share, StringComparison.OrdinalIgnoreCase) =>
                    await HandleUnmountPlan9ShareAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.ReceiveFile, StringComparison.OrdinalIgnoreCase) =>
                    await HandleReceiveFileAsync(request, openReceiveStreams, openHardenedReceiveSessions, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.PrepareDirectoryCopy, StringComparison.OrdinalIgnoreCase) =>
                    HandlePrepareDirectoryCopy(request),
                string c when c.Equals(GuestControlCommands.CleanupPartialPath, StringComparison.OrdinalIgnoreCase) =>
                    await HandleCleanupPartialPathAsync(request, openReceiveStreams).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.GetVolumeFreeBytes, StringComparison.OrdinalIgnoreCase) =>
                    HandleGetVolumeFreeBytes(request),
                string c when c.Equals(GuestControlCommands.ReadFile, StringComparison.OrdinalIgnoreCase) =>
                    await HandleReadFileAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.LaunchProcess, StringComparison.OrdinalIgnoreCase) =>
                    HandleLaunchProcess(request),
                string c when c.Equals(GuestControlCommands.GetActiveProcesses, StringComparison.OrdinalIgnoreCase) =>
                    HandleGetActiveProcesses(requestId),
                string c when c.Equals(GuestControlCommands.GetTelemetry, StringComparison.OrdinalIgnoreCase) =>
                    HandleGetTelemetry(request),
                string c when c.Equals(GuestControlCommands.ConfigureTelemetry, StringComparison.OrdinalIgnoreCase) =>
                    HandleConfigureTelemetry(request),
                string c when c.Equals(GuestControlCommands.DumpProcessMemory, StringComparison.OrdinalIgnoreCase) =>
                    await HandleDumpProcessMemoryAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.FlushVolumes, StringComparison.OrdinalIgnoreCase) =>
                    await HandleFlushVolumesAsync(requestId, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.UpgradeAgent, StringComparison.OrdinalIgnoreCase) =>
                    await HandleUpgradeAgentAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.GetDiagnostics, StringComparison.OrdinalIgnoreCase) =>
                    HandleGetDiagnostics(requestId),
                string c when c.Equals(GuestControlCommands.CheckFileSha256, StringComparison.OrdinalIgnoreCase) =>
                    await HandleCheckFileSha256Async(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.ConfigureVpnTunnel, StringComparison.OrdinalIgnoreCase) =>
                    await HandleConfigureVpnTunnelAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.PrepareGpuDrivers, StringComparison.OrdinalIgnoreCase) =>
                    await HandlePrepareGpuDriversAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.CleanupGpuDrivers, StringComparison.OrdinalIgnoreCase) =>
                    HandleCleanupGpuDrivers(requestId),
                string c when c.Equals(GuestControlCommands.VerifyGpuReady, StringComparison.OrdinalIgnoreCase) =>
                    await HandleVerifyGpuReadyAsync(requestId, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.BootstrapSessionKey, StringComparison.OrdinalIgnoreCase) =>
                    HandleBootstrapSessionKey(request),
                string c when c.Equals(GuestControlCommands.ConfigureClipboardPolicy, StringComparison.OrdinalIgnoreCase) =>
                    HandleConfigureClipboardPolicy(request),
                string c when c.Equals(GuestControlCommands.ShutdownGuest, StringComparison.OrdinalIgnoreCase) =>
                    await HandleShutdownGuestAsync(requestId, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.ExecJobControl, StringComparison.OrdinalIgnoreCase) =>
                    await _commandExecutor.HandleJobControlAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.InspectPath, StringComparison.OrdinalIgnoreCase) =>
                    HandleInspectPath(request),
                string c when c.Equals(GuestControlCommands.EnsureWinGetReady, StringComparison.OrdinalIgnoreCase) =>
                    await HandleEnsureWinGetReadyAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.RunWinGetPackageOp, StringComparison.OrdinalIgnoreCase) =>
                    await HandleRunWinGetPackageOpAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.ScanInstalledSoftware, StringComparison.OrdinalIgnoreCase) =>
                    await HandleScanInstalledSoftwareAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.GuiCommand, StringComparison.OrdinalIgnoreCase) =>
                    await HandleGuiCommandAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.PrepareForSaveState, StringComparison.OrdinalIgnoreCase) =>
                    await HandlePrepareForSaveStateAsync(requestId, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.DeployHookBinaries, StringComparison.OrdinalIgnoreCase) =>
                    HandleDeployHookBinaries(request),
                _ => new GuestControlResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: $"Unsupported guest control command '{command}'."),
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is ArgumentException
            or InvalidOperationException
            or IOException
            or Win32Exception
            or UnauthorizedAccessException
            or FormatException
            or TimeoutException
            or SocketException
            or NotSupportedException)
        {
            if (_logger is not null)
            {
                GuestControlServerLog.CommandFailed(_logger, command, requestId, ex);
            }

            return new GuestControlResponse(requestId, Success: false, ErrorMessage: ex.Message);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdownCts.CancelAsync().ConfigureAwait(false);

        _hvSocketListener?.Dispose();
        _hvSocketListener = null;

        if (_tcpListener is not null)
        {
            _tcpListener.Stop();
            if (_ownsTcpListener)
            {
                _tcpListener.Dispose();
            }

            _tcpListener = null;
        }

        _customStop?.Invoke();

        await AwaitTaskIgnoreShutdownErrorsAsync(_acceptLoopTask).ConfigureAwait(false);
        await AwaitTaskIgnoreShutdownErrorsAsync(_railTrackerAcceptLoopTask).ConfigureAwait(false);
        await AwaitTaskIgnoreShutdownErrorsAsync(_backgroundHardeningTask).ConfigureAwait(false);

        Task[] pendingClients = [.. _activeClients.Values, .. _activeRailPipeClients.Values];
        if (pendingClients.Length > 0)
        {
            await Task.WhenAll(pendingClients).ConfigureAwait(false);
        }

        await _commandExecutor.DisposeAsync().ConfigureAwait(false);
        await _guiBroker.DisposeAsync().ConfigureAwait(false);

        CancellationTokenSource? monitorCts;
        Task? monitorTask;
        CancellationTokenSource? exitGraceCts;
        Task? exitGraceTask;
        ProcessTreeJobTracker? tracker;

        lock (_processLock)
        {
            monitorCts = _monitorCts;
            monitorTask = _monitorTask;
            exitGraceCts = _exitGraceCts;
            exitGraceTask = _exitGraceTask;
            tracker = _jobTracker;
            _monitorCts = null;
            _monitorTask = null;
            _exitGraceCts = null;
            _exitGraceTask = null;
            _jobTracker = null;
            _monitoredJobTracker = null;
            _interactiveRailSessions.Clear();
            _railSessionOwners.Clear();
        }

        if (monitorCts is not null)
        {
            await monitorCts.CancelAsync().ConfigureAwait(false);
        }

        if (exitGraceCts is not null)
        {
            await exitGraceCts.CancelAsync().ConfigureAwait(false);
        }

        await AwaitTaskIgnoreShutdownErrorsAsync(monitorTask).ConfigureAwait(false);
        await AwaitTaskIgnoreShutdownErrorsAsync(exitGraceTask).ConfigureAwait(false);

        monitorCts?.Dispose();
        exitGraceCts?.Dispose();
        if (tracker is not null)
        {
            tracker.ProcessAdded -= OnJobTrackerProcessAdded;
            await tracker.DisposeAsync().ConfigureAwait(false);
        }

        if (_ownsVpnTunnelService)
        {
            await _vpnTunnelService.DisposeAsync().ConfigureAwait(false);
        }

        if (_ownsApiHookManager)
        {
            _apiHookManager.Dispose();
        }

        if (_ownsTelemetryCollector)
        {
            _telemetryCollector.Dispose();
        }

        if (_ownsMountManager)
        {
            await _mountManager.DisposeAsync().ConfigureAwait(false);
        }

        _shutdownCts.Dispose();

        if (_logger is not null)
        {
            GuestControlServerLog.Stopped(_logger);
        }
    }

    private GuestControlResponse HandlePing(string requestId)
    {
        _guiBroker.ResetActiveLeaseClockOnPing();
        (int activeCount, bool exited) = ReadProcessState();
        string? guestUserProfilePath = ResolveGuestUserProfilePathForPing();
        Func<bool?>? interactiveSessionProbe = InteractiveSessionProbeOverride ?? _interactiveSessionProbeOverride;
        bool? hasInteractiveUserSession;
        bool? interactiveSessionDisconnected;
        if (interactiveSessionProbe is not null)
        {
            hasInteractiveUserSession = interactiveSessionProbe();
            interactiveSessionDisconnected = InteractiveSessionDisconnectedProbeOverride?.Invoke();
        }
        else if (IsGuestServiceRuntime)
        {
            bool found = GuestWtsSessionHelper.TryFindLoggedOnUserSession(
                expectedUsername: null,
                out _,
                out bool isActive);
            hasInteractiveUserSession = found;
            interactiveSessionDisconnected = found && !isActive;
        }
        else
        {
            hasInteractiveUserSession = null;
            interactiveSessionDisconnected = InteractiveSessionDisconnectedProbeOverride?.Invoke();
        }

        bool? rdpListenerReady = RdpListenerProbeOverride is not null
            ? RdpListenerProbeOverride()
            : (IsGuestServiceRuntime
                ? !IsWindowsSetupInProgress() && GuestRdpBridge.IsPortListening(_rdpTargetPort)
                : null);

        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            ActiveProcessCount: activeCount,
            ProcessTreeExited: exited,
            GuestAgentVersion: AgentVersion,
            AgentSha256: AgentSha256,
            AgentInstanceId: _agentInstanceId,
            AuthProtocolVersion: _sessionKeyStore is not null ? HvSocketChannelAuth.ProtocolVersion : null,
            SupportsAuthenticatedVirtualPlan9: true,
            SupportsStreamingDirectoryCopy: true,
            GuestUserProfilePath: guestUserProfilePath,
            SupportsExecStream: true,
            ActiveExecCount: _commandExecutor.ActiveExecCount,
            SupportsGuiAutomation: true,
            HasInteractiveUserSession: hasInteractiveUserSession,
            RdpListenerReady: rdpListenerReady,
            InteractiveSessionDisconnected: interactiveSessionDisconnected,
            SupportsTelemetryStream: true,
            SupportsApiHooking: true);
    }

    private static bool IsWindowsSetupInProgress()
    {
        try
        {
            using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using RegistryKey? setupKey = hklm.OpenSubKey(@"SYSTEM\Setup", writable: false);
            if (setupKey is null)
            {
                return false;
            }

            if (setupKey.GetValue("SystemSetupInProgress") is int systemSetup && systemSetup != 0)
            {
                return true;
            }

            if (setupKey.GetValue("OOBEInProgress") is int oobe && oobe != 0)
            {
                return true;
            }

            return false;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return false;
        }
    }

    private async Task<GuestControlResponse> HandleGuiCommandAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.GuiCommand is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "GuiCommand payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        return await _guiBroker
            .HandleGuiCommandAsync(request.RequestId, request.GuiCommand, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<GuestControlResponse> HandlePrepareForSaveStateAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        await _guiBroker.PrepareForSaveStateAsync(cancellationToken).ConfigureAwait(false);
        return new GuestControlResponse(requestId, Success: true);
    }

    private GuestControlResponse HandleBootstrapSessionKey(GuestControlRequest request)
    {
        if (_sessionKeyStore is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Session key authentication is not enabled on this GuestAgent instance.");
        }

        if (string.IsNullOrWhiteSpace(request.SessionKeyBase64))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SessionKeyBase64 is required for BootstrapSessionKey.");
        }

        byte[] keyBytes;
        try
        {
            keyBytes = Convert.FromBase64String(request.SessionKeyBase64.Trim());
        }
        catch (FormatException)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SessionKeyBase64 is not valid Base64.");
        }

        if (keyBytes.Length != HvSocketChannelAuth.SessionKeyBytes)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Session key must be {HvSocketChannelAuth.SessionKeyBytes} bytes.");
        }

        if (!_sessionKeyStore.TryInitializeKey(keyBytes))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "GuestAgent session key has already been bootstrapped and locked.");
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            GuestAgentVersion: AgentVersion,
            AgentSha256: AgentSha256,
            AgentInstanceId: _agentInstanceId,
            AuthProtocolVersion: HvSocketChannelAuth.ProtocolVersion,
            SupportsAuthenticatedVirtualPlan9: true,
            SupportsStreamingDirectoryCopy: true,
            SupportsExecStream: true);
    }

    private GuestControlResponse HandleConfigureClipboardPolicy(GuestControlRequest request)
    {
        if (!request.RestrictGuestToHostClipboard.HasValue)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "RestrictGuestToHostClipboard is required for ConfigureClipboardPolicy.");
        }

        if (IsGuestServiceRuntime)
        {
            try
            {
                bool changed;
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    changed = ApplyClipboardPolicyToHive(hklm, request.RestrictGuestToHostClipboard.Value);
                }

                if (changed)
                {
                    TryRecycleRdpClipInActiveSessionBestEffort();
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message);
            }
        }

        return new GuestControlResponse(request.RequestId, Success: true);
    }

    private unsafe void TryRecycleRdpClipInActiveSessionBestEffort()
    {
        if (!OperatingSystem.IsWindows()
            || !GuestWtsSessionHelper.TryFindLoggedOnUserSession(expectedUsername: null, out uint activeSessionId))
        {
            return;
        }

        string expectedRdpClipPath = Path.Combine(Environment.SystemDirectory, "rdpclip.exe");
        int terminatedCount = 0;

        using SafeKernelHandle snapshot = GuestSystemNative.CreateToolhelp32Snapshot(
            GuestSystemNative.Th32csSnapProcess,
            0u);
        if (snapshot.IsInvalid)
        {
            return;
        }

        GuestSystemNative.ProcessEntry32W entry = default;
        entry.DwSize = (uint)sizeof(GuestSystemNative.ProcessEntry32W);
        if (!GuestSystemNative.Process32FirstW(snapshot, ref entry))
        {
            return;
        }

        char[] imagePathBuffer = new char[512];
        do
        {
            string exeName = new(entry.SzExeFile);
            if (!string.Equals(exeName, "rdpclip.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!GuestSystemNative.ProcessIdToSessionId(entry.Th32ProcessId, out uint procSessionId)
                || procSessionId != activeSessionId)
            {
                continue;
            }

            using SafeKernelHandle procHandle = GuestSystemNative.OpenProcess(
                GuestSystemNative.ProcessQueryLimitedInformation
                    | GuestSystemNative.ProcessTerminate
                    | GuestSystemNative.Synchronize,
                inheritHandle: false,
                entry.Th32ProcessId);
            if (procHandle.IsInvalid)
            {
                continue;
            }

            uint charCount = (uint)imagePathBuffer.Length;
            bool gotImageName;
            fixed (char* ptr = imagePathBuffer)
            {
                gotImageName = GuestSystemNative.QueryFullProcessImageNameW(procHandle, 0u, ptr, ref charCount);
            }

            if (!gotImageName || charCount == 0)
            {
                continue;
            }

            string fullImagePath = new(imagePathBuffer, 0, (int)charCount);
            if (!string.Equals(fullImagePath, expectedRdpClipPath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (GuestSystemNative.TerminateProcess(procHandle, 0u))
            {
                _ = GuestSystemNative.WaitForSingleObject(procHandle, 2_000u);
                terminatedCount++;
            }
        }
        while (GuestSystemNative.Process32NextW(snapshot, ref entry));

        // Only relaunch when an active rdpclip.exe instance was recycled so we never spawn an
        // orphan process in a session without clipboard redirection active.
        if (terminatedCount > 0)
        {
            _ = GuestWtsSessionHelper.TryLaunchStandardUserProcessInSession(
                activeSessionId,
                expectedRdpClipPath,
                Environment.SystemDirectory);
        }
    }

    private async Task<GuestControlResponse> HandleMountPlan9ShareAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.ShareAccessName))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ShareAccessName is required for MountPlan9Share.");
        }

        if (string.IsNullOrWhiteSpace(request.MountPoint))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "MountPoint is required for MountPlan9Share.");
        }

        if (TryCreateProfileInitializationFailureResponse(request.RequestId, request.MountPoint) is GuestControlResponse profileError)
        {
            return profileError;
        }

        ReadOnlyMemory<byte>? virtualPlan9SessionKey = null;
        if (request.UseVirtualPlan9Auth)
        {
            if (!request.ReadOnly)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Authenticated virtual Plan 9 shares must be mounted read-only.");
            }

            if (_sessionKeyStore is null || !_sessionKeyStore.TryGetKey(out byte[]? sessionKey))
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: "Virtual Plan 9 authentication requires an initialized guest session key.");
            }

            virtualPlan9SessionKey = sessionKey;
        }

        uint port = request.Plan9Port == 0 ? SandvisorConstants.Plan9Port : request.Plan9Port;
        Plan9MountEntry mount = await _mountManager.MountAsync(
            request.ShareAccessName,
            request.MountPoint,
            request.ReadOnly,
            port,
            virtualPlan9SessionKey,
            cancellationToken).ConfigureAwait(false);

        _telemetryCollector.RegisterLiveMountPoint(mount.MountPoint);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: mount.MountPoint);
    }

    private async Task<GuestControlResponse> HandleUnmountPlan9ShareAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        string? shareOrMount = !string.IsNullOrWhiteSpace(request.ShareAccessName)
            ? request.ShareAccessName
            : request.MountPoint;

        if (string.IsNullOrWhiteSpace(shareOrMount))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ShareAccessName or MountPoint is required for UnmountPlan9Share.");
        }

        string? mountPointToUnregister = !string.IsNullOrWhiteSpace(request.MountPoint)
            ? request.MountPoint
            : null;

        if (mountPointToUnregister is null)
        {
            IReadOnlyList<Plan9MountEntry> activeMounts = await _mountManager
                .GetActiveMountsAsync(cancellationToken)
                .ConfigureAwait(false);
            for (int i = 0; i < activeMounts.Count; i++)
            {
                if (string.Equals(activeMounts[i].ShareAccessName, shareOrMount, StringComparison.OrdinalIgnoreCase))
                {
                    mountPointToUnregister = activeMounts[i].MountPoint;
                    break;
                }
            }
        }

        bool unmounted = await _mountManager.UnmountAsync(shareOrMount, cancellationToken).ConfigureAwait(false);
        if (!unmounted)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Plan 9 share '{shareOrMount}' is not currently mounted.");
        }

        if (!string.IsNullOrWhiteSpace(mountPointToUnregister))
        {
            _telemetryCollector.UnregisterMountPoint(mountPointToUnregister);
        }

        return new GuestControlResponse(request.RequestId, Success: true);
    }

    private async Task<GuestControlResponse> HandleReceiveFileAsync(
        GuestControlRequest request,
        Dictionary<string, FileStream>? openReceiveStreams,
        Dictionary<string, SafeGuestWriteFileSession>? openHardenedReceiveSessions,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for ReceiveFile.");
        }

        if (request.FileOffset < 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FileOffset cannot be negative.");
        }

        string destinationPath = Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));
        if (TryCreateProfileInitializationFailureResponse(request.RequestId, destinationPath) is GuestControlResponse profileError)
        {
            return profileError;
        }

        bool useHardenedWrite = request.RejectReparsePoints || request.FailIfExists;
        if (useHardenedWrite
            && !_pathInspector.TryValidateAndResolvePath(
                request.DestinationPath,
                ResolveGuestUserProfilePathForPing(),
                request.ExcludedGuestPrefixes,
                out destinationPath,
                out string? pathErrCode,
                out string? pathErrMsg))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: pathErrMsg ?? "Invalid sandbox destination path.",
                ErrorCode: pathErrCode ?? IpcErrorCodes.InvalidArgument);
        }

        byte[] payload = string.IsNullOrEmpty(request.ContentBase64)
            ? []
            : Convert.FromBase64String(request.ContentBase64);

        try
        {
            if (useHardenedWrite)
            {
                if (openHardenedReceiveSessions is not null)
                {
                    string streamKey = destinationPath;
                    SafeGuestWriteFileSession? writeSession = null;
                    if (openHardenedReceiveSessions.TryGetValue(streamKey, out SafeGuestWriteFileSession? existingSession))
                    {
                        if (request.FileOffset == 0)
                        {
                            openHardenedReceiveSessions.Remove(streamKey);
                            await existingSession.DisposeAsync().ConfigureAwait(false);
                        }
                        else
                        {
                            writeSession = existingSession;
                        }
                    }

                    if (writeSession is null)
                    {
                        writeSession = _pathInspector.OpenFileForWriteSessionNoReparse(
                            destinationPath,
                            request.FailIfExists,
                            request.GrantUserAccess && !request.SkipAclUpdate,
                            request.ExcludedGuestPrefixes);
                        openHardenedReceiveSessions[streamKey] = writeSession;
                    }

                    destinationPath = writeSession.FinalDestinationPath;

                    try
                    {
                        if (writeSession.Stream.Position != request.FileOffset)
                        {
                            writeSession.Stream.Seek(request.FileOffset, SeekOrigin.Begin);
                        }

                        if (payload.Length > 0)
                        {
                            await writeSession.Stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                        }

                        if (request.IsFinalChunk)
                        {
                            openHardenedReceiveSessions.Remove(streamKey);
                            await writeSession.CommitAsync(
                                request.SkipFlush,
                                request.LastWriteTimeUtcTicks,
                                cancellationToken).ConfigureAwait(false);
                        }
                    }
                    catch
                    {
                        openHardenedReceiveSessions.Remove(streamKey);
                        await writeSession.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                }
                else
                {
                    await using SafeGuestWriteFileSession writeSession = _pathInspector.OpenFileForWriteSessionNoReparse(
                        destinationPath,
                        request.FailIfExists,
                        request.GrantUserAccess && !request.SkipAclUpdate,
                        request.ExcludedGuestPrefixes);
                    destinationPath = writeSession.FinalDestinationPath;
                    if (request.FileOffset > 0)
                    {
                        writeSession.Stream.Seek(request.FileOffset, SeekOrigin.Begin);
                    }

                    if (payload.Length > 0)
                    {
                        await writeSession.Stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                    }

                    await writeSession.CommitAsync(
                        request.SkipFlush,
                        request.LastWriteTimeUtcTicks,
                        cancellationToken).ConfigureAwait(false);
                }
            }
            else if (openReceiveStreams is not null)
            {
                string streamKey = destinationPath;
                FileStream? fileStream = null;
                if (openReceiveStreams.TryGetValue(streamKey, out FileStream? existingStream))
                {
                    if (request.FileOffset == 0)
                    {
                        openReceiveStreams.Remove(streamKey);
                        await existingStream.DisposeAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        fileStream = existingStream;
                    }
                }

                if (fileStream is null)
                {
                    string? parentDir = Path.GetDirectoryName(destinationPath);
                    if (!string.IsNullOrEmpty(parentDir))
                    {
                        EnsureParentDirectory(parentDir, request.GrantUserAccess && !request.SkipAclUpdate);
                    }

                    FileMode fileMode = request.FileOffset == 0 ? FileMode.Create : FileMode.OpenOrCreate;
                    fileStream = new FileStream(
                        destinationPath,
                        fileMode,
                        FileAccess.Write,
                        FileShare.Read,
                        bufferSize: 65536,
                        FileOptions.Asynchronous);

                    openReceiveStreams[streamKey] = fileStream;
                }

                try
                {
                    if (fileStream.Position != request.FileOffset)
                    {
                        fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                    }

                    if (payload.Length > 0)
                    {
                        await fileStream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                    }

                    if (request.IsFinalChunk)
                    {
                        await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        if (!request.SkipFlush)
                        {
                            fileStream.Flush(flushToDisk: true);
                        }

                        openReceiveStreams.Remove(streamKey);
                        await fileStream.DisposeAsync().ConfigureAwait(false);
                        if (request.GrantUserAccess && !request.SkipAclUpdate)
                        {
                            TryGrantInteractiveUsersFileAccess(destinationPath);
                        }

                        if (request.LastWriteTimeUtcTicks is long ticks && ticks > 0)
                        {
                            TrySetLastWriteTimeUtcBestEffort(destinationPath, ticks);
                        }
                    }
                }
                catch
                {
                    openReceiveStreams.Remove(streamKey);
                    await fileStream.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            }
            else
            {
                string? parentDir = Path.GetDirectoryName(destinationPath);
                if (!string.IsNullOrEmpty(parentDir))
                {
                    EnsureParentDirectory(parentDir, request.GrantUserAccess && !request.SkipAclUpdate);
                }

                FileMode fileMode = request.FileOffset == 0 ? FileMode.Create : FileMode.OpenOrCreate;
                await using (var fileStream = new FileStream(
                    destinationPath,
                    fileMode,
                    FileAccess.Write,
                    FileShare.Read,
                    bufferSize: 65536,
                    FileOptions.Asynchronous))
                {
                    if (request.FileOffset > 0)
                    {
                        fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                    }

                    if (payload.Length > 0)
                    {
                        await fileStream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                    }

                    await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    if (request.IsFinalChunk && !request.SkipFlush)
                    {
                        fileStream.Flush(flushToDisk: true);
                    }
                }

                if (request.IsFinalChunk)
                {
                    if (request.GrantUserAccess && !request.SkipAclUpdate)
                    {
                        TryGrantInteractiveUsersFileAccess(destinationPath);
                    }

                    if (request.LastWriteTimeUtcTicks is long ticks && ticks > 0)
                    {
                        TrySetLastWriteTimeUtcBestEffort(destinationPath, ticks);
                    }
                }
            }
        }
        catch (GuestPathConflictException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.Conflict);
        }
        catch (UnauthorizedAccessException ex) when (useHardenedWrite)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: destinationPath);
    }

    private GuestControlResponse HandlePrepareDirectoryCopy(GuestControlRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for PrepareDirectoryCopy.");
        }

        string rootPath = Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));
        if (TryCreateProfileInitializationFailureResponse(request.RequestId, rootPath) is GuestControlResponse profileError)
        {
            return profileError;
        }

        if (request.RejectReparsePoints)
        {
            try
            {
                rootPath = _pathInspector.EnsureDirectoryChainNoReparse(
                    rootPath,
                    request.GrantUserAccess && !request.SkipAclUpdate,
                    request.ExcludedGuestPrefixes,
                    out _);
            }
            catch (GuestPathConflictException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.Conflict);
            }
            catch (UnauthorizedAccessException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }
        else
        {
            EnsureParentDirectory(rootPath, request.GrantUserAccess);
            if (request.GrantUserAccess)
            {
                TryGrantInteractiveUsersDirectoryAccess(rootPath);
            }
        }

        if (request.RelativeDirectories is { Count: > 0 } relDirs)
        {
            for (int i = 0; i < relDirs.Count; i++)
            {
                string rawRel = relDirs[i];
                if (string.IsNullOrWhiteSpace(rawRel))
                {
                    continue;
                }

                string trimmedRel = rawRel.Trim().TrimStart('\\', '/');
                if (trimmedRel.Length == 0 || Path.IsPathRooted(trimmedRel))
                {
                    return new GuestControlResponse(
                        request.RequestId,
                        Success: false,
                        ErrorMessage: $"Relative directory '{rawRel}' is invalid.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                string combined = Path.GetFullPath(Path.Combine(rootPath, trimmedRel));
                if (!IsPathWithinDirectory(combined, rootPath))
                {
                    return new GuestControlResponse(
                        request.RequestId,
                        Success: false,
                        ErrorMessage: $"Relative directory '{rawRel}' escapes destination root.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                if (request.RejectReparsePoints)
                {
                    try
                    {
                        _ = _pathInspector.EnsureDirectoryChainNoReparse(
                            combined,
                            request.GrantUserAccess && !request.SkipAclUpdate,
                            request.ExcludedGuestPrefixes,
                            out _);
                    }
                    catch (GuestPathConflictException ex)
                    {
                        return new GuestControlResponse(
                            request.RequestId,
                            Success: false,
                            ErrorMessage: ex.Message,
                            ErrorCode: IpcErrorCodes.Conflict);
                    }
                    catch (UnauthorizedAccessException ex)
                    {
                        return new GuestControlResponse(
                            request.RequestId,
                            Success: false,
                            ErrorMessage: ex.Message,
                            ErrorCode: IpcErrorCodes.AccessDenied);
                    }
                }
                else
                {
                    Directory.CreateDirectory(combined);
                }
            }
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: rootPath);
    }

    private static GuestControlResponse HandleGetVolumeFreeBytes(GuestControlRequest request)
    {
        string target = string.IsNullOrWhiteSpace(request.DestinationPath)
            ? @"C:\"
            : Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));

        string? root = Path.GetPathRoot(target);
        if (string.IsNullOrWhiteSpace(root))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Could not resolve drive root for '{target}'.");
        }

        var driveInfo = new DriveInfo(root);
        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: root,
            FreeBytes: driveInfo.AvailableFreeSpace);
    }

    private async Task<GuestControlResponse> HandleCleanupPartialPathAsync(
        GuestControlRequest request,
        Dictionary<string, FileStream>? openReceiveStreams)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for CleanupPartialPath.");
        }

        string rawTrimmed = request.DestinationPath.Trim().Trim('"');
        if (rawTrimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || rawTrimmed.Length < 3
            || !char.IsAsciiLetter(rawTrimmed[0])
            || rawTrimmed[1] != ':'
            || (rawTrimmed[2] != '\\' && rawTrimmed[2] != '/'))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Path '{rawTrimmed}' is not a valid local path for partial copy cleanup.");
        }

        string targetPath = Path.GetFullPath(rawTrimmed).TrimEnd('\\');
        if (!IsSafeCleanupTarget(targetPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Path '{targetPath}' is not eligible for partial copy cleanup.");
        }

        if (openReceiveStreams is not null && openReceiveStreams.Count > 0)
        {
            List<string>? toClose = null;
            foreach (string openPath in openReceiveStreams.Keys)
            {
                if (string.Equals(openPath, targetPath, StringComparison.OrdinalIgnoreCase)
                    || IsPathWithinDirectory(openPath, targetPath))
                {
                    toClose ??= [];
                    toClose.Add(openPath);
                }
            }

            if (toClose is not null)
            {
                for (int i = 0; i < toClose.Count; i++)
                {
                    string key = toClose[i];
                    if (openReceiveStreams.Remove(key, out FileStream? stream))
                    {
                        await stream.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
        }

        if (!Directory.Exists(targetPath) && !File.Exists(targetPath))
        {
            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: targetPath);
        }

        // Open with FILE_FLAG_OPEN_REPARSE_POINT and resolve canonical final path to defeat both
        // leaf reparse points and ancestor NTFS junctions redirecting deletion outside guest drop roots.
        if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
                targetPath,
                out bool targetExists,
                out bool isDirectoryTarget,
                out bool isReparsePoint,
                out string? canonicalTargetPath,
                out int win32Err))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Could not inspect '{targetPath}' for cleanup (Win32 error {win32Err}).");
        }

        if (!targetExists)
        {
            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: targetPath);
        }

        if (isReparsePoint)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Refusing to delete reparse point '{targetPath}'.");
        }

        if (string.IsNullOrWhiteSpace(canonicalTargetPath) || !IsSafeCleanupTarget(canonicalTargetPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Canonical path '{canonicalTargetPath}' is outside allowed partial copy cleanup roots.");
        }

        if (isDirectoryTarget)
        {
            Directory.Delete(canonicalTargetPath, recursive: true);
        }
        else
        {
            File.Delete(canonicalTargetPath);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: canonicalTargetPath);
    }

    private static bool IsSafeCleanupTarget(string normalizedPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath)
            || normalizedPath.StartsWith(@"\\", StringComparison.Ordinal)
            || normalizedPath.Length < 4
            || !char.IsAsciiLetter(normalizedPath[0])
            || normalizedPath[1] != ':'
            || normalizedPath[2] != '\\'
            || normalizedPath.IndexOf(':', 2) >= 0)
        {
            return false;
        }

        string trimmed = normalizedPath.TrimEnd('\\');

        // Strict allowlist of Sandvisor guest drop & temporary roots (never deleting the roots themselves):
        // 1. C:\Shared\<child...>
        if (IsStrictDescendantOf(trimmed, SandvisorConstants.DefaultGuestSharesRoot))
        {
            return true;
        }

        // 2. %SystemRoot%\Temp\<child...>
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(windowsDir)
            && IsStrictDescendantOf(trimmed, Path.Combine(windowsDir, "Temp")))
        {
            return true;
        }

        // 3. Process temp directory (%TEMP%\<child...>)
        string processTemp = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\');
        if (!string.IsNullOrEmpty(processTemp) && IsStrictDescendantOf(trimmed, processTemp))
        {
            return true;
        }

        // 4. <SystemDrive>\Users\<user>\{Desktop,Downloads,SandvisorDrop}\<child...>
        string? systemRoot = !string.IsNullOrEmpty(windowsDir) ? Path.GetPathRoot(windowsDir) : @"C:\";
        if (!string.IsNullOrEmpty(systemRoot)
            && trimmed.StartsWith(systemRoot, StringComparison.OrdinalIgnoreCase))
        {
            string relative = trimmed[systemRoot.Length..];
            string[] segments = relative.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length >= 4
                && string.Equals(segments[0], "Users", StringComparison.OrdinalIgnoreCase)
                && (string.Equals(segments[2], "Desktop", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(segments[2], "Downloads", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(segments[2], "SandvisorDrop", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsStrictDescendantOf(string candidateTrimmed, string allowedRoot)
    {
        if (string.IsNullOrWhiteSpace(allowedRoot))
        {
            return false;
        }

        string rootTrimmed = Path.GetFullPath(allowedRoot).TrimEnd('\\');
        return candidateTrimmed.Length > rootTrimmed.Length + 1
            && candidateTrimmed.StartsWith(rootTrimmed, StringComparison.OrdinalIgnoreCase)
            && candidateTrimmed[rootTrimmed.Length] == '\\';
    }

    private static void TrySetLastWriteTimeUtcBestEffort(string filePath, long utcTicks)
    {
        try
        {
            File.SetLastWriteTimeUtc(filePath, new DateTime(utcTicks, DateTimeKind.Utc));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentOutOfRangeException)
        {
            // Best-effort timestamp alignment for copied-in baseline matching.
        }
    }

    private string? ResolveGuestUserProfilePathForPing()
    {
        if (_resolveGuestUserProfilePathOverride is not null)
        {
            return _resolveGuestUserProfilePathOverride();
        }

        return IsGuestServiceRuntime
            ? GuestProfileInitializer.TryGetResolvedProfilePath(SandvisorConstants.DefaultGuestUsername)
            : null;
    }

    private GuestControlResponse? TryCreateProfileInitializationFailureResponse(string requestId, string guestPath)
    {
        GuestProfileEnsureResult profileResult;
        if (_ensureUserProfileForPathOverride is not null)
        {
            profileResult = _ensureUserProfileForPathOverride(guestPath);
        }
        else if (IsGuestServiceRuntime)
        {
            profileResult = GuestProfileInitializer.EnsureUserProfileForPath(guestPath, _logger);
        }
        else
        {
            return null;
        }

        if (profileResult.Status != GuestProfileEnsureStatus.Failed)
        {
            return null;
        }

        return new GuestControlResponse(
            requestId,
            Success: false,
            ErrorMessage: string.Create(
                CultureInfo.InvariantCulture,
                $"Failed to initialize guest user profile before writing '{guestPath}' (error=0x{profileResult.ErrorCode:X8})."));
    }

    private static void EnsureParentDirectory(string parentDir, bool grantUserAccess)
    {
        if (Directory.Exists(parentDir))
        {
            return;
        }

        if (!grantUserAccess)
        {
            Directory.CreateDirectory(parentDir);
            return;
        }

        EnsureParentDirectoryWithUserAccess(parentDir);
    }

    private static void EnsureParentDirectoryWithUserAccess(string parentDir)
    {
        if (Directory.Exists(parentDir))
        {
            return;
        }

        var directoriesToCreate = new Stack<string>();
        string? cursor = parentDir;
        while (!string.IsNullOrEmpty(cursor) && !Directory.Exists(cursor))
        {
            directoriesToCreate.Push(cursor);
            string? next = Path.GetDirectoryName(cursor);
            if (string.Equals(next, cursor, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            cursor = next;
        }

        while (directoriesToCreate.Count > 0)
        {
            string segment = directoriesToCreate.Pop();
            Directory.CreateDirectory(segment);
            TryGrantInteractiveUsersDirectoryAccess(segment);
        }
    }

    private static void TryGrantInteractiveUsersDirectoryAccess(string directoryPath)
    {
        try
        {
            var directoryInfo = new DirectoryInfo(directoryPath);
            DirectorySecurity security = directoryInfo.GetAccessControl();
            security.AddAccessRule(
                new FileSystemAccessRule(
                    s_builtinUsersSid,
                    FileSystemRights.Modify,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            directoryInfo.SetAccessControl(security);
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
        catch (IOException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
        catch (IdentityNotMappedException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
        catch (PlatformNotSupportedException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
    }

    private static void TryGrantInteractiveUsersFileAccess(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            FileSecurity security = fileInfo.GetAccessControl();
            security.AddAccessRule(
                new FileSystemAccessRule(
                    s_builtinUsersSid,
                    FileSystemRights.Modify,
                    AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort ACL sync for received files.
        }
        catch (IOException)
        {
            // Best-effort ACL sync for received files.
        }
        catch (IdentityNotMappedException)
        {
            // Best-effort ACL sync for received files.
        }
        catch (PlatformNotSupportedException)
        {
            // Best-effort ACL sync for received files.
        }
    }

    private GuestControlResponse HandleLaunchProcess(GuestControlRequest request)
    {
        bool hasExecutable = !string.IsNullOrWhiteSpace(request.ExecutablePath);
        bool hasFile = !string.IsNullOrWhiteSpace(request.FilePath);

        if (!hasExecutable && !hasFile)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ExecutablePath or FilePath is required for LaunchProcess.");
        }

        string targetPath = hasExecutable ? request.ExecutablePath!.Trim() : request.FilePath!.Trim();
        TimeSpan gracePeriod = TimeSpan.FromSeconds(Math.Max(0, request.GracePeriodSeconds));

        _telemetryCollector.AddWatchedLaunchPaths([targetPath]);
        bool isExplorerOrDirTarget = IsExplorerOrDirectoryTarget(targetPath);
        bool shouldTrackRoot = ShouldTrackTargetAsRoot(targetPath);
        ResolveTelemetryLaunchMetadata(
            hasExecutable ? request.ExecutablePath : null,
            targetPath,
            request.Arguments,
            out string? telemetryImagePath,
            out string? telemetryCommandLine);

        Action<int>? onCreatedSuspended = shouldTrackRoot
            ? pid =>
            {
                if (IsExplorerOrDirectoryTarget(targetPath, pid))
                {
                    _telemetryCollector.RegisterExplorerProcess(pid);
                }
                else if (ShouldTrackRailProcessAsRoot(targetPath, pid))
                {
                    _telemetryCollector.RegisterTrackedRootProcess(
                        pid,
                        telemetryImagePath,
                        telemetryCommandLine,
                        suppressLateAttach: true);
                }
            }
            : (isExplorerOrDirTarget ? pid => _telemetryCollector.RegisterExplorerProcess(pid) : null);

        ProcessTreeJobTracker? retiredTracker = null;
        CancellationTokenSource? previousMonitorCts = null;
        CancellationTokenSource? previousGraceCts = null;
        int launchedPid;
        int totalActiveCount;

        try
        {
            lock (_processLock)
            {
                if (_jobTracker is not null && _processTreeExited && _jobTracker.GetActiveProcessCount() == 0)
                {
                    retiredTracker = _jobTracker;
                    _jobTracker = null;
                }

                _jobTracker ??= CreateAndWireJobTrackerLocked();
                ProcessTreeJobTracker tracker = _jobTracker;

                using GuestProcessLaunchResult launch = GuestProcessStarter.LaunchTarget(
                    tracker,
                    request.ExecutablePath,
                    request.FilePath,
                    request.WorkingDirectory,
                    request.Arguments,
                    forceSeparateExplorer: false,
                    onProcessCreatedSuspended: onCreatedSuspended,
                    createNoWindow: _launchProcessesWithoutWindow,
                    onProcessCreatedSuspendedWithHandles: (pid, hProc, hThread) =>
                    {
                        if (!IsExplorerOrDirectoryTarget(targetPath, pid))
                        {
                            _ = _apiHookManager.TryInjectSuspendedProcess(pid, hProc, hThread);
                        }
                    });
                launchedPid = launch.ProcessId;

                if (launchedPid > 0 && launchedPid != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(targetPath, launchedPid))
                    {
                        _telemetryCollector.RegisterExplorerProcess(launchedPid);
                    }
                    else if (shouldTrackRoot
                        && ShouldTrackRailProcessAsRoot(targetPath, launchedPid)
                        && !_telemetryCollector.IsPidTracked(launchedPid))
                    {
                        _telemetryCollector.RegisterTrackedRootProcess(
                            launchedPid,
                            telemetryImagePath,
                            telemetryCommandLine);
                    }
                }

                _telemetryCollector.ReconcileJobTrackedProcesses(tracker.GetActiveProcessIds());

                _hasLaunchedProcess = true;
                _processTreeExited = false;

                previousGraceCts = CancelExitGraceLocked();
                previousMonitorCts = EnsureJobTrackerMonitorStartedLocked(tracker, gracePeriod);

                totalActiveCount = ComputeTotalActiveProcessesLocked();
            }
        }
        finally
        {
            DisposeCancellationSourceBestEffort(previousMonitorCts);
            DisposeCancellationSourceBestEffort(previousGraceCts);
            if (retiredTracker is not null)
            {
                retiredTracker.ProcessAdded -= OnJobTrackerProcessAdded;
                retiredTracker.Dispose();
            }
        }

        if (_logger is not null)
        {
            GuestControlServerLog.ProcessLaunched(_logger, targetPath, launchedPid, totalActiveCount);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            LaunchedProcessId: launchedPid > 0 ? launchedPid : null,
            ActiveProcessCount: totalActiveCount,
            ProcessTreeExited: false,
            ResolvedGuestPath: targetPath);
    }

    private GuestControlResponse HandleGetActiveProcesses(string requestId)
    {
        (int activeCount, bool exited) = ReadProcessState();
        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            ActiveProcessCount: activeCount,
            ProcessTreeExited: exited,
            AgentInstanceId: _agentInstanceId,
            ActiveExecCount: _commandExecutor.ActiveExecCount);
    }

    private GuestControlResponse HandleInspectPath(GuestControlRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.FilePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FilePath is required for InspectPath.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string? defaultBase = ResolveGuestUserProfilePathForPing();
        if (string.IsNullOrWhiteSpace(defaultBase) && !IsGuestServiceRuntime)
        {
            defaultBase = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        try
        {
            GuestPathInspectResult result = _pathInspector.InspectPath(
                request.FilePath,
                defaultBase,
                request.EnumerateChildren,
                request.MaxInspectDepth,
                request.MaxInspectEntries,
                request.ExcludedGuestPrefixes);

            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: result.ResolvedPath,
                PathInspect: result);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (ArgumentException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
    }

    private static async Task WatchClientDisconnectAsync(
        Stream stream,
        Action onDisconnected,
        CancellationToken stopWatchingToken)
    {
        byte[] probe = new byte[1];
        try
        {
            while (!stopWatchingToken.IsCancellationRequested)
            {
                int read = await stream.ReadAsync(probe.AsMemory(0, 1), stopWatchingToken).ConfigureAwait(false);
                if (read == 0)
                {
                    onDisconnected();
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            if (!stopWatchingToken.IsCancellationRequested)
            {
                onDisconnected();
            }
        }
    }

    private async Task<GuestControlResponse> HandleEnsureWinGetReadyAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.WinGetBootstrap is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "WinGetBootstrap payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        GuestWinGetReadyResult result = await _softwareManager
            .EnsureWinGetReadyAsync(request.WinGetBootstrap, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: result.IsReady,
            ErrorMessage: result.IsReady ? null : (result.DiagnosticMessage ?? "WinGet could not be initialized in the guest."),
            WinGetReady: result);
    }

    private async Task<GuestControlResponse> HandleRunWinGetPackageOpAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.SoftwareOp is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SoftwareOp payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        GuestSoftwareOpResult result = await _softwareManager
            .RunWinGetPackageOpAsync(request.SoftwareOp, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: result.Succeeded,
            ErrorMessage: result.Succeeded ? null : result.DiagnosticTail,
            ErrorCode: result.ErrorCode,
            SoftwareOpResult: result);
    }

    private async Task<GuestControlResponse> HandleScanInstalledSoftwareAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.SoftwareScan is null)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "SoftwareScan payload is required.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        GuestInstalledSoftwareScanResult result = await _softwareManager
            .ScanInstalledSoftwareAsync(request.SoftwareScan, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            InstalledSoftwareScan: result);
    }

    private GuestControlResponse HandleGetTelemetry(GuestControlRequest request)
    {
        int[]? activeJobPids = null;
        lock (_processLock)
        {
            if (_jobTracker is not null)
            {
                activeJobPids = _jobTracker.GetActiveProcessIds();
            }
        }

        if (activeJobPids is { Length: > 0 })
        {
            _telemetryCollector.ReconcileJobTrackedProcesses(activeJobPids);
        }

        long afterSequence = Math.Max(0L, request.AfterSequence ?? 0L);
        GuestTelemetryBatch batch = _telemetryCollector.DrainOrGetSince(
            afterSequence,
            _agentInstanceId,
            request.AfterProcessRevision);
        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            Telemetry: batch,
            AgentInstanceId: _agentInstanceId);
    }

    private GuestControlResponse HandleDeployHookBinaries(GuestControlRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.HookArchitecture))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "HookArchitecture ('x64' or 'x86') is required for DeployHookBinaries.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (string.IsNullOrWhiteSpace(request.ContentBase64))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ContentBase64 is required for DeployHookBinaries.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        byte[] binaryBytes;
        try
        {
            binaryBytes = Convert.FromBase64String(request.ContentBase64);
        }
        catch (FormatException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Invalid ContentBase64 payload: {ex.Message}",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        try
        {
            StagedHookBinaryInfo? staged = _apiHookManager.StageHookBinaryChunk(
                request.HookArchitecture,
                binaryBytes,
                request.FileOffset,
                request.IsFinalChunk,
                request.ExpectedSha256,
                request.HookStagingDirectory,
                request.HookStagedFileName);

            _pathInspector.AddExcludedInfrastructureDirectory(_apiHookManager.ActiveHookStagingDirectory);

            if (staged is null)
            {
                return new GuestControlResponse(
                    RequestId: request.RequestId,
                    Success: true,
                    TotalFileBytes: request.FileOffset + binaryBytes.Length);
            }

            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: staged.StagedPath,
                FileSha256: staged.Sha256,
                TotalFileBytes: staged.SizeBytes);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
    }

    private GuestControlResponse HandleConfigureTelemetry(GuestControlRequest request)
    {
        if (request.WatchLaunchPaths is { Count: > 0 })
        {
            _telemetryCollector.AddWatchedLaunchPaths(request.WatchLaunchPaths);
        }

        if (request.WatchPersistentPaths is { Count: > 0 })
        {
            _telemetryCollector.AddWatchedPersistentPaths(request.WatchPersistentPaths);
        }

        if (request.WatchServiceNames is { Count: > 0 } || request.WatchScheduledTaskNames is { Count: > 0 })
        {
            _telemetryCollector.AddWatchedPersistenceTargets(
                request.WatchServiceNames,
                request.WatchScheduledTaskNames);
        }

        if (request.TrackInteractiveShellChildren.HasValue)
        {
            _telemetryCollector.SetTrackInteractiveShellChildren(request.TrackInteractiveShellChildren.Value);
        }

        if (request.TelemetryEnabled.HasValue)
        {
            _telemetryCollector.SetTelemetryEnabled(request.TelemetryEnabled.Value);
        }

        if (request.EnableApiHooking.HasValue)
        {
            _apiHookManager.SetEnabled(request.EnableApiHooking.Value);
        }

        bool hasPersistenceSeeds = request.WatchPersistentPaths is { Count: > 0 }
            || request.WatchServiceNames is { Count: > 0 }
            || request.WatchScheduledTaskNames is { Count: > 0 };
        if (_telemetryCollector.IsTelemetryEnabled
            && (request.TelemetryEnabled == true || hasPersistenceSeeds))
        {
            _telemetryCollector.RetroactivelyAdoptMatchingBootProcesses();
        }

        if (request.DebugLoggingEnabled is bool debugLoggingEnabled)
        {
            _diagnosticRingBuffer?.SetDebugEnabled(debugLoggingEnabled);
        }

        if (_logger is not null)
        {
            GuestControlServerLog.TelemetryConfigured(
                _logger,
                _telemetryCollector.IsTelemetryEnabled,
                _telemetryCollector.TrackInteractiveShellChildren,
                request.WatchLaunchPaths?.Count ?? 0,
                _diagnosticRingBuffer?.IsDebugEnabled ?? false);
        }

        return new GuestControlResponse(request.RequestId, Success: true);
    }

    private async Task HandleTelemetryStreamAsync(
        GuestControlRequest request,
        Stream stream,
        CancellationToken cancellationToken)
    {
        const int StreamBatchEventCap = 1_000;
        TimeSpan flushInterval = TimeSpan.FromMilliseconds(150);
        TimeSpan heartbeatInterval = TimeSpan.FromSeconds(10);

        using var streamCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var creditAvailable = new SemaphoreSlim(0, TelemetryStreamProtocol.DefaultMaxCredits * 4);

        int availableCredits = TelemetryStreamProtocol.DefaultMaxCredits;
        long sentEventSeq = Math.Max(0L, request.AfterSequence ?? 0L);
        long sentSignalSeq = 0L;
        long? sentProcessRev = request.AfterProcessRevision;
        var inFlightSignalSeqs = new ConcurrentQueue<long>();

        Task readerTask = Task.Run(async () =>
        {
            try
            {
                while (!streamCts.IsCancellationRequested)
                {
                    TelemetryStreamFrame? inbound = await TelemetryStreamProtocol
                        .ReadFrameAsync(stream, streamCts.Token)
                        .ConfigureAwait(false);
                    if (inbound is null)
                    {
                        break;
                    }

                    if (inbound.Kind == TelemetryStreamFrameKind.CreditAck && inbound.CreditAck is not null)
                    {
                        TelemetryStreamCreditAck ack = inbound.CreditAck;
                        long ackedSignalSeq = inFlightSignalSeqs.TryDequeue(out long dequeuedSigSeq)
                            ? dequeuedSigSeq
                            : 0L;
                        _telemetryCollector.AcknowledgeStreamEvents(ack.AckedSequence, ackedSignalSeq);
                        _telemetryCollector.ApplyStreamAckFlags(ack.KillSwitchActive);

                        int grant = Math.Max(0, ack.GrantedCredits);
                        if (grant > 0)
                        {
                            int updatedCredits;
                            while (true)
                            {
                                int current = Volatile.Read(ref availableCredits);
                                int next = Math.Min(TelemetryStreamProtocol.DefaultMaxCredits, current + grant);
                                if (Interlocked.CompareExchange(ref availableCredits, next, current) == current)
                                {
                                    updatedCredits = next;
                                    break;
                                }
                            }

                            try
                            {
                                _ = creditAvailable.Release();
                            }
                            catch (SemaphoreFullException)
                            {
                            }
                            catch (ObjectDisposedException)
                            {
                            }

                            if (updatedCredits > TelemetryStreamProtocol.ReservedCriticalCredits)
                            {
                                _telemetryCollector.SignalStreamWakeup();
                            }
                        }
                    }
                    else if (inbound.Kind == TelemetryStreamFrameKind.Control && inbound.Control is not null)
                    {
                        TelemetryStreamControlUpdate ctrl = inbound.Control;
                        _telemetryCollector.ApplyStreamControlUpdate(
                            ctrl.TelemetryEnabled,
                            ctrl.ApiHookingEnabled,
                            ctrl.KillSwitchActive);
                        _apiHookManager.SetEnabled(ctrl.ApiHookingEnabled);
                    }
                }
            }
            catch (OperationCanceledException) when (streamCts.IsCancellationRequested)
            {
            }
            catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or ObjectDisposedException)
            {
            }
            finally
            {
                try
                {
                    await streamCts.CancelAsync().ConfigureAwait(false);
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }, CancellationToken.None);

        try
        {
            long lastWriteTimestamp = Stopwatch.GetTimestamp();

            while (!streamCts.IsCancellationRequested)
            {
                int credits = Volatile.Read(ref availableCredits);
                if (credits <= 0)
                {
                    // Wait for host CreditAck while keeping heartbeat liveness.
                    bool gotCredit = await creditAvailable.WaitAsync(flushInterval, streamCts.Token).ConfigureAwait(false);
                    if (!gotCredit && Stopwatch.GetElapsedTime(lastWriteTimestamp) >= heartbeatInterval)
                    {
                        await TelemetryStreamProtocol.WriteFrameAsync(
                            stream,
                            new TelemetryStreamFrame(TelemetryStreamFrameKind.Heartbeat),
                            streamCts.Token).ConfigureAwait(false);
                        lastWriteTimestamp = Stopwatch.GetTimestamp();
                    }

                    continue;
                }

                // Always preserve ReservedCriticalCredits (1) exclusively for SecuritySignals / Process / DyingGasp frames.
                bool criticalOnly = credits <= TelemetryStreamProtocol.ReservedCriticalCredits;

                await _telemetryCollector
                    .WaitForStreamDataAsync(flushInterval, criticalOnly, streamCts.Token)
                    .ConfigureAwait(false);

                int[]? activeJobPids = null;
                lock (_processLock)
                {
                    if (_jobTracker is not null)
                    {
                        activeJobPids = _jobTracker.GetActiveProcessIds();
                    }
                }

                if (activeJobPids is { Length: > 0 })
                {
                    _telemetryCollector.ReconcileJobTrackedProcesses(activeJobPids);
                }

                // Re-read credits in case host granted more while waiting.
                credits = Volatile.Read(ref availableCredits);
                if (credits <= 0)
                {
                    continue;
                }

                criticalOnly = credits <= TelemetryStreamProtocol.ReservedCriticalCredits;

                bool sentAnyFrame = false;

                if (_telemetryCollector.TryBuildStreamBatch(
                    sentEventSeq,
                    sentSignalSeq,
                    sentProcessRev,
                    criticalOnly,
                    _agentInstanceId,
                    StreamBatchEventCap,
                    out GuestTelemetryBatch? batch,
                    out TelemetryStreamBatchFlags flags,
                    out long nextEventSeq,
                    out long nextSignalSeq,
                    out long? nextProcRev)
                    && batch is not null)
                {
                    _ = Interlocked.Decrement(ref availableCredits);
                    inFlightSignalSeqs.Enqueue(nextSignalSeq);

                    TelemetryStreamFrameKind kind = (flags & TelemetryStreamBatchFlags.DyingGasp) != 0
                        ? TelemetryStreamFrameKind.DyingGasp
                        : TelemetryStreamFrameKind.Batch;

                    await TelemetryStreamProtocol.WriteFrameAsync(
                        stream,
                        new TelemetryStreamFrame(kind, flags, Batch: batch),
                        streamCts.Token).ConfigureAwait(false);

                    sentEventSeq = nextEventSeq;
                    sentSignalSeq = nextSignalSeq;
                    sentProcessRev = nextProcRev;
                    lastWriteTimestamp = Stopwatch.GetTimestamp();
                    sentAnyFrame = true;
                }

                // Stream chunked out-of-process memory capture artifacts (<= 256 KiB per frame,
                // interleaved max 4 chunks/turn so batches and critical signals are never starved).
                if (!criticalOnly)
                {
                    for (int chunkTurn = 0; chunkTurn < 4; chunkTurn++)
                    {
                        if (!_telemetryCollector.TryDequeueMemoryArtifactChunk(out TelemetryMemoryArtifactChunk? artifactChunk)
                            || artifactChunk is null)
                        {
                            break;
                        }

                        await TelemetryStreamProtocol.WriteFrameAsync(
                            stream,
                            new TelemetryStreamFrame(
                                TelemetryStreamFrameKind.MemoryArtifactChunk,
                                MemoryArtifactChunk: artifactChunk),
                            streamCts.Token).ConfigureAwait(false);
                        lastWriteTimestamp = Stopwatch.GetTimestamp();
                        sentAnyFrame = true;
                    }
                }

                if (!sentAnyFrame && Stopwatch.GetElapsedTime(lastWriteTimestamp) >= heartbeatInterval)
                {
                    await TelemetryStreamProtocol.WriteFrameAsync(
                        stream,
                        new TelemetryStreamFrame(TelemetryStreamFrameKind.Heartbeat),
                        streamCts.Token).ConfigureAwait(false);
                    lastWriteTimestamp = Stopwatch.GetTimestamp();
                }
            }
        }
        catch (OperationCanceledException) when (streamCts.IsCancellationRequested || cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
        }
        finally
        {
            try
            {
                await streamCts.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
            }

            try
            {
                await readerTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    private GuestControlResponse HandleGetDiagnostics(string requestId)
    {
        (int activeProcesses, bool processTreeExited) = ReadProcessState();
        int interactiveSessionCount;
        lock (_processLock)
        {
            interactiveSessionCount = _interactiveRailSessions.Count;
        }

        TimeSpan uptime = DateTimeOffset.UtcNow - _startedAtUtc;
        IReadOnlyList<string> pinnedStartup = [];
        IReadOnlyList<string> rollingTail = [];
        long evictedCount = 0;
        _diagnosticRingBuffer?.GetSplitSnapshot(out pinnedStartup, out rollingTail, out evictedCount);

        string railExecTail = GuestDiagnosticRingBuffer.ReadRailExecLogTail(
            GuestDiagnosticRingBuffer.DefaultRailExecTailBytes);

        var headerBuilder = new StringBuilder(4096);
        headerBuilder.AppendLine("Guest Runtime Diagnostics");
        headerBuilder.AppendLine("=========================");
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"CapturedAtUtc: {DateTimeOffset.UtcNow:O}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"GuestAgentVersion: {AgentVersion}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ProcessId: {Environment.ProcessId}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSVersion: {Environment.OSVersion}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"StartedAtUtc: {_startedAtUtc:O}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"UptimeSeconds: {uptime.TotalSeconds:F1}"));
        headerBuilder.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"DebugLoggingEnabled: {_diagnosticRingBuffer?.IsDebugEnabled ?? false}"));
        headerBuilder.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"TelemetryEnabled: {_telemetryCollector.IsTelemetryEnabled} (TrackShellChildren={_telemetryCollector.TrackInteractiveShellChildren})"));
        headerBuilder.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"Sessions: InteractiveRail={interactiveSessionCount}, ActiveProcesses={activeProcesses}, ProcessTreeExited={processTreeExited}, ActiveControlClients={_activeClients.Count}"));
        headerBuilder.AppendLine();
        headerBuilder.AppendLine("Guest Subsystem Snapshot");
        headerBuilder.AppendLine("------------------------");
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ETW: {_telemetryCollector.BuildDiagnosticSummary()}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"GPU-PV: {GuestGpuDriverService.BuildDiagnosticSummary()}"));
        headerBuilder.AppendLine(string.Create(CultureInfo.InvariantCulture, $"Plan9: {_mountManager.BuildDiagnosticSummary()}"));
        headerBuilder.AppendLine();

        if (pinnedStartup.Count > 0)
        {
            headerBuilder.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"GuestAgent Startup Log (pinned {pinnedStartup.Count} entries)"));
            headerBuilder.AppendLine("----------------------------------------");
            for (int i = 0; i < pinnedStartup.Count; i++)
            {
                headerBuilder.AppendLine(pinnedStartup[i]);
            }

            headerBuilder.AppendLine();
        }

        string? railExecSection = null;
        if (!string.IsNullOrWhiteSpace(railExecTail))
        {
            var railSb = new StringBuilder(railExecTail.Length + 96);
            railSb.AppendLine();
            railSb.AppendLine("Session Launcher Log Tail");
            railSb.AppendLine("-------------------------");
            railSb.AppendLine(railExecTail);
            railExecSection = railSb.ToString();
        }

        string combined = AssembleBudgetedDiagnosticsPayload(
            headerBuilder.ToString(),
            rollingTail,
            evictedCount,
            railExecSection,
            MaxDiagnosticsPayloadBytes);

        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            GuestAgentVersion: AgentVersion,
            DiagnosticsLog: combined);
    }

    private static string AssembleBudgetedDiagnosticsPayload(
        string headerAndPinnedSection,
        IReadOnlyList<string> rollingTail,
        long evictedCount,
        string? railExecSection,
        int maxUtf8Bytes)
    {
        const string TailHeaderPrefix = "GuestAgent Rolling Log Tail";
        const string TruncationMarker = "[... older rolling log entries omitted to fit 1 MB diagnostics payload cap ...]";

        int headerBytes = Encoding.UTF8.GetByteCount(headerAndPinnedSection);
        int railBytes = string.IsNullOrEmpty(railExecSection) ? 0 : Encoding.UTF8.GetByteCount(railExecSection);
        int overheadBytes = 256;

        // Always keep header + subsystem snapshot + pinned startup section intact; trim only oldest rolling entries.
        int remainingForTail = maxUtf8Bytes - headerBytes - railBytes - overheadBytes;
        if (remainingForTail <= 0)
        {
            string fallback = string.IsNullOrEmpty(railExecSection)
                ? headerAndPinnedSection
                : headerAndPinnedSection + railExecSection;
            return CapUtf8PayloadKeepHead(fallback, maxUtf8Bytes);
        }

        int startIdx = rollingTail.Count;
        int usedTailBytes = 0;
        int nlBytes = Encoding.UTF8.GetByteCount(Environment.NewLine);
        for (int i = rollingTail.Count - 1; i >= 0; i--)
        {
            int entryBytes = Encoding.UTF8.GetByteCount(rollingTail[i]) + nlBytes;
            if (usedTailBytes + entryBytes > remainingForTail)
            {
                break;
            }

            usedTailBytes += entryBytes;
            startIdx = i;
        }

        bool omittedRolling = startIdx > 0;
        var sb = new StringBuilder(Math.Min(maxUtf8Bytes, headerAndPinnedSection.Length + usedTailBytes + 512));
        sb.Append(headerAndPinnedSection);
        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"{TailHeaderPrefix} ({rollingTail.Count - startIdx} of {rollingTail.Count} entries, evicted={evictedCount})"));
        sb.AppendLine("----------------------------------------");

        if (rollingTail.Count == 0)
        {
            sb.AppendLine("(no rolling entries)");
        }
        else
        {
            if (omittedRolling)
            {
                sb.AppendLine(TruncationMarker);
            }

            for (int i = startIdx; i < rollingTail.Count; i++)
            {
                sb.AppendLine(rollingTail[i]);
            }
        }

        if (!string.IsNullOrEmpty(railExecSection))
        {
            sb.Append(railExecSection);
        }

        return CapUtf8PayloadKeepHead(sb.ToString(), maxUtf8Bytes);
    }

    private static string CapUtf8PayloadKeepHead(string text, int maxUtf8Bytes)
    {
        if (string.IsNullOrEmpty(text) || Encoding.UTF8.GetByteCount(text) <= maxUtf8Bytes)
        {
            return text;
        }

        const string TruncationMarker = "\r\n[... truncated to fit 1 MB diagnostics payload cap ...]";
        byte[] fullBytes = Encoding.UTF8.GetBytes(text);
        int markerBytes = Encoding.UTF8.GetByteCount(TruncationMarker);
        int keepHeadBytes = Math.Max(0, maxUtf8Bytes - markerBytes);
        if (keepHeadBytes == 0)
        {
            return TruncationMarker.Trim();
        }

        int endOffset = keepHeadBytes;
        while (endOffset > 0 && (fullBytes[endOffset] & 0xC0) == 0x80)
        {
            endOffset--;
        }

        return Encoding.UTF8.GetString(fullBytes, 0, endOffset) + TruncationMarker;
    }

    private async Task<GuestControlResponse> HandleReadFileAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.FilePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FilePath is required for ReadFile.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (request.FileOffset < 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FileOffset cannot be negative.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        int requestedChunk = request.MaxChunkBytes is > 0 ? request.MaxChunkBytes.Value : MaxReadFileChunkBytes;
        int chunkSize = Math.Min(requestedChunk, MaxReadFileChunkBytes);

        string resolvedPath;
        long totalFileBytes;
        string contentBase64;
        bool isEndOfFile;

        if (request.RejectReparsePoints)
        {
            try
            {
                (Microsoft.Win32.SafeHandles.SafeFileHandle readHandle, string canonicalPath, long fileLen) =
                    _pathInspector.OpenFileForReadNoReparse(request.FilePath, request.ExcludedGuestPrefixes);
                resolvedPath = canonicalPath;

                await using var fileStream = new FileStream(
                    readHandle,
                    FileAccess.Read,
                    bufferSize: Math.Min(chunkSize, 65536),
                    isAsync: true);

                totalFileBytes = fileLen;
                if (request.FileOffset >= totalFileBytes)
                {
                    contentBase64 = string.Empty;
                    isEndOfFile = true;
                }
                else
                {
                    fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                    int bytesToRead = (int)Math.Min(chunkSize, totalFileBytes - request.FileOffset);
                    byte[] buffer = new byte[bytesToRead];

                    int totalRead = 0;
                    bool reachedStreamEnd = false;
                    while (totalRead < bytesToRead)
                    {
                        int read = await fileStream.ReadAsync(
                            buffer.AsMemory(totalRead, bytesToRead - totalRead),
                            cancellationToken).ConfigureAwait(false);
                        if (read == 0)
                        {
                            reachedStreamEnd = true;
                            break;
                        }

                        totalRead += read;
                    }

                    contentBase64 = totalRead > 0 ? Convert.ToBase64String(buffer, 0, totalRead) : string.Empty;
                    isEndOfFile = reachedStreamEnd || request.FileOffset + totalRead >= totalFileBytes;
                }
            }
            catch (FileNotFoundException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (DirectoryNotFoundException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (UnauthorizedAccessException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }
        else
        {
            resolvedPath = Path.GetFullPath(request.FilePath.Trim().Trim('"'));
            if (!File.Exists(resolvedPath))
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: $"File not found: '{resolvedPath}'.",
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            await using var fileStream = new FileStream(
                resolvedPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: Math.Min(chunkSize, 65536),
                FileOptions.Asynchronous);

            totalFileBytes = fileStream.Length;
            if (request.FileOffset >= totalFileBytes)
            {
                contentBase64 = string.Empty;
                isEndOfFile = true;
            }
            else
            {
                fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                int bytesToRead = (int)Math.Min(chunkSize, totalFileBytes - request.FileOffset);
                byte[] buffer = new byte[bytesToRead];

                int totalRead = 0;
                bool reachedStreamEnd = false;
                while (totalRead < bytesToRead)
                {
                    int read = await fileStream.ReadAsync(
                        buffer.AsMemory(totalRead, bytesToRead - totalRead),
                        cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        reachedStreamEnd = true;
                        break;
                    }

                    totalRead += read;
                }

                contentBase64 = totalRead > 0 ? Convert.ToBase64String(buffer, 0, totalRead) : string.Empty;
                isEndOfFile = reachedStreamEnd || request.FileOffset + totalRead >= totalFileBytes;
            }
        }

        if (isEndOfFile && request.DeleteAfterRead && IsAllowedTempDumpDeletionPath(resolvedPath))
        {
            TryDeleteFileBestEffort(resolvedPath);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: resolvedPath,
            ContentBase64: contentBase64,
            TotalFileBytes: totalFileBytes,
            IsEndOfFile: isEndOfFile);
    }

    private static bool IsPathWithinDirectory(string normalizedFilePath, string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return false;
        }

        string normalizedDir = Path.GetFullPath(directoryPath);
        if (!normalizedDir.EndsWith(Path.DirectorySeparatorChar)
            && !normalizedDir.EndsWith(Path.AltDirectorySeparatorChar))
        {
            normalizedDir += Path.DirectorySeparatorChar;
        }

        return normalizedFilePath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase)
            && normalizedFilePath.Length > normalizedDir.Length;
    }

    private async Task<GuestControlResponse> HandleDumpProcessMemoryAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.ProcessId is not int processId || processId <= 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "A positive ProcessId is required for DumpProcessMemory.");
        }

        (string dumpPath, long totalBytes) = await Task.Run(
            () => CreateProcessMemoryDump(processId),
            cancellationToken).ConfigureAwait(false);

        if (_logger is not null)
        {
            GuestControlServerLog.MemoryDumpCreated(_logger, processId, dumpPath, totalBytes);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: dumpPath,
            TotalFileBytes: totalBytes);
    }

    private async Task<GuestControlResponse> HandleFlushVolumesAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        await _mountManager.FlushAllAsync(cancellationToken).ConfigureAwait(false);
        await Task.Run(FlushSystemVolumeAndRegistryBestEffort, cancellationToken).ConfigureAwait(false);

        if (_logger is not null)
        {
            GuestControlServerLog.VolumesFlushed(_logger);
        }

        return new GuestControlResponse(requestId, Success: true);
    }

    private static async Task<GuestControlResponse> HandleCheckFileSha256Async(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for CheckFileSha256.");
        }

        string resolvedPath = Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));
        if (resolvedPath.IndexOf(':', 2) >= 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Alternate data streams are not permitted.");
        }

        if (!File.Exists(resolvedPath))
        {
            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: resolvedPath,
                FileSha256: null,
                FileExists: false);
        }

        string sha256 = await ComputeFileSha256HexAsync(resolvedPath, cancellationToken).ConfigureAwait(false);
        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: resolvedPath,
            FileSha256: sha256,
            FileExists: true);
    }

    private async Task<GuestControlResponse> HandleConfigureVpnTunnelAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (request.VpnTunnelEnabled is not bool enabled)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "VpnTunnelEnabled is required for ConfigureVpnTunnel.");
        }

        if (enabled)
        {
            int mtu = request.VpnMtu is > 0 ? request.VpnMtu.Value : SandvisorConstants.GuestVpnMtu;
            await _vpnTunnelService
                .EnableAsync(mtu, request.VpnTunnelExecutablePath, request.VpnAdapterName, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            await _vpnTunnelService.DisableAsync(cancellationToken).ConfigureAwait(false);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            VpnTunnelActive: _vpnTunnelService.IsActive);
    }

    private async Task<GuestControlResponse> HandleUpgradeAgentAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.FilePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FilePath is required for UpgradeAgent.");
        }

        if (string.IsNullOrWhiteSpace(request.ExpectedSha256))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "ExpectedSha256 is required for UpgradeAgent.");
        }

        string stagedPath = Path.GetFullPath(request.FilePath.Trim().Trim('"'));
        if (!File.Exists(stagedPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Staged upgrade binary not found: '{stagedPath}'.");
        }

        string serviceName = string.IsNullOrWhiteSpace(request.ServiceName)
            ? SandvisorConstants.GuestAgentServiceName
            : request.ServiceName.Trim();

        if (!IsValidServiceName(serviceName))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Invalid Windows service name '{serviceName}'.");
        }

        string? currentExePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExePath) || !File.Exists(currentExePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Unable to resolve current GuestAgent executable path.");
        }

        string normalizedCurrentExe = Path.GetFullPath(currentExePath);
        string? currentAgentDirectory = _allowedUpgradeDirectory ?? Path.GetDirectoryName(normalizedCurrentExe);
        if (string.IsNullOrWhiteSpace(currentAgentDirectory)
            || !IsDirectChildFileWithoutReparsePoint(stagedPath, currentAgentDirectory))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Staged upgrade binary must reside directly inside the GuestAgent directory without symbolic links.");
        }

        if (string.Equals(stagedPath, normalizedCurrentExe, StringComparison.OrdinalIgnoreCase))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Staged upgrade binary path cannot match the running executable path.");
        }

        // Lock down staged file ACL BEFORE hashing to eliminate the check-then-promote TOCTOU window.
        TryResetToInheritedAcl(stagedPath);

        string expectedHash = request.ExpectedSha256.Trim().Replace("-", string.Empty, StringComparison.Ordinal);
        string actualHash;
        await using (var lockedStagedStream = new FileStream(
            stagedPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 65536,
            FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            byte[] computedBytes = await SHA256.HashDataAsync(lockedStagedStream, cancellationToken)
                .ConfigureAwait(false);
            actualHash = Convert.ToHexStringLower(computedBytes);
        }

        if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Staged binary SHA-256 mismatch (expected '{expectedHash}', actual '{actualHash}').");
        }

        // Synchronously terminate any --gui-helper child so no open handle blocks binary replacement.
        await _guiBroker.BeginUpgradeShutdownAsync(cancellationToken).ConfigureAwait(false);

        string previousExePath = $"{normalizedCurrentExe}.prev";
        try
        {
            if (!GuestSystemNative.MoveFileExW(
                    normalizedCurrentExe,
                    previousExePath,
                    GuestSystemNative.MoveFileReplaceExisting))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"Failed to move current GuestAgent binary to '{previousExePath}' (Win32 error {error}).");
            }

            if (!GuestSystemNative.MoveFileExW(
                    stagedPath,
                    normalizedCurrentExe,
                    GuestSystemNative.MoveFileReplaceExisting))
            {
                int moveError = Marshal.GetLastPInvokeError();
                _ = GuestSystemNative.MoveFileExW(
                    previousExePath,
                    normalizedCurrentExe,
                    GuestSystemNative.MoveFileReplaceExisting);
                throw new Win32Exception(
                    moveError,
                    $"Failed to promote staged binary '{stagedPath}' to '{normalizedCurrentExe}' (Win32 error {moveError}).");
            }
        }
        catch
        {
            await _guiBroker.AbortUpgradeShutdownAsync().ConfigureAwait(false);
            throw;
        }

        TryResetToInheritedAcl(normalizedCurrentExe);

        if (_logger is not null)
        {
            GuestControlServerLog.UpgradeScheduled(_logger, normalizedCurrentExe, serviceName);
        }

        _ = Task.Run(
            async () =>
            {
                await Task.Delay(TimeSpan.FromMilliseconds(350), CancellationToken.None).ConfigureAwait(false);
                _scheduleServiceRestartAction(serviceName);
            },
            CancellationToken.None);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            GuestAgentVersion: AgentVersion,
            ResolvedGuestPath: normalizedCurrentExe,
            AgentSha256: AgentSha256);
    }

    private static string ResolveAgentVersion()
    {
        string? raw = typeof(GuestControlServer).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return FallbackAgentVersion;
        }

        int plusIndex = raw.IndexOf('+', StringComparison.Ordinal);
        string stripped = (plusIndex >= 0 ? raw[..plusIndex] : raw).Trim();
        return string.IsNullOrEmpty(stripped) ? FallbackAgentVersion : stripped;
    }

    private static string ComputeCurrentExecutableSha256BestEffort()
    {
        string? processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath) || !File.Exists(processPath))
        {
            return string.Empty;
        }

        try
        {
            using var stream = new FileStream(
                processPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 65536,
                FileOptions.SequentialScan);

            byte[] hash = SHA256.HashData(stream);
            return Convert.ToHexStringLower(hash);
        }
        catch (IOException)
        {
            return string.Empty;
        }
        catch (UnauthorizedAccessException)
        {
            return string.Empty;
        }
    }

    private static (string DumpPath, long TotalBytes) CreateProcessMemoryDump(int processId)
    {
        _ = TryEnablePrivilege(SeDebugPrivilegeName);

        SafeKernelHandle processHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryInformation
                | GuestSystemNative.ProcessVmRead
                | GuestSystemNative.ProcessDupHandle,
            inheritHandle: false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            processHandle.Dispose();
            processHandle = GuestSystemNative.OpenProcess(
                GuestSystemNative.ProcessQueryInformation | GuestSystemNative.ProcessVmRead,
                inheritHandle: false,
                (uint)processId);
        }

        if (processHandle.IsInvalid)
        {
            int openError = Marshal.GetLastPInvokeError();
            processHandle.Dispose();
            throw new Win32Exception(
                openError,
                $"OpenProcess failed for PID {processId} with Win32 error {openError}.");
        }

        string dumpPath = Path.Combine(Path.GetTempPath(), $"proc-{processId}-{Guid.NewGuid():N}.dmp");
        bool dumpSucceeded = false;
        try
        {
            using (processHandle)
            using (var dumpFile = new FileStream(
                dumpPath,
                FileMode.CreateNew,
                FileAccess.ReadWrite,
                FileShare.None))
            {
                const int HResultBadLength = unchecked((int)0x80070018);
                const int HResultPartialCopy = unchecked((int)0x8007012B);
                const uint DumpFlags = GuestSystemNative.MiniDumpWithFullMemory
                    | GuestSystemNative.MiniDumpIgnoreInaccessibleMemory;

                int lastHresult = 0;
                bool wroteDump = false;
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    if (attempt > 0)
                    {
                        dumpFile.SetLength(0);
                        dumpFile.Position = 0;
                        Thread.Sleep(50 * attempt);
                    }

                    if (GuestSystemNative.MiniDumpWriteDump(
                            processHandle,
                            (uint)processId,
                            dumpFile.SafeFileHandle,
                            DumpFlags,
                            exceptionParam: nint.Zero,
                            userStreamParam: nint.Zero,
                            callbackParam: nint.Zero))
                    {
                        wroteDump = true;
                        break;
                    }

                    lastHresult = Marshal.GetLastPInvokeError();
                    if (lastHresult is not (HResultBadLength or HResultPartialCopy))
                    {
                        break;
                    }
                }

                if (!wroteDump)
                {
                    throw new IOException(
                        $"MiniDumpWriteDump failed for PID {processId} with error 0x{lastHresult:X8}.");
                }

                dumpFile.Flush(flushToDisk: true);
                dumpSucceeded = true;
            }

            long totalBytes = new FileInfo(dumpPath).Length;
            return (dumpPath, totalBytes);
        }
        finally
        {
            if (!dumpSucceeded)
            {
                TryDeleteFileBestEffort(dumpPath);
            }
        }
    }

    private static void FlushSystemVolumeAndRegistryBestEffort()
    {
        SafeKernelHandle volumeHandle = GuestSystemNative.CreateFileW(
            @"\\.\C:",
            GuestSystemNative.GenericWrite,
            GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite,
            securityAttributes: nint.Zero,
            GuestSystemNative.OpenExisting,
            flagsAndAttributes: 0u,
            templateFile: nint.Zero);

        if (volumeHandle.IsInvalid)
        {
            volumeHandle.Dispose();
            volumeHandle = GuestSystemNative.CreateFileW(
                @"\\.\C:",
                GuestSystemNative.FileWriteData,
                GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite,
                securityAttributes: nint.Zero,
                GuestSystemNative.OpenExisting,
                flagsAndAttributes: 0u,
                templateFile: nint.Zero);
        }

        using (volumeHandle)
        {
            if (!volumeHandle.IsInvalid)
            {
                _ = GuestSystemNative.FlushFileBuffers(volumeHandle);
            }
        }

        _ = GuestSystemNative.RegFlushKey(GuestSystemNative.s_hkeyLocalMachine);
        _ = GuestSystemNative.RegFlushKey(GuestSystemNative.s_hkeyUsers);
    }

    private static async Task<string> ComputeFileSha256HexAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 65536,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
    }

    private static bool IsValidServiceName(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName) || serviceName.Length > 256)
        {
            return false;
        }

        for (int i = 0; i < serviceName.Length; i++)
        {
            char ch = serviceName[i];
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('_' or '-' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    private static unsafe void ScheduleDetachedServiceRestart(string serviceName)
    {
        string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string commandLine =
            $"\"{cmdPath}\" /c ping -n 2 127.0.0.1 >nul & sc stop \"{serviceName}\" >nul 2>&1 & for /L %i in (1,1,15) do @(ping -n 2 127.0.0.1 >nul & sc start \"{serviceName}\" >nul 2>&1 && exit /b 0)";

        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        GuestSystemNative.StartupInfoW startupInfo = default;
        startupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoW);

        fixed (char* commandLinePtr = commandLineBuffer)
        {
            uint flags = GuestSystemNative.CreateNoWindow | GuestSystemNative.CreateBreakawayFromJob;
            if (!GuestSystemNative.CreateProcessW(
                    applicationName: null,
                    commandLine: commandLinePtr,
                    processAttributes: nint.Zero,
                    threadAttributes: nint.Zero,
                    inheritHandles: false,
                    creationFlags: flags,
                    environment: nint.Zero,
                    currentDirectory: Environment.SystemDirectory,
                    ref startupInfo,
                    out GuestSystemNative.ProcessInformation processInfo))
            {
                if (!GuestSystemNative.CreateProcessW(
                        applicationName: null,
                        commandLine: commandLinePtr,
                        processAttributes: nint.Zero,
                        threadAttributes: nint.Zero,
                        inheritHandles: false,
                        creationFlags: GuestSystemNative.CreateNoWindow,
                        environment: nint.Zero,
                        currentDirectory: Environment.SystemDirectory,
                        ref startupInfo,
                        out processInfo))
                {
                    return;
                }
            }

            using var processHandle = new SafeKernelHandle(processInfo.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle, ownsHandle: true);
        }
    }

    private static void TryDeleteFileBestEffort(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return;
        }

        try
        {
            File.Delete(filePath);
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup.
        }
    }

    private async Task<GuestControlResponse> HandlePrepareGpuDriversAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        string detail = await GuestGpuDriverService
            .PrepareGpuDriversAsync(request.ExpectedGpuDriverHash, _logger, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            GpuStatusDetail: detail);
    }

    private GuestControlResponse HandleCleanupGpuDrivers(string requestId)
    {
        GuestGpuDriverService.CleanupDanglingHostDriverStoreMount();
        return new GuestControlResponse(RequestId: requestId, Success: true);
    }

    private async Task<GuestControlResponse> HandleVerifyGpuReadyAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        GuestGpuVerificationResult result = await GuestGpuDriverService
            .VerifyGpuReadyAsync(_logger, cancellationToken)
            .ConfigureAwait(false);

        return new GuestControlResponse(
            RequestId: requestId,
            Success: true,
            GpuReady: result.Ready,
            GpuStatusDetail: result.Detail);
    }

    private async Task<GuestControlResponse> HandleShutdownGuestAsync(
        string requestId,
        CancellationToken cancellationToken)
    {
        if (_logger is not null)
        {
            GuestControlServerLog.ShutdownRequested(_logger);
        }

        await _mountManager.FlushAllAsync(cancellationToken).ConfigureAwait(false);
        await _mountManager.UnmountAllAsync(cancellationToken).ConfigureAwait(false);
        await _shutdownAction(cancellationToken).ConfigureAwait(false);

        return new GuestControlResponse(requestId, Success: true);
    }

    private (int ActiveCount, bool ProcessTreeExited) ReadProcessState()
    {
        lock (_processLock)
        {
            int activeCount = ComputeTotalActiveProcessesLocked();
            bool exited = _hasLaunchedProcess && activeCount == 0 && _processTreeExited;
            return (activeCount, exited);
        }
    }

    private int ComputeTotalActiveProcessesLocked()
    {
        int jobActive = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
        int interactiveActive = 0;
        foreach (InteractiveRailSession session in _interactiveRailSessions.Values)
        {
            interactiveActive += session.ActiveProcessCount;
        }

        int trackedChainActive = _telemetryCollector.ActiveNonExecTrackedProcessCount;
        return Math.Max(jobActive + interactiveActive, trackedChainActive);
    }

    private void OnActiveExecCountBecameZero()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationTokenSource? previousGraceCts = null;
        lock (_processLock)
        {
            if (Volatile.Read(ref _disposed) == 0 && _hasLaunchedProcess && !_processTreeExited)
            {
                previousGraceCts = ScheduleExitGraceIfIdleLocked(_latestJobGracePeriod);
            }
        }

        DisposeCancellationSourceBestEffort(previousGraceCts);
    }

    private void OnGuiAutomationLeaseRefreshed()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationTokenSource? previousGraceCts;
        lock (_processLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            _processTreeExited = false;
            previousGraceCts = CancelExitGraceLocked();
        }

        DisposeCancellationSourceBestEffort(previousGraceCts);
    }

    private void OnGuiAutomationLeaseExpired()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationTokenSource? previousGraceCts = null;
        lock (_processLock)
        {
            if (Volatile.Read(ref _disposed) == 0 && _hasLaunchedProcess && !_processTreeExited)
            {
                previousGraceCts = ScheduleExitGraceIfIdleLocked(_latestJobGracePeriod);
            }
        }

        DisposeCancellationSourceBestEffort(previousGraceCts);
    }

    private void AttachGuiLaunchedProcessToBusinessJob(int processId, string? targetPath)
    {
        if (processId <= 4 || processId == Environment.ProcessId)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            _telemetryCollector.AddWatchedLaunchPaths([targetPath]);
        }

        ProcessTreeJobTracker? retiredTracker = null;
        CancellationTokenSource? previousMonitorCts = null;
        CancellationTokenSource? previousGraceCts = null;

        try
        {
            lock (_processLock)
            {
                if (_jobTracker is not null && _processTreeExited && _jobTracker.GetActiveProcessCount() == 0)
                {
                    retiredTracker = _jobTracker;
                    _jobTracker = null;
                }

                _jobTracker ??= CreateAndWireJobTrackerLocked();
                ProcessTreeJobTracker tracker = _jobTracker;

                try
                {
                    tracker.AssignProcess(processId);
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied
                    && TryEnablePrivilege(SeDebugPrivilegeName))
                {
                    tracker.AssignProcess(processId);
                }

                if (IsExplorerOrDirectoryTarget(targetPath, processId))
                {
                    _telemetryCollector.RegisterExplorerProcess(processId);
                }
                else if (ShouldTrackRailProcessAsRoot(targetPath, processId))
                {
                    ResolveTelemetryLaunchMetadata(
                        explicitExecutablePath: null,
                        targetPath,
                        rawArguments: null,
                        out string? rootImagePath,
                        out string? rootCommandLine);
                    _telemetryCollector.RegisterTrackedRootProcess(processId, rootImagePath, rootCommandLine);
                }

                _telemetryCollector.ReconcileJobTrackedProcesses(tracker.GetActiveProcessIds());
                _hasLaunchedProcess = true;
                _processTreeExited = false;
                previousGraceCts = CancelExitGraceLocked();
                previousMonitorCts = EnsureJobTrackerMonitorStartedLocked(tracker, _latestJobGracePeriod);
            }
        }
        finally
        {
            DisposeCancellationSourceBestEffort(previousMonitorCts);
            DisposeCancellationSourceBestEffort(previousGraceCts);
            if (retiredTracker is not null)
            {
                retiredTracker.ProcessAdded -= OnJobTrackerProcessAdded;
                retiredTracker.Dispose();
            }
        }
    }

    private CancellationTokenSource? CancelExitGraceLocked()
    {
        _exitGraceGeneration++;
        CancellationTokenSource? previous = _exitGraceCts;
        _exitGraceCts = null;
        return previous;
    }

    private CancellationTokenSource? ScheduleExitGraceIfIdleLocked(TimeSpan gracePeriod)
    {
        int jobActive = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
        if (!_hasLaunchedProcess
            || jobActive > 0
            || _interactiveRailSessions.Count > 0
            || _commandExecutor.ActiveExecCount > 0
            || _guiBroker.HasActiveLease)
        {
            return null;
        }

        CancellationTokenSource? previous = _exitGraceCts;
        long generation = ++_exitGraceGeneration;
        var cts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token);
        _exitGraceCts = cts;
        _exitGraceTask = CompleteExitGracePeriodAsync(generation, gracePeriod, cts.Token);
        return previous;
    }

    private CancellationTokenSource? EnsureJobTrackerMonitorStartedLocked(
        ProcessTreeJobTracker tracker,
        TimeSpan gracePeriod)
    {
        _latestJobGracePeriod = gracePeriod;

        // Guarantee at most one IOCP waiter loop per ProcessTreeJobTracker instance.
        if (ReferenceEquals(_monitoredJobTracker, tracker) && _monitorTask is { IsCompleted: false })
        {
            return null;
        }

        CancellationTokenSource? previousMonitorCts = _monitorCts;
        long generation = ++_monitorGeneration;
        var newMonitorCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token);
        _monitorCts = newMonitorCts;
        _monitoredJobTracker = tracker;
        _monitorTask = MonitorJobTrackerExitAsync(tracker, generation, newMonitorCts.Token);
        return previousMonitorCts;
    }

    private async Task MonitorJobTrackerExitAsync(
        ProcessTreeJobTracker tracker,
        long generation,
        CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await tracker.WaitForAllProcessesExitedAsync(TimeSpan.Zero, cancellationToken).ConfigureAwait(false);

                CancellationTokenSource? previousGraceCts = null;
                bool shouldExit = false;

                lock (_processLock)
                {
                    if (generation != _monitorGeneration || !ReferenceEquals(_jobTracker, tracker))
                    {
                        shouldExit = true;
                    }
                    else if (tracker.GetActiveProcessCount() == 0)
                    {
                        previousGraceCts = ScheduleExitGraceIfIdleLocked(_latestJobGracePeriod);
                        _monitoredJobTracker = null;
                        shouldExit = true;
                    }
                }

                DisposeCancellationSourceBestEffort(previousGraceCts);
                if (shouldExit)
                {
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Superseded by tracker retirement or server shutdown.
        }
        catch (ObjectDisposedException)
        {
            // Tracker disposed during shutdown.
        }
        finally
        {
            lock (_processLock)
            {
                if (generation == _monitorGeneration && ReferenceEquals(_monitoredJobTracker, tracker))
                {
                    _monitoredJobTracker = null;
                }
            }
        }
    }

    private async Task CompleteExitGracePeriodAsync(
        long generation,
        TimeSpan gracePeriod,
        CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                while (_telemetryCollector.ActiveNonExecTrackedProcessCount > 0)
                {
                    await _telemetryCollector.WaitForActiveNonExecTrackedZeroAsync(
                        s_telemetryExitSafetyTimeout,
                        cancellationToken).ConfigureAwait(false);
                }

                if (gracePeriod > TimeSpan.Zero)
                {
                    await Task.Delay(gracePeriod, cancellationToken).ConfigureAwait(false);
                }

                bool markedExited = false;
                bool keepWaitingForTelemetryChain = false;

                lock (_processLock)
                {
                    if (generation != _exitGraceGeneration
                        || !_hasLaunchedProcess
                        || _interactiveRailSessions.Count > 0
                        || _commandExecutor.ActiveExecCount > 0
                        || _guiBroker.HasActiveLease)
                    {
                        return;
                    }

                    int jobActive = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
                    if (jobActive > 0)
                    {
                        return;
                    }

                    if (_telemetryCollector.ActiveNonExecTrackedProcessCount > 0)
                    {
                        keepWaitingForTelemetryChain = true;
                    }
                    else
                    {
                        _processTreeExited = true;
                        markedExited = true;
                    }
                }

                if (markedExited)
                {
                    if (_logger is not null)
                    {
                        GuestControlServerLog.ProcessTreeExited(_logger, (int)gracePeriod.TotalSeconds);
                    }

                    return;
                }

                if (!keepWaitingForTelemetryChain)
                {
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // New process launched during grace period or server stopping.
        }
    }

    private async Task AcceptRailTrackerPipeLoopAsync(
        NamedPipeServerStream? initialPipe,
        CancellationToken cancellationToken)
    {
        NamedPipeServerStream? pendingPipe = initialPipe;
        try
        {
            while (!cancellationToken.IsCancellationRequested && !string.IsNullOrWhiteSpace(_railTrackerPipeName))
            {
                NamedPipeServerStream serverPipe = pendingPipe
                    ?? PipeSecurityHelper.CreateAuthenticatedServerPipe(
                        _railTrackerPipeName,
                        allowedUserSid: null);
                pendingPipe = null;

                bool handoffSucceeded = false;
                try
                {
                    await serverPipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

                    long clientId = Interlocked.Increment(ref _nextClientId);
                    Task clientTask = Task.Run(
                        () => HandleRailTrackerClientAsync(clientId, serverPipe, cancellationToken),
                        CancellationToken.None);

                    handoffSucceeded = true;
                    if (!clientTask.IsCompleted)
                    {
                        _activeRailPipeClients[clientId] = clientTask;
                        if (clientTask.IsCompleted)
                        {
                            _activeRailPipeClients.TryRemove(clientId, out _);
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (IOException)
                {
                    // Transient named pipe error; create next server instance.
                }
                finally
                {
                    if (!handoffSucceeded)
                    {
                        await serverPipe.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
        }
        finally
        {
            if (pendingPipe is not null)
            {
                await pendingPipe.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task HandleRailTrackerClientAsync(
        long clientId,
        NamedPipeServerStream pipe,
        CancellationToken cancellationToken)
    {
        var ownedSessions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        TimeSpan lastGracePeriod = TimeSpan.FromSeconds(30);

        try
        {
            await using (pipe.ConfigureAwait(false))
            {
                CallerIdentityInfo caller;
                try
                {
                    caller = PipeSecurityHelper.VerifyClientCaller(pipe, expectedUserSid: null);
                }
                catch (UnauthorizedAccessException)
                {
                    return;
                }
                catch (Win32Exception)
                {
                    return;
                }

                if (!IsAuthorizedRailPipeCaller(caller))
                {
                    return;
                }

                while (!cancellationToken.IsCancellationRequested && pipe.IsConnected)
                {
                    RailTrackerMessage? message;
                    try
                    {
                        message = await IpcFraming.ReceiveAsync(
                            pipe,
                            RailTrackerJsonContext.Default.RailTrackerMessage,
                            cancellationToken).ConfigureAwait(false);
                    }
                    catch (EndOfStreamException)
                    {
                        break;
                    }
                    catch (IOException)
                    {
                        break;
                    }
                    catch (InvalidDataException)
                    {
                        break;
                    }
                    catch (JsonException)
                    {
                        break;
                    }

                    if (message is null)
                    {
                        break;
                    }

                    lastGracePeriod = TimeSpan.FromSeconds(Math.Max(0, message.GracePeriodSeconds));
                    RailTrackerAck ack = ProcessRailTrackerMessage(clientId, message, caller, ownedSessions, lastGracePeriod);

                    try
                    {
                        await IpcFraming.SendAsync(
                            pipe,
                            ack,
                            RailTrackerJsonContext.Default.RailTrackerAck,
                            cancellationToken).ConfigureAwait(false);
                    }
                    catch (IOException)
                    {
                        break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected during server shutdown.
        }
        catch (ObjectDisposedException)
        {
            // Pipe closed during teardown.
        }
        finally
        {
            if (ownedSessions.Count > 0)
            {
                CancellationTokenSource? previousGraceCts = null;
                lock (_processLock)
                {
                    foreach (string sessionId in ownedSessions)
                    {
                        _interactiveRailSessions.Remove(sessionId);
                        if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId == clientId)
                        {
                            _railSessionOwners.Remove(sessionId);
                        }
                    }

                    previousGraceCts = ScheduleExitGraceIfIdleLocked(lastGracePeriod);
                }

                DisposeCancellationSourceBestEffort(previousGraceCts);
            }

            _activeRailPipeClients.TryRemove(clientId, out _);
        }
    }

    private bool IsAuthorizedRailPipeCaller(CallerIdentityInfo caller)
    {
        if (caller.ProcessId <= 0 || string.IsNullOrWhiteSpace(caller.Sid))
        {
            return false;
        }

        if (IsGuestServiceRuntime || _enforceRailCallerImagePath)
        {
            if (caller.SessionId <= 0)
            {
                return false;
            }

            string? selfExePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(selfExePath) || string.IsNullOrWhiteSpace(caller.ProcessImagePath))
            {
                return false;
            }

            string normalizedSelf = Path.GetFullPath(selfExePath);
            string normalizedCaller = Path.GetFullPath(caller.ProcessImagePath);
            if (!string.Equals(normalizedSelf, normalizedCaller, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsDirectChildFileWithoutReparsePoint(string candidateFilePath, string parentDirectoryPath)
    {
        try
        {
            string normalizedParent = Path.TrimEndingDirectorySeparator(Path.GetFullPath(parentDirectoryPath));
            string normalizedCandidate = Path.GetFullPath(candidateFilePath);
            string? candidateParent = Path.GetDirectoryName(normalizedCandidate);
            if (string.IsNullOrWhiteSpace(candidateParent)
                || !string.Equals(
                    Path.TrimEndingDirectorySeparator(candidateParent),
                    normalizedParent,
                    StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if ((File.GetAttributes(normalizedParent) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            if ((File.GetAttributes(normalizedCandidate) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }

    private RailTrackerAck ProcessRailTrackerMessage(
        long clientId,
        RailTrackerMessage message,
        CallerIdentityInfo caller,
        HashSet<string> ownedSessions,
        TimeSpan gracePeriod)
    {
        string action = message.Action?.Trim() ?? string.Empty;
        string sessionId = string.IsNullOrWhiteSpace(message.SessionId)
            ? $"pid-{message.ProcessId}"
            : message.SessionId.Trim();

        if (!string.IsNullOrWhiteSpace(message.DiagnosticMessage))
        {
            LogLevel diagLevel = message.DiagnosticLevel?.Trim().ToUpperInvariant() switch
            {
                "ERR" or "ERROR" => LogLevel.Error,
                "WRN" or "WARN" or "WARNING" => LogLevel.Warning,
                "DBG" or "DEBUG" => LogLevel.Debug,
                _ => LogLevel.Information,
            };
            _diagnosticRingBuffer?.Append(
                diagLevel,
                "RailExec",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"[session={sessionId} pid={message.ProcessId}] {message.DiagnosticMessage}"));
        }

        if (action.Equals(RailTrackerActions.Diagnostic, StringComparison.OrdinalIgnoreCase))
        {
            int currentSession0Active;
            lock (_processLock)
            {
                currentSession0Active = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
            }

            return new RailTrackerAck(
                Success: true,
                Session0ActiveProcessCount: currentSession0Active,
                AutomationKeepAlive: _guiBroker.HasActiveLease);
        }

        if (action.Equals(RailTrackerActions.PreLaunch, StringComparison.OrdinalIgnoreCase))
        {
            CancellationTokenSource? preLaunchPreviousGraceCts = null;
            int preLaunchSession0Active;
            lock (_processLock)
            {
                if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                {
                    return new RailTrackerAck(
                        Success: false,
                        ErrorMessage: "Cannot modify a RAIL tracker session owned by another connection.");
                }

                // Reserve a pending interactive RAIL session before LaunchTarget so blocking
                // ShellExecuteExW("runas") UAC prompts cannot race with an active exit-grace timer
                // and cancelled UAC prompts still trigger clean idle teardown on disconnect/exit.
                _interactiveRailSessions[sessionId] = new InteractiveRailSession(1, gracePeriod);
                _railSessionOwners[sessionId] = clientId;
                ownedSessions.Add(sessionId);
                _hasLaunchedProcess = true;
                _processTreeExited = false;
                preLaunchPreviousGraceCts = CancelExitGraceLocked();
                preLaunchSession0Active = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
            }

            if (!string.IsNullOrWhiteSpace(message.TargetPath))
            {
                _telemetryCollector.AddWatchedLaunchPaths([message.TargetPath]);
            }

            DisposeCancellationSourceBestEffort(preLaunchPreviousGraceCts);

            if (_logger is not null)
            {
                GuestControlServerLog.RailTrackerEvent(_logger, action, sessionId, message.ProcessId, preLaunchSession0Active);
            }

            return new RailTrackerAck(
                Success: true,
                Session0ActiveProcessCount: preLaunchSession0Active,
                AutomationKeepAlive: _guiBroker.HasActiveLease);
        }

        if (action.Equals(RailTrackerActions.AttachPid, StringComparison.OrdinalIgnoreCase))
        {
            lock (_processLock)
            {
                if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                {
                    return new RailTrackerAck(
                        Success: false,
                        ErrorMessage: "Cannot attach a process to a RAIL tracker session owned by another connection.");
                }
            }

            RailTrackerAck attachAck = AttachExistingProcessToJobTracker(
                message.ProcessId,
                caller,
                sessionId,
                gracePeriod,
                message.TargetPath,
                message.ProcessIsSuspended);
            if (attachAck.Success)
            {
                lock (_processLock)
                {
                    if (!_railSessionOwners.TryGetValue(sessionId, out long existingOwner) || existingOwner == clientId)
                    {
                        _railSessionOwners[sessionId] = clientId;
                        ownedSessions.Add(sessionId);
                    }
                }
            }

            return attachAck;
        }

        CancellationTokenSource? previousGraceCts = null;
        CancellationTokenSource? previousMonitorCts = null;
        ProcessTreeJobTracker? retiredJobTracker = null;
        int suspendedPidToInject = 0;
        int totalActive;
        int session0Active;

        lock (_processLock)
        {
            if (action.Equals(RailTrackerActions.Start, StringComparison.OrdinalIgnoreCase)
                || action.Equals(RailTrackerActions.Register, StringComparison.OrdinalIgnoreCase)
                || action.Equals(RailTrackerActions.RegisterSuspended, StringComparison.OrdinalIgnoreCase))
            {
                if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                {
                    return new RailTrackerAck(
                        Success: false,
                        ErrorMessage: "Cannot hijack a RAIL tracker session owned by another connection.");
                }

                int count = Math.Max(1, message.ActiveProcessCount);
                _interactiveRailSessions[sessionId] = new InteractiveRailSession(count, gracePeriod);
                _railSessionOwners[sessionId] = clientId;
                ownedSessions.Add(sessionId);

                if (!string.IsNullOrWhiteSpace(message.TargetPath))
                {
                    _telemetryCollector.AddWatchedLaunchPaths([message.TargetPath]);
                }

                if (message.ProcessId > 0 && message.ProcessId != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(message.TargetPath, message.ProcessId))
                    {
                        _telemetryCollector.RegisterExplorerProcess(message.ProcessId);
                    }
                    else if (ShouldTrackRailProcessAsRoot(message.TargetPath, message.ProcessId))
                    {
                        if (!_telemetryCollector.IsPidTracked(message.ProcessId))
                        {
                            ResolveTelemetryLaunchMetadata(
                                explicitExecutablePath: null,
                                message.TargetPath,
                                rawArguments: null,
                                out string? rootImagePath,
                                out string? rootCommandLine);
                            bool isRegisterSuspended = action.Equals(
                                RailTrackerActions.RegisterSuspended,
                                StringComparison.OrdinalIgnoreCase);
                            _telemetryCollector.RegisterTrackedRootProcess(
                                message.ProcessId,
                                rootImagePath,
                                rootCommandLine,
                                suppressLateAttach: isRegisterSuspended);
                        }

                        if (action.Equals(RailTrackerActions.RegisterSuspended, StringComparison.OrdinalIgnoreCase))
                        {
                            suspendedPidToInject = message.ProcessId;
                        }
                    }
                }

                _hasLaunchedProcess = true;
                _processTreeExited = false;
                previousGraceCts = CancelExitGraceLocked();
                totalActive = ComputeTotalActiveProcessesLocked();
            }
            else if (action.Equals(RailTrackerActions.Update, StringComparison.OrdinalIgnoreCase))
            {
                int count = Math.Max(0, message.ActiveProcessCount);
                if (_interactiveRailSessions.TryGetValue(sessionId, out InteractiveRailSession? existing))
                {
                    if (!ownedSessions.Contains(sessionId))
                    {
                        return new RailTrackerAck(
                            Success: false,
                            ErrorMessage: "Cannot update a RAIL tracker session owned by another connection.");
                    }

                    existing.ActiveProcessCount = count;
                    existing.GracePeriod = gracePeriod;
                }
                else if (count > 0)
                {
                    if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId != clientId)
                    {
                        return new RailTrackerAck(
                            Success: false,
                            ErrorMessage: "Cannot update a RAIL tracker session owned by another connection.");
                    }

                    _interactiveRailSessions[sessionId] = new InteractiveRailSession(count, gracePeriod);
                    _railSessionOwners[sessionId] = clientId;
                    ownedSessions.Add(sessionId);
                    _hasLaunchedProcess = true;
                }

                totalActive = ComputeTotalActiveProcessesLocked();
                if (totalActive > 0)
                {
                    _processTreeExited = false;
                    previousGraceCts = CancelExitGraceLocked();
                }
            }
            else if (action.Equals(RailTrackerActions.Exited, StringComparison.OrdinalIgnoreCase))
            {
                bool callerOwnedSession = ownedSessions.Remove(sessionId);
                if (callerOwnedSession)
                {
                    _interactiveRailSessions.Remove(sessionId);
                    if (_railSessionOwners.TryGetValue(sessionId, out long ownerId) && ownerId == clientId)
                    {
                        _railSessionOwners.Remove(sessionId);
                    }
                }

                if (message.TerminateOrphanedElevated
                    && callerOwnedSession
                    && _interactiveRailSessions.Count == 0
                    && !_guiBroker.HasActiveLease
                    && _jobTracker is not null)
                {
                    // When the interactive RAIL desktop stays permanently disconnected, retire the
                    // Session 0 Job Object (killOnClose: true) so elevated processes attached via
                    // attach-pid cannot orphan an ephemeral sandbox indefinitely.
                    retiredJobTracker = _jobTracker;
                    _jobTracker = null;
                    _monitoredJobTracker = null;
                    _monitorGeneration++;
                    previousMonitorCts = _monitorCts;
                    _monitorCts = null;
                }

                previousGraceCts = ScheduleExitGraceIfIdleLocked(gracePeriod);
                totalActive = ComputeTotalActiveProcessesLocked();
            }
            else
            {
                return new RailTrackerAck(Success: false, ErrorMessage: $"Unknown RAIL tracker action '{action}'.");
            }

            session0Active = _jobTracker is not null ? _jobTracker.GetActiveProcessCount() : 0;
        }

        DisposeCancellationSourceBestEffort(previousMonitorCts);
        DisposeCancellationSourceBestEffort(previousGraceCts);
        if (retiredJobTracker is not null)
        {
            retiredJobTracker.ProcessAdded -= OnJobTrackerProcessAdded;
            retiredJobTracker.Dispose();
        }

        if (suspendedPidToInject > 0)
        {
            _ = _apiHookManager.TryInjectSuspendedProcessByPid(suspendedPidToInject);
        }

        if (_logger is not null)
        {
            GuestControlServerLog.RailTrackerEvent(_logger, action, sessionId, message.ProcessId, totalActive);
        }

        return new RailTrackerAck(
            Success: true,
            Session0ActiveProcessCount: session0Active,
            AutomationKeepAlive: _guiBroker.HasActiveLease);
    }

    private RailTrackerAck AttachExistingProcessToJobTracker(
        int processId,
        CallerIdentityInfo caller,
        string sessionId,
        TimeSpan gracePeriod,
        string? targetPath,
        bool processIsSuspended = false)
    {
        if (processId <= 4 || processId == Environment.ProcessId)
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Target ProcessId is not eligible for RAIL job tracking.");
        }

        if (!GuestSystemNative.ProcessIdToSessionId((uint)processId, out uint targetSessionId))
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: $"Unable to resolve Windows session for target PID {processId}.");
        }

        if (targetSessionId == 0)
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Cannot attach Session 0 processes to the RAIL job tracker.");
        }

        if (caller.SessionId > 0 && targetSessionId != (uint)caller.SessionId)
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Cannot attach a process belonging to another Windows session.");
        }

        if (!LoopbackHvSocketTunnel.TryGetProcessUserSid(processId, out string? targetUserSid)
            || string.IsNullOrWhiteSpace(targetUserSid)
            || !string.Equals(targetUserSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return new RailTrackerAck(
                Success: false,
                ErrorMessage: "Target process user SID does not match the interactive RAIL caller.");
        }

        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            _telemetryCollector.AddWatchedLaunchPaths([targetPath]);
        }

        ProcessTreeJobTracker? retiredTracker = null;
        CancellationTokenSource? previousMonitorCts = null;
        CancellationTokenSource? previousGraceCts = null;
        bool shouldInjectSuspended = false;
        int totalActive;
        int session0Active;

        try
        {
            lock (_processLock)
            {
                if (_jobTracker is not null && _processTreeExited && _jobTracker.GetActiveProcessCount() == 0)
                {
                    retiredTracker = _jobTracker;
                    _jobTracker = null;
                }

                _jobTracker ??= CreateAndWireJobTrackerLocked();
                ProcessTreeJobTracker tracker = _jobTracker;

                // When the target is still suspended for Early-Bird injection, register it with
                // suppressLateAttach BEFORE AssignProcess so the Job Object's JOB_OBJECT_MSG_NEW_PROCESS
                // callback does not race and enqueue the suspended PID for Late-Attach.
                bool registeredSuspendedRoot = false;
                bool wasTrackedBeforeAttach = _telemetryCollector.IsPidTracked(processId);
                if (processIsSuspended && processId != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(targetPath, processId))
                    {
                        _telemetryCollector.RegisterExplorerProcess(processId);
                        registeredSuspendedRoot = true;
                    }
                    else if (ShouldTrackRailProcessAsRoot(targetPath, processId))
                    {
                        ResolveTelemetryLaunchMetadata(
                            explicitExecutablePath: null,
                            targetPath,
                            rawArguments: null,
                            out string? rootImagePath,
                            out string? rootCommandLine);
                        _telemetryCollector.RegisterTrackedRootProcess(
                            processId,
                            rootImagePath,
                            rootCommandLine,
                            suppressLateAttach: true);
                        shouldInjectSuspended = true;
                        registeredSuspendedRoot = true;
                    }
                }

                try
                {
                    try
                    {
                        tracker.AssignProcess(processId);
                    }
                    catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied
                        && TryEnablePrivilege(SeDebugPrivilegeName))
                    {
                        tracker.AssignProcess(processId);
                    }
                }
                catch (Exception ex) when (ex is Win32Exception or ObjectDisposedException)
                {
                    if (registeredSuspendedRoot && shouldInjectSuspended && !wasTrackedBeforeAttach)
                    {
                        _telemetryCollector.UnregisterUnstartedSuspendedRoot(processId);
                    }

                    throw;
                }

                if (!registeredSuspendedRoot && processId != Environment.ProcessId)
                {
                    if (IsExplorerOrDirectoryTarget(targetPath, processId))
                    {
                        _telemetryCollector.RegisterExplorerProcess(processId);
                    }
                    else if (ShouldTrackRailProcessAsRoot(targetPath, processId))
                    {
                        ResolveTelemetryLaunchMetadata(
                            explicitExecutablePath: null,
                            targetPath,
                            rawArguments: null,
                            out string? rootImagePath,
                            out string? rootCommandLine);
                        _telemetryCollector.RegisterTrackedRootProcess(
                            processId,
                            rootImagePath,
                            rootCommandLine,
                            suppressLateAttach: false);
                    }
                }

                _telemetryCollector.ReconcileJobTrackedProcesses(tracker.GetActiveProcessIds());

                _hasLaunchedProcess = true;
                _processTreeExited = false;

                previousGraceCts = CancelExitGraceLocked();
                previousMonitorCts = EnsureJobTrackerMonitorStartedLocked(tracker, gracePeriod);

                session0Active = tracker.GetActiveProcessCount();
                totalActive = ComputeTotalActiveProcessesLocked();
            }
        }
        catch (Win32Exception ex)
        {
            return new RailTrackerAck(Success: false, ErrorMessage: ex.Message);
        }
        catch (ObjectDisposedException ex)
        {
            return new RailTrackerAck(Success: false, ErrorMessage: ex.Message);
        }
        finally
        {
            DisposeCancellationSourceBestEffort(previousMonitorCts);
            DisposeCancellationSourceBestEffort(previousGraceCts);
            if (retiredTracker is not null)
            {
                retiredTracker.ProcessAdded -= OnJobTrackerProcessAdded;
                retiredTracker.Dispose();
            }
        }

        if (shouldInjectSuspended)
        {
            _ = _apiHookManager.TryInjectSuspendedProcessByPid(processId);
        }

        if (_logger is not null)
        {
            GuestControlServerLog.ElevatedProcessAttached(_logger, sessionId, processId, totalActive);
        }

        return new RailTrackerAck(
            Success: true,
            Session0ActiveProcessCount: session0Active,
            AutomationKeepAlive: _guiBroker.HasActiveLease);
    }

    private ProcessTreeJobTracker CreateAndWireJobTrackerLocked()
    {
        var tracker = new ProcessTreeJobTracker(killOnClose: true);
        tracker.ProcessAdded += OnJobTrackerProcessAdded;
        return tracker;
    }

    private void OnJobTrackerProcessAdded(int processId)
    {
        _telemetryCollector.RegisterJobTrackedProcess(processId);
    }

    private static unsafe Task InitiateWindowsShutdownAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        EnablePrivilege(SeShutdownPrivilegeName);

        if (!GuestSystemNative.InitiateSystemShutdownExW(
                machineName: null,
                message: null,
                timeoutSeconds: 0,
                forceAppsClosed: true,
                rebootAfterShutdown: false,
                reason: ShutdownReasonPlannedApplication))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"InitiateSystemShutdownExW failed with Win32 error {error}.");
        }

        return Task.CompletedTask;
    }

    internal static bool TryEnablePrivilege(string privilegeName)
    {
        try
        {
            EnablePrivilege(privilegeName);
            return true;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }

    private static unsafe void EnablePrivilege(string privilegeName)
    {
        nint currentProcess = GuestSystemNative.GetCurrentProcess();
        if (!GuestSystemNative.OpenProcessToken(
                currentProcess,
                TokenAdjustPrivileges | TokenQuery,
                out SafeKernelHandle tokenHandle))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"OpenProcessToken failed with Win32 error {error}.");
        }

        using (tokenHandle)
        {
            if (!GuestSystemNative.LookupPrivilegeValueW(null, privilegeName, out GuestSystemNative.Luid luid))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"LookupPrivilegeValueW('{privilegeName}') failed with Win32 error {error}.");
            }

            var privileges = new GuestSystemNative.TokenPrivileges
            {
                PrivilegeCount = 1,
                Privilege = new GuestSystemNative.LuidAndAttributes
                {
                    Luid = luid,
                    Attributes = SePrivilegeEnabled,
                },
            };

            if (!GuestSystemNative.AdjustTokenPrivileges(
                    tokenHandle,
                    disableAllPrivileges: false,
                    &privileges,
                    bufferLength: 0,
                    previousState: null,
                    returnLength: null))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"AdjustTokenPrivileges failed with Win32 error {error}.");
            }

            int lastError = Marshal.GetLastPInvokeError();
            if (lastError == ErrorNotAllAssigned)
            {
                throw new Win32Exception(
                    lastError,
                    $"Process token does not hold '{privilegeName}'.");
            }
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            Stream? clientStream;
            try
            {
                clientStream = await AcceptNextClientStreamAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                if (cancellationToken.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
                {
                    break;
                }

                if (_logger is not null)
                {
                    GuestControlServerLog.AcceptFailed(_logger, ex.SocketErrorCode, ex);
                }

                continue;
            }

            if (clientStream is null)
            {
                break;
            }

            long clientId = Interlocked.Increment(ref _nextClientId);
            Task clientTask = RunClientSessionAsync(clientId, clientStream, cancellationToken);
            if (!clientTask.IsCompleted)
            {
                _activeClients[clientId] = clientTask;
                if (clientTask.IsCompleted)
                {
                    _activeClients.TryRemove(clientId, out _);
                }
            }
        }
    }

    private async Task<Stream?> AcceptNextClientStreamAsync(CancellationToken cancellationToken)
    {
        if (_hvSocketListener is not null)
        {
            return await _hvSocketListener.AcceptAsync(cancellationToken).ConfigureAwait(false);
        }

        if (_tcpListener is not null)
        {
            TcpClient accepted = await _tcpListener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            accepted.NoDelay = true;
            return new OwnedControlTcpStream(accepted);
        }

        if (_customAcceptAsync is not null)
        {
            return await _customAcceptAsync(cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    private async Task RunClientSessionAsync(
        long clientId,
        Stream clientStream,
        CancellationToken cancellationToken)
    {
        try
        {
            await using (clientStream.ConfigureAwait(false))
            {
                await ServeClientStreamAsync(clientStream, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected during server shutdown.
        }
        catch (IOException)
        {
            // Client disconnected.
        }
        catch (SocketException)
        {
            // HvSocket or TCP transport closed.
        }
        catch (ObjectDisposedException)
        {
            // Stream closed during teardown.
        }
        finally
        {
            _activeClients.TryRemove(clientId, out _);
        }
    }

    private static bool IsExplorerOrDirectoryTarget(string? targetPath, int processId = 0)
    {
        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            string trimmed = targetPath.Trim().Trim('"');
            if (GuestProcessStarter.IsExplorerExecutable(trimmed) || Directory.Exists(trimmed))
            {
                return true;
            }
        }

        if (processId > 0)
        {
            string? liveFileName = TryQueryLiveProcessFileName(processId);
            if (!string.IsNullOrWhiteSpace(liveFileName)
                && string.Equals(liveFileName, "explorer.exe", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void ResolveTelemetryLaunchMetadata(
        string? explicitExecutablePath,
        string? targetPath,
        string? rawArguments,
        out string? imagePath,
        out string? commandLine)
    {
        string? trimmedArgs = string.IsNullOrWhiteSpace(rawArguments) ? null : rawArguments.Trim();
        if (!string.IsNullOrWhiteSpace(explicitExecutablePath))
        {
            imagePath = explicitExecutablePath.Trim();
            commandLine = trimmedArgs;
            return;
        }

        if (string.IsNullOrWhiteSpace(targetPath))
        {
            imagePath = null;
            commandLine = trimmedArgs;
            return;
        }

        string trimmedTarget = targetPath.Trim();
        if (KernelTelemetryCollector.IsDirectExecutableImagePath(trimmedTarget))
        {
            imagePath = trimmedTarget;
            commandLine = trimmedArgs;
            return;
        }

        imagePath = null;
        commandLine = trimmedArgs is null
            ? trimmedTarget
            : $"{trimmedTarget} {trimmedArgs}";
    }

    private static bool ShouldTrackTargetAsRoot(string? targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return false;
        }

        string trimmed = targetPath.Trim().Trim('"');
        if (GuestProcessStarter.IsExplorerExecutable(trimmed) || Directory.Exists(trimmed))
        {
            return false;
        }

        string fileName = Path.GetFileName(trimmed);
        return !IsGuestAgentExecutableName(fileName);
    }

    private static bool ShouldTrackRailProcessAsRoot(string? targetPath, int processId)
    {
        if (!string.IsNullOrWhiteSpace(targetPath) && !ShouldTrackTargetAsRoot(targetPath))
        {
            return false;
        }

        string? liveFileName = TryQueryLiveProcessFileName(processId);
        if (!string.IsNullOrWhiteSpace(liveFileName)
            && (string.Equals(liveFileName, "explorer.exe", StringComparison.OrdinalIgnoreCase)
                || IsGuestAgentExecutableName(liveFileName)))
        {
            return false;
        }

        return true;
    }

    private static bool IsGuestAgentExecutableName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        string? currentExe = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(currentExe))
        {
            string currentFileName = Path.GetFileName(currentExe);
            if (!string.IsNullOrWhiteSpace(currentFileName)
                && string.Equals(fileName, currentFileName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static unsafe string? TryQueryLiveProcessFileName(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)processId);

        if (handle.IsInvalid)
        {
            return null;
        }

        const uint BufferChars = 512;
        char* pathBuffer = stackalloc char[(int)BufferChars];
        uint size = BufferChars;
        if (!GuestSystemNative.QueryFullProcessImageNameW(handle, 0u, pathBuffer, ref size) || size == 0)
        {
            return null;
        }

        string fullPath = new(pathBuffer, 0, (int)size);
        return Path.GetFileName(fullPath);
    }

    private static void DisposeCancellationSourceBestEffort(CancellationTokenSource? cts)
    {
        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }
        finally
        {
            cts.Dispose();
        }
    }

    private static async Task AwaitTaskIgnoreShutdownErrorsAsync(Task? task)
    {
        if (task is null)
        {
            return;
        }

        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected during shutdown.
        }
        catch (ObjectDisposedException)
        {
            // Expected when listener stops.
        }
        catch (SocketException)
        {
            // Expected when listener socket closes.
        }
    }
}

internal static partial class GuestControlServerLog
{
    [LoggerMessage(
        EventId = 3001,
        Level = LogLevel.Information,
        Message = "Guest control server listening on HvSocket service '{ServiceId}'.")]
    internal static partial void StartedHvSocketListener(ILogger logger, Guid serviceId);

    [LoggerMessage(
        EventId = 3002,
        Level = LogLevel.Information,
        Message = "Guest control server listening on 127.0.0.1:{ListenPort}.")]
    internal static partial void StartedTcpListener(ILogger logger, int listenPort);

    [LoggerMessage(
        EventId = 3003,
        Level = LogLevel.Debug,
        Message = "Handling guest control command '{Command}' (RequestId={RequestId}).")]
    internal static partial void HandlingCommand(ILogger logger, string command, string requestId);

    [LoggerMessage(
        EventId = 3004,
        Level = LogLevel.Warning,
        Message = "Guest control command '{Command}' (RequestId={RequestId}) failed.")]
    internal static partial void CommandFailed(ILogger logger, string command, string requestId, Exception exception);

    [LoggerMessage(
        EventId = 3005,
        Level = LogLevel.Information,
        Message = "Launched tracked process '{TargetPath}' (PID={ProcessId}, ActiveProcesses={ActiveProcessCount}).")]
    internal static partial void ProcessLaunched(ILogger logger, string targetPath, int processId, int activeProcessCount);

    [LoggerMessage(
        EventId = 3006,
        Level = LogLevel.Information,
        Message = "Tracked process tree exited cleanly after {GracePeriodSeconds}s grace period.")]
    internal static partial void ProcessTreeExited(ILogger logger, int gracePeriodSeconds);

    [LoggerMessage(
        EventId = 3007,
        Level = LogLevel.Information,
        Message = "Guest shutdown requested; flushing and unmounting active Plan 9 shares.")]
    internal static partial void ShutdownRequested(ILogger logger);

    [LoggerMessage(
        EventId = 3008,
        Level = LogLevel.Warning,
        Message = "Guest control server accept error ({SocketError}).")]
    internal static partial void AcceptFailed(ILogger logger, SocketError socketError, Exception exception);

    [LoggerMessage(
        EventId = 3009,
        Level = LogLevel.Information,
        Message = "Guest control server stopped.")]
    internal static partial void Stopped(ILogger logger);

    [LoggerMessage(
        EventId = 3010,
        Level = LogLevel.Information,
        Message = "Guest RAIL tracker listening on local named pipe '{PipeName}'.")]
    internal static partial void StartedRailTrackerPipe(ILogger logger, string pipeName);

    [LoggerMessage(
        EventId = 3011,
        Level = LogLevel.Debug,
        Message = "RAIL tracker event '{Action}' (SessionId={SessionId}, PID={ProcessId}, TotalActive={TotalActive}).")]
    internal static partial void RailTrackerEvent(
        ILogger logger,
        string action,
        string sessionId,
        int processId,
        int totalActive);

    [LoggerMessage(
        EventId = 3012,
        Level = LogLevel.Information,
        Message = "Attached elevated RAIL process PID={ProcessId} (SessionId={SessionId}) to Session 0 Job Object (TotalActive={TotalActive}).")]
    internal static partial void ElevatedProcessAttached(
        ILogger logger,
        string sessionId,
        int processId,
        int totalActive);

    [LoggerMessage(
        EventId = 3013,
        Level = LogLevel.Information,
        Message = "Created full memory dump for PID={ProcessId} at '{DumpPath}' ({TotalBytes} bytes).")]
    internal static partial void MemoryDumpCreated(ILogger logger, int processId, string dumpPath, long totalBytes);

    [LoggerMessage(
        EventId = 3014,
        Level = LogLevel.Information,
        Message = "Flushed guest volume buffers and registry hives.")]
    internal static partial void VolumesFlushed(ILogger logger);

    [LoggerMessage(
        EventId = 3015,
        Level = LogLevel.Information,
        Message = "Promoted updated GuestAgent binary '{ExecutablePath}' and scheduled restart of service '{ServiceName}'.")]
    internal static partial void UpgradeScheduled(ILogger logger, string executablePath, string serviceName);

    [LoggerMessage(
        EventId = 3016,
        Level = LogLevel.Information,
        Message = "Updated telemetry configuration (Enabled={Enabled}, TrackInteractiveShellChildren={TrackInteractiveShellChildren}, AddedWatchPaths={AddedWatchPaths}, DebugLoggingEnabled={DebugLoggingEnabled}).")]
    internal static partial void TelemetryConfigured(
        ILogger logger,
        bool enabled,
        bool trackInteractiveShellChildren,
        int addedWatchPaths,
        bool debugLoggingEnabled);

    [LoggerMessage(
        EventId = 3017,
        Level = LogLevel.Information,
        Message = "Applied guest session and background optimization policy hardening.")]
    internal static partial void GuestSessionHardeningApplied(ILogger logger);
}

public sealed partial class KernelTelemetryCollector
{
    internal (string? ProcessName, ulong ProcessStartKey) TryGetHookProcessContext(int processId)
    {
        if (processId <= 0 || Volatile.Read(ref _disposed) != 0)
        {
            return (null, 0ul);
        }

        string? processName = ResolveProcessName(processId);
        ulong startKey = 0ul;
        lock (_stateLock)
        {
            _ = _activeStartKeyByPid.TryGetValue(processId, out startKey);
        }

        return (processName, startKey);
    }

    internal void RecordHookCapturedFileEvent(
        string action,
        string path,
        int processId,
        long sizeBytes,
        string? sha256,
        DateTimeOffset timestampUtc)
    {
        if (!IsTelemetryEnabled
            || Volatile.Read(ref _disposed) != 0
            || processId <= 0
            || IsExcludedProcessId(processId)
            || string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        string? processName = ResolveProcessName(processId);
        int pending;
        lock (_stateLock)
        {
            long seq = ++_sequence;
            EnqueueBounded(
                _fileEvents,
                new TelemetryFileEvent(
                    Sequence: seq,
                    TimestampUtc: timestampUtc,
                    Action: action,
                    Path: path,
                    ProcessName: processName,
                    ProcessId: processId,
                    SizeBytes: Math.Max(0L, sizeBytes),
                    Sha256: string.IsNullOrWhiteSpace(sha256) ? null : sha256,
                    CanExtract: true,
                    Source: TelemetrySource.UserApiHook));
            pending = Interlocked.Increment(ref _pendingStreamEventsCount);
        }

        if (pending >= StreamFlushBatchSizeThreshold)
        {
            SignalBulkStreamWakeup();
        }
    }
}
