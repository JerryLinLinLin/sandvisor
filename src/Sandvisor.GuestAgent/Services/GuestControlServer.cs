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

public sealed partial class GuestControlServer : IAsyncDisposable
{
    private const string FallbackAgentVersion = "1.4.0";

    private const int MaxDiagnosticsPayloadBytes = 1024 * 1024;

    private const uint ShutdownReasonPlannedApplication = 0x80040000u;

    private const string SeShutdownPrivilegeName = "SeShutdownPrivilege";

    private const string SeDebugPrivilegeName = "SeDebugPrivilege";

    private const string TerminalServicesPoliciesSubKey = GuestBackgroundOptimizationPolicy.TerminalServicesPoliciesSubKey;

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

    private readonly GuestProcessLifecycleCoordinator _processLifecycle;

    private readonly GuestFileTransferHandler _fileTransferHandler;

    private readonly GuestCommandExecutor _commandExecutor;

    private readonly GuestSoftwareManager _softwareManager;

    private readonly GuestGuiBroker _guiBroker;

    private readonly GuestSessionKeyStore? _sessionKeyStore;

    private readonly string? _vpnExecutablePathForAcl;

    private readonly string _guestUsername;

    private readonly string? _serviceName;

    private readonly string? _allowedUpgradeDirectory;

    private readonly Func<CancellationToken, Task> _shutdownAction;

    private readonly Action<string> _scheduleServiceRestartAction;

    private readonly Func<CancellationToken, Task<Stream?>>? _customAcceptAsync;

    private readonly Action? _customStop;

    private readonly Func<string, GuestProfileEnsureResult>? _ensureUserProfileForPathOverride;

    private readonly Func<string?>? _resolveGuestUserProfilePathOverride;

    private readonly Func<bool?>? _interactiveSessionProbeOverride;

    private readonly bool _applyGuestSessionHardening;

    private readonly int _rdpTargetPort;

    private readonly GuestDiagnosticRingBuffer? _diagnosticRingBuffer;

    private readonly ILogger<GuestControlServer>? _logger;

    private readonly string _agentInstanceId;

    private readonly DateTimeOffset _startedAtUtc = DateTimeOffset.UtcNow;

    private readonly CancellationTokenSource _shutdownCts = new();

    private readonly ConcurrentDictionary<long, Task> _activeClients = new();

    private readonly TaskCompletionSource<bool> _osShutdownStreamAckTcs =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private readonly TaskCompletionSource<bool> _osShutdownPollObservedTcs =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private HvSocketListener? _hvSocketListener;

    private TcpListener? _tcpListener;

    private bool _ownsTcpListener;

    private Task? _acceptLoopTask;

    private Task? _backgroundHardeningTask;

    private long _nextClientId;

    private int _osShutdownPending;

    private int _hostRequestedShutdown;

    private int _activeTelemetryStreamCount;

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
        bool ownsApiHookManager = true,
        string guestUsername = SandvisorConstants.DefaultGuestUsername)
        : this(new GuestControlServerOptions
        {
            MountManager = mountManager,
            OwnsMountManager = ownsMountManager,
            ShutdownAction = shutdownAction,
            Logger = logger,
            RailTrackerPipeName = railTrackerPipeName,
            TelemetryCollector = telemetryCollector,
            OwnsTelemetryCollector = ownsTelemetryCollector,
            ScheduleServiceRestartAction = scheduleServiceRestartAction,
            ApplyGuestSessionHardening = applyGuestSessionHardening,
            DiagnosticRingBuffer = diagnosticRingBuffer,
            VpnTunnelService = vpnTunnelService,
            OwnsVpnTunnelService = ownsVpnTunnelService,
            AgentInstanceId = agentInstanceId,
            SessionKeyStore = sessionKeyStore,
            EnforceRailCallerImagePath = enforceRailCallerImagePath,
            VpnExecutablePathForAcl = vpnExecutablePathForAcl,
            AllowedUpgradeDirectory = allowedUpgradeDirectory,
            LaunchProcessesWithoutWindow = launchProcessesWithoutWindow,
            ServiceName = serviceName,
            RdpTargetPort = rdpTargetPort,
            ApiHookManager = apiHookManager,
            OwnsApiHookManager = ownsApiHookManager,
            GuestUsername = guestUsername,
        })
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
        : this(new GuestControlServerOptions
        {
            MountManager = mountManager,
            OwnsMountManager = ownsMountManager,
            Logger = logger,
            TelemetryCollector = telemetryCollector ?? new KernelTelemetryCollector(enableEtwSession: false),
            OwnsTelemetryCollector = telemetryCollector is null || ownsTelemetryCollector,
            SessionKeyStore = sessionKeyStore,
            EnsureUserProfileForPathOverride = ensureUserProfileForPathOverride,
            ResolveGuestUserProfilePathOverride = resolveGuestUserProfilePathOverride,
        })
    {
        ArgumentNullException.ThrowIfNull(tcpListener);
        _tcpListener = tcpListener;
        _ownsTcpListener = ownsListener;
    }

    private GuestControlServer(GuestControlServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        _mountManager = options.MountManager ?? new Plan9MountManager();
        _ownsMountManager = options.MountManager is null || options.OwnsMountManager;
        _telemetryCollector = options.TelemetryCollector ?? new KernelTelemetryCollector();
        _ownsTelemetryCollector = options.TelemetryCollector is null || options.OwnsTelemetryCollector;
        _apiHookManager = options.ApiHookManager ?? new GuestApiHookManager(_telemetryCollector);
        _ownsApiHookManager = options.ApiHookManager is null || options.OwnsApiHookManager;
        _vpnTunnelService = options.VpnTunnelService
            ?? new GuestVpnTunnelService(_telemetryCollector, sessionKeyStore: options.SessionKeyStore);
        _ownsVpnTunnelService = options.VpnTunnelService is null || options.OwnsVpnTunnelService;
        _sessionKeyStore = options.SessionKeyStore;
        _vpnExecutablePathForAcl = options.VpnExecutablePathForAcl;
        _guestUsername = options.GuestUsername;
        _serviceName = string.IsNullOrWhiteSpace(options.ServiceName)
            ? SandvisorConstants.GuestAgentServiceName
            : options.ServiceName.Trim();
        _allowedUpgradeDirectory = string.IsNullOrWhiteSpace(options.AllowedUpgradeDirectory)
            ? null
            : Path.GetFullPath(options.AllowedUpgradeDirectory);
        _shutdownAction = options.ShutdownAction ?? InitiateWindowsShutdownAsync;
        _scheduleServiceRestartAction = options.ScheduleServiceRestartAction ?? ScheduleDetachedServiceRestart;
        _ensureUserProfileForPathOverride = options.EnsureUserProfileForPathOverride;
        _resolveGuestUserProfilePathOverride = options.ResolveGuestUserProfilePathOverride;
        _interactiveSessionProbeOverride = options.InteractiveSessionProbeOverride;
        _logger = options.Logger;
        _applyGuestSessionHardening = options.ApplyGuestSessionHardening;
        _rdpTargetPort = options.RdpTargetPort is > 0 and <= ushort.MaxValue
            ? options.RdpTargetPort
            : GuestRdpBridge.DefaultRdpPort;
        _diagnosticRingBuffer = options.DiagnosticRingBuffer;
        _agentInstanceId = string.IsNullOrWhiteSpace(options.AgentInstanceId)
            ? Guid.NewGuid().ToString("N")
            : options.AgentInstanceId.Trim();
        string? normalizedRailPipe = string.IsNullOrWhiteSpace(options.RailTrackerPipeName)
            ? null
            : options.RailTrackerPipeName.Trim();
        string? agentDir = !string.IsNullOrWhiteSpace(Environment.ProcessPath)
            ? Path.GetDirectoryName(Environment.ProcessPath)
            : null;
        string? vpnDir = !string.IsNullOrWhiteSpace(_vpnExecutablePathForAcl)
            ? Path.GetDirectoryName(Path.GetFullPath(_vpnExecutablePathForAcl.Trim().Trim('"')))
            : null;
        _telemetryCollector.ConfigureReverseMonitoringIdentity(
            _serviceName,
            normalizedRailPipe,
            agentDir,
            guestVpnDirectory: vpnDir);
        _pathInspector = new GuestPathInspector(
            guestAgentExecutablePath: Environment.ProcessPath,
            guestVpnExecutablePath: _vpnExecutablePathForAcl);
        _pathInspector.AddExcludedInfrastructureDirectory(_apiHookManager.ActiveHookStagingDirectory);
        _telemetryCollector.SetHookStagingDirectory(_apiHookManager.ActiveHookStagingDirectory);
        _processLifecycle = new GuestProcessLifecycleCoordinator(
            _telemetryCollector,
            _apiHookManager,
            getActiveExecCount: () => _commandExecutor?.ActiveExecCount ?? 0,
            hasActiveGuiLease: () => _guiBroker?.HasActiveLease ?? false,
            isGuestServiceRuntime: () => IsGuestServiceRuntime,
            _diagnosticRingBuffer,
            normalizedRailPipe,
            options.LaunchProcessesWithoutWindow,
            options.EnforceRailCallerImagePath,
            _logger,
            _shutdownCts.Token,
            onOsShutdownHint: MarkOsShutdownPendingFromRailHint);
        _fileTransferHandler = new GuestFileTransferHandler(
            _pathInspector,
            () => IsGuestServiceRuntime,
            ResolveGuestUserProfilePathForPing,
            TryCreateProfileInitializationFailureResponse);
        _commandExecutor = new GuestCommandExecutor(
            _telemetryCollector,
            _pathInspector,
            () => IsGuestServiceRuntime,
            ResolveGuestUserProfilePathForPing,
            _processLifecycle.OnActiveExecCountBecameZero,
            _logger,
            _apiHookManager);
        _softwareManager = new GuestSoftwareManager(
            _commandExecutor,
            () => IsGuestServiceRuntime,
            _logger);
        _guiBroker = new GuestGuiBroker(
            _processLifecycle.OnGuiAutomationLeaseExpired,
            _processLifecycle.AttachGuiLaunchedProcessToBusinessJob,
            _pathInspector,
            normalizedRailPipe,
            _logger,
            options.GuiSessionDiscoveryOverride,
            options.GuiHelperDispatchOverride,
            options.GuiLeaseTtlOverride,
            _processLifecycle.OnGuiAutomationLeaseRefreshed,
            options.GuiConsentPidDiscoveryOverride);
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
        var server = new GuestControlServer(new GuestControlServerOptions
        {
            RailTrackerPipeName = railTrackerPipeName,
            TelemetryCollector = new KernelTelemetryCollector(enableEtwSession: false),
            OwnsTelemetryCollector = true,
            ScheduleServiceRestartAction = scheduleServiceRestartAction,
            SessionKeyStore = sessionKeyStore,
            AllowedUpgradeDirectory = allowedUpgradeDirectory,
            GuiSessionDiscoveryOverride = sessionDiscoveryOverride,
            GuiHelperDispatchOverride = helperDispatchOverride,
            GuiLeaseTtlOverride = leaseTtlOverride,
            GuiConsentPidDiscoveryOverride = consentPidDiscoveryOverride,
        });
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
        : this(new GuestControlServerOptions
        {
            MountManager = mountManager,
            OwnsMountManager = ownsMountManager,
            ShutdownAction = shutdownAction,
            Logger = logger,
            RailTrackerPipeName = railTrackerPipeName,
            TelemetryCollector = telemetryCollector ?? new KernelTelemetryCollector(enableEtwSession: false),
            OwnsTelemetryCollector = telemetryCollector is null || ownsTelemetryCollector,
            ScheduleServiceRestartAction = scheduleServiceRestartAction,
            DiagnosticRingBuffer = diagnosticRingBuffer,
            VpnTunnelService = vpnTunnelService,
            OwnsVpnTunnelService = ownsVpnTunnelService,
            AgentInstanceId = agentInstanceId,
            SessionKeyStore = sessionKeyStore,
            EnforceRailCallerImagePath = enforceRailCallerImagePath,
            AllowedUpgradeDirectory = allowedUpgradeDirectory,
            LaunchProcessesWithoutWindow = launchProcessesWithoutWindow,
            ApiHookManager = apiHookManager,
            OwnsApiHookManager = ownsApiHookManager,
        })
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
        : this(new GuestControlServerOptions
        {
            MountManager = mountManager,
            OwnsMountManager = ownsMountManager,
            ShutdownAction = shutdownAction,
            Logger = logger,
            RailTrackerPipeName = railTrackerPipeName,
            TelemetryCollector = telemetryCollector ?? new KernelTelemetryCollector(enableEtwSession: false),
            OwnsTelemetryCollector = telemetryCollector is null || ownsTelemetryCollector,
            ScheduleServiceRestartAction = scheduleServiceRestartAction,
            DiagnosticRingBuffer = diagnosticRingBuffer,
            VpnTunnelService = vpnTunnelService,
            OwnsVpnTunnelService = ownsVpnTunnelService,
            AgentInstanceId = agentInstanceId,
            SessionKeyStore = sessionKeyStore,
            EnforceRailCallerImagePath = enforceRailCallerImagePath,
            AllowedUpgradeDirectory = allowedUpgradeDirectory,
            LaunchProcessesWithoutWindow = launchProcessesWithoutWindow,
        })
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

    public string? RailTrackerPipeName => _processLifecycle.RailTrackerPipeName;

    public bool IsRunning => Volatile.Read(ref _started) != 0 && Volatile.Read(ref _disposed) == 0;

    public bool IsOsShutdownPending => Volatile.Read(ref _osShutdownPending) != 0;

    public int ActiveClientCount => _activeClients.Count;

    internal int ActiveTelemetryStreamCount => Volatile.Read(ref _activeTelemetryStreamCount);

    internal Func<bool?>? RdpListenerProbeOverride { get; set; }

    internal Func<bool?>? InteractiveSessionProbeOverride { get; set; }

    internal Func<bool?>? InteractiveSessionDisconnectedProbeOverride { get; set; }

    internal TimeSpan? OsShutdownDrainStreamTimeoutOverride { get; set; }

    internal TimeSpan? OsShutdownDrainPollTimeoutOverride { get; set; }

    internal Func<CancellationToken, Task>? OsShutdownFlushActionOverride { get; set; }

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
        string guestUsername,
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
            GuestFileTransferHandler.TryDeleteFileBestEffort(setupCompletePath);

            needsDeferredBaseline = GuestBackgroundHardening.ApplyFastSynchronousHardeningBestEffort(
                serviceName,
                guestUsername);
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

        GuestFileTransferHandler.TryDeleteFileBestEffort(directPrev);
        if (!string.Equals(changedPrev, directPrev, StringComparison.OrdinalIgnoreCase))
        {
            GuestFileTransferHandler.TryDeleteFileBestEffort(changedPrev);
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

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            throw new InvalidOperationException("GuestControlServer has already been started.");
        }

        try
        {
            bool needsDeferredBaseline = false;
            if (IsGuestServiceRuntime)
            {
                needsDeferredBaseline = ApplyGuestSessionHardeningBestEffort(
                    _guestUsername,
                    _logger,
                    _vpnExecutablePathForAcl,
                    _serviceName);
                _ = GuestProfileInitializer.EnsureUserProfileInitialized(
                    _guestUsername,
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

            _processLifecycle.StartRailTrackerPipeIfConfigured();

            _telemetryCollector.Start();
            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_shutdownCts.Token), CancellationToken.None);

            if (needsDeferredBaseline)
            {
                _backgroundHardeningTask = Task.Run(
                    () => GuestBackgroundHardening.RunDeferredBaselinePassBestEffort(
                        _serviceName,
                        _guestUsername,
                        _telemetryCollector,
                        _shutdownCts.Token),
                    CancellationToken.None);
            }
        }
        catch
        {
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
                bool allowedBeforeBootstrap =
                    incomingCommand.Equals(GuestControlCommands.Ping, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.BootstrapSessionKey, StringComparison.OrdinalIgnoreCase);

                if (!allowedBeforeBootstrap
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
                    || incomingCommand.Equals(GuestControlCommands.ScanInstalledSoftware, StringComparison.OrdinalIgnoreCase)
                    || incomingCommand.Equals(GuestControlCommands.ResolveAppLaunchTarget, StringComparison.OrdinalIgnoreCase);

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

        if (_logger is not null
            && !command.Equals(GuestControlCommands.GetRuntimeMetrics, StringComparison.OrdinalIgnoreCase))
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
                    await _fileTransferHandler.HandleReceiveFileAsync(request, openReceiveStreams, openHardenedReceiveSessions, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.PrepareDirectoryCopy, StringComparison.OrdinalIgnoreCase) =>
                    _fileTransferHandler.HandlePrepareDirectoryCopy(request),
                string c when c.Equals(GuestControlCommands.CleanupPartialPath, StringComparison.OrdinalIgnoreCase) =>
                    await _fileTransferHandler.HandleCleanupPartialPathAsync(request, openReceiveStreams, openHardenedReceiveSessions).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.GetVolumeFreeBytes, StringComparison.OrdinalIgnoreCase) =>
                    GuestFileTransferHandler.HandleGetVolumeFreeBytes(request),
                string c when c.Equals(GuestControlCommands.ReadFile, StringComparison.OrdinalIgnoreCase) =>
                    await _fileTransferHandler.HandleReadFileAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.LaunchProcess, StringComparison.OrdinalIgnoreCase) =>
                    _processLifecycle.HandleLaunchProcess(request),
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
                    await GuestFileTransferHandler.HandleCheckFileSha256Async(request, cancellationToken).ConfigureAwait(false),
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
                string c when c.Equals(GuestControlCommands.ConfigureWindowsSecurityPolicy, StringComparison.OrdinalIgnoreCase) =>
                    HandleConfigureWindowsSecurityPolicy(request, cancellationToken),
                string c when c.Equals(GuestControlCommands.ShutdownGuest, StringComparison.OrdinalIgnoreCase) =>
                    await HandleShutdownGuestAsync(requestId, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.ExecJobControl, StringComparison.OrdinalIgnoreCase) =>
                    await _commandExecutor.HandleJobControlAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.InspectPath, StringComparison.OrdinalIgnoreCase) =>
                    _fileTransferHandler.HandleInspectPath(request),
                string c when c.Equals(GuestControlCommands.EnsureWinGetReady, StringComparison.OrdinalIgnoreCase) =>
                    await HandleEnsureWinGetReadyAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.RunWinGetPackageOp, StringComparison.OrdinalIgnoreCase) =>
                    await HandleRunWinGetPackageOpAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.ScanInstalledSoftware, StringComparison.OrdinalIgnoreCase) =>
                    await HandleScanInstalledSoftwareAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.ResolveAppLaunchTarget, StringComparison.OrdinalIgnoreCase) =>
                    await HandleResolveAppLaunchTargetAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.GuiCommand, StringComparison.OrdinalIgnoreCase) =>
                    await HandleGuiCommandAsync(request, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.PrepareForSaveState, StringComparison.OrdinalIgnoreCase) =>
                    await HandlePrepareForSaveStateAsync(requestId, cancellationToken).ConfigureAwait(false),
                string c when c.Equals(GuestControlCommands.DeployHookBinaries, StringComparison.OrdinalIgnoreCase) =>
                    HandleDeployHookBinaries(request),
                string c when c.Equals(GuestControlCommands.GetRuntimeMetrics, StringComparison.OrdinalIgnoreCase) =>
                    HandleGetRuntimeMetrics(request),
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
        await AwaitTaskIgnoreShutdownErrorsAsync(_backgroundHardeningTask).ConfigureAwait(false);

        Task[] pendingClients = [.. _activeClients.Values];
        if (pendingClients.Length > 0)
        {
            await Task.WhenAll(pendingClients).ConfigureAwait(false);
        }

        bool skipUserProfileUnload = Volatile.Read(ref _osShutdownPending) != 0
            || Volatile.Read(ref _hostRequestedShutdown) != 0;
        await _commandExecutor.DisposeAsync(skipUserProfileUnload).ConfigureAwait(false);
        await _guiBroker.DisposeAsync().ConfigureAwait(false);
        await _processLifecycle.DisposeAsync().ConfigureAwait(false);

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
            return new OwnedTcpClientStream(accepted);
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

    [LoggerMessage(
        EventId = 3018,
        Level = LogLevel.Information,
        Message = "Guest OS shutdown detected (ActiveTelemetryStreams={ActiveTelemetryStreams}); draining advisory shutdown notification to host.")]
    internal static partial void GuestOsShutdownDetected(ILogger logger, int activeTelemetryStreams);
}
