using System.Buffers;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Manages the in-guest Wintun + hev-socks5-tunnel virtual VPN interface (<c>SandvisorVPN</c>),
/// routing all guest TCP, UDP, and DNS traffic through a local authenticated SOCKS5 server over
/// an <see cref="VpnTunnelMux"/> HvSocket channel back to the host.
/// </summary>
public sealed partial class GuestVpnTunnelService : IAsyncDisposable
{
    private const int RelayBufferSize = 65536;
    private static readonly TimeSpan s_adapterWaitTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_adapterPollInterval = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan s_netshCommandTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_muxReadyWaitTimeout = TimeSpan.FromSeconds(5);
    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly KernelTelemetryCollector? _telemetryCollector;
    private readonly ILogger<GuestVpnTunnelService>? _logger;
    private readonly Func<CancellationToken, Task<Stream?>>? _customMuxAcceptAsync;
    private readonly Action? _customMuxStop;
    private readonly bool _enforceTunnelProcessPid;
    private readonly bool _launchTunnelBinary;
    private readonly string? _explicitRuntimeDirectory;
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly Lock _muxStateLock = new();
    private readonly ConcurrentDictionary<long, Task> _activeClientTasks = new();

    private TcpListener? _muxTcpListener;
    private bool _ownsMuxTcpListener;
    private HvSocketListener? _hvSocketListener;
    private TcpListener? _socksListener;
    private CancellationTokenSource? _sessionCts;
    private Task? _muxAcceptLoopTask;
    private Task? _socksAcceptLoopTask;
    private VpnTunnelMux? _activeMux;
    private TaskCompletionSource _muxConnectedSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private ProcessTreeJobTracker? _tunnelJobTracker;
    private SafeKernelHandle? _tunnelProcessHandle;
    private string? _configFilePath;
    private int _authorizedTunnelPid;
    private int _activeMtu;
    private long _nextClientId;
    private int _active;
    private int _disposed;

    public GuestVpnTunnelService(
        KernelTelemetryCollector? telemetryCollector = null,
        ILogger<GuestVpnTunnelService>? logger = null)
    {
        _telemetryCollector = telemetryCollector;
        _logger = logger;
        _enforceTunnelProcessPid = true;
        _launchTunnelBinary = true;
    }

    public GuestVpnTunnelService(
        TcpListener muxTcpListener,
        bool ownsListener = true,
        KernelTelemetryCollector? telemetryCollector = null,
        Action? onStop = null,
        bool enforceTunnelProcessPid = false,
        bool launchTunnelBinary = false,
        string? runtimeDirectory = null,
        ILogger<GuestVpnTunnelService>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(muxTcpListener);

        _muxTcpListener = muxTcpListener;
        _ownsMuxTcpListener = ownsListener;
        _telemetryCollector = telemetryCollector;
        _customMuxStop = onStop;
        _enforceTunnelProcessPid = enforceTunnelProcessPid;
        _launchTunnelBinary = launchTunnelBinary;
        _explicitRuntimeDirectory = string.IsNullOrWhiteSpace(runtimeDirectory) ? null : Path.GetFullPath(runtimeDirectory);
        _logger = logger;
    }

    public GuestVpnTunnelService(
        Func<CancellationToken, Task<Stream?>> acceptMuxTransportAsync,
        KernelTelemetryCollector? telemetryCollector = null,
        Action? onStop = null,
        bool enforceTunnelProcessPid = false,
        bool launchTunnelBinary = false,
        string? runtimeDirectory = null,
        ILogger<GuestVpnTunnelService>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(acceptMuxTransportAsync);

        _customMuxAcceptAsync = acceptMuxTransportAsync;
        _telemetryCollector = telemetryCollector;
        _customMuxStop = onStop;
        _enforceTunnelProcessPid = enforceTunnelProcessPid;
        _launchTunnelBinary = launchTunnelBinary;
        _explicitRuntimeDirectory = string.IsNullOrWhiteSpace(runtimeDirectory) ? null : Path.GetFullPath(runtimeDirectory);
        _logger = logger;
    }

    public bool IsActive => Volatile.Read(ref _active) != 0 && Volatile.Read(ref _disposed) == 0;

    public int? LocalSocksPort { get; private set; }

    public int? MuxTcpListenPort { get; private set; }

    public bool IsMuxConnected
    {
        get
        {
            lock (_muxStateLock)
            {
                return _activeMux is { IsConnected: true };
            }
        }
    }

    internal string? ActiveConfigPath => _configFilePath;

    internal void SetAuthorizedTunnelPidForTesting(int? processId)
    {
        Volatile.Write(ref _authorizedTunnelPid, processId ?? 0);
    }

    public async Task EnableAsync(
        int mtu = SandvisorConstants.GuestVpnMtu,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentOutOfRangeException.ThrowIfLessThan(mtu, 576);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(mtu, 9000);

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (Volatile.Read(ref _active) != 0
                && _activeMtu == mtu
                && (_socksAcceptLoopTask is not { IsCompleted: true })
                && (!_launchTunnelBinary || IsTunnelProcessAlive()))
            {
                return;
            }

            if (Volatile.Read(ref _active) != 0)
            {
                await DisableCoreLockedAsync().ConfigureAwait(false);
            }

            string? runtimeDir = ResolveAndValidateRuntimeDirectory();

            var sessionCts = new CancellationTokenSource();
            _sessionCts = sessionCts;
            CancellationToken sessionToken = sessionCts.Token;

            try
            {
                StartMuxAcceptLoopLocked(sessionToken);

                var socksListener = new TcpListener(IPAddress.Loopback, 0);
                socksListener.Start();
                int localSocksPort = ((IPEndPoint)socksListener.LocalEndpoint).Port;
                _socksListener = socksListener;
                LocalSocksPort = localSocksPort;
                _socksAcceptLoopTask = Task.Run(
                    () => AcceptSocksClientsLoopAsync(socksListener, localSocksPort, sessionToken),
                    CancellationToken.None);

                string configPath = Path.Combine(Path.GetTempPath(), $"sandvisor-vpn-{Guid.NewGuid():N}.yml");
                string yamlContent = BuildTunnelConfigYaml(mtu, localSocksPort);
                await File.WriteAllTextAsync(configPath, yamlContent, s_utf8NoBom, cancellationToken)
                    .ConfigureAwait(false);
                _configFilePath = configPath;

                if (_launchTunnelBinary)
                {
                    if (string.IsNullOrWhiteSpace(runtimeDir))
                    {
                        throw new DirectoryNotFoundException("VPN runtime directory could not be resolved.");
                    }

                    string tunnelExePath = Path.Combine(runtimeDir, SandvisorConstants.HevSocks5TunnelFileName);
                    LaunchTunnelProcessLocked(tunnelExePath, configPath, runtimeDir);

                    (int v4IfIndex, int? v6IfIndex) = await WaitForWintunAdapterAsync(
                        s_adapterWaitTimeout,
                        cancellationToken).ConfigureAwait(false);

                    await ConfigureGuestRoutesAndDnsAsync(v4IfIndex, v6IfIndex, cancellationToken)
                        .ConfigureAwait(false);
                    TryFlushDnsCacheBestEffort();
                }

                _activeMtu = mtu;
                Volatile.Write(ref _active, 1);

                if (_logger is not null && _logger.IsEnabled(LogLevel.Information))
                {
                    int tunnelPid = Volatile.Read(ref _authorizedTunnelPid);
                    GuestVpnTunnelLog.TunnelEnabled(_logger, mtu, localSocksPort, tunnelPid);
                }
            }
            catch
            {
                await DisableCoreLockedAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task DisableAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await DisableCoreLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _lifecycleLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            await DisableCoreLockedAsync().ConfigureAwait(false);

            if (_muxTcpListener is not null)
            {
                _muxTcpListener.Stop();
                if (_ownsMuxTcpListener)
                {
                    _muxTcpListener.Dispose();
                }

                _muxTcpListener = null;
            }

            MuxTcpListenPort = null;
        }
        finally
        {
            _lifecycleLock.Release();
        }

        _lifecycleLock.Dispose();

        if (_logger is not null)
        {
            GuestVpnTunnelLog.Disposed(_logger);
        }
    }

    private string? ResolveAndValidateRuntimeDirectory()
    {
        bool requireBinaries = _launchTunnelBinary || !string.IsNullOrEmpty(_explicitRuntimeDirectory);
        if (!requireBinaries)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(_explicitRuntimeDirectory))
        {
            ValidateBinariesExist(_explicitRuntimeDirectory);
            return _explicitRuntimeDirectory;
        }

        string baseDir = AppContext.BaseDirectory;
        if (HasAllRequiredBinaries(baseDir))
        {
            return baseDir;
        }

        string? installedDir = Path.GetDirectoryName(SandvisorConstants.GuestAgentInstalledPath);
        if (!string.IsNullOrWhiteSpace(installedDir)
            && !string.Equals(
                Path.TrimEndingDirectorySeparator(baseDir),
                Path.TrimEndingDirectorySeparator(installedDir),
                StringComparison.OrdinalIgnoreCase)
            && HasAllRequiredBinaries(installedDir))
        {
            return installedDir;
        }

        // Throw a clear FileNotFoundException identifying the missing binary in AppContext.BaseDirectory.
        ValidateBinariesExist(baseDir);
        return baseDir;
    }

    private static bool HasAllRequiredBinaries(string directory)
    {
        return File.Exists(Path.Combine(directory, SandvisorConstants.WintunDllFileName))
            && File.Exists(Path.Combine(directory, SandvisorConstants.HevSocks5TunnelFileName));
    }

    private static void ValidateBinariesExist(string directory)
    {
        string wintunPath = Path.Combine(directory, SandvisorConstants.WintunDllFileName);
        if (!File.Exists(wintunPath))
        {
            throw new FileNotFoundException(
                $"Required Wintun library '{SandvisorConstants.WintunDllFileName}' was not found in '{directory}'.",
                wintunPath);
        }

        string tunnelExePath = Path.Combine(directory, SandvisorConstants.HevSocks5TunnelFileName);
        if (!File.Exists(tunnelExePath))
        {
            throw new FileNotFoundException(
                $"Required VPN tunnel executable '{SandvisorConstants.HevSocks5TunnelFileName}' was not found in '{directory}'.",
                tunnelExePath);
        }
    }

    private static string BuildTunnelConfigYaml(int mtu, int socksPort)
    {
        return string.Create(
            CultureInfo.InvariantCulture,
            $"""
            tunnel:
              name: {SandvisorConstants.GuestVpnAdapterName}
              mtu: {mtu}
              ipv4: {SandvisorConstants.GuestVpnIpv4Address}
              ipv6: '{SandvisorConstants.GuestVpnIpv6Address}'
              icmp: 'off'

            socks5:
              port: {socksPort}
              address: 127.0.0.1
              udp: 'tcp'

            misc:
              task-stack-size: 86016
              wintun-ring-capacity: 524288
              tcp-buffer-size: 65536
              connect-timeout: 10000
              tcp-read-write-timeout: 300000
              udp-read-write-timeout: 60000
              log-level: warn
            """);
    }

    private void StartMuxAcceptLoopLocked(CancellationToken sessionToken)
    {
        if (_muxAcceptLoopTask is not null && !_muxAcceptLoopTask.IsCompleted)
        {
            return;
        }

        if (_muxTcpListener is not null)
        {
            _muxTcpListener.Start();
            if (_muxTcpListener.LocalEndpoint is IPEndPoint endPoint)
            {
                MuxTcpListenPort = endPoint.Port;
            }
        }
        else if (_customMuxAcceptAsync is null && _hvSocketListener is null)
        {
            _hvSocketListener = new HvSocketListener(
                HvSocket.HvGuidWildcard,
                SandvisorConstants.VpnTunnelServiceId);
        }

        _muxAcceptLoopTask = Task.Run(() => AcceptMuxLoopAsync(sessionToken), CancellationToken.None);
    }

    private unsafe void LaunchTunnelProcessLocked(
        string tunnelExePath,
        string configPath,
        string workingDirectory)
    {
        var jobTracker = new ProcessTreeJobTracker(jobName: null, killOnClose: true);
        jobTracker.ProcessExited += OnTunnelJobProcessExited;

        bool transferredJob = false;
        try
        {
            string commandLine = $"\"{tunnelExePath}\" \"{configPath}\"";
            char[] commandLineBuffer = new char[commandLine.Length + 1];
            commandLine.CopyTo(commandLineBuffer);

            GuestSystemNative.StartupInfoW startupInfo = default;
            startupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoW);

            GuestSystemNative.ProcessInformation processInfo;
            fixed (char* commandLinePtr = commandLineBuffer)
            {
                if (!GuestSystemNative.CreateProcessW(
                        applicationName: null,
                        commandLine: commandLinePtr,
                        processAttributes: nint.Zero,
                        threadAttributes: nint.Zero,
                        inheritHandles: false,
                        creationFlags: GuestSystemNative.CreateSuspended | GuestSystemNative.CreateNoWindow,
                        environment: nint.Zero,
                        currentDirectory: workingDirectory,
                        ref startupInfo,
                        out processInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"Failed to launch '{tunnelExePath}' (Win32 error {error}).");
                }
            }

            var processHandle = new SafeKernelHandle(processInfo.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle, ownsHandle: true);
            bool resumed = false;
            int pid = checked((int)processInfo.ProcessId);

            try
            {
                jobTracker.AssignProcess(pid);
                Volatile.Write(ref _authorizedTunnelPid, pid);
                _telemetryCollector?.AddExcludedInfraPid(pid);

                if (GuestSystemNative.ResumeThread(threadHandle) == uint.MaxValue)
                {
                    int resumeError = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        resumeError,
                        $"Failed to resume '{tunnelExePath}' PID {pid} (Win32 error {resumeError}).");
                }

                resumed = true;
                _tunnelProcessHandle = processHandle;
                _tunnelJobTracker = jobTracker;
                transferredJob = true;
            }
            finally
            {
                if (!resumed)
                {
                    Volatile.Write(ref _authorizedTunnelPid, 0);
                    _telemetryCollector?.RemoveExcludedInfraPid(pid);
                    _ = GuestSystemNative.TerminateProcess(processHandle, 1);
                    processHandle.Dispose();
                }
            }
        }
        finally
        {
            if (!transferredJob)
            {
                jobTracker.ProcessExited -= OnTunnelJobProcessExited;
                jobTracker.Dispose();
            }
        }
    }

    private void OnTunnelJobProcessExited(int processId)
    {
        if (Volatile.Read(ref _authorizedTunnelPid) == processId)
        {
            _ = Interlocked.CompareExchange(ref _authorizedTunnelPid, 0, processId);
        }

        _telemetryCollector?.RemoveExcludedInfraPid(processId);
    }

    private bool IsTunnelProcessAlive()
    {
        SafeKernelHandle? handle = _tunnelProcessHandle;
        if (handle is null || handle.IsInvalid || handle.IsClosed)
        {
            return false;
        }

        return GuestSystemNative.GetExitCodeProcess(handle, out uint exitCode)
            && exitCode == GuestSystemNative.StillActiveExitCode;
    }

    private async Task<(int Ipv4IfIndex, int? Ipv6IfIndex)> WaitForWintunAdapterAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            SafeKernelHandle? procHandle = _tunnelProcessHandle;
            if (procHandle is not null
                && !procHandle.IsInvalid
                && !procHandle.IsClosed
                && GuestSystemNative.GetExitCodeProcess(procHandle, out uint exitCode)
                && exitCode != GuestSystemNative.StillActiveExitCode)
            {
                throw new InvalidOperationException(
                    $"'{SandvisorConstants.HevSocks5TunnelFileName}' exited unexpectedly with code {unchecked((int)exitCode)} before Wintun adapter '{SandvisorConstants.GuestVpnAdapterName}' initialized.");
            }

            if (TryFindGuestVpnAdapter(out int v4IfIndex, out int? v6IfIndex))
            {
                return (v4IfIndex, v6IfIndex);
            }

            if (Stopwatch.GetElapsedTime(startedAt) >= timeout)
            {
                throw new TimeoutException(
                    $"Timed out after {timeout.TotalSeconds:F0}s waiting for Wintun adapter '{SandvisorConstants.GuestVpnAdapterName}' to come online.");
            }

            await Task.Delay(s_adapterPollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    private static bool TryFindGuestVpnAdapter(out int ipv4IfIndex, out int? ipv6IfIndex)
    {
        ipv4IfIndex = 0;
        ipv6IfIndex = null;

        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            for (int i = 0; i < interfaces.Length; i++)
            {
                NetworkInterface nic = interfaces[i];
                if (!string.Equals(nic.Name, SandvisorConstants.GuestVpnAdapterName, StringComparison.OrdinalIgnoreCase)
                    || nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                IPInterfaceProperties ipProps = nic.GetIPProperties();
                int v4Index = 0;
                try
                {
                    IPv4InterfaceProperties? v4Props = ipProps.GetIPv4Properties();
                    if (v4Props is not null && v4Props.Index > 0)
                    {
                        v4Index = v4Props.Index;
                    }
                }
                catch (NetworkInformationException)
                {
                    v4Index = 0;
                }

                if (v4Index <= 0)
                {
                    continue;
                }

                int? v6Index = null;
                try
                {
                    IPv6InterfaceProperties? v6Props = ipProps.GetIPv6Properties();
                    if (v6Props is not null && v6Props.Index > 0)
                    {
                        v6Index = v6Props.Index;
                    }
                }
                catch (NetworkInformationException)
                {
                    // IPv6 unavailable on adapter; continue with IPv4 only.
                }

                ipv4IfIndex = v4Index;
                ipv6IfIndex = v6Index;
                return true;
            }
        }
        catch (NetworkInformationException)
        {
            // Transient adapter enumeration error while Wintun initializes.
        }

        return false;
    }

    private async Task ConfigureGuestRoutesAndDnsAsync(
        int ipv4IfIndex,
        int? ipv6IfIndex,
        CancellationToken cancellationToken)
    {
        string v4IndexText = ipv4IfIndex.ToString(CultureInfo.InvariantCulture);

        (int addV4Exit, string addV4Out, string addV4Err) = await RunNetshAsync(
            [
                "interface",
                "ipv4",
                "add",
                "route",
                "0.0.0.0/0",
                $"interface={v4IndexText}",
                "nexthop=0.0.0.0",
                "metric=1",
                "store=active",
            ],
            cancellationToken).ConfigureAwait(false);

        if (addV4Exit != 0)
        {
            (int setV4Exit, string setV4Out, string setV4Err) = await RunNetshAsync(
                [
                    "interface",
                    "ipv4",
                    "set",
                    "route",
                    "0.0.0.0/0",
                    $"interface={v4IndexText}",
                    "nexthop=0.0.0.0",
                    "metric=1",
                    "store=active",
                ],
                cancellationToken).ConfigureAwait(false);

            if (setV4Exit != 0)
            {
                throw new InvalidOperationException(
                    $"Failed to configure IPv4 default route for '{SandvisorConstants.GuestVpnAdapterName}' (add exit={addV4Exit}: '{addV4Out} {addV4Err}'; set exit={setV4Exit}: '{setV4Out} {setV4Err}').");
            }
        }

        (int dnsV4Exit, string dnsV4Out, string dnsV4Err) = await RunNetshAsync(
            [
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                $"name={SandvisorConstants.GuestVpnAdapterName}",
                "static",
                SandvisorConstants.GuestVpnGatewayIpv4,
                "primary",
                "validate=no",
            ],
            cancellationToken).ConfigureAwait(false);

        if (dnsV4Exit != 0)
        {
            throw new InvalidOperationException(
                $"Failed to configure IPv4 DNS server for '{SandvisorConstants.GuestVpnAdapterName}' (exit={dnsV4Exit}: '{dnsV4Out} {dnsV4Err}').");
        }

        if (ipv6IfIndex is int v6If && v6If > 0)
        {
            string v6IndexText = v6If.ToString(CultureInfo.InvariantCulture);

            (int addV6Exit, string _, string _) = await RunNetshAsync(
                [
                    "interface",
                    "ipv6",
                    "add",
                    "route",
                    "::/0",
                    $"interface={v6IndexText}",
                    "nexthop=::",
                    "metric=1",
                    "store=active",
                ],
                cancellationToken).ConfigureAwait(false);

            if (addV6Exit != 0)
            {
                (int setV6Exit, string setV6Out, string setV6Err) = await RunNetshAsync(
                    [
                        "interface",
                        "ipv6",
                        "set",
                        "route",
                        "::/0",
                        $"interface={v6IndexText}",
                        "nexthop=::",
                        "metric=1",
                        "store=active",
                    ],
                    cancellationToken).ConfigureAwait(false);

                if (setV6Exit != 0 && _logger is not null && _logger.IsEnabled(LogLevel.Warning))
                {
                    string setV6Output = $"{setV6Out} {setV6Err}".Trim();
                    GuestVpnTunnelLog.Ipv6NetshWarning(_logger, "route", setV6Exit, setV6Output);
                }
            }

            (int dnsV6Exit, string dnsV6Out, string dnsV6Err) = await RunNetshAsync(
                [
                    "interface",
                    "ipv6",
                    "set",
                    "dnsservers",
                    $"name={SandvisorConstants.GuestVpnAdapterName}",
                    "static",
                    SandvisorConstants.GuestVpnGatewayIpv6,
                    "primary",
                    "validate=no",
                ],
                cancellationToken).ConfigureAwait(false);

            if (dnsV6Exit != 0 && _logger is not null && _logger.IsEnabled(LogLevel.Warning))
            {
                string dnsV6Output = $"{dnsV6Out} {dnsV6Err}".Trim();
                GuestVpnTunnelLog.Ipv6NetshWarning(_logger, "dnsservers", dnsV6Exit, dnsV6Output);
            }
        }
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunNetshAsync(
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken)
    {
        string netshPath = Path.Combine(Environment.SystemDirectory, "netsh.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = netshPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        for (int i = 0; i < arguments.Count; i++)
        {
            startInfo.ArgumentList.Add(arguments[i]);
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start '{netshPath}'.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(s_netshCommandTimeout);

        Task<string> stdOutTask = process.StandardOutput.ReadToEndAsync(timeoutCts.Token);
        Task<string> stdErrTask = process.StandardError.ReadToEndAsync(timeoutCts.Token);

        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            string[] outputs = await Task.WhenAll(stdOutTask, stdErrTask).ConfigureAwait(false);
            return (process.ExitCode, outputs[0].Trim(), outputs[1].Trim());
        }
        catch
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (InvalidOperationException)
            {
                // Already exited.
            }

            throw;
        }
    }

    private static void TryFlushDnsCacheBestEffort()
    {
        try
        {
            _ = GuestSystemNative.DnsFlushResolverCache();
        }
        catch (EntryPointNotFoundException)
        {
            // Ignore on unsupported platforms.
        }
        catch (DllNotFoundException)
        {
            // Ignore on unsupported platforms.
        }
    }

    private async Task AcceptMuxLoopAsync(CancellationToken sessionToken)
    {
        while (!sessionToken.IsCancellationRequested)
        {
            Stream? transportStream;
            try
            {
                transportStream = await AcceptNextMuxStreamAsync(sessionToken).ConfigureAwait(false);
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
                if (sessionToken.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
                {
                    break;
                }

                if (_logger is not null)
                {
                    GuestVpnTunnelLog.MuxAcceptError(_logger, ex.SocketErrorCode, ex);
                }

                continue;
            }

            if (transportStream is null)
            {
                break;
            }

            var newMux = new VpnTunnelMux(transportStream, incomingStreamHandler: null, ownsTransport: true);
            VpnTunnelMux? previousMux;
            lock (_muxStateLock)
            {
                if (sessionToken.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
                {
                    _ = DisposeMuxBestEffortAsync(newMux);
                    break;
                }

                previousMux = _activeMux;
                _activeMux = newMux;
                _muxConnectedSignal.TrySetResult();
            }

            if (previousMux is not null)
            {
                previousMux.ResetAllActiveStreams();
                _ = DisposeMuxBestEffortAsync(previousMux);
            }

            _ = WatchMuxCompletionAsync(newMux);
        }
    }

    private async Task WatchMuxCompletionAsync(VpnTunnelMux mux)
    {
        try
        {
            await mux.Completion.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Expected on mux disconnect or shutdown.
        }
        finally
        {
            bool cleared = false;
            lock (_muxStateLock)
            {
                if (ReferenceEquals(_activeMux, mux))
                {
                    _activeMux = null;
                    if (_muxConnectedSignal.Task.IsCompleted)
                    {
                        _muxConnectedSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    }

                    cleared = true;
                }
            }

            if (cleared)
            {
                await DisposeMuxBestEffortAsync(mux).ConfigureAwait(false);
            }
        }
    }

    private async Task<Stream?> AcceptNextMuxStreamAsync(CancellationToken cancellationToken)
    {
        if (_hvSocketListener is not null)
        {
            return await _hvSocketListener.AcceptAsync(cancellationToken).ConfigureAwait(false);
        }

        if (_muxTcpListener is not null)
        {
            TcpClient client = await _muxTcpListener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            client.NoDelay = true;
            return new OwnedTcpMuxStream(client);
        }

        if (_customMuxAcceptAsync is not null)
        {
            return await _customMuxAcceptAsync(cancellationToken).ConfigureAwait(false);
        }

        return null;
    }

    private async Task AcceptSocksClientsLoopAsync(
        TcpListener socksListener,
        int localSocksPort,
        CancellationToken sessionToken)
    {
        while (!sessionToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await socksListener.AcceptTcpClientAsync(sessionToken).ConfigureAwait(false);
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
                if (sessionToken.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
                {
                    break;
                }

                if (_logger is not null)
                {
                    GuestVpnTunnelLog.SocksAcceptError(_logger, ex.SocketErrorCode, ex);
                }

                continue;
            }

            if (!IsAuthorizedSocksClient(client, localSocksPort, out int peerPid))
            {
                if (_logger is not null && _logger.IsEnabled(LogLevel.Warning))
                {
                    int expectedPid = Volatile.Read(ref _authorizedTunnelPid);
                    GuestVpnTunnelLog.UnauthorizedSocksClientRejected(_logger, peerPid, expectedPid);
                }

                client.Dispose();
                continue;
            }

            client.NoDelay = true;
            long clientId = Interlocked.Increment(ref _nextClientId);
            Task clientTask = Task.Run(
                () => HandleSocksClientAsync(clientId, client, sessionToken),
                CancellationToken.None);

            if (!clientTask.IsCompleted)
            {
                _activeClientTasks[clientId] = clientTask;
                if (clientTask.IsCompleted)
                {
                    _activeClientTasks.TryRemove(clientId, out _);
                }
            }
        }
    }

    private bool IsAuthorizedSocksClient(TcpClient client, int localSocksPort, out int peerPid)
    {
        peerPid = 0;
        if (client.Client.RemoteEndPoint is not IPEndPoint remoteEndPoint
            || !IPAddress.Loopback.Equals(remoteEndPoint.Address))
        {
            return false;
        }

        if (!_enforceTunnelProcessPid)
        {
            return true;
        }

        if (!LoopbackHvSocketTunnel.TryResolveLoopbackPeerPid(remoteEndPoint.Port, localSocksPort, out peerPid))
        {
            return false;
        }

        int expectedPid = Volatile.Read(ref _authorizedTunnelPid);
        return expectedPid > 0 && peerPid == expectedPid;
    }

    private async Task<VpnTunnelMux?> WaitForConnectedMuxAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        while (!cancellationToken.IsCancellationRequested)
        {
            Task waitSignal;
            lock (_muxStateLock)
            {
                if (_activeMux is { IsConnected: true } active)
                {
                    return active;
                }

                waitSignal = _muxConnectedSignal.Task;
            }

            TimeSpan remaining = timeout - Stopwatch.GetElapsedTime(startedAt);
            if (remaining <= TimeSpan.Zero)
            {
                return null;
            }

            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            waitCts.CancelAfter(remaining);
            try
            {
                await waitSignal.WaitAsync(waitCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return null;
            }
        }

        return null;
    }

    private async Task HandleSocksClientAsync(
        long clientId,
        TcpClient client,
        CancellationToken sessionToken)
    {
        try
        {
            using (client)
            using (var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken))
            {
                VpnTunnelMux? mux = await WaitForConnectedMuxAsync(s_muxReadyWaitTimeout, connectionCts.Token)
                    .ConfigureAwait(false);
                if (mux is null)
                {
                    return;
                }

                await using VpnMuxStream muxStream = await mux.OpenStreamAsync(connectionCts.Token)
                    .ConfigureAwait(false);

                using CancellationTokenRegistration tcpCloseReg = connectionCts.Token.Register(
                    static state => ((TcpClient)state!).Close(),
                    client);

                NetworkStream localStream = client.GetStream();

                Task localToMux = PumpLocalToMuxAsync(
                    localStream,
                    muxStream,
                    connectionCts);

                Task muxToLocal = PumpMuxToLocalAsync(
                    muxStream,
                    client,
                    localStream,
                    connectionCts);

                await Task.WhenAll(localToMux, muxToLocal).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on session close or cancellation.
        }
        catch (IOException)
        {
            // Expected when client or host closes stream.
        }
        catch (SocketException)
        {
            // Expected on TCP reset.
        }
        catch (ObjectDisposedException)
        {
            // Expected during teardown.
        }
        finally
        {
            _activeClientTasks.TryRemove(clientId, out _);
        }
    }

    private static async Task PumpLocalToMuxAsync(
        NetworkStream localStream,
        VpnMuxStream muxStream,
        CancellationTokenSource connectionCts)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(RelayBufferSize);
        try
        {
            while (true)
            {
                int read = await localStream.ReadAsync(buffer.AsMemory(0, RelayBufferSize), connectionCts.Token)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    await muxStream.ShutdownWriteAsync(connectionCts.Token).ConfigureAwait(false);
                    break;
                }

                await muxStream.WriteAsync(buffer.AsMemory(0, read), connectionCts.Token)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Connection canceled.
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            CancelTokenSafely(connectionCts);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task PumpMuxToLocalAsync(
        VpnMuxStream muxStream,
        TcpClient client,
        NetworkStream localStream,
        CancellationTokenSource connectionCts)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(RelayBufferSize);
        try
        {
            while (true)
            {
                int read = await muxStream.ReadAsync(buffer.AsMemory(0, RelayBufferSize), connectionCts.Token)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    try
                    {
                        client.Client.Shutdown(SocketShutdown.Send);
                    }
                    catch (SocketException)
                    {
                        // Socket already closed.
                    }
                    catch (ObjectDisposedException)
                    {
                        // Socket already disposed.
                    }

                    break;
                }

                await localStream.WriteAsync(buffer.AsMemory(0, read), connectionCts.Token)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Connection canceled.
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            CancelTokenSafely(connectionCts);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task DisableCoreLockedAsync()
    {
        Volatile.Write(ref _active, 0);
        _activeMtu = 0;

        int previousPid = Interlocked.Exchange(ref _authorizedTunnelPid, 0);
        if (previousPid > 0)
        {
            _telemetryCollector?.RemoveExcludedInfraPid(previousPid);
        }

        CancellationTokenSource? sessionCts = _sessionCts;
        _sessionCts = null;
        if (sessionCts is not null)
        {
            try
            {
                await sessionCts.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                // Already disposed.
            }
        }

        TcpListener? socksListener = _socksListener;
        _socksListener = null;
        LocalSocksPort = null;
        if (socksListener is not null)
        {
            socksListener.Stop();
            socksListener.Dispose();
        }

        _hvSocketListener?.Dispose();
        _hvSocketListener = null;

        _customMuxStop?.Invoke();

        VpnTunnelMux? activeMux;
        lock (_muxStateLock)
        {
            activeMux = _activeMux;
            _activeMux = null;
            if (_muxConnectedSignal.Task.IsCompleted)
            {
                _muxConnectedSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }

        if (activeMux is not null)
        {
            activeMux.ResetAllActiveStreams();
            await DisposeMuxBestEffortAsync(activeMux).ConfigureAwait(false);
        }

        await AwaitTaskIgnoreShutdownErrorsAsync(_socksAcceptLoopTask).ConfigureAwait(false);
        _socksAcceptLoopTask = null;

        await AwaitTaskIgnoreShutdownErrorsAsync(_muxAcceptLoopTask).ConfigureAwait(false);
        _muxAcceptLoopTask = null;

        Task[] pendingClients = [.. _activeClientTasks.Values];
        if (pendingClients.Length > 0)
        {
            try
            {
                await Task.WhenAll(pendingClients).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
                // Expected during shutdown.
            }
        }

        ProcessTreeJobTracker? tracker = _tunnelJobTracker;
        _tunnelJobTracker = null;
        if (tracker is not null)
        {
            tracker.ProcessExited -= OnTunnelJobProcessExited;
            await tracker.DisposeAsync().ConfigureAwait(false);
        }

        _tunnelProcessHandle?.Dispose();
        _tunnelProcessHandle = null;

        string? configPath = _configFilePath;
        _configFilePath = null;
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            TryDeleteFileBestEffort(configPath);
        }

        TryFlushDnsCacheBestEffort();
        sessionCts?.Dispose();
    }

    private static void CancelTokenSafely(CancellationTokenSource cts)
    {
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }
    }

    private static void TryDeleteFileBestEffort(string filePath)
    {
        try
        {
            if (File.Exists(filePath))
            {
                File.Delete(filePath);
            }
        }
        catch (IOException)
        {
            // Best-effort temp config cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temp config cleanup.
        }
    }

    private static async Task DisposeMuxBestEffortAsync(VpnTunnelMux mux)
    {
        try
        {
            await mux.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // Best-effort mux teardown.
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
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException or IOException)
        {
            // Expected during shutdown.
        }
    }

    private sealed class OwnedTcpMuxStream : Stream
    {
        private readonly TcpClient _client;
        private readonly NetworkStream _inner;
        private int _disposed;

        public OwnedTcpMuxStream(TcpClient client)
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
}

internal static partial class GuestVpnTunnelLog
{
    [LoggerMessage(
        EventId = 6001,
        Level = LogLevel.Information,
        Message = "Guest VPN tunnel enabled (MTU={Mtu}, LocalSocksPort={LocalSocksPort}, TunnelPid={TunnelPid}).")]
    internal static partial void TunnelEnabled(ILogger logger, int mtu, int localSocksPort, int tunnelPid);

    [LoggerMessage(
        EventId = 6002,
        Level = LogLevel.Warning,
        Message = "Guest VPN IPv6 configuration ({Operation}) returned netsh exit code {ExitCode}: {Output}")]
    internal static partial void Ipv6NetshWarning(ILogger logger, string operation, int exitCode, string output);

    [LoggerMessage(
        EventId = 6003,
        Level = LogLevel.Warning,
        Message = "Guest VPN mux accept error ({SocketError}).")]
    internal static partial void MuxAcceptError(ILogger logger, SocketError socketError, Exception exception);

    [LoggerMessage(
        EventId = 6004,
        Level = LogLevel.Warning,
        Message = "Guest VPN SOCKS accept error ({SocketError}).")]
    internal static partial void SocksAcceptError(ILogger logger, SocketError socketError, Exception exception);

    [LoggerMessage(
        EventId = 6005,
        Level = LogLevel.Warning,
        Message = "Rejected unauthorized local SOCKS5 client PID={PeerPid} (expected TunnelPid={ExpectedPid}).")]
    internal static partial void UnauthorizedSocksClientRejected(ILogger logger, int peerPid, int expectedPid);

    [LoggerMessage(
        EventId = 6006,
        Level = LogLevel.Information,
        Message = "Guest VPN tunnel service disposed.")]
    internal static partial void Disposed(ILogger logger);
}
