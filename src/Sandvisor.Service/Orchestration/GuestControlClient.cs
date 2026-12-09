using System.Diagnostics;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class GuestControlClient
{
    private const string FallbackGuestAgentVersion = "1.4.0";
    private const int FileTransferChunkBytes = 1024 * 1024;
    private const string LegacyUpgradeScriptGuestPath = @"C:\Windows\Temp\svcupd.cmd";

    private static readonly TimeSpan s_connectTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_defaultRequestTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_pingTimeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan s_pingRetryDelay = TimeSpan.FromMilliseconds(150);
    private static readonly TimeSpan s_telemetryTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_diagnosticsTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_flushVolumesTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_memoryDumpTimeout = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan s_upgradeReadyTimeout = TimeSpan.FromSeconds(25);
    private static readonly TimeSpan s_upgradePollDelay = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan s_vpnConfigureTimeout = TimeSpan.FromSeconds(30);
    private static readonly Lock s_hostAgentHashLock = new();

    private static string? s_cachedHostAgentPath;
    private static DateTime s_cachedHostAgentLastWriteUtc;
    private static long s_cachedHostAgentLength;
    private static string? s_cachedHostAgentSha256;

    private readonly ILogger _logger;

    public GuestControlClient(ILogger? logger = null)
    {
        _logger = logger ?? NullLogger.Instance;
    }

    public static string ExpectedGuestAgentVersion { get; } = ResolveExpectedGuestAgentVersion();

    public async Task<bool> WaitForGuestAgentReadyAsync(
        Guid runtimeVmId,
        TimeSpan timeout,
        Task? vmExitTask = null,
        CancellationToken cancellationToken = default)
    {
        long waitStartedAt = Stopwatch.GetTimestamp();
        int attempts = 0;
        LogWaitingForGuestAgent(_logger, runtimeVmId, timeout.TotalSeconds);

        using var deadlineCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadlineCts.CancelAfter(timeout);

        while (!deadlineCts.IsCancellationRequested)
        {
            if (vmExitTask is not null && vmExitTask.IsCompleted)
            {
                LogGuestAgentWaitVmExited(
                    _logger,
                    runtimeVmId,
                    attempts,
                    Stopwatch.GetElapsedTime(waitStartedAt).TotalMilliseconds);
                return false;
            }

            attempts++;
            try
            {
                GuestControlResponse response = await SendRequestAsync(
                    runtimeVmId,
                    new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.Ping),
                    s_pingTimeout,
                    deadlineCts.Token).ConfigureAwait(false);

                if (response.Success)
                {
                    if (_logger.IsEnabled(LogLevel.Debug))
                    {
                        double elapsedMs = Stopwatch.GetElapsedTime(waitStartedAt).TotalMilliseconds;
                        LogGuestAgentReady(
                            _logger,
                            runtimeVmId,
                            response.GuestAgentVersion ?? "unknown",
                            attempts,
                            elapsedMs);
                    }

                    return true;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException) when (deadlineCts.IsCancellationRequested)
            {
                LogGuestAgentWaitTimedOut(
                    _logger,
                    runtimeVmId,
                    attempts,
                    Stopwatch.GetElapsedTime(waitStartedAt).TotalMilliseconds);
                return false;
            }
            catch (OperationCanceledException)
            {
                // Single ping attempt timed out while the guest OS is still booting; retry until deadline.
            }
            catch (TimeoutException)
            {
                // GuestAgent not listening yet.
            }
            catch (SocketException)
            {
                // Guest VM still starting.
            }
            catch (IOException)
            {
                // Transient HvSocket error during guest startup.
            }

            try
            {
                Task delayTask = Task.Delay(s_pingRetryDelay, deadlineCts.Token);
                if (vmExitTask is not null)
                {
                    Task completed = await Task.WhenAny(delayTask, vmExitTask).ConfigureAwait(false);
                    if (completed == vmExitTask)
                    {
                        LogGuestAgentWaitVmExited(
                            _logger,
                            runtimeVmId,
                            attempts,
                            Stopwatch.GetElapsedTime(waitStartedAt).TotalMilliseconds);
                        return false;
                    }
                }
                else
                {
                    await delayTask.ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                LogGuestAgentWaitTimedOut(
                    _logger,
                    runtimeVmId,
                    attempts,
                    Stopwatch.GetElapsedTime(waitStartedAt).TotalMilliseconds);
                return false;
            }
        }

        LogGuestAgentWaitTimedOut(
            _logger,
            runtimeVmId,
            attempts,
            Stopwatch.GetElapsedTime(waitStartedAt).TotalMilliseconds);
        return false;
    }

    public async Task<(bool Ready, string? AgentVersion)> PingWithVersionAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        (bool ready, string? agentVersion, _) = await PingIdentityAsync(runtimeVmId, cancellationToken)
            .ConfigureAwait(false);
        return (ready, agentVersion);
    }

    public async Task<(bool Ready, string? AgentVersion, string? AgentSha256)> PingIdentityAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.Ping),
                s_pingTimeout,
                cancellationToken).ConfigureAwait(false);

            return (response.Success, response.GuestAgentVersion, response.AgentSha256);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return (false, null, null);
        }
        catch (TimeoutException)
        {
            return (false, null, null);
        }
        catch (SocketException)
        {
            return (false, null, null);
        }
        catch (IOException)
        {
            return (false, null, null);
        }
    }

    public async Task<GuestControlResponse> SendRequestAsync(
        Guid runtimeVmId,
        GuestControlRequest request,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        TimeSpan effectiveTimeout = timeout ?? s_defaultRequestTimeout;
        long startedAt = Stopwatch.GetTimestamp();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);

        try
        {
            await using HvSocketStream stream = await HvSocketClient.ConnectAsync(
                runtimeVmId,
                SandvisorConstants.ControlChannelServiceId,
                s_connectTimeout,
                timeoutCts.Token).ConfigureAwait(false);

            await IpcFraming.SendAsync(
                stream,
                request,
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                timeoutCts.Token).ConfigureAwait(false);

            GuestControlResponse? response = await IpcFraming.ReceiveAsync(
                stream,
                SandvisorIpcJsonContext.Default.GuestControlResponse,
                timeoutCts.Token).ConfigureAwait(false);

            if (response is null)
            {
                throw new IOException(
                    $"GuestAgent closed HvSocket control channel without replying to '{request.Command}'.");
            }

            double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            if (!response.Success)
            {
                LogGuestRpcReturnedError(
                    _logger,
                    runtimeVmId,
                    request.Command,
                    elapsedMs,
                    response.ErrorMessage ?? "Unknown error");
            }
            else if (!IsHighFrequencyPollingCommand(request.Command) || elapsedMs >= 500.0)
            {
                LogGuestRpcCompleted(_logger, runtimeVmId, request.Command, elapsedMs);
            }

            return response;
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            if (!IsHighFrequencyPollingCommand(request.Command))
            {
                LogGuestRpcTimedOut(_logger, runtimeVmId, request.Command, elapsedMs, effectiveTimeout.TotalSeconds);
            }
            else
            {
                LogGuestRpcTransportDebug(_logger, runtimeVmId, request.Command, elapsedMs, ex);
            }

            throw new TimeoutException(
                $"GuestControl request '{request.Command}' timed out after {effectiveTimeout.TotalSeconds:F1}s.",
                ex);
        }
        catch (Exception ex) when (ex is SocketException or IOException)
        {
            double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            LogGuestRpcTransportDebug(_logger, runtimeVmId, request.Command, elapsedMs, ex);
            throw;
        }
    }

    public async Task<string?> TryGetDiagnosticsAsync(
        Guid runtimeVmId,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return null;
        }

        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetDiagnostics),
                timeout ?? s_diagnosticsTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success && !string.IsNullOrWhiteSpace(response.DiagnosticsLog)
                ? response.DiagnosticsLog
                : null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (TimeoutException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    public async Task MountPlan9ShareAsync(
        Guid runtimeVmId,
        string shareAccessName,
        string mountPoint,
        bool readOnly,
        uint plan9Port,
        CancellationToken cancellationToken = default)
    {
        GuestControlResponse response = await SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.MountPlan9Share,
                ShareAccessName: shareAccessName,
                MountPoint: mountPoint,
                ReadOnly: readOnly,
                Plan9Port: plan9Port),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw new InvalidOperationException(
                $"GuestAgent failed to mount Plan 9 share '{shareAccessName}' at '{mountPoint}': {response.ErrorMessage}");
        }
    }

    public async Task UnmountPlan9ShareAsync(
        Guid runtimeVmId,
        string shareOrMountPoint,
        CancellationToken cancellationToken = default)
    {
        GuestControlResponse response = await SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.UnmountPlan9Share,
                ShareAccessName: shareOrMountPoint,
                MountPoint: shareOrMountPoint),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw new InvalidOperationException(
                $"GuestAgent failed to unmount Plan 9 share '{shareOrMountPoint}': {response.ErrorMessage}");
        }
    }

    public async Task<GuestControlResponse?> TryGetActiveProcessesAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            return await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetActiveProcesses),
                s_pingTimeout,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (TimeoutException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    public async Task<GuestTelemetryBatch?> GetTelemetryAsync(
        Guid runtimeVmId,
        long afterSequence,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.GetTelemetry,
                    AfterSequence: afterSequence),
                s_telemetryTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success ? response.Telemetry : null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (TimeoutException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    public async Task<bool> ConfigureTelemetryAsync(
        Guid runtimeVmId,
        bool? telemetryEnabled = null,
        bool? trackInteractiveShellChildren = null,
        IReadOnlyList<string>? watchLaunchPaths = null,
        bool? debugLoggingEnabled = null,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return false;
        }

        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.ConfigureTelemetry,
                    TelemetryEnabled: telemetryEnabled,
                    TrackInteractiveShellChildren: trackInteractiveShellChildren,
                    WatchLaunchPaths: watchLaunchPaths is { Count: > 0 } ? watchLaunchPaths : null,
                    DebugLoggingEnabled: debugLoggingEnabled),
                s_telemetryTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SocketException or IOException)
        {
            LogConfigureTelemetryFailed(_logger, runtimeVmId, ex);
            return false;
        }
    }

    public async Task<string> DumpProcessMemoryAsync(
        Guid runtimeVmId,
        int processId,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);

        GuestControlResponse response = await SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.DumpProcessMemory,
                ProcessId: processId),
            s_memoryDumpTimeout,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success || string.IsNullOrWhiteSpace(response.ResolvedGuestPath))
        {
            throw new InvalidOperationException(
                $"GuestAgent failed to dump process {processId}: {response.ErrorMessage ?? "No dump file path returned."}");
        }

        return response.ResolvedGuestPath;
    }

    public async Task<bool> TryFlushVolumesAsync(
        Guid runtimeVmId,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.FlushVolumes),
                timeout ?? s_flushVolumesTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    public async Task<(bool FileExists, string? FileSha256)> CheckFileSha256Async(
        Guid runtimeVmId,
        string guestFilePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);

        GuestControlResponse response = await SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.CheckFileSha256,
                DestinationPath: guestFilePath),
            s_defaultRequestTimeout,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw new InvalidOperationException(
                $"GuestAgent failed to check SHA-256 for '{guestFilePath}': {response.ErrorMessage ?? "Unknown error."}");
        }

        bool exists = response.FileExists ?? !string.IsNullOrWhiteSpace(response.FileSha256);
        return (exists, response.FileSha256);
    }

    public async Task<bool> ConfigureVpnTunnelAsync(
        Guid runtimeVmId,
        bool enabled,
        int mtu = SandvisorConstants.GuestVpnMtu,
        CancellationToken cancellationToken = default)
    {
        GuestControlResponse response = await SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ConfigureVpnTunnel,
                VpnTunnelEnabled: enabled,
                VpnMtu: enabled ? mtu : null),
            s_vpnConfigureTimeout,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            string verb = enabled ? "enable" : "disable";
            throw new InvalidOperationException(
                $"GuestAgent failed to {verb} VPN tunnel: {response.ErrorMessage ?? "Unknown error."}");
        }

        return response.VpnTunnelActive ?? enabled;
    }

    public async Task EnsureVpnRuntimeDeployedAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty)
        {
            throw new ArgumentException("Runtime VM ID must be non-empty.", nameof(runtimeVmId));
        }

        string guestInstallDir = Path.GetDirectoryName(SandvisorConstants.GuestAgentInstalledPath)
            ?? @"C:\Program Files\Sandvisor";

        await EnsureVpnRuntimeComponentAsync(
            runtimeVmId,
            guestInstallDir,
            SandvisorConstants.WintunDllFileName,
            SandvisorConstants.WintunExpectedSha256,
            cancellationToken).ConfigureAwait(false);

        await EnsureVpnRuntimeComponentAsync(
            runtimeVmId,
            guestInstallDir,
            SandvisorConstants.HevSocks5TunnelFileName,
            SandvisorConstants.HevSocks5TunnelExpectedSha256,
            cancellationToken).ConfigureAwait(false);
    }

    private async Task EnsureVpnRuntimeComponentAsync(
        Guid runtimeVmId,
        string guestInstallDir,
        string fileName,
        string expectedSha256,
        CancellationToken cancellationToken)
    {
        string hostPath = Path.Combine(AppContext.BaseDirectory, fileName);
        if (!File.Exists(hostPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.VpnRuntimeMissingOnHost", fileName),
                hostPath);
        }

        string hostSha256 = await ComputeFileSha256HexAsync(hostPath, cancellationToken).ConfigureAwait(false);
        if (!string.Equals(hostSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                SandvisorLocalizer.Format("ServiceErr.VpnRuntimeCorruptedOnHost", fileName));
        }

        string guestPath = Path.Combine(guestInstallDir, fileName);
        (bool guestExists, string? guestSha256) = await CheckFileSha256Async(
            runtimeVmId,
            guestPath,
            cancellationToken).ConfigureAwait(false);

        if (guestExists && string.Equals(guestSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        LogDeployingVpnRuntimeComponent(_logger, runtimeVmId, fileName, guestPath);
        await SendFileAsync(
            runtimeVmId,
            hostPath,
            guestPath,
            grantUserAccess: false,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        (bool verifiedExists, string? verifiedSha256) = await CheckFileSha256Async(
            runtimeVmId,
            guestPath,
            cancellationToken).ConfigureAwait(false);

        if (!verifiedExists
            || !string.Equals(verifiedSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException(
                $"GuestAgent deployed '{guestPath}', but SHA-256 verification inside VM failed (expected '{expectedSha256}', actual '{verifiedSha256 ?? "missing"}').");
        }
    }

    public Task<GuestControlResponse> UpgradeAgentAsync(
        Guid runtimeVmId,
        string stagedPath,
        string expectedSha256,
        string serviceName,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stagedPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedSha256);
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);

        return SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.UpgradeAgent,
                FilePath: stagedPath,
                ExpectedSha256: expectedSha256,
                ServiceName: serviceName),
            s_defaultRequestTimeout,
            cancellationToken);
    }

    internal static bool IsGuestAgentUpToDate(
        string? guestVersion,
        string? guestSha256,
        string expectedVersion,
        string? hostSha256)
    {
        if (!string.Equals(guestVersion?.Trim(), expectedVersion.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(hostSha256))
        {
            if (string.IsNullOrWhiteSpace(guestSha256))
            {
                return false;
            }

            return string.Equals(guestSha256.Trim(), hostSha256.Trim(), StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    public async Task<bool> TryEnsureGuestAgentUpToDateAsync(
        Guid vmGuid,
        BaseImageRecord baseImage,
        ActivityLogStore? activityLog = null,
        string? targetId = null,
        ILogger? logger = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(baseImage);

        ILogger effectiveLogger = logger ?? _logger;

        if (vmGuid == Guid.Empty)
        {
            return false;
        }

        (bool ready, string? currentVersion, string? currentSha256) = await PingIdentityAsync(vmGuid, cancellationToken)
            .ConfigureAwait(false);
        if (!ready)
        {
            LogGuestUpgradePingFailed(effectiveLogger, vmGuid);
            return false;
        }

        string hostAgentPath = Path.Combine(AppContext.BaseDirectory, "Sandvisor.GuestAgent.exe");
        string? hostSha256 = await TryGetCachedHostAgentSha256Async(hostAgentPath, cancellationToken)
            .ConfigureAwait(false);

        if (IsGuestAgentUpToDate(currentVersion, currentSha256, ExpectedGuestAgentVersion, hostSha256))
        {
            LogGuestAgentUpToDate(effectiveLogger, vmGuid, currentVersion ?? ExpectedGuestAgentVersion);
            return true;
        }

        if (string.IsNullOrWhiteSpace(hostSha256) || !File.Exists(hostAgentPath))
        {
            LogHostAgentBinaryMissing(effectiveLogger, vmGuid, hostAgentPath);
            return false;
        }

        string oldVersion = string.IsNullOrWhiteSpace(currentVersion) ? "unknown" : currentVersion.Trim();
        string guestExePath = BaseImageBuilder.ResolveGuestAgentExecutablePath(baseImage);
        string guestSvcName = BaseImageBuilder.ResolveGuestAgentServiceName(baseImage);
        string stagedPath = guestExePath + ".next";

        try
        {
            string expectedSha256 = hostSha256;
            LogGuestUpgradeStarting(effectiveLogger, vmGuid, oldVersion, ExpectedGuestAgentVersion, stagedPath);

            await SendFileAsync(
                vmGuid,
                hostAgentPath,
                stagedPath,
                grantUserAccess: false,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            bool upgradeTriggered = false;
            try
            {
                GuestControlResponse upgradeResponse = await UpgradeAgentAsync(
                    vmGuid,
                    stagedPath,
                    expectedSha256,
                    guestSvcName,
                    cancellationToken).ConfigureAwait(false);

                if (upgradeResponse.Success)
                {
                    upgradeTriggered = true;
                }
                else if (upgradeResponse.ErrorMessage?.Contains("Unsupported", StringComparison.OrdinalIgnoreCase) == true)
                {
                    LogGuestUpgradeLegacyFallback(effectiveLogger, vmGuid, oldVersion);
                    upgradeTriggered = await TriggerLegacyGuestUpgradeAsync(
                        vmGuid,
                        guestExePath,
                        stagedPath,
                        guestSvcName,
                        cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    LogGuestUpgradeRejected(effectiveLogger, vmGuid, oldVersion, upgradeResponse.ErrorMessage ?? "Unknown error");
                    return false;
                }
            }
            catch (IOException)
            {
                // GuestAgent may close HvSocket immediately as the service restarts during self-upgrade.
                upgradeTriggered = true;
            }
            catch (SocketException)
            {
                upgradeTriggered = true;
            }

            if (!upgradeTriggered)
            {
                return false;
            }

            using var deadlineCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadlineCts.CancelAfter(s_upgradeReadyTimeout);

            while (!deadlineCts.IsCancellationRequested)
            {
                bool upgradedReady;
                string? upgradedVersion;
                string? upgradedSha256;
                try
                {
                    await Task.Delay(s_upgradePollDelay, deadlineCts.Token).ConfigureAwait(false);
                    (upgradedReady, upgradedVersion, upgradedSha256) = await PingIdentityAsync(
                        vmGuid,
                        deadlineCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                if (upgradedReady
                    && IsGuestAgentUpToDate(upgradedVersion, upgradedSha256, ExpectedGuestAgentVersion, expectedSha256))
                {
                    LogGuestUpgradeSucceeded(effectiveLogger, vmGuid, oldVersion, ExpectedGuestAgentVersion);

                    activityLog?.Record(
                        ActivityCategory.System,
                        ActivitySeverity.Success,
                        SandvisorLocalizer.Get("Activity.GuestAgentUpgraded"),
                        SandvisorLocalizer.Format("Activity.GuestAgentUpgradedDetail", oldVersion, ExpectedGuestAgentVersion),
                        targetId,
                        titleKey: "Activity.GuestAgentUpgraded",
                        detailKey: "Activity.GuestAgentUpgradedDetail",
                        detailArgs: [oldVersion, ExpectedGuestAgentVersion],
                        diagnosticTrace: $"vmId={vmGuid:D}\noldVersion={oldVersion}\nnewVersion={ExpectedGuestAgentVersion}\nsha256={expectedSha256}\nservice={guestSvcName}\npath={guestExePath}");
                    return true;
                }
            }

            LogGuestUpgradeTimeout(effectiveLogger, vmGuid, oldVersion, ExpectedGuestAgentVersion);
            return false;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException
            or SocketException
            or TimeoutException
            or InvalidOperationException
            or UnauthorizedAccessException)
        {
            LogGuestUpgradeFailed(effectiveLogger, vmGuid, oldVersion, ex);
            return false;
        }
    }

    public async Task<bool> TryShutdownGuestAsync(
        Guid runtimeVmId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.ShutdownGuest),
                timeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    public async Task SendFileAsync(
        Guid runtimeVmId,
        string hostFilePath,
        string guestDestinationPath,
        bool grantUserAccess = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationPath);

        long startedAt = Stopwatch.GetTimestamp();
        long totalLength = 0;

        try
        {
            await using var fileStream = new FileStream(
                hostFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: FileTransferChunkBytes,
                FileOptions.Asynchronous | FileOptions.SequentialScan);

            // Stream all chunks over ONE persistent HvSocket connection to avoid per-chunk handshakes.
            await using HvSocketStream stream = await HvSocketClient.ConnectAsync(
                runtimeVmId,
                SandvisorConstants.ControlChannelServiceId,
                s_connectTimeout,
                cancellationToken).ConfigureAwait(false);

            totalLength = fileStream.Length;
            byte[] buffer = new byte[Math.Min(FileTransferChunkBytes, (int)Math.Max(1L, totalLength))];
            long offset = 0;

            do
            {
                int bytesRead = await fileStream
                    .ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)
                    .ConfigureAwait(false);

                bool isFinal = offset + bytesRead >= totalLength;
                string payloadBase64 = bytesRead > 0
                    ? Convert.ToBase64String(buffer, 0, bytesRead)
                    : string.Empty;

                var chunkRequest = new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.ReceiveFile,
                    DestinationPath: guestDestinationPath,
                    ContentBase64: payloadBase64,
                    IsFinalChunk: isFinal,
                    FileOffset: offset,
                    GrantUserAccess: grantUserAccess);

                using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

                await IpcFraming.SendAsync(
                    stream,
                    chunkRequest,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                GuestControlResponse? response = await IpcFraming.ReceiveAsync(
                    stream,
                    SandvisorIpcJsonContext.Default.GuestControlResponse,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                if (response is null || !response.Success)
                {
                    throw new IOException(
                        $"GuestAgent failed to receive file chunk for '{guestDestinationPath}' at offset {offset}: {response?.ErrorMessage ?? "Connection closed."}");
                }

                offset += bytesRead;
            }
            while (offset < totalLength);

            if (_logger.IsEnabled(LogLevel.Debug))
            {
                double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
                LogSendFileCompleted(_logger, runtimeVmId, guestDestinationPath, totalLength, elapsedMs);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
        {
            LogSendFileFailed(_logger, runtimeVmId, guestDestinationPath, totalLength, ex);
            throw;
        }
    }

    public async Task ReadFileAsync(
        Guid runtimeVmId,
        string guestFilePath,
        string hostDestinationPath,
        bool deleteAfterRead = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(hostDestinationPath);

        string fullDestinationPath = Path.GetFullPath(hostDestinationPath);
        string? parentDirectory = Path.GetDirectoryName(fullDestinationPath);
        if (!string.IsNullOrWhiteSpace(parentDirectory))
        {
            Directory.CreateDirectory(parentDirectory);
        }

        string tempPath = fullDestinationPath + $".{Guid.NewGuid():N}.tmp";
        long startedAt = Stopwatch.GetTimestamp();
        long totalReadBytes = 0;

        try
        {
            await using HvSocketStream stream = await HvSocketClient.ConnectAsync(
                runtimeVmId,
                SandvisorConstants.ControlChannelServiceId,
                s_connectTimeout,
                cancellationToken).ConfigureAwait(false);

            await using (var fileStream = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: FileTransferChunkBytes,
                FileOptions.Asynchronous))
            {
                long offset = 0;

                while (true)
                {
                    var chunkRequest = new GuestControlRequest(
                        RequestId: Guid.NewGuid().ToString("N"),
                        Command: GuestControlCommands.ReadFile,
                        FilePath: guestFilePath,
                        FileOffset: offset,
                        MaxChunkBytes: FileTransferChunkBytes,
                        DeleteAfterRead: deleteAfterRead);

                    using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

                    await IpcFraming.SendAsync(
                        stream,
                        chunkRequest,
                        SandvisorIpcJsonContext.Default.GuestControlRequest,
                        chunkTimeoutCts.Token).ConfigureAwait(false);

                    GuestControlResponse? response = await IpcFraming.ReceiveAsync(
                        stream,
                        SandvisorIpcJsonContext.Default.GuestControlResponse,
                        chunkTimeoutCts.Token).ConfigureAwait(false);

                    if (response is null || !response.Success)
                    {
                        throw new IOException(
                            $"GuestAgent failed to read guest file '{guestFilePath}' at offset {offset}: {response?.ErrorMessage ?? "Connection closed."}");
                    }

                    byte[] chunk = string.IsNullOrEmpty(response.ContentBase64)
                        ? []
                        : Convert.FromBase64String(response.ContentBase64);

                    if (chunk.Length > 0)
                    {
                        await fileStream.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
                        offset += chunk.Length;
                    }

                    if (response.IsEndOfFile == true
                        || chunk.Length == 0
                        || (response.TotalFileBytes.HasValue && offset >= response.TotalFileBytes.Value))
                    {
                        break;
                    }
                }

                totalReadBytes = offset;
                await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempPath, fullDestinationPath, overwrite: true);
            if (_logger.IsEnabled(LogLevel.Debug))
            {
                double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
                LogReadFileCompleted(_logger, runtimeVmId, guestFilePath, totalReadBytes, elapsedMs);
            }
        }
        catch (Exception ex)
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath);
            if (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                LogReadFileFailed(_logger, runtimeVmId, guestFilePath, ex);
            }

            throw;
        }
    }

    private async Task<bool> TriggerLegacyGuestUpgradeAsync(
        Guid vmGuid,
        string guestExePath,
        string stagedPath,
        string guestSvcName,
        CancellationToken cancellationToken)
    {
        // Legacy 1.2.0 GuestAgent runs LaunchProcess inside a KILL_ON_JOB_CLOSE Job Object.
        // Stage a self-deleting script and invoke it exclusively through Task Scheduler so
        // sc stop -> bounded retry swap (with rollback) -> sc start executes outside the dying Job Object.
        string scriptContent = string.Join(
            "\r\n",
            "@echo off",
            $"del /f /q \"{guestExePath}.prev\" >nul 2>&1",
            $"sc.exe stop {guestSvcName} >nul 2>&1",
            $"for /L %%i in (1,1,15) do @(ping -n 2 127.0.0.1 >nul & move /y \"{guestExePath}\" \"{guestExePath}.prev\" >nul 2>&1 & if exist \"{guestExePath}.prev\" goto :promote)",
            "goto :startsvc",
            ":promote",
            $"move /y \"{stagedPath}\" \"{guestExePath}\" >nul 2>&1 || move /y \"{guestExePath}.prev\" \"{guestExePath}\" >nul 2>&1",
            ":startsvc",
            $"for /L %%i in (1,1,10) do @(sc.exe start {guestSvcName} >nul 2>&1 && goto :cleanup & ping -n 2 127.0.0.1 >nul)",
            ":cleanup",
            "schtasks.exe /Delete /F /TN \"WinSvcUpd\" >nul 2>&1",
            "del /f /q \"%~f0\" >nul 2>&1",
            string.Empty);

        await SendBytesAsync(
            vmGuid,
            Encoding.ASCII.GetBytes(scriptContent),
            LegacyUpgradeScriptGuestPath,
            grantUserAccess: false,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        string cmdArgs =
            $"/c schtasks.exe /Create /F /TN \"WinSvcUpd\" /SC ONCE /ST 00:00 /RU SYSTEM /TR \"{LegacyUpgradeScriptGuestPath}\" >nul 2>&1 && schtasks.exe /Run /TN \"WinSvcUpd\" >nul 2>&1";

        GuestControlResponse launchResp = await SendRequestAsync(
            vmGuid,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.LaunchProcess,
                ExecutablePath: @"C:\Windows\System32\cmd.exe",
                Arguments: cmdArgs,
                GracePeriodSeconds: 30),
            s_defaultRequestTimeout,
            cancellationToken).ConfigureAwait(false);

        return launchResp.Success;
    }

    private async Task SendBytesAsync(
        Guid runtimeVmId,
        byte[] content,
        string guestDestinationPath,
        bool grantUserAccess = true,
        CancellationToken cancellationToken = default)
    {
        GuestControlResponse response = await SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ReceiveFile,
                DestinationPath: guestDestinationPath,
                ContentBase64: Convert.ToBase64String(content),
                IsFinalChunk: true,
                FileOffset: 0,
                GrantUserAccess: grantUserAccess),
            s_defaultRequestTimeout,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw new IOException(
                $"GuestAgent failed to write '{guestDestinationPath}': {response.ErrorMessage ?? "Unknown error."}");
        }
    }

    private static string ResolveExpectedGuestAgentVersion()
    {
        string? raw = typeof(GuestControlClient).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return FallbackGuestAgentVersion;
        }

        int plusIndex = raw.IndexOf('+', StringComparison.Ordinal);
        string stripped = (plusIndex >= 0 ? raw[..plusIndex] : raw).Trim();
        return string.IsNullOrEmpty(stripped) ? FallbackGuestAgentVersion : stripped;
    }

    private static async Task<string?> TryGetCachedHostAgentSha256Async(
        string hostAgentPath,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(hostAgentPath) || !File.Exists(hostAgentPath))
        {
            return null;
        }

        try
        {
            string fullPath = Path.GetFullPath(hostAgentPath);
            var fileInfo = new FileInfo(fullPath);
            DateTime lastWriteUtc = fileInfo.LastWriteTimeUtc;
            long length = fileInfo.Length;

            lock (s_hostAgentHashLock)
            {
                if (string.Equals(s_cachedHostAgentPath, fullPath, StringComparison.OrdinalIgnoreCase)
                    && s_cachedHostAgentLastWriteUtc == lastWriteUtc
                    && s_cachedHostAgentLength == length
                    && !string.IsNullOrEmpty(s_cachedHostAgentSha256))
                {
                    return s_cachedHostAgentSha256;
                }
            }

            string computedHash = await ComputeFileSha256HexAsync(fullPath, cancellationToken).ConfigureAwait(false);

            lock (s_hostAgentHashLock)
            {
                s_cachedHostAgentPath = fullPath;
                s_cachedHostAgentLastWriteUtc = lastWriteUtc;
                s_cachedHostAgentLength = length;
                s_cachedHostAgentSha256 = computedHash;
            }

            return computedHash;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static async Task<string> ComputeFileSha256HexAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: FileTransferChunkBytes,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
    }

    private static bool IsHighFrequencyPollingCommand(string command)
    {
        return string.Equals(command, GuestControlCommands.Ping, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, GuestControlCommands.GetActiveProcesses, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, GuestControlCommands.GetTelemetry, StringComparison.OrdinalIgnoreCase);
    }

    [LoggerMessage(
        EventId = 2101,
        Level = LogLevel.Information,
        Message = "Upgraded GuestAgent inside VM {VmGuid} from v{OldVersion} to v{NewVersion}.")]
    private static partial void LogGuestUpgradeSucceeded(
        ILogger logger,
        Guid vmGuid,
        string oldVersion,
        string newVersion);

    [LoggerMessage(
        EventId = 2102,
        Level = LogLevel.Warning,
        Message = "GuestAgent upgrade inside VM {VmGuid} from v{OldVersion} was rejected: {ErrorMessage}")]
    private static partial void LogGuestUpgradeRejected(
        ILogger logger,
        Guid vmGuid,
        string oldVersion,
        string errorMessage);

    [LoggerMessage(
        EventId = 2103,
        Level = LogLevel.Warning,
        Message = "Timed out waiting for GuestAgent inside VM {VmGuid} to restart as v{ExpectedVersion} (previous v{OldVersion}).")]
    private static partial void LogGuestUpgradeTimeout(
        ILogger logger,
        Guid vmGuid,
        string oldVersion,
        string expectedVersion);

    [LoggerMessage(
        EventId = 2104,
        Level = LogLevel.Warning,
        Message = "GuestAgent self-upgrade inside VM {VmGuid} from v{OldVersion} failed.")]
    private static partial void LogGuestUpgradeFailed(
        ILogger logger,
        Guid vmGuid,
        string oldVersion,
        Exception exception);

    [LoggerMessage(
        EventId = 2105,
        Level = LogLevel.Debug,
        Message = "Waiting for GuestAgent readiness inside VM {VmGuid} (timeout={TimeoutSeconds:F0}s).")]
    private static partial void LogWaitingForGuestAgent(ILogger logger, Guid vmGuid, double timeoutSeconds);

    [LoggerMessage(
        EventId = 2106,
        Level = LogLevel.Debug,
        Message = "GuestAgent v{AgentVersion} inside VM {VmGuid} became ready after {Attempts} ping(s) in {ElapsedMs:F0} ms.")]
    private static partial void LogGuestAgentReady(
        ILogger logger,
        Guid vmGuid,
        string agentVersion,
        int attempts,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2107,
        Level = LogLevel.Warning,
        Message = "VM {VmGuid} exited before GuestAgent became ready (attempts={Attempts}, elapsed={ElapsedMs:F0} ms).")]
    private static partial void LogGuestAgentWaitVmExited(
        ILogger logger,
        Guid vmGuid,
        int attempts,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2108,
        Level = LogLevel.Warning,
        Message = "Timed out waiting for GuestAgent inside VM {VmGuid} (attempts={Attempts}, elapsed={ElapsedMs:F0} ms).")]
    private static partial void LogGuestAgentWaitTimedOut(
        ILogger logger,
        Guid vmGuid,
        int attempts,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2109,
        Level = LogLevel.Debug,
        Message = "GuestControl RPC '{Command}' to VM {VmGuid} succeeded in {ElapsedMs:F1} ms.")]
    private static partial void LogGuestRpcCompleted(
        ILogger logger,
        Guid vmGuid,
        string command,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2110,
        Level = LogLevel.Warning,
        Message = "GuestControl RPC '{Command}' to VM {VmGuid} returned error in {ElapsedMs:F1} ms: {ErrorMessage}")]
    private static partial void LogGuestRpcReturnedError(
        ILogger logger,
        Guid vmGuid,
        string command,
        double elapsedMs,
        string errorMessage);

    [LoggerMessage(
        EventId = 2111,
        Level = LogLevel.Warning,
        Message = "GuestControl RPC '{Command}' to VM {VmGuid} timed out after {ElapsedMs:F0} ms (limit={TimeoutSeconds:F1}s).")]
    private static partial void LogGuestRpcTimedOut(
        ILogger logger,
        Guid vmGuid,
        string command,
        double elapsedMs,
        double timeoutSeconds);

    [LoggerMessage(
        EventId = 2112,
        Level = LogLevel.Debug,
        Message = "GuestControl HvSocket transport error on '{Command}' to VM {VmGuid} after {ElapsedMs:F0} ms.")]
    private static partial void LogGuestRpcTransportDebug(
        ILogger logger,
        Guid vmGuid,
        string command,
        double elapsedMs,
        Exception exception);

    [LoggerMessage(
        EventId = 2113,
        Level = LogLevel.Warning,
        Message = "Failed to configure GuestAgent telemetry/diagnostics inside VM {VmGuid}.")]
    private static partial void LogConfigureTelemetryFailed(ILogger logger, Guid vmGuid, Exception exception);

    [LoggerMessage(
        EventId = 2114,
        Level = LogLevel.Warning,
        Message = "Skipped GuestAgent upgrade check for VM {VmGuid} because identity ping failed.")]
    private static partial void LogGuestUpgradePingFailed(ILogger logger, Guid vmGuid);

    [LoggerMessage(
        EventId = 2115,
        Level = LogLevel.Debug,
        Message = "GuestAgent v{AgentVersion} inside VM {VmGuid} is already up to date.")]
    private static partial void LogGuestAgentUpToDate(ILogger logger, Guid vmGuid, string agentVersion);

    [LoggerMessage(
        EventId = 2116,
        Level = LogLevel.Warning,
        Message = "Cannot upgrade GuestAgent inside VM {VmGuid}: host binary '{HostAgentPath}' is missing or unreadable.")]
    private static partial void LogHostAgentBinaryMissing(ILogger logger, Guid vmGuid, string hostAgentPath);

    [LoggerMessage(
        EventId = 2117,
        Level = LogLevel.Debug,
        Message = "Starting GuestAgent upgrade inside VM {VmGuid} (v{OldVersion} -> v{ExpectedVersion}, staging='{StagedPath}').")]
    private static partial void LogGuestUpgradeStarting(
        ILogger logger,
        Guid vmGuid,
        string oldVersion,
        string expectedVersion,
        string stagedPath);

    [LoggerMessage(
        EventId = 2118,
        Level = LogLevel.Debug,
        Message = "GuestAgent v{OldVersion} inside VM {VmGuid} does not support UpgradeAgent; falling back to legacy Task Scheduler upgrade.")]
    private static partial void LogGuestUpgradeLegacyFallback(ILogger logger, Guid vmGuid, string oldVersion);

    [LoggerMessage(
        EventId = 2119,
        Level = LogLevel.Debug,
        Message = "Sent file to VM {VmGuid} at '{GuestDestinationPath}' ({TotalBytes} bytes) in {ElapsedMs:F0} ms.")]
    private static partial void LogSendFileCompleted(
        ILogger logger,
        Guid vmGuid,
        string guestDestinationPath,
        long totalBytes,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2120,
        Level = LogLevel.Warning,
        Message = "Failed to send file to VM {VmGuid} at '{GuestDestinationPath}' ({TotalBytes} bytes).")]
    private static partial void LogSendFileFailed(
        ILogger logger,
        Guid vmGuid,
        string guestDestinationPath,
        long totalBytes,
        Exception exception);

    [LoggerMessage(
        EventId = 2121,
        Level = LogLevel.Debug,
        Message = "Read file from VM {VmGuid} at '{GuestFilePath}' ({TotalBytes} bytes) in {ElapsedMs:F0} ms.")]
    private static partial void LogReadFileCompleted(
        ILogger logger,
        Guid vmGuid,
        string guestFilePath,
        long totalBytes,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2122,
        Level = LogLevel.Warning,
        Message = "Failed to read file from VM {VmGuid} at '{GuestFilePath}'.")]
    private static partial void LogReadFileFailed(
        ILogger logger,
        Guid vmGuid,
        string guestFilePath,
        Exception exception);

    [LoggerMessage(
        EventId = 2123,
        Level = LogLevel.Debug,
        Message = "Deploying VPN runtime file '{FileName}' into VM {VmGuid} at '{GuestPath}'.")]
    private static partial void LogDeployingVpnRuntimeComponent(
        ILogger logger,
        Guid vmGuid,
        string fileName,
        string guestPath);
}
