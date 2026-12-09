using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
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
    private static readonly TimeSpan s_flushVolumesTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_memoryDumpTimeout = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan s_upgradeReadyTimeout = TimeSpan.FromSeconds(25);
    private static readonly TimeSpan s_upgradePollDelay = TimeSpan.FromMilliseconds(250);
    private static readonly Lock s_hostAgentHashLock = new();

    private static string? s_cachedHostAgentPath;
    private static DateTime s_cachedHostAgentLastWriteUtc;
    private static long s_cachedHostAgentLength;
    private static string? s_cachedHostAgentSha256;

    public static string ExpectedGuestAgentVersion { get; } = ResolveExpectedGuestAgentVersion();

    public async Task<bool> WaitForGuestAgentReadyAsync(
        Guid runtimeVmId,
        TimeSpan timeout,
        Task? vmExitTask = null,
        CancellationToken cancellationToken = default)
    {
        using var deadlineCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadlineCts.CancelAfter(timeout);

        while (!deadlineCts.IsCancellationRequested)
        {
            if (vmExitTask is not null && vmExitTask.IsCompleted)
            {
                return false;
            }

            try
            {
                GuestControlResponse response = await SendRequestAsync(
                    runtimeVmId,
                    new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.Ping),
                    s_pingTimeout,
                    deadlineCts.Token).ConfigureAwait(false);

                if (response.Success)
                {
                    return true;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException) when (deadlineCts.IsCancellationRequested)
            {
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
                return false;
            }
        }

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

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout ?? s_defaultRequestTimeout);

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

            return response ?? throw new IOException(
                $"GuestAgent closed HvSocket control channel without replying to '{request.Command}'.");
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"GuestControl request '{request.Command}' timed out after {(timeout ?? s_defaultRequestTimeout).TotalSeconds:F1}s.",
                ex);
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
                    WatchLaunchPaths: watchLaunchPaths is { Count: > 0 } ? watchLaunchPaths : null),
                s_telemetryTimeout,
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

        if (vmGuid == Guid.Empty)
        {
            return false;
        }

        (bool ready, string? currentVersion, string? currentSha256) = await PingIdentityAsync(vmGuid, cancellationToken)
            .ConfigureAwait(false);
        if (!ready)
        {
            return false;
        }

        string hostAgentPath = Path.Combine(AppContext.BaseDirectory, "Sandvisor.GuestAgent.exe");
        string? hostSha256 = await TryGetCachedHostAgentSha256Async(hostAgentPath, cancellationToken)
            .ConfigureAwait(false);

        if (IsGuestAgentUpToDate(currentVersion, currentSha256, ExpectedGuestAgentVersion, hostSha256))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(hostSha256) || !File.Exists(hostAgentPath))
        {
            return false;
        }

        string oldVersion = string.IsNullOrWhiteSpace(currentVersion) ? "unknown" : currentVersion.Trim();
        string guestExePath = BaseImageBuilder.ResolveGuestAgentExecutablePath(baseImage);
        string guestSvcName = BaseImageBuilder.ResolveGuestAgentServiceName(baseImage);
        string stagedPath = guestExePath + ".next";

        try
        {
            string expectedSha256 = hostSha256;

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
                    upgradeTriggered = await TriggerLegacyGuestUpgradeAsync(
                        vmGuid,
                        guestExePath,
                        stagedPath,
                        guestSvcName,
                        cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    if (logger is not null)
                    {
                        LogGuestUpgradeRejected(logger, vmGuid, oldVersion, upgradeResponse.ErrorMessage ?? "Unknown error");
                    }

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
                    if (logger is not null)
                    {
                        LogGuestUpgradeSucceeded(logger, vmGuid, oldVersion, ExpectedGuestAgentVersion);
                    }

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

            if (logger is not null)
            {
                LogGuestUpgradeTimeout(logger, vmGuid, oldVersion, ExpectedGuestAgentVersion);
            }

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
            if (logger is not null)
            {
                LogGuestUpgradeFailed(logger, vmGuid, oldVersion, ex);
            }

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

        long totalLength = fileStream.Length;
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

                await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempPath, fullDestinationPath, overwrite: true);
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath);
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
}
