using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class GuestControlClient
{
    public async Task<bool> DeployHookBinaryAsync(
        Guid runtimeVmId,
        string architecture,
        ReadOnlyMemory<byte> strippedDllBytes,
        string expectedSha256,
        string? hookStagingDirectory = null,
        string? hookStagedFileName = null,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty
            || string.IsNullOrWhiteSpace(architecture)
            || strippedDllBytes.IsEmpty
            || string.IsNullOrWhiteSpace(expectedSha256))
        {
            return false;
        }

        string normalizedArch = architecture.Trim().ToLowerInvariant();
        if (normalizedArch is not ("x64" or "x86"))
        {
            throw new ArgumentException($"Unsupported hook architecture '{architecture}'. Expected 'x64' or 'x86'.", nameof(architecture));
        }

        string? normalizedStagingDir = string.IsNullOrWhiteSpace(hookStagingDirectory)
            ? null
            : hookStagingDirectory.Trim();
        string? normalizedStagedFileName = string.IsNullOrWhiteSpace(hookStagedFileName)
            ? null
            : hookStagedFileName.Trim();

        try
        {
            await using Stream stream = await ConnectControlStreamAsync(
                runtimeVmId,
                requireAuthentication: true,
                cancellationToken).ConfigureAwait(false);

            int totalBytes = strippedDllBytes.Length;
            int offset = 0;
            while (offset < totalBytes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int chunkLength = Math.Min(FileTransferChunkBytes, totalBytes - offset);
                bool isFinal = offset + chunkLength >= totalBytes;
                string chunkBase64 = Convert.ToBase64String(strippedDllBytes.Span.Slice(offset, chunkLength));

                var request = new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.DeployHookBinaries,
                    ContentBase64: chunkBase64,
                    IsFinalChunk: isFinal,
                    FileOffset: offset,
                    ExpectedSha256: isFinal ? expectedSha256.Trim() : null,
                    HookArchitecture: normalizedArch,
                    HookStagingDirectory: normalizedStagingDir,
                    HookStagedFileName: normalizedStagedFileName);

                using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

                await IpcFraming.SendAsync(
                    stream,
                    request,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                GuestControlResponse? response = await ReceiveGuestResponseAsync(
                    stream,
                    chunkTimeoutCts.Token,
                    GuestControlCommands.DeployHookBinaries).ConfigureAwait(false);

                if (response is not { Success: true })
                {
                    return false;
                }

                offset += chunkLength;
            }

            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SocketException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public async Task EnsureVpnRuntimeDeployedAsync(
        Guid runtimeVmId,
        SoftwareTemplateRecord? template = null,
        BaseImageRecord? baseImage = null,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty)
        {
            throw new ArgumentException("Runtime VM ID must be non-empty.", nameof(runtimeVmId));
        }

        string guestTunnelExecutablePath = GuestEnvironmentLayout.ResolveGuestVpnTunnelExecutablePath(template, baseImage);
        string guestVpnDirectory = Path.GetDirectoryName(guestTunnelExecutablePath)
            ?? GuestEnvironmentLayout.ResolveGuestVpnDirectory(template, baseImage);

        Task wintunTask = EnsureVpnRuntimeComponentAsync(
            runtimeVmId,
            hostFileName: SandvisorConstants.WintunDllFileName,
            guestDestinationPath: Path.Combine(guestVpnDirectory, SandvisorConstants.WintunDllFileName),
            expectedSha256: SandvisorConstants.WintunExpectedSha256,
            cancellationToken: cancellationToken);

        Task tunnelTask = EnsureStrippedVpnTunnelComponentAsync(
            runtimeVmId,
            guestDestinationPath: guestTunnelExecutablePath,
            cancellationToken: cancellationToken);

        await Task.WhenAll(wintunTask, tunnelTask).ConfigureAwait(false);
    }

    internal async Task<(byte[] StrippedBytes, string StrippedSha256)> PrepareVerifiedVpnTunnelPayloadAsync(
        CancellationToken cancellationToken = default)
    {
        string hostFileName = SandvisorConstants.HevSocks5TunnelFileName;
        string hostPath = Path.Combine(_hostBinaryDirectory, hostFileName);
        if (!File.Exists(hostPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.VpnRuntimeMissingOnHost", hostFileName),
                hostPath);
        }

        string fullPath = Path.GetFullPath(hostPath);
        byte[] rawBytes;
        if (_selfSignatureVerificationFailed)
        {
            LogHostBinarySignatureMismatch(_logger, hostFileName, fullPath);
            throw new InvalidDataException(
                SandvisorLocalizer.Format("ServiceErr.VpnRuntimeCorruptedOnHost", hostFileName));
        }

        if (!string.IsNullOrEmpty(_serviceSignerThumbprint))
        {
            string? binaryThumbprint = _signerThumbprintResolver(fullPath);
            if (string.IsNullOrEmpty(binaryThumbprint)
                || !string.Equals(binaryThumbprint, _serviceSignerThumbprint, StringComparison.OrdinalIgnoreCase))
            {
                LogHostBinarySignatureMismatch(_logger, hostFileName, fullPath);
                throw new InvalidDataException(
                    SandvisorLocalizer.Format("ServiceErr.VpnRuntimeCorruptedOnHost", hostFileName));
            }

            string? authenticodeSha256 = _authenticodeSha256Resolver(fullPath);
            if (string.IsNullOrEmpty(authenticodeSha256)
                || !string.Equals(
                    authenticodeSha256,
                    SandvisorConstants.HevSocks5TunnelExpectedPeAuthenticodeSha256,
                    StringComparison.OrdinalIgnoreCase))
            {
                LogHostBinarySignatureMismatch(_logger, hostFileName, fullPath);
                throw new InvalidDataException(
                    SandvisorLocalizer.Format("ServiceErr.VpnRuntimeCorruptedOnHost", hostFileName));
            }

            rawBytes = await ReadFileBytesSharedAsync(fullPath, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            rawBytes = await ReadFileBytesSharedAsync(fullPath, cancellationToken).ConfigureAwait(false);
            string rawSha256 = Convert.ToHexStringLower(SHA256.HashData(rawBytes));
            if (!string.Equals(rawSha256, SandvisorConstants.HevSocks5TunnelExpectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    SandvisorLocalizer.Format("ServiceErr.VpnRuntimeCorruptedOnHost", hostFileName));
            }
        }

        byte[] strippedBytes = PeAuthenticodeStripper.StripToBytes(rawBytes);
        string strippedSha256 = Convert.ToHexStringLower(SHA256.HashData(strippedBytes));
        return (strippedBytes, strippedSha256);
    }

    private async Task EnsureStrippedVpnTunnelComponentAsync(
        Guid runtimeVmId,
        string guestDestinationPath,
        CancellationToken cancellationToken)
    {
        (byte[] strippedBytes, string strippedSha256) = await PrepareVerifiedVpnTunnelPayloadAsync(cancellationToken)
            .ConfigureAwait(false);

        (bool guestExists, string? guestSha256) = await CheckFileSha256Async(
            runtimeVmId,
            guestDestinationPath,
            cancellationToken).ConfigureAwait(false);

        if (guestExists && string.Equals(guestSha256, strippedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        LogDeployingVpnRuntimeComponent(_logger, runtimeVmId, SandvisorConstants.HevSocks5TunnelFileName, guestDestinationPath);
        await using var payloadStream = new MemoryStream(strippedBytes, writable: false);
        await SendFileFromStreamAsync(
            runtimeVmId,
            payloadStream,
            guestDestinationPath,
            grantUserAccess: false,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        (bool verifiedExists, string? verifiedSha256) = await CheckFileSha256Async(
            runtimeVmId,
            guestDestinationPath,
            cancellationToken).ConfigureAwait(false);

        if (!verifiedExists
            || !string.Equals(verifiedSha256, strippedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException(
                $"GuestAgent deployed '{guestDestinationPath}', but SHA-256 verification inside VM failed (expected '{strippedSha256}', actual '{verifiedSha256 ?? "missing"}').");
        }
    }

    private async Task EnsureVpnRuntimeComponentAsync(
        Guid runtimeVmId,
        string hostFileName,
        string guestDestinationPath,
        string expectedSha256,
        CancellationToken cancellationToken)
    {
        string hostPath = Path.Combine(_hostBinaryDirectory, hostFileName);
        if (!File.Exists(hostPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.VpnRuntimeMissingOnHost", hostFileName),
                hostPath);
        }

        string hostSha256 = await GetCachedHostFileSha256HexAsync(hostPath, cancellationToken).ConfigureAwait(false);
        if (!string.Equals(hostSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                SandvisorLocalizer.Format("ServiceErr.VpnRuntimeCorruptedOnHost", hostFileName));
        }

        (bool guestExists, string? guestSha256) = await CheckFileSha256Async(
            runtimeVmId,
            guestDestinationPath,
            cancellationToken).ConfigureAwait(false);

        if (guestExists && string.Equals(guestSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        LogDeployingVpnRuntimeComponent(_logger, runtimeVmId, hostFileName, guestDestinationPath);
        await SendFileAsync(
            runtimeVmId,
            hostPath,
            guestDestinationPath,
            grantUserAccess: false,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        (bool verifiedExists, string? verifiedSha256) = await CheckFileSha256Async(
            runtimeVmId,
            guestDestinationPath,
            cancellationToken).ConfigureAwait(false);

        if (!verifiedExists
            || !string.Equals(verifiedSha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new IOException(
                $"GuestAgent deployed '{guestDestinationPath}', but SHA-256 verification inside VM failed (expected '{expectedSha256}', actual '{verifiedSha256 ?? "missing"}').");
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

    public Task<GuestControlResponse> PrepareGpuDriversAsync(
        Guid runtimeVmId,
        string? expectedDriverHash,
        CancellationToken cancellationToken = default)
    {
        return SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.PrepareGpuDrivers,
                ExpectedGpuDriverHash: expectedDriverHash),
            s_defaultRequestTimeout,
            cancellationToken);
    }

    public Task<GuestControlResponse> CleanupGpuDriversAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        return SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.CleanupGpuDrivers),
            s_pingTimeout,
            cancellationToken);
    }

    public Task<GuestControlResponse> VerifyGpuReadyAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        return SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.VerifyGpuReady),
            s_defaultRequestTimeout,
            cancellationToken);
    }

    public async Task<bool> IsIdentityUpToDateAsync(
        GuestAgentIdentity identity,
        CancellationToken cancellationToken = default)
    {
        if (!identity.Ready)
        {
            return false;
        }

        string hostAgentPath = Path.Combine(_hostBinaryDirectory, "Sandvisor.GuestAgent.exe");
        string? hostSha256 = await TryGetCachedHostAgentSha256Async(hostAgentPath, cancellationToken)
            .ConfigureAwait(false);
        return IsGuestAgentUpToDate(
            identity.AgentVersion,
            identity.AgentSha256,
            ExpectedGuestAgentVersion,
            hostSha256);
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

    public async Task<GuestAgentUpgradeResult> TryEnsureGuestAgentUpToDateAsync(
        Guid vmGuid,
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null,
        ActivityLogStore? activityLog = null,
        string? targetId = null,
        ILogger? logger = null,
        string? ownerSid = null,
        CancellationToken cancellationToken = default)
    {
        ILogger effectiveLogger = logger ?? _logger;

        if (vmGuid == Guid.Empty)
        {
            return default;
        }

        GuestAgentIdentity identity = await PingIdentityAsync(vmGuid, cancellationToken)
            .ConfigureAwait(false);
        if (!identity.Ready)
        {
            LogGuestUpgradePingFailed(effectiveLogger, vmGuid);
            return default;
        }

        string? currentVersion = identity.AgentVersion;
        string? currentSha256 = identity.AgentSha256;
        string hostAgentPath = Path.Combine(_hostBinaryDirectory, "Sandvisor.GuestAgent.exe");
        string? hostSha256 = await TryGetCachedHostAgentSha256Async(hostAgentPath, cancellationToken)
            .ConfigureAwait(false);

        if (IsGuestAgentUpToDate(currentVersion, currentSha256, ExpectedGuestAgentVersion, hostSha256))
        {
            LogGuestAgentUpToDate(effectiveLogger, vmGuid, currentVersion ?? ExpectedGuestAgentVersion);
            return new GuestAgentUpgradeResult(
                UpToDate: true,
                AgentInstanceId: identity.AgentInstanceId,
                GuestUserProfilePath: identity.GuestUserProfilePath,
                SupportsTelemetryStream: identity.SupportsTelemetryStream,
                SupportsApiHooking: identity.SupportsApiHooking,
                GuestInstalledLanguages: identity.GuestInstalledLanguages,
                GuestDefaultKeyboardLayout: identity.GuestDefaultKeyboardLayout);
        }

        if (string.IsNullOrWhiteSpace(hostSha256) || !File.Exists(hostAgentPath))
        {
            LogHostAgentBinaryMissing(effectiveLogger, vmGuid, hostAgentPath);
            return new GuestAgentUpgradeResult(
                UpToDate: false,
                AgentInstanceId: identity.AgentInstanceId,
                GuestUserProfilePath: identity.GuestUserProfilePath,
                SupportsTelemetryStream: identity.SupportsTelemetryStream,
                SupportsApiHooking: identity.SupportsApiHooking,
                GuestInstalledLanguages: identity.GuestInstalledLanguages,
                GuestDefaultKeyboardLayout: identity.GuestDefaultKeyboardLayout);
        }

        string oldVersion = TryNormalizeGuestAgentVersion(currentVersion, out string? safeOldVersion)
            && !string.IsNullOrEmpty(safeOldVersion)
                ? safeOldVersion
                : "unknown";
        string guestExePath = GuestEnvironmentLayout.ResolveGuestAgentExecutablePath(template, baseImage);
        string guestSvcName = GuestEnvironmentLayout.ResolveGuestAgentServiceName(template, baseImage);
        string stagedPath = guestExePath + ".next";

        try
        {
            (byte[] strippedAgentBytes, string expectedSha256) = await PrepareVerifiedGuestAgentPayloadAsync(
                hostAgentPath,
                cancellationToken).ConfigureAwait(false);
            LogGuestUpgradeStarting(effectiveLogger, vmGuid, oldVersion, ExpectedGuestAgentVersion, stagedPath);

            await using var agentStream = new MemoryStream(strippedAgentBytes, writable: false);
            await SendFileFromStreamAsync(
                vmGuid,
                agentStream,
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
                else
                {
                    LogGuestUpgradeRejected(effectiveLogger, vmGuid, oldVersion, upgradeResponse.ErrorMessage ?? "Unknown error");
                    return new GuestAgentUpgradeResult(
                        UpToDate: false,
                        AgentInstanceId: identity.AgentInstanceId,
                        GuestUserProfilePath: identity.GuestUserProfilePath,
                        SupportsTelemetryStream: identity.SupportsTelemetryStream,
                        SupportsApiHooking: identity.SupportsApiHooking,
                        GuestInstalledLanguages: identity.GuestInstalledLanguages,
                        GuestDefaultKeyboardLayout: identity.GuestDefaultKeyboardLayout);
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
                return new GuestAgentUpgradeResult(
                    UpToDate: false,
                    AgentInstanceId: identity.AgentInstanceId,
                    GuestUserProfilePath: identity.GuestUserProfilePath,
                    SupportsTelemetryStream: identity.SupportsTelemetryStream,
                    SupportsApiHooking: identity.SupportsApiHooking,
                    GuestInstalledLanguages: identity.GuestInstalledLanguages,
                    GuestDefaultKeyboardLayout: identity.GuestDefaultKeyboardLayout);
            }

            using var deadlineCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadlineCts.CancelAfter(s_upgradeReadyTimeout);

            while (!deadlineCts.IsCancellationRequested)
            {
                GuestAgentIdentity upgradedIdentity;
                try
                {
                    await Task.Delay(s_upgradePollDelay, deadlineCts.Token).ConfigureAwait(false);
                    upgradedIdentity = await PingIdentityAsync(
                        vmGuid,
                        deadlineCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                if (upgradedIdentity.Ready
                    && IsGuestAgentUpToDate(
                        upgradedIdentity.AgentVersion,
                        upgradedIdentity.AgentSha256,
                        ExpectedGuestAgentVersion,
                        expectedSha256))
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
                        diagnosticTrace: $"vmId={vmGuid:D}\noldVersion={oldVersion}\nnewVersion={ExpectedGuestAgentVersion}\nsha256={expectedSha256}",
                        ownerSid: ownerSid);
                    return new GuestAgentUpgradeResult(
                        UpToDate: true,
                        AgentInstanceId: upgradedIdentity.AgentInstanceId,
                        GuestUserProfilePath: upgradedIdentity.GuestUserProfilePath,
                        SupportsTelemetryStream: upgradedIdentity.SupportsTelemetryStream,
                        SupportsApiHooking: upgradedIdentity.SupportsApiHooking,
                        GuestInstalledLanguages: upgradedIdentity.GuestInstalledLanguages,
                        GuestDefaultKeyboardLayout: upgradedIdentity.GuestDefaultKeyboardLayout);
                }
            }

            LogGuestUpgradeTimeout(effectiveLogger, vmGuid, oldVersion, ExpectedGuestAgentVersion);
            return new GuestAgentUpgradeResult(
                UpToDate: false,
                AgentInstanceId: identity.AgentInstanceId,
                GuestUserProfilePath: identity.GuestUserProfilePath,
                SupportsTelemetryStream: identity.SupportsTelemetryStream,
                SupportsApiHooking: identity.SupportsApiHooking,
                GuestInstalledLanguages: identity.GuestInstalledLanguages,
                GuestDefaultKeyboardLayout: identity.GuestDefaultKeyboardLayout);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException
            or SocketException
            or TimeoutException
            or InvalidOperationException
            or InvalidDataException
            or UnauthorizedAccessException)
        {
            LogGuestUpgradeFailed(effectiveLogger, vmGuid, oldVersion, ex);
            return new GuestAgentUpgradeResult(
                UpToDate: false,
                AgentInstanceId: identity.AgentInstanceId,
                GuestUserProfilePath: identity.GuestUserProfilePath,
                SupportsTelemetryStream: identity.SupportsTelemetryStream,
                SupportsApiHooking: identity.SupportsApiHooking,
                GuestInstalledLanguages: identity.GuestInstalledLanguages,
                GuestDefaultKeyboardLayout: identity.GuestDefaultKeyboardLayout);
        }
    }

    internal async Task<string?> TryGetCachedHostAgentSha256Async(
        string hostAgentPath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(hostAgentPath) || !File.Exists(hostAgentPath))
        {
            return null;
        }

        try
        {
            string fullPath = Path.GetFullPath(hostAgentPath);
            if (!VerifyHostBinaryPublisherIfServiceSigned(fullPath, Path.GetFileName(fullPath)))
            {
                return null;
            }

            return await GetCachedStrippedPeSha256HexAsync(fullPath, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null;
        }
    }

    internal async Task<(byte[] StrippedBytes, string StrippedSha256)> PrepareVerifiedGuestAgentPayloadAsync(
        string? hostAgentPath = null,
        CancellationToken cancellationToken = default)
    {
        string effectivePath = string.IsNullOrWhiteSpace(hostAgentPath)
            ? Path.Combine(_hostBinaryDirectory, "Sandvisor.GuestAgent.exe")
            : hostAgentPath;

        if (!File.Exists(effectivePath))
        {
            throw new FileNotFoundException($"Host GuestAgent binary '{effectivePath}' was not found.", effectivePath);
        }

        string fullPath = Path.GetFullPath(effectivePath);
        if (!VerifyHostBinaryPublisherIfServiceSigned(fullPath, Path.GetFileName(fullPath)))
        {
            throw new InvalidDataException(
                $"Host GuestAgent binary '{fullPath}' failed Authenticode publisher verification.");
        }

        var fileInfo = new FileInfo(fullPath);
        long fileLength = fileInfo.Length;
        long lastWriteTimeUtcTicks = fileInfo.LastWriteTimeUtc.Ticks;

        byte[] rawBytes = await ReadFileBytesSharedAsync(fullPath, cancellationToken).ConfigureAwait(false);
        byte[] strippedBytes = PeAuthenticodeStripper.StripToBytes(rawBytes);
        string strippedSha256 = Convert.ToHexStringLower(SHA256.HashData(strippedBytes));

        fileInfo.Refresh();
        if (fileInfo.Exists
            && fileInfo.Length == fileLength
            && fileInfo.LastWriteTimeUtc.Ticks == lastWriteTimeUtcTicks)
        {
            s_strippedPeHashCache[fullPath] = new CachedHostFileHash(fileLength, lastWriteTimeUtcTicks, strippedSha256);
        }

        return (strippedBytes, strippedSha256);
    }

    private bool VerifyHostBinaryPublisherIfServiceSigned(string fullPath, string displayName)
    {
        if (_selfSignatureVerificationFailed)
        {
            LogHostBinarySignatureMismatch(_logger, displayName, fullPath);
            return false;
        }

        if (string.IsNullOrEmpty(_serviceSignerThumbprint))
        {
            return true;
        }

        string? binaryThumbprint = _signerThumbprintResolver(fullPath);
        if (string.IsNullOrEmpty(binaryThumbprint)
            || !string.Equals(binaryThumbprint, _serviceSignerThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            LogHostBinarySignatureMismatch(_logger, displayName, fullPath);
            return false;
        }

        return true;
    }

    private static async Task<string> GetCachedStrippedPeSha256HexAsync(
        string fullPath,
        CancellationToken cancellationToken)
    {
        var fileInfo = new FileInfo(fullPath);
        long fileLength = fileInfo.Length;
        long lastWriteTimeUtcTicks = fileInfo.LastWriteTimeUtc.Ticks;

        if (s_strippedPeHashCache.TryGetValue(fullPath, out CachedHostFileHash cached)
            && cached.FileLength == fileLength
            && cached.LastWriteTimeUtcTicks == lastWriteTimeUtcTicks
            && !string.IsNullOrEmpty(cached.Sha256Hex))
        {
            return cached.Sha256Hex;
        }

        byte[] rawBytes = await ReadFileBytesSharedAsync(fullPath, cancellationToken).ConfigureAwait(false);
        byte[] strippedBytes = PeAuthenticodeStripper.StripToBytes(rawBytes);
        string computedHash = Convert.ToHexStringLower(SHA256.HashData(strippedBytes));

        fileInfo.Refresh();
        if (fileInfo.Exists
            && fileInfo.Length == fileLength
            && fileInfo.LastWriteTimeUtc.Ticks == lastWriteTimeUtcTicks)
        {
            s_strippedPeHashCache[fullPath] = new CachedHostFileHash(fileLength, lastWriteTimeUtcTicks, computedHash);
        }

        return computedHash;
    }

    private static async Task<byte[]> ReadFileBytesSharedAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: FileTransferChunkBytes,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        long length = stream.Length;
        if (length > int.MaxValue)
        {
            throw new InvalidDataException($"Binary '{filePath}' exceeds supported in-memory size.");
        }

        byte[] buffer = new byte[(int)length];
        await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer;
    }

    private static async Task<string> GetCachedHostFileSha256HexAsync(
        string hostFilePath,
        CancellationToken cancellationToken)
    {
        string fullPath = Path.GetFullPath(hostFilePath);
        var fileInfo = new FileInfo(fullPath);
        long fileLength = fileInfo.Length;
        long lastWriteTimeUtcTicks = fileInfo.LastWriteTimeUtc.Ticks;

        if (s_hostFileHashCache.TryGetValue(fullPath, out CachedHostFileHash cached)
            && cached.FileLength == fileLength
            && cached.LastWriteTimeUtcTicks == lastWriteTimeUtcTicks
            && !string.IsNullOrEmpty(cached.Sha256Hex))
        {
            return cached.Sha256Hex;
        }

        string computedHash = await ComputeFileSha256HexAsync(fullPath, cancellationToken).ConfigureAwait(false);

        fileInfo.Refresh();
        if (fileInfo.Exists
            && fileInfo.Length == fileLength
            && fileInfo.LastWriteTimeUtc.Ticks == lastWriteTimeUtcTicks)
        {
            s_hostFileHashCache[fullPath] = new CachedHostFileHash(fileLength, lastWriteTimeUtcTicks, computedHash);
        }

        return computedHash;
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
        EventId = 2123,
        Level = LogLevel.Debug,
        Message = "Deploying VPN runtime file '{FileName}' into VM {VmGuid} at '{GuestPath}'.")]
    private static partial void LogDeployingVpnRuntimeComponent(
        ILogger logger,
        Guid vmGuid,
        string fileName,
        string guestPath);

    [LoggerMessage(
        EventId = 2124,
        Level = LogLevel.Warning,
        Message = "Rejected host guest-runtime binary '{FileName}' at '{FilePath}' due to Authenticode signature or image digest mismatch.")]
    private static partial void LogHostBinarySignatureMismatch(
        ILogger logger,
        string fileName,
        string filePath);

    private static readonly (string Arch, string FileName)[] s_hookBinaryTargets =
    [
        ("x64", SandvisorConstants.HookX64DllFileName),
        ("x86", SandvisorConstants.HookX86DllFileName),
    ];

    internal async Task DeployHookBinariesBestEffortAsync(
        Guid runtimeVmId,
        string sandboxId,
        string? hookStagingDirectory,
        CancellationToken cancellationToken)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return;
        }

        string resolvedStagingDir = string.IsNullOrWhiteSpace(hookStagingDirectory)
            ? GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory()
            : hookStagingDirectory.Trim();
        (string x64FileName, string x86FileName) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(resolvedStagingDir);

        for (int i = 0; i < s_hookBinaryTargets.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            (string arch, string fileName) = s_hookBinaryTargets[i];
            string stagedFileName = string.Equals(arch, "x64", StringComparison.Ordinal)
                ? x64FileName
                : x86FileName;

            string? hostDllPath = TryLocateHostHookBinary(fileName);
            if (string.IsNullOrWhiteSpace(hostDllPath))
            {
                continue;
            }

            try
            {
                string fullPath = Path.GetFullPath(hostDllPath);
                if (!VerifyHostBinaryPublisherIfServiceSigned(fullPath, fileName))
                {
                    continue;
                }

                byte[] rawBytes = await File.ReadAllBytesAsync(fullPath, cancellationToken).ConfigureAwait(false);
                byte[] strippedBytes = PeAuthenticodeStripper.StripAndPatchExportNameToBytes(
                    rawBytes,
                    stagedFileName);
                string strippedSha256 = Convert.ToHexStringLower(SHA256.HashData(strippedBytes));

                bool deployed = await DeployHookBinaryAsync(
                        runtimeVmId,
                        arch,
                        strippedBytes,
                        strippedSha256,
                        hookStagingDirectory: resolvedStagingDir,
                        hookStagedFileName: stagedFileName,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                if (deployed)
                {
                    LogHookBinaryDeployed(_logger, sandboxId, arch, strippedBytes.Length, strippedSha256);
                }
                else
                {
                    LogHookBinaryDeploySkipped(_logger, sandboxId, arch, "GuestAgent rejected or does not support DeployHookBinaries.");
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogHookBinaryDeploySkipped(_logger, sandboxId, arch, ex.Message);
            }
        }
    }

    private string? TryLocateHostHookBinary(string fileName)
    {
        string primaryCandidate = Path.Combine(_hostBinaryDirectory, fileName);
        if (File.Exists(primaryCandidate))
        {
            return primaryCandidate;
        }

        // In unsigned local development builds, also probe src/Sandvisor.Hook/out/Release.
        if (!string.IsNullOrEmpty(_serviceSignerThumbprint) || _selfSignatureVerificationFailed)
        {
            return null;
        }

        string? current = _hostBinaryDirectory;
        for (int depth = 0; depth < 8 && !string.IsNullOrWhiteSpace(current); depth++)
        {
            string directDevCandidate = Path.Combine(current, "src", "Sandvisor.Hook", "out", "Release", fileName);
            if (File.Exists(directDevCandidate))
            {
                return directDevCandidate;
            }

            string archSubdir = fileName.Contains("x86", StringComparison.OrdinalIgnoreCase) ? "x86" : "x64";
            string archDevCandidate = Path.Combine(current, "src", "Sandvisor.Hook", "out", "Release", archSubdir, fileName);
            if (File.Exists(archDevCandidate))
            {
                return archDevCandidate;
            }

            current = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(current));
        }

        return null;
    }

    [LoggerMessage(
        EventId = 2055,
        Level = LogLevel.Information,
        Message = "Deployed stripped hook binary ({Architecture}, {ByteCount} bytes, sha256={Sha256}) into sandbox {SandboxId}.")]
    private static partial void LogHookBinaryDeployed(
        ILogger logger,
        string sandboxId,
        string architecture,
        int byteCount,
        string sha256);

    [LoggerMessage(
        EventId = 2056,
        Level = LogLevel.Debug,
        Message = "Skipped hook binary deployment ({Architecture}) for sandbox {SandboxId}: {Reason}")]
    private static partial void LogHookBinaryDeploySkipped(
        ILogger logger,
        string sandboxId,
        string architecture,
        string reason);
}
