using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal readonly record struct GuestAgentIdentity(
    bool Ready,
    string? AgentVersion,
    string? AgentSha256,
    string? AgentInstanceId,
    string? GuestUserProfilePath = null,
    bool SupportsExecStream = false,
    bool SupportsGuiAutomation = false,
    bool? HasInteractiveUserSession = null,
    bool? RdpListenerReady = null,
    bool? InteractiveSessionDisconnected = null,
    bool SupportsTelemetryStream = false,
    bool SupportsApiHooking = false);

internal sealed class GuestControlErrorException : InvalidOperationException
{
    public GuestControlErrorException(string? errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public string? ErrorCode { get; }
}

public enum GuestProbeFailureKind
{
    None = 0,
    Sva1MacMismatch = 1,
    HvSocketConnectFailed = 2,
    TimeoutOrFrozen = 3,
    ProtocolError = 4,
}

public sealed record GuestActiveProcessProbeResult(
    GuestControlResponse? Response,
    GuestProbeFailureKind FailureKind,
    string? Detail = null);

internal readonly record struct GuestAgentUpgradeResult(
    bool UpToDate,
    string? AgentInstanceId,
    string? GuestUserProfilePath = null,
    bool SupportsTelemetryStream = false,
    bool SupportsApiHooking = false);

internal sealed partial class GuestControlClient
{
    private readonly record struct CachedHostFileHash(
        long FileLength,
        long LastWriteTimeUtcTicks,
        string Sha256Hex);

    private const string FallbackGuestAgentVersion = "1.4.0";
    private const int FileTransferChunkBytes = 1024 * 1024;
    private const int MaxDiagnosticsChars = 1024 * 1024;
    private const int MaxDirectoryCopyDepth = 64;
    private const int MaxPrepareDirectoryBatchSize = 500;
    private const int MaxAgentInstanceIdChars = 128;
    private const int MaxGuestAgentVersionChars = 64;
    private const int MaxGuestErrorMessageChars = 512;
    private const long FreeSpaceCheckIntervalBytes = 16L * 1024 * 1024;
    private const long GuestCopyFreeSpaceSafetyMarginBytes = 256L * 1024 * 1024;
    internal const long DefaultMaxReadFileBytes = 512L * 1024 * 1024;
    internal const long MinHostFreeDiskReserveBytes = 1024L * 1024 * 1024;

    private static readonly TimeSpan s_connectTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_defaultRequestTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_defaultReadFileOverallTimeout = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan s_defaultGuardedReadOverallTimeout = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan s_pingTimeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan s_pingRetryDelay = TimeSpan.FromMilliseconds(150);
    private static readonly TimeSpan s_telemetryTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_diagnosticsTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan s_flushVolumesTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan s_memoryDumpTimeout = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan s_upgradeReadyTimeout = TimeSpan.FromSeconds(25);
    private static readonly TimeSpan s_upgradePollDelay = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan s_vpnConfigureTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan s_wingetBootstrapTimeout = TimeSpan.FromMinutes(4);
    private static readonly TimeSpan s_wingetPackageOpTimeout = TimeSpan.FromMinutes(20);
    private static readonly TimeSpan s_softwareScanTimeout = TimeSpan.FromSeconds(90);
    private static readonly ConcurrentDictionary<string, CachedHostFileHash> s_hostFileHashCache =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, CachedHostFileHash> s_strippedPeHashCache =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ILogger _logger;
    private readonly Func<Guid, CancellationToken, Task<Stream>>? _customStreamConnector;
    private readonly string _hostBinaryDirectory;
    private readonly string? _serviceImagePath;
    private readonly string? _serviceSignerThumbprint;
    private readonly bool _selfSignatureVerificationFailed;
    private readonly Func<string, string?> _signerThumbprintResolver;
    private readonly Func<string, string?> _authenticodeSha256Resolver;
    private readonly ConcurrentDictionary<Guid, byte[]> _vmSessionKeys = new();
    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _vmBootstrapLocks = new();

    public GuestControlClient(ILogger? logger = null)
        : this(
            logger: logger,
            hostBinaryDirectory: null,
            serviceImagePath: null,
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: false,
            signerThumbprintResolver: null,
            authenticodeSha256Resolver: null,
            customStreamConnector: null)
    {
    }

    public GuestControlClient(
        ILogger? logger,
        Func<Guid, CancellationToken, Task<Stream>> customStreamConnector)
        : this(
            logger: logger,
            hostBinaryDirectory: null,
            serviceImagePath: null,
            serviceSignerThumbprint: null,
            useExplicitSignerThumbprint: false,
            signerThumbprintResolver: null,
            authenticodeSha256Resolver: null,
            customStreamConnector: customStreamConnector)
    {
    }

    internal GuestControlClient(
        ILogger? logger,
        string? hostBinaryDirectory = null,
        string? serviceImagePath = null,
        string? serviceSignerThumbprint = null,
        bool useExplicitSignerThumbprint = false,
        Func<string, string?>? signerThumbprintResolver = null,
        Func<string, string?>? authenticodeSha256Resolver = null,
        Func<Guid, CancellationToken, Task<Stream>>? customStreamConnector = null)
    {
        _logger = logger ?? NullLogger.Instance;
        _customStreamConnector = customStreamConnector;
        _hostBinaryDirectory = string.IsNullOrWhiteSpace(hostBinaryDirectory)
            ? AppContext.BaseDirectory
            : hostBinaryDirectory;
        _serviceImagePath = string.IsNullOrWhiteSpace(serviceImagePath)
            ? Environment.ProcessPath
            : serviceImagePath;
        _signerThumbprintResolver = signerThumbprintResolver ?? AuthenticodeVerifier.TryGetSignerThumbprint;
        _authenticodeSha256Resolver = authenticodeSha256Resolver ?? AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex;

        if (useExplicitSignerThumbprint)
        {
            _serviceSignerThumbprint = serviceSignerThumbprint;
        }
        else if (!string.IsNullOrWhiteSpace(_serviceImagePath)
            && AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath))
        {
            if (signerThumbprintResolver is not null)
            {
                _serviceSignerThumbprint = signerThumbprintResolver(_serviceImagePath);
            }
            else
            {
                BinarySignatureState selfState = AuthenticodeVerifier.GetBinarySignatureState(
                    _serviceImagePath,
                    out string? selfThumbprint);
                if (selfState == BinarySignatureState.VerifiedSigned)
                {
                    _serviceSignerThumbprint = selfThumbprint;
                }
                else if (selfState == BinarySignatureState.VerificationError)
                {
                    _selfSignatureVerificationFailed = true;
                }
            }
        }
    }

    public static string ExpectedGuestAgentVersion { get; } = ResolveExpectedGuestAgentVersion();

    internal string? ServiceSignerThumbprint => _serviceSignerThumbprint;

    internal string HostBinaryDirectory => _hostBinaryDirectory;

    internal bool VerifyHostBinaryPublisherForHook(string fullPath, string displayName) =>
        VerifyHostBinaryPublisherIfServiceSigned(fullPath, displayName);

    internal Task<string?> TryGetExpectedHostAgentSha256Async(CancellationToken cancellationToken = default) =>
        TryGetCachedHostAgentSha256Async(
            Path.Combine(_hostBinaryDirectory, "Sandvisor.GuestAgent.exe"),
            cancellationToken);

    public void RegisterVmSessionKey(Guid runtimeVmId, byte[]? sessionKey)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return;
        }

        if (sessionKey is null)
        {
            _vmSessionKeys.TryRemove(runtimeVmId, out _);
            return;
        }

        if (sessionKey.Length != HvSocketChannelAuth.SessionKeyBytes)
        {
            throw new ArgumentException(
                $"Session key must be {HvSocketChannelAuth.SessionKeyBytes} bytes.",
                nameof(sessionKey));
        }

        _vmSessionKeys[runtimeVmId] = sessionKey;
    }

    public void UnregisterVmSessionKey(Guid runtimeVmId)
    {
        if (runtimeVmId != Guid.Empty)
        {
            _vmSessionKeys.TryRemove(runtimeVmId, out _);
            _vmBootstrapLocks.TryRemove(runtimeVmId, out _);
        }
    }

    public byte[]? TryGetVmSessionKey(Guid runtimeVmId)
    {
        return runtimeVmId != Guid.Empty && _vmSessionKeys.TryGetValue(runtimeVmId, out byte[]? key)
            ? key
            : null;
    }

    public bool HasVmSessionKey(Guid runtimeVmId) => TryGetVmSessionKey(runtimeVmId) is not null;

    public async Task<byte[]?> TryBootstrapSessionKeyAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return null;
        }

        if (_vmSessionKeys.TryGetValue(runtimeVmId, out byte[]? existing))
        {
            return existing;
        }

        SemaphoreSlim bootstrapLock = _vmBootstrapLocks.GetOrAdd(runtimeVmId, static _ => new SemaphoreSlim(1, 1));
        await bootstrapLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_vmSessionKeys.TryGetValue(runtimeVmId, out byte[]? alreadyBootstrapped))
            {
                return alreadyBootstrapped;
            }

            return await BootstrapSessionKeyCoreAsync(runtimeVmId, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            bootstrapLock.Release();
        }
    }

    private async Task<byte[]?> BootstrapSessionKeyCoreAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken)
    {
        byte[] candidateKey = HvSocketChannelAuth.CreateSessionKey();
        string candidateKeyBase64 = Convert.ToBase64String(candidateKey);
        TimeSpan bootstrapTimeout = TimeSpan.FromSeconds(8);

        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                GuestControlResponse response = await SendRequestAsync(
                    runtimeVmId,
                    new GuestControlRequest(
                        RequestId: Guid.NewGuid().ToString("N"),
                        Command: GuestControlCommands.BootstrapSessionKey,
                        SessionKeyBase64: candidateKeyBase64),
                    bootstrapTimeout,
                    cancellationToken).ConfigureAwait(false);

                if (response.Success)
                {
                    _vmSessionKeys[runtimeVmId] = candidateKey;
                    return candidateKey;
                }

                // A clean non-success reply means either an older GuestAgent (unsupported command)
                // or the key was already locked. Probe candidateKey once in case a prior attempt
                // succeeded on the guest before its reply was lost.
                if (attempt > 0 && await TryVerifySessionKeyAsync(runtimeVmId, candidateKey, cancellationToken).ConfigureAwait(false))
                {
                    return candidateKey;
                }

                return null;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or UnauthorizedAccessException)
            {
                // If GuestAgent committed candidateKey right before the transport timed out or reset,
                // verify with an authenticated Ping before discarding the key so we never lock out the VM.
                if (await TryVerifySessionKeyAsync(runtimeVmId, candidateKey, cancellationToken).ConfigureAwait(false))
                {
                    return candidateKey;
                }
            }
        }

        return null;
    }

    private async Task<bool> TryVerifySessionKeyAsync(
        Guid runtimeVmId,
        byte[] candidateKey,
        CancellationToken cancellationToken)
    {
        _vmSessionKeys[runtimeVmId] = candidateKey;
        try
        {
            GuestAgentIdentity probe = await PingIdentityAsync(runtimeVmId, cancellationToken).ConfigureAwait(false);
            if (probe.Ready)
            {
                return true;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _vmSessionKeys.TryRemove(runtimeVmId, out _);
            throw;
        }

        _vmSessionKeys.TryRemove(runtimeVmId, out _);
        return false;
    }

    public async Task<bool> ConfigureClipboardPolicyAsync(
        Guid runtimeVmId,
        bool restrictGuestToHostClipboard,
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
                    Command: GuestControlCommands.ConfigureClipboardPolicy,
                    RestrictGuestToHostClipboard: restrictGuestToHostClipboard),
                s_pingTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success;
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

    internal async Task<bool> WaitForRdpListenerReadyAsync(
        Guid runtimeVmId,
        TimeSpan timeout,
        Func<bool>? shouldAbort = null,
        CancellationToken cancellationToken = default)
    {
        TimeSpan pollDelay = TimeSpan.FromMilliseconds(250);
        long startedAt = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(startedAt) < timeout)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (shouldAbort is not null && shouldAbort())
            {
                return false;
            }

            GuestAgentIdentity identity = await PingIdentityAsync(runtimeVmId, cancellationToken).ConfigureAwait(false);
            if (identity.Ready)
            {
                if (identity.RdpListenerReady == true)
                {
                    return true;
                }

                // Older GuestAgent without RdpListenerReady probe support: stop polling immediately.
                if (identity.RdpListenerReady is null)
                {
                    return false;
                }
            }

            await Task.Delay(pollDelay, cancellationToken).ConfigureAwait(false);
        }

        return false;
    }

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
            cancellationToken.ThrowIfCancellationRequested();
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
            catch (UnauthorizedAccessException)
            {
                // GuestAgent closed or failed channel auth during startup/restart; retry until deadline.
            }

            try
            {
                Task delayTask = Task.Delay(s_pingRetryDelay, deadlineCts.Token);
                if (vmExitTask is not null)
                {
                    Task completed = await Task.WhenAny(delayTask, vmExitTask).ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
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

        cancellationToken.ThrowIfCancellationRequested();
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
        GuestAgentIdentity identity = await PingIdentityAsync(runtimeVmId, cancellationToken)
            .ConfigureAwait(false);
        return (identity.Ready, identity.AgentVersion);
    }

    internal static bool TryNormalizeAgentInstanceId(string? raw, out string? normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = null;
            return true;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > MaxAgentInstanceIdChars)
        {
            normalized = null;
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('.' or '_' or ':' or '-'))
            {
                normalized = null;
                return false;
            }
        }

        normalized = trimmed;
        return true;
    }

    internal static bool TryNormalizeGuestAgentVersion(string? raw, out string? normalized)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            normalized = null;
            return true;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > MaxGuestAgentVersionChars)
        {
            normalized = null;
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (c is < '!' or > '~')
            {
                normalized = null;
                return false;
            }
        }

        normalized = trimmed;
        return true;
    }

    private const int MaxGuestErrorCodeChars = 64;
    private const int MaxGuestJsonDepth = 64;
    private const int MaxLightweightGuestResponseBytes = 256 * 1024;
    private const int MaxLightweightJsonContainers = 512;
    private const int MaxLightweightJsonProperties = 4_096;
    private const int MaxLightweightArrayElements = 256;
    private const int MaxLightweightTotalArrayElements = 1_024;
    private const int MaxBulkJsonContainers = 25_000;
    private const int MaxBulkJsonProperties = 200_000;
    private const int MaxBulkArrayElements = 12_000;
    private const int MaxBulkTotalArrayElements = 65_536;
    // Allow slightly higher bulk ceilings specifically for GetTelemetry so a resumed
    // hibernated .vmrs running a pre-update GuestAgent (up to 20,000 events/category
    // before hot-update pagination kicks in) or batches carrying apiEvents/securitySignals/healthMetrics
    // never livelock telemetry polling.
    private const int MaxTelemetryJsonContainers = 60_000;
    private const int MaxTelemetryJsonProperties = 600_000;
    private const int MaxTelemetryArrayElements = 24_000;
    private const int MaxTelemetryTotalArrayElements = 160_000;

    private static readonly HashSet<string> s_allowedGuestErrorCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        IpcErrorCodes.AccessDenied,
        IpcErrorCodes.NotFound,
        IpcErrorCodes.PreconditionFailed,
        IpcErrorCodes.InvalidArgument,
        IpcErrorCodes.Conflict,
        IpcErrorCodes.Timeout,
        IpcErrorCodes.PayloadTooLarge,
        IpcErrorCodes.OperationCanceled,
        IpcErrorCodes.GuiSessionNotActive,
        IpcErrorCodes.ClipboardPolicyConflict,
        IpcErrorCodes.StaleElementRef,
        IpcErrorCodes.GuiHelperUnavailable,
        IpcErrorCodes.FocusFailed,
        IpcErrorCodes.DesktopLocked,
        IpcErrorCodes.GuestElevationRequired,
        IpcErrorCodes.InternalError,
        "ExecStartFailed",
        "ExecFailed",
        "CopyFailed",
    };

    private static readonly HashSet<string> s_heavyTopLevelResponseProperties = new(StringComparer.OrdinalIgnoreCase)
    {
        "telemetry",
        "apiEvents",
        "securitySignals",
        "healthMetrics",
        "pathInspect",
        "contentBase64",
        "diagnosticsLog",
        "guiResult",
        "installedSoftwareScan",
    };

    /// <summary>
    /// Validates and allowlists error codes received from the untrusted GuestAgent so a hostile
    /// guest can never forge host control-plane codes (such as <see cref="IpcErrorCodes.ElevationRequired"/>)
    /// to trigger host UAC prompts or admin session leases.
    /// </summary>
    internal static string? SanitizeGuestErrorCode(string? rawErrorCode, string? fallbackCode = null)
    {
        if (string.IsNullOrWhiteSpace(rawErrorCode))
        {
            return fallbackCode;
        }

        string trimmed = rawErrorCode.Trim();
        if (trimmed.Length > MaxGuestErrorCodeChars)
        {
            return fallbackCode ?? IpcErrorCodes.InternalError;
        }

        if (s_allowedGuestErrorCodes.TryGetValue(trimmed, out string? canonical))
        {
            return canonical;
        }

        return fallbackCode ?? IpcErrorCodes.InternalError;
    }

    internal static void ValidateGuestControlResponseJson(ReadOnlySpan<byte> utf8Payload, string? command)
    {
        bool allowBulkContainers = command is GuestControlCommands.GetTelemetry
            or GuestControlCommands.InspectPath
            or GuestControlCommands.ExecJobControl
            or GuestControlCommands.ScanInstalledSoftware
            or GuestControlCommands.GuiCommand;

        bool allowHeavyTopLevelProperties = allowBulkContainers
            || command is GuestControlCommands.ReadFile
                or GuestControlCommands.GetDiagnostics;

        bool isTelemetry = command is GuestControlCommands.GetTelemetry;
        int maxContainers = isTelemetry
            ? MaxTelemetryJsonContainers
            : allowBulkContainers ? MaxBulkJsonContainers : MaxLightweightJsonContainers;
        int maxProperties = isTelemetry
            ? MaxTelemetryJsonProperties
            : allowBulkContainers ? MaxBulkJsonProperties : MaxLightweightJsonProperties;
        int maxArrayElements = isTelemetry
            ? MaxTelemetryArrayElements
            : allowBulkContainers ? MaxBulkArrayElements : MaxLightweightArrayElements;
        int maxTotalArrayElements = isTelemetry
            ? MaxTelemetryTotalArrayElements
            : allowBulkContainers ? MaxBulkTotalArrayElements : MaxLightweightTotalArrayElements;

        var options = new JsonReaderOptions
        {
            MaxDepth = MaxGuestJsonDepth,
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
        };

        var reader = new Utf8JsonReader(utf8Payload, options);
        int totalContainers = 0;
        int totalProperties = 0;
        int totalArrayElements = 0;
        Span<int> arrayElementCounts = stackalloc int[MaxGuestJsonDepth + 2];
        Span<bool> containerIsArray = stackalloc bool[MaxGuestJsonDepth + 2];
        int depth = 0;
        bool rejectNextHeavyTopLevelValue = false;

        try
        {
            while (reader.Read())
            {
                JsonTokenType token = reader.TokenType;

                if (rejectNextHeavyTopLevelValue)
                {
                    rejectNextHeavyTopLevelValue = false;
                    if (token != JsonTokenType.Null)
                    {
                        throw new InvalidDataException(
                            $"GuestAgent response for lightweight command '{command}' unexpectedly included a bulky payload property.");
                    }
                }

                bool isValueStart = token is JsonTokenType.StartObject
                    or JsonTokenType.StartArray
                    or JsonTokenType.String
                    or JsonTokenType.Number
                    or JsonTokenType.True
                    or JsonTokenType.False
                    or JsonTokenType.Null;

                if (isValueStart && depth > 0 && containerIsArray[depth - 1])
                {
                    int nextCount = ++arrayElementCounts[depth - 1];
                    if (nextCount > maxArrayElements)
                    {
                        throw new InvalidDataException(
                            $"GuestAgent JSON response exceeded maximum array element count ({maxArrayElements}) for command '{command ?? "unknown"}'.");
                    }

                    if (++totalArrayElements > maxTotalArrayElements)
                    {
                        throw new InvalidDataException(
                            $"GuestAgent JSON response exceeded maximum total array elements ({maxTotalArrayElements}) for command '{command ?? "unknown"}'.");
                    }
                }

                switch (token)
                {
                    case JsonTokenType.StartObject:
                    case JsonTokenType.StartArray:
                        if (++totalContainers > maxContainers)
                        {
                            throw new InvalidDataException(
                                $"GuestAgent JSON response exceeded maximum container count ({maxContainers}) for command '{command ?? "unknown"}'.");
                        }

                        if (depth >= MaxGuestJsonDepth)
                        {
                            throw new InvalidDataException(
                                $"GuestAgent JSON response exceeded maximum nesting depth ({MaxGuestJsonDepth}).");
                        }

                        containerIsArray[depth] = token == JsonTokenType.StartArray;
                        arrayElementCounts[depth] = 0;
                        depth++;
                        break;

                    case JsonTokenType.EndObject:
                    case JsonTokenType.EndArray:
                        if (depth > 0)
                        {
                            depth--;
                        }

                        break;

                    case JsonTokenType.PropertyName:
                        if (++totalProperties > maxProperties)
                        {
                            throw new InvalidDataException(
                                $"GuestAgent JSON response exceeded maximum property count ({maxProperties}) for command '{command ?? "unknown"}'.");
                        }

                        if (!allowHeavyTopLevelProperties && depth == 1)
                        {
                            string? propName = reader.GetString();
                            if (propName is not null && s_heavyTopLevelResponseProperties.Contains(propName))
                            {
                                rejectNextHeavyTopLevelValue = true;
                            }
                        }

                        break;
                }
            }
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"GuestAgent returned malformed JSON: {ex.Message}", ex);
        }
    }

    private static int GetMaxFrameSizeForGuestCommand(string? command)
    {
        return command is GuestControlCommands.GetTelemetry
            or GuestControlCommands.ReadFile
            or GuestControlCommands.GetDiagnostics
            or GuestControlCommands.InspectPath
            or GuestControlCommands.ExecJobControl
            or GuestControlCommands.ScanInstalledSoftware
            or GuestControlCommands.GuiCommand
            ? IpcFraming.MaxFrameSizeBytes
            : MaxLightweightGuestResponseBytes;
    }

    internal static async Task<GuestControlResponse?> ReceiveGuestResponseAsync(
        Stream stream,
        CancellationToken cancellationToken,
        string? command = null)
    {
        try
        {
            int maxFrameBytes = GetMaxFrameSizeForGuestCommand(command);
            GuestControlResponse? response = await IpcFraming.ReceiveValidatedAsync(
                stream,
                SandvisorIpcJsonContext.Default.GuestControlResponse,
                maxFrameBytes,
                payload => ValidateGuestControlResponseJson(payload, command),
                cancellationToken).ConfigureAwait(false);
            if (response is not null)
            {
                string? safeMessage = response.ErrorMessage is { Length: > MaxGuestErrorMessageChars }
                    ? response.ErrorMessage[..MaxGuestErrorMessageChars]
                    : response.ErrorMessage;
                string? safeErrorCode = SanitizeGuestErrorCode(response.ErrorCode);

                if (!ReferenceEquals(safeMessage, response.ErrorMessage)
                    || !string.Equals(safeErrorCode, response.ErrorCode, StringComparison.Ordinal))
                {
                    response = response with
                    {
                        ErrorMessage = safeMessage,
                        ErrorCode = safeErrorCode,
                    };
                }
            }

            return response;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            throw new IOException($"GuestAgent returned a malformed control frame: {ex.Message}", ex);
        }
    }

    public async Task<GuestAgentIdentity> PingIdentityAsync(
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

            string? safeVersion = TryNormalizeGuestAgentVersion(response.GuestAgentVersion, out string? normalizedVersion)
                ? normalizedVersion
                : null;
            string? safeInstanceId = TryNormalizeAgentInstanceId(response.AgentInstanceId, out string? normalizedInstanceId)
                ? normalizedInstanceId
                : null;

            return new GuestAgentIdentity(
                response.Success,
                safeVersion,
                response.AgentSha256,
                safeInstanceId,
                response.GuestUserProfilePath,
                response.SupportsExecStream == true,
                response.SupportsGuiAutomation == true,
                response.HasInteractiveUserSession,
                response.RdpListenerReady,
                response.InteractiveSessionDisconnected,
                response.SupportsTelemetryStream == true,
                response.SupportsApiHooking == true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return default;
        }
        catch (TimeoutException)
        {
            return default;
        }
        catch (SocketException)
        {
            return default;
        }
        catch (IOException)
        {
            return default;
        }
        catch (UnauthorizedAccessException)
        {
            return default;
        }
    }

    public Task<GuestControlResponse> SendRequestAsync(
        Guid runtimeVmId,
        GuestControlRequest request,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        return SendRequestCoreAsync(runtimeVmId, request, timeout, requireAuthentication: false, cancellationToken);
    }

    public Task<GuestControlResponse> SendGuiCommandAsync(
        Guid runtimeVmId,
        GuiCommandRequest command,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);

        return SendRequestCoreAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.GuiCommand,
                GuiCommand: command),
            timeout,
            requireAuthentication: true,
            cancellationToken);
    }

    public async Task<bool> TryPrepareGuestForSaveStateAsync(
        Guid runtimeVmId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty)
        {
            return false;
        }

        try
        {
            GuestControlResponse response = await SendRequestCoreAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.PrepareForSaveState),
                timeout,
                requireAuthentication: HasVmSessionKey(runtimeVmId),
                cancellationToken).ConfigureAwait(false);
            return response.Success;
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

    private async Task<GuestControlResponse> SendRequestCoreAsync(
        Guid runtimeVmId,
        GuestControlRequest request,
        TimeSpan? timeout,
        bool requireAuthentication,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        string? hostReqId = RollingFileLoggerProvider.CurrentRequestId;
        if (!string.IsNullOrWhiteSpace(hostReqId)
            && !string.IsNullOrWhiteSpace(request.RequestId)
            && !request.RequestId.StartsWith(hostReqId, StringComparison.Ordinal))
        {
            string shortHostReq = hostReqId.Length > 8 ? hostReqId[..8] : hostReqId;
            string shortGuestReq = request.RequestId.Length > 8 ? request.RequestId[..8] : request.RequestId;
            request = request with { RequestId = $"{shortHostReq}-{shortGuestReq}" };
        }

        TimeSpan effectiveTimeout = timeout ?? s_defaultRequestTimeout;
        long startedAt = Stopwatch.GetTimestamp();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);

        try
        {
            await using Stream stream = await ConnectControlStreamAsync(
                runtimeVmId,
                requireAuthentication,
                timeoutCts.Token).ConfigureAwait(false);

            await IpcFraming.SendAsync(
                stream,
                request,
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                timeoutCts.Token).ConfigureAwait(false);

            GuestControlResponse? response = await ReceiveGuestResponseAsync(
                stream,
                timeoutCts.Token,
                request.Command).ConfigureAwait(false);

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
        catch (Exception ex) when (ex is SocketException or IOException or UnauthorizedAccessException)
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

            if (!response.Success || string.IsNullOrWhiteSpace(response.DiagnosticsLog))
            {
                return null;
            }

            return TruncateDiagnosticsLog(response.DiagnosticsLog, MaxDiagnosticsChars);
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
        catch (UnauthorizedAccessException)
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
        bool useVirtualPlan9Auth = false,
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
                Plan9Port: plan9Port,
                UseVirtualPlan9Auth: useVirtualPlan9Auth),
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

    public async Task<GuestActiveProcessProbeResult> ProbeActiveProcessesAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetActiveProcesses),
                s_pingTimeout,
                cancellationToken).ConfigureAwait(false);

            if (!response.Success)
            {
                return new GuestActiveProcessProbeResult(
                    response,
                    GuestProbeFailureKind.ProtocolError,
                    response.ErrorMessage ?? "GuestAgent returned an unsuccessful GetActiveProcesses response.");
            }

            if (!TryNormalizeAgentInstanceId(response.AgentInstanceId, out _))
            {
                return new GuestActiveProcessProbeResult(
                    response,
                    GuestProbeFailureKind.ProtocolError,
                    "GuestAgent returned a malformed AgentInstanceId.");
            }

            return new GuestActiveProcessProbeResult(response, GuestProbeFailureKind.None);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (UnauthorizedAccessException ex)
        {
            return new GuestActiveProcessProbeResult(null, GuestProbeFailureKind.Sva1MacMismatch, ex.Message);
        }
        catch (SocketException ex)
        {
            return new GuestActiveProcessProbeResult(null, GuestProbeFailureKind.HvSocketConnectFailed, ex.Message);
        }
        catch (TimeoutException ex)
        {
            return new GuestActiveProcessProbeResult(null, GuestProbeFailureKind.TimeoutOrFrozen, ex.Message);
        }
        catch (OperationCanceledException ex)
        {
            return new GuestActiveProcessProbeResult(null, GuestProbeFailureKind.TimeoutOrFrozen, ex.Message);
        }
        catch (IOException ex)
        {
            return new GuestActiveProcessProbeResult(null, GuestProbeFailureKind.ProtocolError, ex.Message);
        }
    }

    public async Task<GuestControlResponse?> TryGetActiveProcessesAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestActiveProcessProbeResult result = await ProbeActiveProcessesAsync(runtimeVmId, cancellationToken)
                .ConfigureAwait(false);
            return result.Response;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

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

    public async Task<GuestTelemetryBatch?> GetTelemetryAsync(
        Guid runtimeVmId,
        long afterSequence,
        long? afterProcessRevision = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.GetTelemetry,
                    AfterSequence: afterSequence,
                    AfterProcessRevision: afterProcessRevision),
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
        catch (UnauthorizedAccessException)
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
        bool? enableApiHooking = null,
        IReadOnlyList<string>? watchServiceNames = null,
        IReadOnlyList<string>? watchScheduledTaskNames = null,
        IReadOnlyList<string>? watchPersistentPaths = null,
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
                    DebugLoggingEnabled: debugLoggingEnabled,
                    EnableApiHooking: enableApiHooking,
                    WatchServiceNames: watchServiceNames is { Count: > 0 } ? watchServiceNames : null,
                    WatchScheduledTaskNames: watchScheduledTaskNames is { Count: > 0 } ? watchScheduledTaskNames : null,
                    WatchPersistentPaths: watchPersistentPaths is { Count: > 0 } ? watchPersistentPaths : null),
                s_telemetryTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SocketException or IOException or UnauthorizedAccessException)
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
        catch (UnauthorizedAccessException)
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
        SoftwareTemplateRecord? template = null,
        BaseImageRecord? baseImage = null,
        CancellationToken cancellationToken = default)
    {
        string? tunnelExecutablePath = enabled
            ? BaseImageBuilder.ResolveGuestVpnTunnelExecutablePath(template, baseImage)
            : null;
        string? adapterName = enabled
            ? BaseImageBuilder.ResolveGuestVpnAdapterName(template, baseImage)
            : null;

        GuestControlResponse response = await SendRequestAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ConfigureVpnTunnel,
                VpnTunnelEnabled: enabled,
                VpnMtu: enabled ? mtu : null,
                VpnTunnelExecutablePath: tunnelExecutablePath,
                VpnAdapterName: adapterName),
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
        SoftwareTemplateRecord? template = null,
        BaseImageRecord? baseImage = null,
        CancellationToken cancellationToken = default)
    {
        if (runtimeVmId == Guid.Empty)
        {
            throw new ArgumentException("Runtime VM ID must be non-empty.", nameof(runtimeVmId));
        }

        string guestTunnelExecutablePath = BaseImageBuilder.ResolveGuestVpnTunnelExecutablePath(template, baseImage);
        string guestVpnDirectory = Path.GetDirectoryName(guestTunnelExecutablePath)
            ?? BaseImageBuilder.ResolveGuestVpnDirectory(template, baseImage);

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
                SupportsApiHooking: identity.SupportsApiHooking);
        }

        if (string.IsNullOrWhiteSpace(hostSha256) || !File.Exists(hostAgentPath))
        {
            LogHostAgentBinaryMissing(effectiveLogger, vmGuid, hostAgentPath);
            return new GuestAgentUpgradeResult(
                UpToDate: false,
                AgentInstanceId: identity.AgentInstanceId,
                GuestUserProfilePath: identity.GuestUserProfilePath,
                SupportsTelemetryStream: identity.SupportsTelemetryStream,
                SupportsApiHooking: identity.SupportsApiHooking);
        }

        string oldVersion = TryNormalizeGuestAgentVersion(currentVersion, out string? safeOldVersion)
            && !string.IsNullOrEmpty(safeOldVersion)
                ? safeOldVersion
                : "unknown";
        string guestExePath = BaseImageBuilder.ResolveGuestAgentExecutablePath(template, baseImage);
        string guestSvcName = BaseImageBuilder.ResolveGuestAgentServiceName(template, baseImage);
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
                        SupportsApiHooking: identity.SupportsApiHooking);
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
                    SupportsApiHooking: identity.SupportsApiHooking);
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
                        SupportsApiHooking: upgradedIdentity.SupportsApiHooking);
                }
            }

            LogGuestUpgradeTimeout(effectiveLogger, vmGuid, oldVersion, ExpectedGuestAgentVersion);
            return new GuestAgentUpgradeResult(
                UpToDate: false,
                AgentInstanceId: identity.AgentInstanceId,
                GuestUserProfilePath: identity.GuestUserProfilePath,
                SupportsTelemetryStream: identity.SupportsTelemetryStream,
                SupportsApiHooking: identity.SupportsApiHooking);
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
                SupportsApiHooking: identity.SupportsApiHooking);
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
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public async Task SendFileAsync(
        Guid runtimeVmId,
        string hostFilePath,
        string guestDestinationPath,
        bool grantUserAccess = true,
        CallerIdentityInfo? caller = null,
        string? dataRootPath = null,
        Action<CopiedInBaselineFile>? onFileCopied = null,
        Action<long, long>? onProgress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationPath);

        long fileLength;
        DateTime lastWriteTimeUtc;
        FileStream fileStream;
        if (caller is not null)
        {
            (SafeFileHandle pinnedHandle, string finalPath, long len, DateTime writeUtc, _, _) =
                PipeSecurityHelper.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, hostFilePath);
            fileLength = len;
            lastWriteTimeUtc = writeUtc;
            try
            {
                // Re-evaluate HostPathMappingPolicy against canonical finalPath to defeat ancestor NTFS junctions/symlinks.
                string? callerProfile = PipeSecurityHelper.TryResolveCallerUserProfileDirectory(caller);
                HostPathPolicyEvaluation finalPolicy = HostPathMappingPolicy.Evaluate(
                    finalPath,
                    isFile: true,
                    FileDeliveryMode.Copy,
                    dataRootPath: dataRootPath,
                    callerUserProfilePath: callerProfile);
                if (finalPolicy.IsBlocked)
                {
                    throw new UnauthorizedAccessException(
                        finalPolicy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalPath));
                }

                fileStream = new FileStream(pinnedHandle, FileAccess.Read, FileTransferChunkBytes, isAsync: false);
            }
            catch
            {
                pinnedHandle.Dispose();
                throw;
            }
        }
        else
        {
            fileStream = new FileStream(
                hostFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: FileTransferChunkBytes,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            fileLength = fileStream.Length;
            lastWriteTimeUtc = File.GetLastWriteTimeUtc(hostFilePath);
        }

        long bytesCopied = 0;
        string sha256Hex;
        await using (fileStream)
        {
            onProgress?.Invoke(0, fileLength);
            sha256Hex = await SendFileFromStreamAsync(
                runtimeVmId,
                fileStream,
                guestDestinationPath,
                grantUserAccess,
                lastWriteTimeUtcTicks: lastWriteTimeUtc > DateTime.UnixEpoch ? lastWriteTimeUtc.Ticks : null,
                onBytesWritten: chunkBytes =>
                {
                    bytesCopied += chunkBytes;
                    onProgress?.Invoke(bytesCopied, Math.Max(fileLength, bytesCopied));
                },
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }

        onProgress?.Invoke(bytesCopied, bytesCopied);
        onFileCopied?.Invoke(new CopiedInBaselineFile(guestDestinationPath, bytesCopied, lastWriteTimeUtc, sha256Hex));
    }

    public async Task<string> SendFileFromStreamAsync(
        Guid runtimeVmId,
        Stream sourceStream,
        string guestDestinationPath,
        bool grantUserAccess = true,
        long? lastWriteTimeUtcTicks = null,
        bool skipFlush = false,
        bool skipAclUpdate = false,
        Action<int>? onBytesWritten = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationPath);

        long startedAt = Stopwatch.GetTimestamp();
        long totalLength = 0;

        try
        {
            // Stream all chunks over ONE persistent HvSocket connection to avoid per-chunk handshakes.
            await using Stream stream = await ConnectControlStreamAsync(
                runtimeVmId,
                cancellationToken).ConfigureAwait(false);

            (long writtenLength, string sha256Hex) = await SendFileOverControlStreamAsync(
                stream,
                sourceStream,
                guestDestinationPath,
                grantUserAccess,
                lastWriteTimeUtcTicks,
                skipFlush,
                skipAclUpdate,
                onBytesWritten: onBytesWritten,
                cancellationToken).ConfigureAwait(false);
            totalLength = writtenLength;

            if (_logger.IsEnabled(LogLevel.Debug))
            {
                double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
                LogSendFileCompleted(_logger, runtimeVmId, guestDestinationPath, totalLength, elapsedMs);
            }

            return sha256Hex;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
        {
            LogSendFileFailed(_logger, runtimeVmId, guestDestinationPath, totalLength, ex);
            throw;
        }
    }

    public async Task<long?> TryGetGuestVolumeFreeBytesAsync(
        Guid runtimeVmId,
        string guestPath,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.GetVolumeFreeBytes,
                    DestinationPath: guestPath),
                s_pingTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success ? response.FreeBytes : null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SocketException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public async Task TryCleanupPartialGuestPathBestEffortAsync(
        Guid runtimeVmId,
        string guestPath)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return;
        }

        try
        {
            _ = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.CleanupPartialPath,
                    DestinationPath: guestPath),
                s_defaultRequestTimeout,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SocketException or IOException or UnauthorizedAccessException)
        {
            // Best-effort partial cleanup after canceled/failed directory copy.
        }
    }

    public async Task SendDirectoryAsync(
        Guid runtimeVmId,
        string hostDirectoryPath,
        string guestDestinationRoot,
        string sandboxDisplayName,
        CallerIdentityInfo caller,
        string? dataRootPath = null,
        string? callerUserProfilePath = null,
        Action<int, int, long, long>? onProgress = null,
        Action<CopiedInBaselineFile>? onFileCopied = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostDirectoryPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationRoot);
        ArgumentNullException.ThrowIfNull(caller);

        SafeKernelHandle? callerToken = null;
        bool hasCallerToken = PipeSecurityHelper.TryOpenVerifiedCallerPrimaryToken(caller, out SafeKernelHandle openedToken);
        if (hasCallerToken && !openedToken.IsInvalid)
        {
            callerToken = openedToken;
        }
        else
        {
            openedToken.Dispose();
            if (caller.RunImpersonated is not null)
            {
                throw new UnauthorizedAccessException(
                    "Unable to verify caller identity token for recursive host directory copy.");
            }
        }

        using (callerToken)
        {
            (SafeFileHandle rootDirHandle, string finalRootPath) =
                PipeSecurityHelper.OpenDirectoryHandleLockedNoReparseAsCaller(
                    caller,
                    hostDirectoryPath,
                    requireWriteAccess: false,
                    callerPrimaryToken: callerToken);

            using (rootDirHandle)
            {
                HostPathPolicyEvaluation rootPolicy = HostPathMappingPolicy.Evaluate(
                    finalRootPath,
                    isFile: false,
                    FileDeliveryMode.Copy,
                    dataRootPath: dataRootPath,
                    callerUserProfilePath: callerUserProfilePath);
                if (rootPolicy.IsBlocked)
                {
                    throw new UnauthorizedAccessException(
                        rootPolicy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalRootPath));
                }

                List<string> relativeDirs = [];
                List<(string HostPath, string RelativePath, long Length)> filesToCopy = [];
                long totalBytes = 0;

                EnumerateDirectoryTreeForCopy(
                    caller,
                    callerToken,
                    finalRootPath,
                    relativeDirs,
                    filesToCopy,
                    out totalBytes,
                    cancellationToken);

                int totalFiles = filesToCopy.Count;
                onProgress?.Invoke(0, totalFiles, 0, totalBytes);

                long? guestFreeBytes = await TryGetGuestVolumeFreeBytesAsync(
                    runtimeVmId,
                    guestDestinationRoot,
                    cancellationToken).ConfigureAwait(false);
                long requiredBytes = totalBytes + GuestCopyFreeSpaceSafetyMarginBytes;
                if (guestFreeBytes.HasValue && guestFreeBytes.Value < requiredBytes)
                {
                    string folderLabel = Path.GetFileName(Path.TrimEndingDirectorySeparator(finalRootPath));
                    if (string.IsNullOrWhiteSpace(folderLabel))
                    {
                        folderLabel = finalRootPath;
                    }

                    throw new IOException(SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientGuestSpace",
                        sandboxDisplayName,
                        folderLabel,
                        FormatByteCountForError(requiredBytes),
                        FormatByteCountForError(guestFreeBytes.Value)));
                }

                bool startedGuestWrites = false;
                try
                {
                    await using Stream stream = await ConnectControlStreamAsync(
                        runtimeVmId,
                        cancellationToken).ConfigureAwait(false);

                    // Prepare root folder + single inherited user ACL + all nested/empty directories.
                    bool streamingSupported = await TryPrepareDirectoryTreeOverStreamAsync(
                        stream,
                        guestDestinationRoot,
                        relativeDirs,
                        cancellationToken).ConfigureAwait(false);
                    startedGuestWrites = true;

                    long bytesCopied = 0;
                    int filesCompleted = 0;
                    long lastProgressTick = Environment.TickCount64;

                    for (int i = 0; i < filesToCopy.Count; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        (string hostFilePath, string relFilePath, _) = filesToCopy[i];
                        string guestFilePath = Path.Combine(guestDestinationRoot, relFilePath);

                        (SafeFileHandle pinnedHandle, string finalFilePath, long liveLength, DateTime lastWriteUtc, _, _) =
                            PipeSecurityHelper.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(
                                caller,
                                hostFilePath,
                                callerToken);

                        using (pinnedHandle)
                        {
                            if (!HostPathMappingPolicy.IsSameOrDescendant(finalFilePath, finalRootPath))
                            {
                                throw new UnauthorizedAccessException(
                                    $"File '{hostFilePath}' resolved outside source directory '{finalRootPath}'.");
                            }

                            await using var fileStream = new FileStream(
                                pinnedHandle,
                                FileAccess.Read,
                                FileTransferChunkBytes,
                                isAsync: false);

                            (long written, string sha256Hex) = await SendFileOverControlStreamAsync(
                                stream,
                                fileStream,
                                guestFilePath,
                                grantUserAccess: !streamingSupported,
                                lastWriteTimeUtcTicks: lastWriteUtc > DateTime.UnixEpoch ? lastWriteUtc.Ticks : null,
                                skipFlush: streamingSupported,
                                skipAclUpdate: streamingSupported,
                                onBytesWritten: chunkBytes =>
                                {
                                    bytesCopied += chunkBytes;
                                    long now = Environment.TickCount64;
                                    if (now - lastProgressTick >= 150)
                                    {
                                        lastProgressTick = now;
                                        onProgress?.Invoke(filesCompleted, totalFiles, bytesCopied, Math.Max(totalBytes, bytesCopied));
                                    }
                                },
                                cancellationToken: cancellationToken).ConfigureAwait(false);

                            filesCompleted++;
                            onFileCopied?.Invoke(new CopiedInBaselineFile(guestFilePath, written, lastWriteUtc, sha256Hex));
                            onProgress?.Invoke(filesCompleted, totalFiles, bytesCopied, Math.Max(totalBytes, bytesCopied));
                        }
                    }

                    onProgress?.Invoke(filesCompleted, totalFiles, bytesCopied, Math.Max(totalBytes, bytesCopied));
                }
                catch
                {
                    if (startedGuestWrites)
                    {
                        await TryCleanupPartialGuestPathBestEffortAsync(runtimeVmId, guestDestinationRoot)
                            .ConfigureAwait(false);
                    }

                    throw;
                }
            }
        }
    }

    private static void EnumerateDirectoryTreeForCopy(
        CallerIdentityInfo caller,
        SafeKernelHandle? callerToken,
        string canonicalRoot,
        List<string> relativeDirectories,
        List<(string HostPath, string RelativePath, long Length)> files,
        out long totalBytes,
        CancellationToken cancellationToken)
    {
        long accumulatedBytes = 0;
        var enumOptions = new EnumerationOptions
        {
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
        };

        var stack = new Stack<(string FullDir, string RelDir, int Depth)>();
        stack.Push((canonicalRoot, string.Empty, 0));

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            (string currentDir, string currentRel, int depth) = stack.Pop();

            (List<string> childDirs, List<(string Path, long Length)> childFiles) = PipeSecurityHelper.RunWithCallerToken(
                caller,
                callerToken,
                () =>
                {
                    var dirs = new List<string>();
                    var fList = new List<(string, long)>();

                    foreach (string subDir in Directory.EnumerateDirectories(currentDir, "*", enumOptions))
                    {
                        dirs.Add(subDir);
                    }

                    foreach (string file in Directory.EnumerateFiles(currentDir, "*", enumOptions))
                    {
                        var fi = new FileInfo(file);
                        fList.Add((file, Math.Max(0L, fi.Length)));
                    }

                    return (dirs, fList);
                });

            for (int i = 0; i < childFiles.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string fileName = Path.GetFileName(childFiles[i].Path);
                string relFile = string.IsNullOrEmpty(currentRel)
                    ? fileName
                    : Path.Combine(currentRel, fileName);
                files.Add((childFiles[i].Path, relFile, childFiles[i].Length));
                accumulatedBytes += childFiles[i].Length;
            }

            if (depth < MaxDirectoryCopyDepth)
            {
                for (int i = 0; i < childDirs.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string dirName = Path.GetFileName(Path.TrimEndingDirectorySeparator(childDirs[i]));
                    if (string.IsNullOrEmpty(dirName))
                    {
                        continue;
                    }

                    string relSub = string.IsNullOrEmpty(currentRel)
                        ? dirName
                        : Path.Combine(currentRel, dirName);
                    relativeDirectories.Add(relSub);
                    stack.Push((childDirs[i], relSub, depth + 1));
                }
            }
        }

        totalBytes = accumulatedBytes;
    }

    private static async Task<bool> TryPrepareDirectoryTreeOverStreamAsync(
        Stream stream,
        string guestDestinationRoot,
        List<string> relativeDirectories,
        CancellationToken cancellationToken)
    {
        int total = relativeDirectories.Count;
        int offset = 0;

        do
        {
            int count = Math.Min(MaxPrepareDirectoryBatchSize, total - offset);
            IReadOnlyList<string>? batch = count > 0
                ? relativeDirectories.GetRange(offset, count)
                : null;

            var request = new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.PrepareDirectoryCopy,
                DestinationPath: guestDestinationRoot,
                GrantUserAccess: true,
                RelativeDirectories: batch);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(s_defaultRequestTimeout);

            await IpcFraming.SendAsync(
                stream,
                request,
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                timeoutCts.Token).ConfigureAwait(false);

            GuestControlResponse? response = await ReceiveGuestResponseAsync(
                stream,
                timeoutCts.Token,
                request.Command).ConfigureAwait(false);

            if (response is null)
            {
                throw new IOException("GuestAgent closed control channel during PrepareDirectoryCopy.");
            }

            if (!response.Success)
            {
                if (offset == 0
                    && response.ErrorMessage is not null
                    && response.ErrorMessage.Contains("Unsupported guest control command", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                throw new IOException(
                    $"GuestAgent failed to prepare directory '{guestDestinationRoot}': {response.ErrorMessage}");
            }

            offset += count;
        }
        while (offset < total);

        return true;
    }

    private static async Task<(long BytesWritten, string Sha256Hex)> SendFileOverControlStreamAsync(
        Stream stream,
        Stream sourceStream,
        string guestDestinationPath,
        bool grantUserAccess,
        long? lastWriteTimeUtcTicks,
        bool skipFlush,
        bool skipAclUpdate,
        Action<int>? onBytesWritten,
        CancellationToken cancellationToken)
    {
        long totalLength = sourceStream.Length;
        byte[] buffer = new byte[Math.Min(FileTransferChunkBytes, (int)Math.Max(1L, totalLength))];
        long offset = 0;
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        do
        {
            int bytesRead = await sourceStream
                .ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)
                .ConfigureAwait(false);

            if (bytesRead > 0)
            {
                sha256.AppendData(buffer, 0, bytesRead);
            }

            bool isFinal = offset + bytesRead >= totalLength || bytesRead == 0;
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
                GrantUserAccess: grantUserAccess,
                LastWriteTimeUtcTicks: isFinal ? lastWriteTimeUtcTicks : null,
                SkipFlush: skipFlush,
                SkipAclUpdate: skipAclUpdate);

            using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

            await IpcFraming.SendAsync(
                stream,
                chunkRequest,
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                chunkTimeoutCts.Token).ConfigureAwait(false);

            GuestControlResponse? response = await ReceiveGuestResponseAsync(
                stream,
                chunkTimeoutCts.Token,
                GuestControlCommands.ReceiveFile).ConfigureAwait(false);

            if (response is null || !response.Success)
            {
                throw new IOException(
                    $"GuestAgent failed to receive file chunk for '{guestDestinationPath}' at offset {offset}: {response?.ErrorMessage ?? "Connection closed."}");
            }

            offset += bytesRead;
            if (bytesRead > 0)
            {
                onBytesWritten?.Invoke(bytesRead);
            }

            if (isFinal)
            {
                break;
            }
        }
        while (offset < totalLength);

        return (offset, Convert.ToHexStringLower(sha256.GetHashAndReset()));
    }

    private static string FormatByteCountForError(long bytes)
    {
        if (bytes >= 1024L * 1024L * 1024L)
        {
            return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB");
        }

        if (bytes >= 1024L * 1024L)
        {
            return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0):F1} MB");
        }

        if (bytes >= 1024L)
        {
            return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KB");
        }

        return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes} B");
    }

    public async Task ReadFileAsync(
        Guid runtimeVmId,
        string guestFilePath,
        string hostDestinationPath,
        bool deleteAfterRead = false,
        long? maxBytes = null,
        TimeSpan? overallTimeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(hostDestinationPath);

        string fullDestinationPath = Path.GetFullPath(hostDestinationPath);
        EnsureHostFreeSpaceReserve(fullDestinationPath, MinHostFreeDiskReserveBytes);

        string? parentDirectory = Path.GetDirectoryName(fullDestinationPath);
        if (!string.IsNullOrWhiteSpace(parentDirectory))
        {
            Directory.CreateDirectory(parentDirectory);
        }

        string tempPath = fullDestinationPath + $".{Guid.NewGuid():N}.tmp";

        try
        {
            await using (var fileStream = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: FileTransferChunkBytes,
                FileOptions.Asynchronous))
            {
                await ReadFileToStreamAsync(
                    runtimeVmId,
                    guestFilePath,
                    fileStream,
                    deleteAfterRead,
                    maxBytes,
                    overallTimeout,
                    onPeriodicFreeSpaceCheck: () => EnsureHostFreeSpaceReserve(fullDestinationPath, MinHostFreeDiskReserveBytes),
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempPath, fullDestinationPath, overwrite: true);
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath);
            throw;
        }
    }

    public async Task ReadFileToStreamAsync(
        Guid runtimeVmId,
        string guestFilePath,
        Stream destinationStream,
        bool deleteAfterRead = false,
        long? maxBytes = null,
        TimeSpan? overallTimeout = null,
        Action? onPeriodicFreeSpaceCheck = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);
        ArgumentNullException.ThrowIfNull(destinationStream);

        long effectiveMaxBytes = maxBytes ?? DefaultMaxReadFileBytes;
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(effectiveMaxBytes, nameof(maxBytes));

        TimeSpan effectiveOverallTimeout = overallTimeout ?? s_defaultReadFileOverallTimeout;
        using var overallCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        overallCts.CancelAfter(effectiveOverallTimeout);

        long startedAt = Stopwatch.GetTimestamp();
        long totalReadBytes = 0;

        try
        {
            await using Stream stream = await ConnectControlStreamAsync(
                runtimeVmId,
                overallCts.Token).ConfigureAwait(false);

            long offset = 0;
            long nextFreeSpaceCheckAt = FreeSpaceCheckIntervalBytes;

            while (true)
            {
                overallCts.Token.ThrowIfCancellationRequested();

                int requestedChunkBytes = (int)Math.Min(FileTransferChunkBytes, effectiveMaxBytes - offset + 1);
                var chunkRequest = new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.ReadFile,
                    FilePath: guestFilePath,
                    FileOffset: offset,
                    MaxChunkBytes: Math.Max(1, Math.Min(FileTransferChunkBytes, requestedChunkBytes)),
                    DeleteAfterRead: deleteAfterRead);

                using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(overallCts.Token);
                chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

                await IpcFraming.SendAsync(
                    stream,
                    chunkRequest,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                GuestControlResponse? response = await ReceiveGuestResponseAsync(
                    stream,
                    chunkTimeoutCts.Token,
                    GuestControlCommands.ReadFile).ConfigureAwait(false);

                if (response is null || !response.Success)
                {
                    throw new IOException(
                        $"GuestAgent failed to read guest file '{guestFilePath}' at offset {offset}: {response?.ErrorMessage ?? "Connection closed."}");
                }

                byte[] chunk = DecodeValidatedReadChunk(response.ContentBase64, guestFilePath);

                if (chunk.Length > 0)
                {
                    if (offset + chunk.Length > effectiveMaxBytes)
                    {
                        throw new IOException(
                            $"Guest file '{guestFilePath}' exceeded the maximum allowed transfer limit ({effectiveMaxBytes} bytes).");
                    }

                    if (onPeriodicFreeSpaceCheck is not null && offset + chunk.Length >= nextFreeSpaceCheckAt)
                    {
                        onPeriodicFreeSpaceCheck();
                        nextFreeSpaceCheckAt = offset + chunk.Length + FreeSpaceCheckIntervalBytes;
                    }

                    await destinationStream.WriteAsync(chunk, overallCts.Token).ConfigureAwait(false);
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
            await destinationStream.FlushAsync(overallCts.Token).ConfigureAwait(false);

            if (_logger.IsEnabled(LogLevel.Debug))
            {
                double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
                LogReadFileCompleted(_logger, runtimeVmId, guestFilePath, totalReadBytes, elapsedMs);
            }
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            LogReadFileFailed(_logger, runtimeVmId, guestFilePath, ex);
            throw new TimeoutException(
                $"Reading guest file '{guestFilePath}' timed out after {effectiveOverallTimeout.TotalSeconds:F1}s.",
                ex);
        }
        catch (Exception ex)
        {
            if (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                LogReadFileFailed(_logger, runtimeVmId, guestFilePath, ex);
            }

            throw;
        }
    }

    internal static string TruncateDiagnosticsLog(string rawLog, int maxChars = MaxDiagnosticsChars)
    {
        if (string.IsNullOrEmpty(rawLog) || rawLog.Length <= maxChars)
        {
            return rawLog;
        }

        const string Marker = "\n[... truncated oversized guest diagnostics log ...]\n";
        int remaining = Math.Max(0, maxChars - Marker.Length);
        if (remaining == 0)
        {
            return Marker.Trim();
        }

        // Preserve both the head (runtime header, subsystem snapshot, pinned startup log)
        // and the latest tail entries when capping rogue oversized guest responses.
        int headChars = Math.Min(64 * 1024, remaining / 4);
        int tailChars = remaining - headChars;
        return string.Concat(rawLog.AsSpan(0, headChars), Marker, rawLog.AsSpan(rawLog.Length - tailChars));
    }

    internal static byte[] DecodeValidatedReadChunk(string? contentBase64, string guestFilePath)
    {
        if (string.IsNullOrEmpty(contentBase64))
        {
            return [];
        }

        int maxBase64Length = ((FileTransferChunkBytes + 2) / 3) * 4 + 16;
        if (contentBase64.Length > maxBase64Length)
        {
            throw new InvalidDataException(
                $"GuestAgent returned an oversized read chunk ({contentBase64.Length} Base64 chars) for '{guestFilePath}'.");
        }

        byte[] chunk;
        try
        {
            chunk = Convert.FromBase64String(contentBase64);
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException(
                $"GuestAgent returned malformed Base64 file data for '{guestFilePath}'.",
                ex);
        }

        if (chunk.Length > FileTransferChunkBytes)
        {
            throw new InvalidDataException(
                $"GuestAgent returned an oversized read chunk ({chunk.Length} bytes > {FileTransferChunkBytes}) for '{guestFilePath}'.");
        }

        return chunk;
    }

    internal static void EnsureHostFreeSpaceReserve(string destinationPath, long minimumReserveBytes)
    {
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(destinationPath));
            if (string.IsNullOrWhiteSpace(root))
            {
                return;
            }

            var drive = new DriveInfo(root);
            if (drive.IsReady && drive.AvailableFreeSpace < minimumReserveBytes)
            {
                throw new IOException(
                    $"Insufficient free disk space on host drive '{drive.Name}' (available {drive.AvailableFreeSpace} bytes, required reserve {minimumReserveBytes} bytes).");
            }
        }
        catch (Exception ex) when (ex is ArgumentException or DriveNotFoundException or UnauthorizedAccessException)
        {
            // Non-drive paths (e.g., UNC) or transient drive-info error: proceed without blocking.
        }
    }

    public Task<Stream> OpenAuthenticatedControlStreamAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        return ConnectControlStreamAsync(runtimeVmId, requireAuthentication: true, cancellationToken);
    }

    public Task<Stream> OpenTelemetryStreamAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken = default)
    {
        return OpenTelemetryStreamAsync(
            runtimeVmId,
            afterSequence: 0,
            afterProcessRevision: null,
            cancellationToken);
    }

    public async Task<Stream> OpenTelemetryStreamAsync(
        Guid runtimeVmId,
        long afterSequence,
        long? afterProcessRevision = null,
        CancellationToken cancellationToken = default)
    {
        Stream stream = await ConnectControlStreamAsync(
            runtimeVmId,
            requireAuthentication: true,
            cancellationToken).ConfigureAwait(false);
        try
        {
            var request = new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.TelemetryStream,
                AfterSequence: afterSequence > 0 ? afterSequence : null,
                AfterProcessRevision: afterProcessRevision);
            await IpcFraming.SendAsync(
                stream,
                request,
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                cancellationToken).ConfigureAwait(false);
            return stream;
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public Task<GuestControlResponse> ExecJobControlAsync(
        Guid runtimeVmId,
        ExecJobControlRequest jobControlRequest,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(jobControlRequest);

        return SendRequestCoreAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ExecJobControl,
                ExecJobControl: jobControlRequest),
            timeout ?? s_defaultRequestTimeout,
            requireAuthentication: true,
            cancellationToken);
    }

    public Task<GuestControlResponse> InspectGuestPathAsync(
        Guid runtimeVmId,
        string guestPath,
        bool enumerateChildren,
        int maxDepth,
        int maxEntries,
        IReadOnlyList<string>? excludedGuestPrefixes,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestPath);

        return SendRequestCoreAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.InspectPath,
                FilePath: guestPath,
                EnumerateChildren: enumerateChildren,
                MaxInspectDepth: maxDepth,
                MaxInspectEntries: maxEntries,
                ExcludedGuestPrefixes: excludedGuestPrefixes),
            s_defaultRequestTimeout,
            requireAuthentication: true,
            cancellationToken);
    }

    public async Task<GuestWinGetReadyResult> EnsureWinGetReadyAsync(
        Guid runtimeVmId,
        GuestWinGetBootstrapRequest bootstrapRequest,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bootstrapRequest);

        GuestControlResponse response = await SendRequestCoreAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.EnsureWinGetReady,
                WinGetBootstrap: bootstrapRequest),
            s_wingetBootstrapTimeout,
            requireAuthentication: true,
            cancellationToken).ConfigureAwait(false);

        if (response.WinGetReady is not null)
        {
            return response.WinGetReady with
            {
                WingetExecutablePath = TruncateGuestString(response.WinGetReady.WingetExecutablePath, 512),
                WingetVersion = TruncateGuestString(response.WinGetReady.WingetVersion, 64),
                DiagnosticMessage = TruncateGuestString(response.WinGetReady.DiagnosticMessage, 4096),
            };
        }

        return new GuestWinGetReadyResult(
            IsReady: response.Success,
            DiagnosticMessage: TruncateGuestString(response.ErrorMessage, 4096));
    }

    public async Task<GuestSoftwareOpResult> RunWinGetPackageOpAsync(
        Guid runtimeVmId,
        GuestSoftwareOpRequest operationRequest,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operationRequest);

        GuestControlResponse response = await SendRequestCoreAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.RunWinGetPackageOp,
                SoftwareOp: operationRequest),
            s_wingetPackageOpTimeout,
            requireAuthentication: true,
            cancellationToken).ConfigureAwait(false);

        if (response.SoftwareOpResult is not null)
        {
            return response.SoftwareOpResult with
            {
                WingetId = operationRequest.WingetId,
                Kind = operationRequest.Kind,
                InstalledVersion = TruncateGuestString(response.SoftwareOpResult.InstalledVersion, 64),
                ErrorCode = TruncateGuestString(response.SoftwareOpResult.ErrorCode, 64),
                DiagnosticTail = TruncateGuestString(response.SoftwareOpResult.DiagnosticTail, 4096),
            };
        }

        return new GuestSoftwareOpResult(
            WingetId: operationRequest.WingetId,
            Kind: operationRequest.Kind,
            Succeeded: response.Success,
            ExitCode: response.Success ? 0 : -1,
            ErrorCode: TruncateGuestString(response.ErrorCode, 64),
            DiagnosticTail: TruncateGuestString(response.ErrorMessage, 4096));
    }

    private static string? TruncateGuestString(string? value, int maxChars)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value;
        }

        return value.Length <= maxChars ? value : value[..maxChars];
    }

    public async Task<GuestInstalledSoftwareScanResult?> ScanInstalledSoftwareAsync(
        Guid runtimeVmId,
        GuestSoftwareScanRequest scanRequest,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scanRequest);

        GuestControlResponse response = await SendRequestCoreAsync(
            runtimeVmId,
            new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ScanInstalledSoftware,
                SoftwareScan: scanRequest),
            s_softwareScanTimeout,
            requireAuthentication: true,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            return null;
        }

        return response.InstalledSoftwareScan;
    }

    public async Task<(string ResolvedGuestPath, long BytesWritten, string Sha256Hex)> SendPinnedFileOverStreamWithGuardsAsync(
        Stream controlStream,
        FileStream sourceStream,
        string guestDestinationPath,
        bool failIfExists,
        bool grantUserAccess,
        IReadOnlyList<string>? excludedGuestPrefixes,
        long? lastWriteTimeUtcTicks,
        long? maxBytes = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(controlStream);
        ArgumentNullException.ThrowIfNull(sourceStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationPath);

        byte[] buffer = new byte[FileTransferChunkBytes];
        long offset = 0;
        string resolvedPath = guestDestinationPath;
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        while (true)
        {
            int read = await sourceStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);

            if (maxBytes.HasValue && offset + read > maxBytes.Value)
            {
                throw new GuestControlErrorException(
                    IpcErrorCodes.PreconditionFailed,
                    $"Transfer size for '{guestDestinationPath}' exceeded the maximum allowed limit ({maxBytes.Value} bytes).");
            }

            if (read > 0)
            {
                sha256.AppendData(buffer, 0, read);
            }

            bool isFinal = read == 0
                || (sourceStream.CanSeek ? offset + read >= sourceStream.Length : read < buffer.Length);
            string base64 = read > 0 ? Convert.ToBase64String(buffer, 0, read) : string.Empty;

            var chunkReq = new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ReceiveFile,
                DestinationPath: guestDestinationPath,
                ContentBase64: base64,
                IsFinalChunk: isFinal,
                FileOffset: offset,
                GrantUserAccess: grantUserAccess,
                LastWriteTimeUtcTicks: lastWriteTimeUtcTicks,
                SkipFlush: !isFinal,
                SkipAclUpdate: !grantUserAccess,
                RejectReparsePoints: true,
                FailIfExists: offset == 0 && failIfExists,
                ExcludedGuestPrefixes: excludedGuestPrefixes);

            using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

            GuestControlResponse? response;
            try
            {
                await IpcFraming.SendAsync(
                    controlStream,
                    chunkReq,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                response = await ReceiveGuestResponseAsync(
                    controlStream,
                    chunkTimeoutCts.Token,
                    GuestControlCommands.ReceiveFile).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException(
                    $"Timed out writing '{guestDestinationPath}' to GuestAgent.",
                    ex);
            }

            if (response is null)
            {
                throw new IOException($"GuestAgent closed control channel while writing '{guestDestinationPath}'.");
            }

            if (!response.Success)
            {
                throw new GuestControlErrorException(
                    response.ErrorCode,
                    response.ErrorMessage ?? $"GuestAgent failed to write '{guestDestinationPath}'.");
            }

            if (!string.IsNullOrWhiteSpace(response.ResolvedGuestPath)
                && !string.Equals(
                    Path.TrimEndingDirectorySeparator(response.ResolvedGuestPath.Trim()),
                    Path.TrimEndingDirectorySeparator(guestDestinationPath.Trim()),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException(
                    $"GuestAgent reported an unexpected written path '{response.ResolvedGuestPath}' for destination '{guestDestinationPath}'.");
            }

            offset += read;
            if (isFinal)
            {
                break;
            }
        }

        string hashHex = Convert.ToHexStringLower(sha256.GetHashAndReset());
        return (resolvedPath, offset, hashHex);
    }

    public async Task<(long BytesRead, string Sha256Hex)> ReadGuestFileOverStreamWithGuardsAsync(
        Stream controlStream,
        string guestFilePath,
        Stream destinationStream,
        long maxBytes,
        IReadOnlyList<string>? excludedGuestPrefixes,
        Action? onPeriodicFreeSpaceCheck = null,
        TimeSpan? overallTimeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(controlStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);
        ArgumentNullException.ThrowIfNull(destinationStream);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);

        TimeSpan effectiveOverallTimeout = overallTimeout ?? s_defaultGuardedReadOverallTimeout;
        using var overallCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        overallCts.CancelAfter(effectiveOverallTimeout);

        long offset = 0;
        long nextFreeSpaceCheckAt = FreeSpaceCheckIntervalBytes;
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        try
        {
            while (true)
            {
                overallCts.Token.ThrowIfCancellationRequested();

                int requestedChunk = (int)Math.Min(FileTransferChunkBytes, Math.Max(1L, maxBytes - offset + 1));
                var chunkReq = new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.ReadFile,
                    FilePath: guestFilePath,
                    FileOffset: offset,
                    MaxChunkBytes: Math.Min(FileTransferChunkBytes, requestedChunk),
                    RejectReparsePoints: true,
                    ExcludedGuestPrefixes: excludedGuestPrefixes);

                using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(overallCts.Token);
                chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

                await IpcFraming.SendAsync(
                    controlStream,
                    chunkReq,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                GuestControlResponse? response = await ReceiveGuestResponseAsync(
                    controlStream,
                    chunkTimeoutCts.Token,
                    GuestControlCommands.ReadFile).ConfigureAwait(false);

                if (response is null)
                {
                    throw new IOException($"GuestAgent closed control channel while reading '{guestFilePath}'.");
                }

                if (!response.Success)
                {
                    throw new GuestControlErrorException(
                        response.ErrorCode,
                        response.ErrorMessage ?? $"GuestAgent failed to read '{guestFilePath}'.");
                }

                byte[] chunk = DecodeValidatedReadChunk(response.ContentBase64, guestFilePath);
                if (chunk.Length > 0)
                {
                    if (offset + chunk.Length > maxBytes)
                    {
                        throw new GuestControlErrorException(
                            IpcErrorCodes.PreconditionFailed,
                            $"Transfer size exceeded maximum allowed limit ({maxBytes} bytes).");
                    }

                    if (onPeriodicFreeSpaceCheck is not null && offset + chunk.Length >= nextFreeSpaceCheckAt)
                    {
                        onPeriodicFreeSpaceCheck();
                        nextFreeSpaceCheckAt = offset + chunk.Length + FreeSpaceCheckIntervalBytes;
                    }

                    sha256.AppendData(chunk);
                    await destinationStream.WriteAsync(chunk, overallCts.Token).ConfigureAwait(false);
                    offset += chunk.Length;
                }

                if (response.IsEndOfFile == true
                    || chunk.Length == 0
                    || (response.TotalFileBytes.HasValue && offset >= response.TotalFileBytes.Value))
                {
                    break;
                }
            }

            await destinationStream.FlushAsync(overallCts.Token).ConfigureAwait(false);
            string hashHex = Convert.ToHexStringLower(sha256.GetHashAndReset());
            return (offset, hashHex);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Reading guest file '{guestFilePath}' timed out after {effectiveOverallTimeout.TotalSeconds:F1}s.",
                ex);
        }
    }

    private Task<Stream> ConnectControlStreamAsync(
        Guid runtimeVmId,
        CancellationToken cancellationToken)
    {
        return ConnectControlStreamAsync(runtimeVmId, requireAuthentication: false, cancellationToken);
    }

    private async Task<Stream> ConnectControlStreamAsync(
        Guid runtimeVmId,
        bool requireAuthentication,
        CancellationToken cancellationToken)
    {
        byte[]? sessionKey = null;
        bool hasKey = _vmSessionKeys.TryGetValue(runtimeVmId, out sessionKey);
        if (requireAuthentication && (!hasKey || sessionKey is null))
        {
            throw new UnauthorizedAccessException(
                "Authenticated guest control session key is not initialized for this sandbox.");
        }

        Stream stream = _customStreamConnector is not null
            ? await _customStreamConnector(runtimeVmId, cancellationToken).ConfigureAwait(false)
            : await HvSocketClient.ConnectAsync(
                runtimeVmId,
                SandvisorConstants.ControlChannelServiceId,
                s_connectTimeout,
                cancellationToken).ConfigureAwait(false);

        if (hasKey && sessionKey is not null)
        {
            try
            {
                await HvSocketChannelAuth.AuthenticateClientAsync(
                    stream,
                    sessionKey,
                    HvSocketAuthChannel.Control,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await stream.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        return stream;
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

    [LoggerMessage(
        EventId = 2124,
        Level = LogLevel.Warning,
        Message = "Rejected host guest-runtime binary '{FileName}' at '{FilePath}' due to Authenticode signature or image digest mismatch.")]
    private static partial void LogHostBinarySignatureMismatch(
        ILogger logger,
        string fileName,
        string filePath);
}
