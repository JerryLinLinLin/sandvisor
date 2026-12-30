using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Sandvisor.App.Localization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Services;

/// <summary>
/// Communicates with <c>Sandvisor.Service</c> over the SID-authenticated Named Pipe
/// using <see cref="TokenImpersonationLevel.Impersonation"/>, <see cref="IpcFraming"/>,
/// and source-generated <see cref="SandvisorIpcJsonContext"/>. Transparently coordinates
/// serialized UAC administrator session leases when an operation returns
/// <see cref="IpcErrorCodes.ElevationRequired"/>.
/// </summary>
public sealed partial class NamedPipeBackendClient : ISandvisorBackendClient, IDisposable
{
    private readonly record struct PooledPipe(NamedPipeClientStream Stream, long LastUsedTimestamp);

    private const int PipeConnectTimeoutMs = 1200;
    private const int MaxPooledConnections = 2;
    private const int MaxConcurrentIdempotentReads = 6;
    private static readonly TimeSpan s_pooledConnectionIdleTimeout = TimeSpan.FromSeconds(30);
    private static readonly int[] s_busyBackoffMs = [150, 350];

    private readonly string _pipeName;
    private readonly Func<CancellationToken, Task<bool>> _requestAdminElevationAsync;
    private readonly SemaphoreSlim _elevationGate = new(1, 1);
    private readonly SemaphoreSlim _readConcurrencyGate = new(MaxConcurrentIdempotentReads, MaxConcurrentIdempotentReads);
    private readonly Lock _poolLock = new();
    private readonly List<PooledPipe> _idlePool = new(MaxPooledConnections);
    private long _elevationEpoch;
    private volatile bool _isServiceConnected;
    private int _offlineWarningLogged;
    private bool _disposed;

    public event Action<bool>? ConnectionStateChanged;

    public NamedPipeBackendClient(
        string pipeName = SandvisorConstants.PipeName,
        Func<CancellationToken, Task<bool>>? requestAdminElevationAsync = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);

        _pipeName = pipeName;
        _requestAdminElevationAsync = requestAdminElevationAsync ?? AdminElevationHelper.TryRequestAdminSessionAsync;
    }

    public bool IsServiceConnected => _isServiceConnected;

    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        IpcRequest localizedRequest = string.IsNullOrWhiteSpace(request.ClientLanguage)
            ? request with { ClientLanguage = SandvisorLocalizer.EffectiveLanguage }
            : request;

        long elevationEpochBeforeSend = Volatile.Read(ref _elevationEpoch);
        IpcResponse response = await SendWithBackpressureAsync(localizedRequest, cancellationToken);

        if (!response.Success
            && string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(localizedRequest.Command, IpcCommands.GrantAdminSession, StringComparison.Ordinal)
            && !string.Equals(localizedRequest.Command, IpcCommands.RevokeAdminSession, StringComparison.Ordinal)
            && !string.Equals(localizedRequest.Command, IpcCommands.GetSandboxRuntimeMetrics, StringComparison.OrdinalIgnoreCase))
        {
            bool elevated = await EnsureAdminSessionForRetryAsync(elevationEpochBeforeSend, cancellationToken);
            if (elevated)
            {
                response = await SendWithBackpressureAsync(localizedRequest, cancellationToken);
            }
        }

        return response;
    }

    private async Task<IpcResponse> SendWithBackpressureAsync(
        IpcRequest localizedRequest,
        CancellationToken cancellationToken)
    {
        bool isIdempotentRead = IsIdempotentReadCommand(localizedRequest.Command);
        if (isIdempotentRead)
        {
            await _readConcurrencyGate.WaitAsync(cancellationToken);
        }

        try
        {
            IpcResponse response = await SendCoreAsync(localizedRequest, cancellationToken);
            if (isIdempotentRead)
            {
                for (int attempt = 0; attempt < s_busyBackoffMs.Length
                    && !response.Success
                    && string.Equals(response.ErrorCode, IpcErrorCodes.Busy, StringComparison.OrdinalIgnoreCase); attempt++)
                {
                    await Task.Delay(s_busyBackoffMs[attempt], cancellationToken);
                    response = await SendCoreAsync(localizedRequest, cancellationToken);
                }
            }

            return response;
        }
        finally
        {
            if (isIdempotentRead)
            {
                _readConcurrencyGate.Release();
            }
        }
    }

    public async Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersAsync(
        CancellationToken cancellationToken = default)
    {
        IpcResponse response = await SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostVpnAdapters),
            cancellationToken);
        return response.Success && response.HostVpnAdapters is not null
            ? response.HostVpnAdapters
            : [];
    }

    public Task<IpcResponse> CancelLaunchOperationAsync(
        string operationId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.CancelLaunchOperation,
                OperationId: operationId),
            cancellationToken);
    }

    public Task<IpcResponse> UnmountSessionShareAsync(
        string sandboxId,
        string shareId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UnmountSessionShare,
                SandboxId: sandboxId,
                ShareId: shareId),
            cancellationToken);
    }

    public Task<IpcResponse> GetSandboxTelemetrySummaryAsync(
        string sandboxId,
        string? ifNoneMatchEtag = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetSandboxTelemetrySummary,
                SandboxId: sandboxId,
                IfNoneMatchEtag: ifNoneMatchEtag),
            cancellationToken);
    }

    public Task<IpcResponse> GetTelemetryOverviewAsync(
        string? ifNoneMatchEtag = null,
        CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetTelemetryOverview,
                IfNoneMatchEtag: ifNoneMatchEtag),
            cancellationToken);
    }

    public Task<IpcResponse> GetProcessIconsAsync(
        GetProcessIconsRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetProcessIcons,
                SandboxId: request.SandboxId,
                ProcessIcons: request),
            cancellationToken);
    }

    public Task<IpcResponse> QuerySandboxTimelineAsync(
        SandboxTimelineRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.QuerySandboxTimeline,
                SandboxId: request.SandboxId,
                SandboxTimeline: request),
            cancellationToken);
    }

    public Task<IpcResponse> GetDetectionAnalysisAsync(
        DetectionAnalysisRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetDetectionAnalysis,
                SandboxId: request.SandboxId,
                DetectionAnalysis: request),
            cancellationToken);
    }

    public Task<IpcResponse> GetDetectionReportAsync(
        DetectionReportRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetDetectionReport,
                SandboxId: request.SandboxId,
                DetectionReport: request),
            cancellationToken);
    }

    public Task<IpcResponse> GenerateReportAsync(
        DetectionReportRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GenerateReport,
                SandboxId: request.SandboxId,
                DetectionReport: request),
            cancellationToken);
    }

    public Task<IpcResponse> ListRulePacksAsync(CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.ListRulePacks),
            cancellationToken);
    }

    public Task<IpcResponse> GetRulePackPreviewAsync(
        string packId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packId);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.GetRulePackPreview,
                RulePackPreview: new GetRulePackPreviewRequest(packId)),
            cancellationToken);
    }

    public Task<IpcResponse> ToggleRulePackAsync(
        ToggleRulePackRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.ToggleRulePack,
                ToggleRulePack: request),
            cancellationToken);
    }

    public Task<IpcResponse> ImportCustomRulePackAsync(
        ImportCustomRulePackRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.ImportCustomRulePack,
                ImportCustomRulePack: request),
            cancellationToken);
    }

    public Task<IpcResponse> DeleteCustomRulePackAsync(
        DeleteCustomRulePackRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.DeleteCustomRulePack,
                DeleteCustomRulePack: request),
            cancellationToken);
    }

    public Task<IpcResponse> ListModelProfilesAsync(CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.ListModelProfiles),
            cancellationToken);
    }

    public Task<IpcResponse> SaveModelProfileAsync(
        SaveModelProfileRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SaveModelProfile,
                SaveModelProfile: request),
            cancellationToken);
    }

    public Task<IpcResponse> DeleteModelProfileAsync(
        DeleteModelProfileRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.DeleteModelProfile,
                DeleteModelProfile: request),
            cancellationToken);
    }

    public Task<IpcResponse> TestModelConnectionAsync(
        TestModelConnectionRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.TestModelConnection,
                TestModelConnection: request),
            cancellationToken);
    }

    public Task<IpcResponse> GetUserAiPreferencesAsync(CancellationToken cancellationToken = default)
    {
        return SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetUserAiPreferences),
            cancellationToken);
    }

    public Task<IpcResponse> SaveUserAiPreferencesAsync(
        SaveUserAiPreferencesRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SaveUserAiPreferences,
                SaveUserAiPreferences: request),
            cancellationToken);
    }

    public async Task<bool> RequestAdminSessionAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _elevationGate.WaitAsync(cancellationToken);
        try
        {
            bool granted = await _requestAdminElevationAsync(cancellationToken);
            if (granted)
            {
                Interlocked.Increment(ref _elevationEpoch);
            }

            return granted;
        }
        finally
        {
            _elevationGate.Release();
        }
    }

    public async Task RevokeAdminSessionAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _ = await SendCoreAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RevokeAdminSession,
                    ClientLanguage: SandvisorLocalizer.EffectiveLanguage),
                cancellationToken);
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("IPC", "Best-effort RevokeAdminSession IPC failed.", ex);
        }
    }

    public void CloseIdleConnections()
    {
        List<NamedPipeClientStream>? toDispose = null;
        lock (_poolLock)
        {
            if (_idlePool.Count > 0)
            {
                toDispose = new List<NamedPipeClientStream>(_idlePool.Count);
                for (int i = 0; i < _idlePool.Count; i++)
                {
                    toDispose.Add(_idlePool[i].Stream);
                }

                _idlePool.Clear();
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

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CloseIdleConnections();
        _elevationGate.Dispose();
        _readConcurrencyGate.Dispose();
    }

    private async Task<bool> EnsureAdminSessionForRetryAsync(
        long observedEpoch,
        CancellationToken cancellationToken)
    {
        await _elevationGate.WaitAsync(cancellationToken);
        try
        {
            if (Volatile.Read(ref _elevationEpoch) != observedEpoch)
            {
                return true;
            }

            bool granted = await _requestAdminElevationAsync(cancellationToken);
            if (granted)
            {
                Interlocked.Increment(ref _elevationEpoch);
            }

            return granted;
        }
        finally
        {
            _elevationGate.Release();
        }
    }

    private async Task<IpcResponse> SendCoreAsync(IpcRequest localizedRequest, CancellationToken cancellationToken)
    {
        long startTimestamp = Stopwatch.GetTimestamp();
        string shortReq = localizedRequest.RequestId.Length > 8
            ? localizedRequest.RequestId[..8]
            : localizedRequest.RequestId;
        try
        {
            IpcResponse? response = await SendWithPooledPipeAsync(localizedRequest, cancellationToken);

            SetConnectionState(true);
            double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;

            if (response is null)
            {
                AppDiagnostics.Warning(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"[req={shortReq}] Command '{localizedRequest.Command}' returned null response after {elapsedMs:F1}ms."));
                return new IpcResponse(
                    localizedRequest.RequestId,
                    Success: false,
                    ErrorMessage: AppStrings.Get("Service.EmptyResponse"));
            }

            if (response.Success)
            {
                AppDiagnostics.Debug(
                    "IPC",
                    $"[req={shortReq}] Command '{localizedRequest.Command}' succeeded in {elapsedMs:F1}ms.");
            }
            else
            {
                AppDiagnostics.Debug(
                    "IPC",
                    $"[req={shortReq}] Command '{localizedRequest.Command}' returned failure in {elapsedMs:F1}ms: {response.ErrorMessage}");
            }

            return response;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            CloseIdleConnections();
            double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;
            bool isRepeatedGetStatusPoll = string.Equals(localizedRequest.Command, IpcCommands.GetStatus, StringComparison.Ordinal)
                && Interlocked.CompareExchange(ref _offlineWarningLogged, 1, 0) != 0;

            SetConnectionState(false);

            if (isRepeatedGetStatusPoll)
            {
                AppDiagnostics.Debug(
                    "IPC",
                    $"[req={shortReq}] Command '{localizedRequest.Command}' failed while service is offline after {elapsedMs:F1}ms: {ex.GetType().Name}: {ex.Message}");
            }
            else
            {
                AppDiagnostics.Warning(
                    "IPC",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"[req={shortReq}] Command '{localizedRequest.Command}' failed after {elapsedMs:F1}ms because the service pipe is unreachable."),
                    ex);
            }

            return new IpcResponse(
                localizedRequest.RequestId,
                Success: false,
                ErrorMessage: AppStrings.Get("Service.OfflineOperationBlocked"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            double elapsedMs = Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds;
            AppDiagnostics.Error(
                "IPC",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"[req={shortReq}] Unexpected IPC exception for '{localizedRequest.Command}' after {elapsedMs:F1}ms."),
                ex);
            throw;
        }
    }

    private async Task<IpcResponse?> SendWithPooledPipeAsync(
        IpcRequest localizedRequest,
        CancellationToken cancellationToken)
    {
        NamedPipeClientStream? rented = TryRentPipe();
        if (rented is not null)
        {
            bool sendCompleted = false;
            try
            {
                await IpcFraming.SendAsync(rented, localizedRequest, SandvisorIpcJsonContext.Default.IpcRequest, cancellationToken);
                sendCompleted = true;
                IpcResponse? pooledResponse = await IpcFraming.ReceiveAsync(
                    rented,
                    SandvisorIpcJsonContext.Default.IpcResponse,
                    cancellationToken);

                if (pooledResponse is not null)
                {
                    if (ShouldKeepPipeInPool(pooledResponse))
                    {
                        ReturnPipeToPool(rented);
                        rented = null;
                    }

                    return pooledResponse;
                }

                // Server closed an idle pooled connection cleanly before answering.
                if (!IsIdempotentReadCommand(localizedRequest.Command))
                {
                    return null;
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException
                && (!sendCompleted || IsIdempotentReadCommand(localizedRequest.Command)))
            {
                // Stale pooled pipe (for example after service restart); retry once on a fresh connection.
            }
            finally
            {
                if (rented is not null)
                {
                    await rented.DisposeAsync();
                }
            }
        }

        NamedPipeClientStream freshPipe = new(
            ".",
            _pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);
        bool returned = false;
        try
        {
            await freshPipe.ConnectAsync(PipeConnectTimeoutMs, cancellationToken);
            PipeSecurityHelper.VerifyServerPipeIdentity(freshPipe, _pipeName);
            await IpcFraming.SendAsync(freshPipe, localizedRequest, SandvisorIpcJsonContext.Default.IpcRequest, cancellationToken);
            IpcResponse? response = await IpcFraming.ReceiveAsync(
                freshPipe,
                SandvisorIpcJsonContext.Default.IpcResponse,
                cancellationToken);

            if (response is not null && freshPipe.IsConnected && ShouldKeepPipeInPool(response))
            {
                ReturnPipeToPool(freshPipe);
                returned = true;
            }

            return response;
        }
        finally
        {
            if (!returned)
            {
                await freshPipe.DisposeAsync();
            }
        }
    }

    private static bool ShouldKeepPipeInPool(IpcResponse response)
    {
        if (response.Success)
        {
            return true;
        }

        return !string.Equals(response.ErrorCode, IpcErrorCodes.Busy, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(response.ErrorCode, IpcErrorCodes.UnauthorizedClient, StringComparison.OrdinalIgnoreCase);
    }

    private NamedPipeClientStream? TryRentPipe()
    {
        List<NamedPipeClientStream>? staleToDispose = null;
        NamedPipeClientStream? candidate = null;
        long nowTs = Stopwatch.GetTimestamp();

        lock (_poolLock)
        {
            while (_idlePool.Count > 0)
            {
                int lastIdx = _idlePool.Count - 1;
                PooledPipe entry = _idlePool[lastIdx];
                _idlePool.RemoveAt(lastIdx);

                if (entry.Stream.IsConnected
                    && Stopwatch.GetElapsedTime(entry.LastUsedTimestamp, nowTs) < s_pooledConnectionIdleTimeout
                    && IsPipeAlive(entry.Stream))
                {
                    candidate = entry.Stream;
                    break;
                }

                staleToDispose ??= [];
                staleToDispose.Add(entry.Stream);
            }
        }

        if (staleToDispose is not null)
        {
            for (int i = 0; i < staleToDispose.Count; i++)
            {
                staleToDispose[i].Dispose();
            }
        }

        return candidate;
    }

    private void ReturnPipeToPool(NamedPipeClientStream pipe)
    {
        bool stored = false;
        lock (_poolLock)
        {
            if (!_disposed && pipe.IsConnected && _idlePool.Count < MaxPooledConnections)
            {
                _idlePool.Add(new PooledPipe(pipe, Stopwatch.GetTimestamp()));
                stored = true;
            }
        }

        if (!stored)
        {
            pipe.Dispose();
        }
    }

    private static bool IsIdempotentReadCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        return string.Equals(command, IpcCommands.GetStatus, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetHostPrerequisites, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetHostRemediationProgress, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetActivityLog, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetBuildProgress, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetTemplateBuildProgress, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetSandboxTelemetry, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetSandboxTelemetrySummary, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetSandboxRuntimeMetrics, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetTelemetryOverview, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.QuerySandboxTelemetryPage, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.QueryUnifiedBehaviorPage, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetUnifiedBehaviorEvidence, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetProcessIcons, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.QuerySandboxTimeline, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetDetectionAnalysis, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetDetectionReport, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.ListRulePacks, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetRulePackPreview, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.ListModelProfiles, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.GetUserAiPreferences, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.EnumerateHostAdapters, StringComparison.OrdinalIgnoreCase)
            || string.Equals(command, IpcCommands.EnumerateHostVpnAdapters, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsPipeAlive(NamedPipeClientStream pipe)
    {
        try
        {
            SafePipeHandle handle = pipe.SafePipeHandle;
            if (handle.IsClosed || handle.IsInvalid)
            {
                return false;
            }

            return PeekNamedPipe(
                handle,
                nint.Zero,
                0,
                out _,
                out uint bytesAvailable,
                out _) && bytesAvailable == 0;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PeekNamedPipe(
        SafePipeHandle hNamedPipe,
        nint lpBuffer,
        uint nBufferSize,
        out uint lpBytesRead,
        out uint lpTotalBytesAvail,
        out uint lpBytesLeftThisMessage);

    private void SetConnectionState(bool connected)
    {
        if (connected)
        {
            Interlocked.Exchange(ref _offlineWarningLogged, 0);
        }

        if (_isServiceConnected == connected)
        {
            return;
        }

        _isServiceConnected = connected;
        AppDiagnostics.Info("IPC", $"Sandvisor.Service connection state changed: connected={connected}.");
        ConnectionStateChanged?.Invoke(connected);
    }
}
