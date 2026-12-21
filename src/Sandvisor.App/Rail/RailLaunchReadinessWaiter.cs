using System.Diagnostics;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Rail;

public enum RailLaunchReadinessKind
{
    WindowReady = 0,
    WindowlessReady = 1,
    Disconnected = 2,
    SessionFailed = 3,
}

public readonly record struct RailLaunchReadinessResult(
    RailLaunchReadinessKind Kind,
    string? ErrorMessage = null)
{
    public bool IsReady => Kind is RailLaunchReadinessKind.WindowReady or RailLaunchReadinessKind.WindowlessReady;
}

/// <summary>
/// Coordinates bounded RAIL application window readiness and short focus-settle detection
/// across both resident tray launches (<c>TrayDaemonHost</c>) and dashboard launches (<c>MainViewModel</c>).
/// Subscribes to RAIL events before <c>ConnectAndLaunchAsync</c> so fast windows and synchronous
/// early session errors are never missed, while guaranteeing bounded completion for windowless apps.
/// </summary>
public static class RailLaunchReadinessWaiter
{
    public static readonly TimeSpan DefaultReadinessTimeout = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan DefaultWindowlessProcessGrace = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan DefaultPollInterval = TimeSpan.FromMilliseconds(500);
    public static readonly TimeSpan DefaultFocusSettleTimeout = TimeSpan.FromMilliseconds(180);
    public static readonly TimeSpan DefaultFocusSettlePollInterval = TimeSpan.FromMilliseconds(40);

    public static RailLaunchReadinessScope Begin(
        IRailSessionController railController,
        string sandboxId,
        bool shouldWaitForReady)
    {
        ArgumentNullException.ThrowIfNull(railController);
        ArgumentException.ThrowIfNullOrWhiteSpace(sandboxId);

        return new RailLaunchReadinessScope(railController, sandboxId, shouldWaitForReady);
    }

    public static async Task<bool> WaitForSandboxFocusSettleAsync(
        INativeNotificationService? notifications,
        string sandboxId,
        bool allowSettleDelay,
        TimeSpan? settleTimeout = null,
        TimeSpan? pollInterval = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (notifications is null || string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        if (notifications.IsRailWindowFocusedForSandbox(sandboxId))
        {
            return true;
        }

        if (!allowSettleDelay || notifications.IsMainWindowFocused)
        {
            return false;
        }

        TimeSpan effectiveTimeout = settleTimeout ?? DefaultFocusSettleTimeout;
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            return false;
        }

        TimeSpan effectiveStep = pollInterval is { } step && step > TimeSpan.Zero
            ? step
            : DefaultFocusSettlePollInterval;

        long startedAt = Stopwatch.GetTimestamp();
        while (!cancellationToken.IsCancellationRequested)
        {
            TimeSpan remaining = effectiveTimeout - Stopwatch.GetElapsedTime(startedAt);
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }

            TimeSpan delay = remaining < effectiveStep ? remaining : effectiveStep;
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);

            if (notifications.IsRailWindowFocusedForSandbox(sandboxId))
            {
                return true;
            }

            if (notifications.IsMainWindowFocused)
            {
                return false;
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        return notifications.IsRailWindowFocusedForSandbox(sandboxId);
    }
}

public sealed class RailLaunchReadinessScope : IDisposable
{
    private readonly IRailSessionController _railController;
    private readonly string _sandboxId;
    private readonly bool _shouldWaitForReady;
    private readonly int _baselineWindowCount;
    private readonly TaskCompletionSource<RailLaunchReadinessResult> _readyTcs =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private int _disposed;

    internal RailLaunchReadinessScope(
        IRailSessionController railController,
        string sandboxId,
        bool shouldWaitForReady)
    {
        _railController = railController;
        _sandboxId = sandboxId;
        _shouldWaitForReady = shouldWaitForReady;
        _baselineWindowCount = railController.GetTrackedWindowCount(sandboxId);

        _railController.WindowCountChanged += OnWindowCountChanged;
        _railController.SessionDisconnected += OnSessionDisconnected;
        _railController.SessionError += OnSessionError;
    }

    public async Task<RailLaunchReadinessResult> WaitAsync(
        ISandvisorBackendClient backend,
        DateTimeOffset launchStartedUtc,
        TimeSpan? readinessTimeout = null,
        TimeSpan? windowlessProcessGrace = null,
        TimeSpan? pollInterval = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backend);

        if (_readyTcs.Task.IsCompleted)
        {
            return await _readyTcs.Task.ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();

        if (!_shouldWaitForReady)
        {
            return new RailLaunchReadinessResult(RailLaunchReadinessKind.WindowlessReady);
        }

        TimeSpan effectiveTimeout = readinessTimeout ?? RailLaunchReadinessWaiter.DefaultReadinessTimeout;
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            return new RailLaunchReadinessResult(RailLaunchReadinessKind.WindowlessReady);
        }

        // Close any gap if the tracked window count already rose above baseline.
        if (_railController.GetTrackedWindowCount(_sandboxId) > _baselineWindowCount)
        {
            return new RailLaunchReadinessResult(RailLaunchReadinessKind.WindowReady);
        }

        TimeSpan effectiveGrace = windowlessProcessGrace ?? RailLaunchReadinessWaiter.DefaultWindowlessProcessGrace;
        TimeSpan effectivePoll = pollInterval is { } customPoll && customPoll > TimeSpan.Zero
            ? customPoll
            : RailLaunchReadinessWaiter.DefaultPollInterval;

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);
        CancellationToken waitToken = timeoutCts.Token;

        long processDetectedTimestamp = 0;
        DateTimeOffset recentProcessCutoffUtc = launchStartedUtc - TimeSpan.FromSeconds(2);

        while (!_readyTcs.Task.IsCompleted && !waitToken.IsCancellationRequested)
        {
            TimeSpan waitDelay = effectivePoll;
            if (processDetectedTimestamp != 0)
            {
                TimeSpan remainingGrace = effectiveGrace - Stopwatch.GetElapsedTime(processDetectedTimestamp);
                if (remainingGrace <= TimeSpan.Zero)
                {
                    break;
                }

                if (remainingGrace < waitDelay)
                {
                    waitDelay = remainingGrace;
                }
            }

            try
            {
                return await _readyTcs.Task.WaitAsync(waitDelay, waitToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
            catch (OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                break;
            }

            if (_readyTcs.Task.IsCompleted || waitToken.IsCancellationRequested)
            {
                break;
            }

            bool? sandboxRunning = null;
            bool hasObservedProcess = false;

            try
            {
                IpcResponse statusResp = await backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                    waitToken).ConfigureAwait(false);

                if (statusResp.Success && statusResp.RunningSandboxes is not null)
                {
                    RunningSandboxInfo? match = null;
                    for (int i = 0; i < statusResp.RunningSandboxes.Count; i++)
                    {
                        if (string.Equals(statusResp.RunningSandboxes[i].SandboxId, _sandboxId, StringComparison.OrdinalIgnoreCase))
                        {
                            match = statusResp.RunningSandboxes[i];
                            break;
                        }
                    }

                    if (match is null)
                    {
                        // Silent CLI / short-lived process exited cleanly before any window appeared.
                        break;
                    }

                    sandboxRunning = true;
                    if (match.ActiveProcessCount > 0)
                    {
                        hasObservedProcess = true;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                break;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Debug("LaunchReadiness", $"Status poll error for sandbox='{_sandboxId}': {ex.Message}");
            }

            if (_readyTcs.Task.IsCompleted || waitToken.IsCancellationRequested)
            {
                break;
            }

            if (!hasObservedProcess)
            {
                try
                {
                    IpcResponse telemetryResp = await backend.SendAsync(
                        new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetSandboxTelemetrySummary, SandboxId: _sandboxId),
                        waitToken).ConfigureAwait(false);

                    if (telemetryResp.Success && telemetryResp.TelemetrySummary is TelemetrySummaryResponse summary)
                    {
                        if (sandboxRunning is null && !summary.IsRunning)
                        {
                            break;
                        }

                        if (summary.ProcessCount > 0)
                        {
                            for (int i = 0; i < summary.GraphProcesses.Count; i++)
                            {
                                TelemetryProcessRecord proc = summary.GraphProcesses[i];
                                if (proc.IsAlive || proc.StartedAtUtc >= recentProcessCutoffUtc)
                                {
                                    hasObservedProcess = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    break;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    AppDiagnostics.Debug("LaunchReadiness", $"Telemetry poll error for sandbox='{_sandboxId}': {ex.Message}");
                }
            }

            if (hasObservedProcess)
            {
                long nowTicks = Stopwatch.GetTimestamp();
                if (processDetectedTimestamp == 0)
                {
                    processDetectedTimestamp = nowTicks;
                }

                if (Stopwatch.GetElapsedTime(processDetectedTimestamp, nowTicks) >= effectiveGrace)
                {
                    break;
                }
            }
        }

        if (_readyTcs.Task.IsCompleted)
        {
            return await _readyTcs.Task.ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        return new RailLaunchReadinessResult(RailLaunchReadinessKind.WindowlessReady);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _railController.WindowCountChanged -= OnWindowCountChanged;
        _railController.SessionDisconnected -= OnSessionDisconnected;
        _railController.SessionError -= OnSessionError;
    }

    private void OnWindowCountChanged(string sandboxId, int count)
    {
        if (_shouldWaitForReady
            && count > _baselineWindowCount
            && string.Equals(sandboxId, _sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            _readyTcs.TrySetResult(new RailLaunchReadinessResult(RailLaunchReadinessKind.WindowReady));
        }
    }

    private void OnSessionDisconnected(string sandboxId, int disconnectReason, int extendedDisconnectReason)
    {
        if (string.Equals(sandboxId, _sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            _readyTcs.TrySetResult(new RailLaunchReadinessResult(RailLaunchReadinessKind.Disconnected));
        }
    }

    private void OnSessionError(string sandboxId, string errorMessage)
    {
        if (string.Equals(sandboxId, _sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            _readyTcs.TrySetResult(new RailLaunchReadinessResult(RailLaunchReadinessKind.SessionFailed, errorMessage));
        }
    }
}
