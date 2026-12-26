using System.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

/// <summary>
/// Snapshot computed for an active file-copy progress poll tick.
/// </summary>
internal readonly record struct CopyProgressSample(
    double Percent,
    string StatusSummary,
    string CompactSummary,
    bool IsIndeterminate);

/// <summary>
/// Shared zero-Avalonia IPC launch-phase and copy-speed monitor used by both
/// <c>MainViewModel</c> and <c>TrayDaemonHost</c>.
/// </summary>
internal static class LaunchProgressMonitor
{
    public static async Task MonitorAsync(
        ISandvisorBackendClient backend,
        string operationId,
        bool trackCopyProgress,
        TimeSpan pollInterval,
        Action<CopyProgressSample> onCopyProgress,
        Action? onCopyCleared,
        Action<string> onLaunchPhase,
        string logCategory,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(onCopyProgress);
        ArgumentNullException.ThrowIfNull(onLaunchPhase);

        long lastSampleTimestamp = 0;
        long lastSampleBytes = 0;
        bool hasCopySample = false;
        bool hadActiveCopyProgress = false;
        double? lastSpeedBps = null;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(pollInterval, cancellationToken).ConfigureAwait(false);
                IpcResponse status = await backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                    cancellationToken).ConfigureAwait(false);

                if (!status.Success)
                {
                    continue;
                }

                CopyProgressInfo? matchedCopy = null;
                if (trackCopyProgress && status.ActiveCopyOperations is { Count: > 0 } ops)
                {
                    for (int i = 0; i < ops.Count; i++)
                    {
                        if (string.Equals(ops[i].OperationId, operationId, StringComparison.OrdinalIgnoreCase)
                            && !ops[i].IsCompleted
                            && !ops[i].IsCanceled)
                        {
                            matchedCopy = ops[i];
                            break;
                        }
                    }
                }

                if (matchedCopy is not null)
                {
                    long now = Stopwatch.GetTimestamp();
                    if (!hasCopySample)
                    {
                        hasCopySample = true;
                        lastSampleTimestamp = now;
                        lastSampleBytes = matchedCopy.BytesCopied;
                        lastSpeedBps = null;
                    }
                    else
                    {
                        double elapsedSeconds = Stopwatch.GetElapsedTime(lastSampleTimestamp, now).TotalSeconds;
                        if (elapsedSeconds >= 0.4 && matchedCopy.BytesCopied > lastSampleBytes)
                        {
                            lastSpeedBps = (matchedCopy.BytesCopied - lastSampleBytes) / elapsedSeconds;
                            lastSampleTimestamp = now;
                            lastSampleBytes = matchedCopy.BytesCopied;
                        }
                        else if (elapsedSeconds >= 2.0 && matchedCopy.BytesCopied <= lastSampleBytes)
                        {
                            lastSpeedBps = null;
                        }
                    }

                    bool indeterminate = CopyProgressFormatter.IsIndeterminate(matchedCopy);
                    double percent = CopyProgressFormatter.ComputePercent(matchedCopy);
                    string summary = CopyProgressFormatter.FormatStatusSummary(matchedCopy, lastSpeedBps);
                    string compactSummary = CopyProgressFormatter.FormatCompactSummary(matchedCopy);

                    hadActiveCopyProgress = true;
                    onCopyProgress(new CopyProgressSample(percent, summary, compactSummary, indeterminate));
                    continue;
                }

                if (hadActiveCopyProgress)
                {
                    hadActiveCopyProgress = false;
                    hasCopySample = false;
                    lastSpeedBps = null;
                    onCopyCleared?.Invoke();
                }

                if (!string.IsNullOrWhiteSpace(status.ActiveLaunchPhase))
                {
                    onLaunchPhase(status.ActiveLaunchPhase);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug(logCategory, $"Launch phase monitor stopped: {ex.Message}");
        }
    }
}
