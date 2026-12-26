using System.Globalization;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Infrastructure;

internal static class CliOperationPoller
{
    public static async Task<TProgress> WaitForOperationAsync<TProgress>(
        CliIpcClient ipc,
        CliOutputWriter output,
        TimeSpan? timeoutOverride,
        string commandName,
        string pinnedOperationId,
        string pollIpcCommand,
        TimeSpan defaultTimeout,
        Func<TimeSpan, string> formatTimeoutMessage,
        string? timeoutHint,
        string canceledMessage,
        string pollFailedMessage,
        string disappearedMessage,
        Func<string, string, string> formatOperationChangedMessage,
        Func<IpcResponse, TProgress?> extractProgress,
        Func<TProgress, string> getOperationId,
        Func<TProgress, int> getPercentComplete,
        Func<TProgress, string> getStage,
        Func<TProgress, bool> isCompleted,
        Action<TProgress> throwIfFailed,
        CancellationToken cancellationToken)
        where TProgress : class
    {
        TimeSpan waitLimit = timeoutOverride ?? defaultTimeout;
        DateTimeOffset deadline = DateTimeOffset.UtcNow + waitLimit;
        int lastPercent = -1;
        string? lastStage = null;

        while (true)
        {
            if (DateTimeOffset.UtcNow >= deadline)
            {
                throw CliException.Timeout(
                    formatTimeoutMessage(waitLimit),
                    hint: timeoutHint,
                    command: commandName);
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw CliException.Canceled(canceledMessage, command: commandName);
            }

            IpcResponse poll = await ipc.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), pollIpcCommand),
                commandName,
                cancellationToken,
                allowUacRetry: false).ConfigureAwait(false);

            if (!poll.Success)
            {
                throw CliException.FromIpcResponse(poll, pollFailedMessage, commandName);
            }

            TProgress? current = extractProgress(poll);
            if (current is null)
            {
                throw CliException.ServiceUnavailable(disappearedMessage, command: commandName);
            }

            string currentOpId = getOperationId(current);
            if (!string.Equals(currentOpId, pinnedOperationId, StringComparison.OrdinalIgnoreCase))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.Conflict,
                    formatOperationChangedMessage(pinnedOperationId, currentOpId),
                    command: commandName);
            }

            int percent = getPercentComplete(current);
            string stage = getStage(current);
            if (percent != lastPercent || !string.Equals(stage, lastStage, StringComparison.Ordinal))
            {
                lastPercent = percent;
                lastStage = stage;
                output.WriteProgress(string.Create(
                    CultureInfo.InvariantCulture,
                    $"[{percent}%] {stage}"));
            }

            if (isCompleted(current))
            {
                throwIfFailed(current);
                return current;
            }
        }
    }
}
