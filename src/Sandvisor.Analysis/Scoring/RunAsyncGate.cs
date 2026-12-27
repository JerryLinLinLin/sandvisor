namespace Sandvisor.Analysis;

/// <summary>
/// Non-IDisposable cancellable per-run async mutex so overlapping polls for one run
/// serialize cleanly without blocking other runs or risking ObjectDisposedException on eviction.
/// </summary>
internal sealed class RunAsyncGate
{
    private readonly Lock _lock = new();
    private readonly Queue<TaskCompletionSource> _waiters = new();
    private bool _busy;

    internal ValueTask EnterAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource waiter;
        lock (_lock)
        {
            if (!_busy)
            {
                _busy = true;
                return ValueTask.CompletedTask;
            }

            waiter = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Enqueue(waiter);
        }

        return cancellationToken.CanBeCanceled
            ? new ValueTask(WaitWithCancellationAsync(waiter, cancellationToken))
            : new ValueTask(waiter.Task);
    }

    internal void Exit()
    {
        while (true)
        {
            TaskCompletionSource? next;
            lock (_lock)
            {
                if (_waiters.Count == 0)
                {
                    _busy = false;
                    return;
                }

                next = _waiters.Dequeue();
            }

            if (next.TrySetResult())
            {
                return;
            }
        }
    }

    private static async Task WaitWithCancellationAsync(TaskCompletionSource waiter, CancellationToken ct)
    {
        using CancellationTokenRegistration registration = ct.Register(
            static (state, token) => ((TaskCompletionSource)state!).TrySetCanceled(token),
            waiter);
        await waiter.Task.ConfigureAwait(false);
    }
}
