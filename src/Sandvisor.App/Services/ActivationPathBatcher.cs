namespace Sandvisor.App.Services;

/// <summary>
/// Shared zero-Avalonia debounced path-coalescing batcher for Windows Explorer multi-file
/// context-menu activations. Merges rapid sequential activations sharing the same key
/// (<typeparamref name="TKey"/>) while sealing and immediately dispatching mismatched keys.
/// </summary>
internal sealed class ActivationPathBatcher<TKey> : IDisposable
    where TKey : notnull
{
    private sealed class DelaySlot(CancellationTokenSource cts)
    {
        public CancellationTokenSource Cts { get; } = cts;

        public bool Disposed { get; set; }
    }

    private sealed class PendingBatch(TKey key)
    {
        public TKey Key { get; } = key;

        public List<string> Paths { get; } = [];

        public HashSet<string> SeenPaths { get; } = new(StringComparer.OrdinalIgnoreCase);

        public required DelaySlot Delay { get; set; }

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool Sealed { get; set; }
    }

    private readonly Func<int> _getDelayMs;
    private readonly Func<TKey, IReadOnlyList<string>, Task> _executeBatchAsync;
    private readonly Func<bool>? _shouldAbort;
    private readonly Lock _sync = new();

    private PendingBatch? _pendingBatch;
    private bool _disposed;

    public ActivationPathBatcher(
        Func<int> getDelayMs,
        Func<TKey, IReadOnlyList<string>, Task> executeBatchAsync,
        Func<bool>? shouldAbort = null)
    {
        ArgumentNullException.ThrowIfNull(getDelayMs);
        ArgumentNullException.ThrowIfNull(executeBatchAsync);

        _getDelayMs = getDelayMs;
        _executeBatchAsync = executeBatchAsync;
        _shouldAbort = shouldAbort;
    }

    public async Task EnqueueAsync(
        TKey key,
        IReadOnlyList<string> rawPaths,
        CancellationToken cancellationToken = default)
    {
        if (rawPaths.Count == 0)
        {
            return;
        }

        int delayMs = _getDelayMs();
        if (delayMs <= 0)
        {
            await _executeBatchAsync(key, rawPaths);
            return;
        }

        PendingBatch batch;
        DelaySlot delaySlot;
        CancellationToken delayToken;
        PendingBatch? previousToFlush = null;

        lock (_sync)
        {
            if (_disposed || (_shouldAbort?.Invoke() ?? false))
            {
                return;
            }

            if (_pendingBatch is { Sealed: false } existing)
            {
                if (EqualityComparer<TKey>.Default.Equals(existing.Key, key))
                {
                    batch = existing;
                    DelaySlot oldDelay = batch.Delay;
                    var newCts = new CancellationTokenSource();
                    delayToken = newCts.Token;
                    delaySlot = new DelaySlot(newCts);
                    batch.Delay = delaySlot;
                    CancelDelayLocked(oldDelay);
                }
                else
                {
                    existing.Sealed = true;
                    CancelDelayLocked(existing.Delay);
                    previousToFlush = existing;

                    var newCts = new CancellationTokenSource();
                    delayToken = newCts.Token;
                    delaySlot = new DelaySlot(newCts);
                    batch = new PendingBatch(key) { Delay = delaySlot };
                    _pendingBatch = batch;
                }
            }
            else
            {
                var newCts = new CancellationTokenSource();
                delayToken = newCts.Token;
                delaySlot = new DelaySlot(newCts);
                batch = new PendingBatch(key) { Delay = delaySlot };
                _pendingBatch = batch;
            }

            for (int i = 0; i < rawPaths.Count; i++)
            {
                string candidate = rawPaths[i];
                if (!string.IsNullOrWhiteSpace(candidate) && batch.SeenPaths.Add(candidate))
                {
                    batch.Paths.Add(candidate);
                }
            }
        }

        if (previousToFlush is not null)
        {
            _ = ExecuteSealedBatchAsync(previousToFlush);
        }

        _ = FlushAfterDelayAsync(batch, delaySlot, delayMs, delayToken);
        await batch.Completion.Task.WaitAsync(cancellationToken);
    }

    public void EnqueueFireAndForget(TKey key, IReadOnlyList<string> rawPaths)
    {
        _ = EnqueueAsync(key, rawPaths).ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    public void Dispose()
    {
        PendingBatch? pending = null;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_pendingBatch is { Sealed: false } active)
            {
                active.Sealed = true;
                CancelDelayLocked(active.Delay);
                _pendingBatch = null;
                pending = active;
            }
        }

        pending?.Completion.TrySetCanceled();
    }

    private static void CancelDelayLocked(DelaySlot slot)
    {
        if (!slot.Disposed)
        {
            slot.Cts.Cancel();
        }
    }

    private async Task FlushAfterDelayAsync(
        PendingBatch batch,
        DelaySlot delaySlot,
        int delayMs,
        CancellationToken delayToken)
    {
        bool shouldExecute = false;
        bool shouldCancelCompletion = false;
        try
        {
            await Task.Delay(delayMs, delayToken);
            lock (_sync)
            {
                if (!batch.Sealed && ReferenceEquals(batch.Delay, delaySlot))
                {
                    batch.Sealed = true;
                    if (ReferenceEquals(_pendingBatch, batch))
                    {
                        _pendingBatch = null;
                    }

                    if (_disposed || (_shouldAbort?.Invoke() ?? false))
                    {
                        shouldCancelCompletion = true;
                    }
                    else
                    {
                        shouldExecute = true;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            lock (_sync)
            {
                if (!delaySlot.Disposed)
                {
                    delaySlot.Disposed = true;
                    delaySlot.Cts.Dispose();
                }
            }
        }

        if (shouldCancelCompletion)
        {
            batch.Completion.TrySetCanceled(CancellationToken.None);
        }
        else if (shouldExecute)
        {
            await ExecuteSealedBatchAsync(batch);
        }
    }

    private async Task ExecuteSealedBatchAsync(PendingBatch batch)
    {
        try
        {
            await _executeBatchAsync(batch.Key, batch.Paths);
            batch.Completion.TrySetResult();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            batch.Completion.TrySetException(ex);
        }
    }
}
