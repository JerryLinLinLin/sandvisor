namespace Sandvisor.App.Services;

/// <summary>
/// Shared zero-Avalonia debounced path-coalescing batcher for Windows Explorer multi-file
/// context-menu activations. Merges rapid sequential activations sharing the same key
/// (<typeparamref name="TKey"/>) while sealing and immediately dispatching mismatched keys.
/// </summary>
internal sealed class ActivationPathBatcher<TKey> : IDisposable
    where TKey : notnull
{
    private sealed class PendingBatch(TKey key)
    {
        public TKey Key { get; } = key;

        public List<string> Paths { get; } = [];

        public HashSet<string> SeenPaths { get; } = new(StringComparer.OrdinalIgnoreCase);

        public required CancellationTokenSource DelayCts { get; set; }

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
        CancellationTokenSource delayCts;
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
                    CancellationTokenSource oldCts = batch.DelayCts;
                    delayCts = new CancellationTokenSource();
                    delayToken = delayCts.Token;
                    batch.DelayCts = delayCts;
                    oldCts.Cancel();
                    oldCts.Dispose();
                }
                else
                {
                    existing.Sealed = true;
                    existing.DelayCts.Cancel();
                    previousToFlush = existing;

                    delayCts = new CancellationTokenSource();
                    delayToken = delayCts.Token;
                    batch = new PendingBatch(key) { DelayCts = delayCts };
                    _pendingBatch = batch;
                }
            }
            else
            {
                delayCts = new CancellationTokenSource();
                delayToken = delayCts.Token;
                batch = new PendingBatch(key) { DelayCts = delayCts };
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

        _ = FlushAfterDelayAsync(batch, delayCts, delayMs, delayToken);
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
                active.DelayCts.Cancel();
                active.DelayCts.Dispose();
                _pendingBatch = null;
                pending = active;
            }
        }

        pending?.Completion.TrySetCanceled();
    }

    private async Task FlushAfterDelayAsync(
        PendingBatch batch,
        CancellationTokenSource delayCts,
        int delayMs,
        CancellationToken delayToken)
    {
        bool shouldExecute = false;
        try
        {
            await Task.Delay(delayMs, delayToken);
            lock (_sync)
            {
                if (!_disposed
                    && !(_shouldAbort?.Invoke() ?? false)
                    && !batch.Sealed
                    && ReferenceEquals(batch.DelayCts, delayCts))
                {
                    batch.Sealed = true;
                    if (ReferenceEquals(_pendingBatch, batch))
                    {
                        _pendingBatch = null;
                    }

                    shouldExecute = true;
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
                if (!_disposed && ReferenceEquals(batch.DelayCts, delayCts))
                {
                    delayCts.Dispose();
                }
            }
        }

        if (shouldExecute)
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
