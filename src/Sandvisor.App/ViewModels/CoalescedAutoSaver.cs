namespace Sandvisor.App.ViewModels;

/// <summary>
/// Shared debounced, coalescing async save engine with ref-counted semaphore disposal and
/// serialized direct-operation support. Used by <see cref="SandboxesViewModel"/> and
/// <see cref="SettingsViewModel"/> to avoid stale polling overwrites and overlapping IPC saves.
/// </summary>
internal sealed class CoalescedAutoSaver : IDisposable
{
    private readonly Func<string?, Task> _persistAsync;
    private readonly Action<Exception> _onError;
    private readonly Func<int> _getDebounceDelayMs;
    private readonly SemaphoreSlim _saveLock = new(1, 1);
    private readonly Lock _sync = new();

    private CancellationTokenSource? _debounceCts;
    private Task _debounceTask = Task.CompletedTask;
    private Task _saveLoopTask = Task.CompletedTask;
    private bool _saveLoopRunning;
    private bool _resaveRequested;
    private string? _pendingContext;
    private int _activeLockUsers;
    private bool _disposed;

    public CoalescedAutoSaver(
        Func<string?, Task> persistAsync,
        Action<Exception> onError,
        Func<int> getDebounceDelayMs)
    {
        ArgumentNullException.ThrowIfNull(persistAsync);
        ArgumentNullException.ThrowIfNull(onError);
        ArgumentNullException.ThrowIfNull(getDebounceDelayMs);

        _persistAsync = persistAsync;
        _onError = onError;
        _getDebounceDelayMs = getDebounceDelayMs;
    }

    public bool HasPending
    {
        get
        {
            lock (_sync)
            {
                return _debounceCts is not null || _saveLoopRunning || _resaveRequested;
            }
        }
    }

    public bool HasQueuedWork
    {
        get
        {
            lock (_sync)
            {
                return _resaveRequested || _debounceCts is not null;
            }
        }
    }

    public bool TryRunIfIdle(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);

        lock (_sync)
        {
            if (_resaveRequested || _debounceCts is not null || _disposed)
            {
                return false;
            }

            action();
            return true;
        }
    }

    public void Trigger(bool debounce, string? context = null)
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _pendingContext = context;

            int delayMs = _getDebounceDelayMs();
            if (debounce && delayMs > 0)
            {
                _debounceCts?.Cancel();
                _debounceCts?.Dispose();
                var cts = new CancellationTokenSource();
                _debounceCts = cts;
                _debounceTask = RunDebounceAsync(cts, delayMs);
                return;
            }

            if (_debounceCts is not null)
            {
                _debounceCts.Cancel();
                _debounceCts.Dispose();
                _debounceCts = null;
            }

            EnqueueSaveLoopLocked();
        }
    }

    public void CancelPendingDebounce()
    {
        lock (_sync)
        {
            if (_debounceCts is not null)
            {
                _debounceCts.Cancel();
                _debounceCts.Dispose();
                _debounceCts = null;
            }
        }
    }

    public async Task WaitForPendingSaveAsync()
    {
        while (true)
        {
            Task debounceTask;
            Task saveTask;
            lock (_sync)
            {
                debounceTask = _debounceTask;
                saveTask = _saveLoopTask;
                if (debounceTask.IsCompleted
                    && saveTask.IsCompleted
                    && !_saveLoopRunning
                    && !_resaveRequested
                    && _debounceCts is null)
                {
                    return;
                }
            }

            await debounceTask;
            await saveTask;
        }
    }

    /// <summary>
    /// Executes an operation serialized with the coalesced save loop while safely ref-counting
    /// the underlying semaphore so <see cref="Dispose"/> never disposes it while in use.
    /// Returns <paramref name="disposedResult"/> immediately if already disposed.
    /// </summary>
    public async Task<TResult> ExecuteSerializedAsync<TResult>(
        Func<Task<TResult>> operation,
        TResult disposedResult)
    {
        ArgumentNullException.ThrowIfNull(operation);

        lock (_sync)
        {
            if (_disposed)
            {
                return disposedResult;
            }

            _activeLockUsers++;
        }

        await _saveLock.WaitAsync();
        try
        {
            lock (_sync)
            {
                if (_disposed)
                {
                    return disposedResult;
                }
            }

            return await operation();
        }
        finally
        {
            ReleaseLockUser();
        }
    }

    public void Dispose()
    {
        bool disposeLockNow;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _debounceCts?.Cancel();
            _debounceCts?.Dispose();
            _debounceCts = null;
            _resaveRequested = false;
            disposeLockNow = _activeLockUsers == 0;
        }

        if (disposeLockNow)
        {
            _saveLock.Dispose();
        }
    }

    private void EnqueueSaveLoopLocked()
    {
        _resaveRequested = true;
        if (!_saveLoopRunning)
        {
            _saveLoopRunning = true;
            _activeLockUsers++;
            _saveLoopTask = RunCoalescedSaveLoopAsync();
        }
    }

    private async Task RunDebounceAsync(CancellationTokenSource cts, int delayMs)
    {
        try
        {
            await Task.Delay(delayMs, cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        lock (_sync)
        {
            if (!ReferenceEquals(_debounceCts, cts) || _disposed)
            {
                return;
            }

            _debounceCts = null;
            cts.Dispose();
            EnqueueSaveLoopLocked();
        }
    }

    private async Task RunCoalescedSaveLoopAsync()
    {
        await _saveLock.WaitAsync();
        try
        {
            while (true)
            {
                string? context;
                lock (_sync)
                {
                    if (!_resaveRequested || _disposed)
                    {
                        _saveLoopRunning = false;
                        return;
                    }

                    _resaveRequested = false;
                    context = _pendingContext;
                }

                await _persistAsync(context);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            lock (_sync)
            {
                _saveLoopRunning = false;
                _resaveRequested = false;
                _pendingContext = null;
            }

            _onError(ex);
        }
        finally
        {
            ReleaseLockUser();
        }
    }

    private void ReleaseLockUser()
    {
        _saveLock.Release();
        bool shouldDisposeLock;
        lock (_sync)
        {
            _activeLockUsers--;
            shouldDisposeLock = _disposed && _activeLockUsers == 0;
        }

        if (shouldDisposeLock)
        {
            _saveLock.Dispose();
        }
    }
}
