namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Ref-counted per-key async mutual exclusion table that automatically removes entries once
/// the last active holder or waiter finishes, preventing unbounded dictionary growth from
/// arbitrary caller-supplied IDs while supporting deadlock-free multi-key sorted acquisition.
/// </summary>
internal sealed class KeyedAsyncLock
{
    private sealed class LockEntry
    {
        public SemaphoreSlim Semaphore { get; } = new(1, 1);

        public int RefCount;
    }

    private sealed class SingleLease : IDisposable
    {
        private KeyedAsyncLock? _owner;
        private string? _key;
        private LockEntry? _entry;

        internal SingleLease(KeyedAsyncLock owner, string key, LockEntry entry)
        {
            _owner = owner;
            _key = key;
            _entry = entry;
        }

        public void Dispose()
        {
            KeyedAsyncLock? owner = Interlocked.Exchange(ref _owner, null);
            if (owner is null)
            {
                return;
            }

            owner.ReleaseHeld(_key!, _entry!);
            _key = null;
            _entry = null;
        }
    }

    private sealed class MultiLease(List<IDisposable> leases) : IDisposable
    {
        private List<IDisposable>? _leases = leases;

        public void Dispose()
        {
            List<IDisposable>? leases = Interlocked.Exchange(ref _leases, null);
            if (leases is null)
            {
                return;
            }

            for (int i = leases.Count - 1; i >= 0; i--)
            {
                leases[i].Dispose();
            }
        }
    }

    private readonly Lock _gate = new();
    private readonly Dictionary<string, LockEntry> _entries = new(StringComparer.OrdinalIgnoreCase);

    internal int ActiveEntryCount
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    /// <summary>
    /// The keys that someone holds or waits for right now.
    /// </summary>
    internal string[] GetActiveKeys()
    {
        lock (_gate)
        {
            return [.. _entries.Keys];
        }
    }

    public async Task<IDisposable> AcquireAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        LockEntry entry;
        lock (_gate)
        {
            if (!_entries.TryGetValue(key, out LockEntry? existing))
            {
                existing = new LockEntry();
                _entries[key] = existing;
            }

            existing.RefCount++;
            entry = existing;
        }

        try
        {
            await entry.Semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            DecrementRefCountOnly(key, entry);
            throw;
        }

        return new SingleLease(this, key, entry);
    }

    public async Task<IDisposable> AcquireAllAsync(
        IEnumerable<string> keys,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keys);

        var uniqueKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string key in keys)
        {
            if (!string.IsNullOrWhiteSpace(key))
            {
                uniqueKeys.Add(key);
            }
        }

        if (uniqueKeys.Count == 0)
        {
            return new MultiLease([]);
        }

        List<string> sortedKeys = [.. uniqueKeys];
        sortedKeys.Sort(StringComparer.OrdinalIgnoreCase);

        var acquired = new List<IDisposable>(sortedKeys.Count);
        try
        {
            for (int i = 0; i < sortedKeys.Count; i++)
            {
                acquired.Add(await AcquireAsync(sortedKeys[i], cancellationToken).ConfigureAwait(false));
            }

            return new MultiLease(acquired);
        }
        catch
        {
            for (int i = acquired.Count - 1; i >= 0; i--)
            {
                acquired[i].Dispose();
            }

            throw;
        }
    }

    private void ReleaseHeld(string key, LockEntry entry)
    {
        entry.Semaphore.Release();
        DecrementRefCountOnly(key, entry);
    }

    private void DecrementRefCountOnly(string key, LockEntry entry)
    {
        bool shouldDispose = false;
        lock (_gate)
        {
            entry.RefCount--;
            if (entry.RefCount <= 0
                && _entries.TryGetValue(key, out LockEntry? current)
                && ReferenceEquals(current, entry))
            {
                _entries.Remove(key);
                shouldDispose = true;
            }
        }

        if (shouldDispose)
        {
            entry.Semaphore.Dispose();
        }
    }
}
