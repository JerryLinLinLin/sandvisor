using System.Collections.Concurrent;
using System.Runtime.CompilerServices;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Lock-free, L1/L2-cache-resident 64 KiB atomic PID membership bitmap covering PIDs 0..524,287,
/// with idempotent concurrent overflow tracking for PIDs &gt; 524,287.
/// Designed for ~15 ns zero-allocation pre-filtering inside high-frequency Bulk ETW callbacks.
/// </summary>
internal sealed class AtomicPidBitmap
{
    public const int WordCount = 16_384; // 16,384 * 4 bytes = 65,536 bytes (64 KiB)
    public const int BitCapacity = WordCount * 32; // 524,288 bits (PIDs 0..524,287)
    public const int MaxBitmapPid = BitCapacity - 1;

    private readonly uint[] _words = new uint[WordCount];
    private readonly ConcurrentDictionary<int, byte> _overflowPids = new();
    private int _hasOverflowPids;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Contains(int pid)
    {
        if ((uint)pid < (uint)BitCapacity)
        {
            uint word = Volatile.Read(ref _words[pid >> 5]);
            return (word & (1u << (pid & 31))) != 0u;
        }

        return pid > MaxBitmapPid
            && Volatile.Read(ref _hasOverflowPids) > 0
            && _overflowPids.ContainsKey(pid);
    }

    public void Set(int pid)
    {
        if (pid < 0)
        {
            return;
        }

        if ((uint)pid < (uint)BitCapacity)
        {
            _ = Interlocked.Or(ref _words[pid >> 5], 1u << (pid & 31));
            return;
        }

        // Increment before TryAdd (and roll back on duplicate) so _hasOverflowPids >= _overflowPids.Count
        // always holds under concurrent Set/Clear interleavings while keeping Set idempotent.
        _ = Interlocked.Increment(ref _hasOverflowPids);
        if (!_overflowPids.TryAdd(pid, 0))
        {
            _ = Interlocked.Decrement(ref _hasOverflowPids);
        }
    }

    public void Clear(int pid)
    {
        if (pid < 0)
        {
            return;
        }

        if ((uint)pid < (uint)BitCapacity)
        {
            _ = Interlocked.And(ref _words[pid >> 5], ~(1u << (pid & 31)));
            return;
        }

        if (Volatile.Read(ref _hasOverflowPids) > 0 && _overflowPids.TryRemove(pid, out _))
        {
            _ = Interlocked.Decrement(ref _hasOverflowPids);
        }
    }

    public void ClearAll()
    {
        for (int i = 0; i < WordCount; i++)
        {
            Volatile.Write(ref _words[i], 0u);
        }

        if (Volatile.Read(ref _hasOverflowPids) > 0)
        {
            foreach (KeyValuePair<int, byte> entry in _overflowPids)
            {
                if (_overflowPids.TryRemove(entry.Key, out _))
                {
                    _ = Interlocked.Decrement(ref _hasOverflowPids);
                }
            }
        }
    }
}
