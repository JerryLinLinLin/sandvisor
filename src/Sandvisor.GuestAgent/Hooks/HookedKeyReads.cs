using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Sandvisor.GuestAgent.Hooks;

/// <summary>
/// The registry keys that processes opened for reading in the last seconds, as the API hook saw them. A program that
/// searches the registry opens tens of thousands of keys in that time, so finding one must not depend on their number.
/// All processes share one limit, so their number does not matter for the memory either.
/// </summary>
/// <remarks>
/// Only the last part of a name is kept, because the rest can be relative to a key that was open already, or go
/// through CurrentControlSet. The kernel event of every open takes one record away, also when the key is of no
/// interest, so that opening a harmless key does not explain another one with the same last part. The records of a
/// process outlive it for the same few seconds, because the kernel events about its last opens come after its end.
/// </remarks>
internal sealed class HookedKeyReads
{
    private const int MaxReads = 262_144;
    private const int MaxReadsPerName = 4_096;
    private const int KeptCapacity = 1_024;

    /// <summary>Kernel events come up to a second late, and a decision about a key waits two more.</summary>
    private static readonly TimeSpan s_keepTime = TimeSpan.FromSeconds(6);

    /// <summary>A record is written after the call returned, which can take a while on a busy system.</summary>
    private static readonly long s_maxRecordDelayTicks = TimeSpan.FromMilliseconds(500).Ticks;

    private readonly Lock _lock = new();

    // By the time the record arrived. The time in it comes from the process, which could make those of others look old.
    private readonly Queue<(ReadKey Key, long AtTicks, long AddedAt)> _byAge = [];
    private readonly Dictionary<ReadKey, List<long>> _byName = [];

    /// <summary>Whose read it was, and the hash of the last part of the name.</summary>
    private readonly record struct ReadKey(HookEvidence Process, int NameHash);

    public void Add(HookEvidence process, string name, DateTimeOffset atUtc)
    {
        var key = new ReadKey(process, HashLastPart(name));
        long at = atUtc.UtcTicks;
        lock (_lock)
        {
            DropLocked(maxLeft: MaxReads - 1);
            ref List<long>? times = ref CollectionsMarshal.GetValueRefOrAddDefault(_byName, key, out _);
            times ??= [];
            if (times.Count >= MaxReadsPerName)
            {
                times.RemoveAt(0);
            }

            times.Add(at);
            _byAge.Enqueue((key, at, Stopwatch.GetTimestamp()));
        }
    }

    /// <summary>Has to be called now and then, to give the memory back once a search through the registry is over.</summary>
    public void DropOld()
    {
        lock (_lock)
        {
            DropLocked(MaxReads);
            if (_byAge.Capacity > KeptCapacity && _byAge.Count < _byAge.Capacity / 4)
            {
                _byAge.TrimExcess();
                _byName.TrimExcess();
            }
        }
    }

    /// <summary>Finds and uses up the record that fits an open by this process at that time best.</summary>
    public bool TryTake(HookEvidence process, string keyPath, DateTimeOffset openedAtUtc)
    {
        var key = new ReadKey(process, HashLastPart(keyPath));
        long opened = openedAtUtc.UtcTicks;
        lock (_lock)
        {
            if (!_byName.TryGetValue(key, out List<long>? times))
            {
                return false;
            }

            // The clock of the records runs behind, so the last one before the open comes first. One after it was
            // written late.
            long best = -1L;
            foreach (long at in times)
            {
                if (at < opened - HookEvidence.ClockTolerance.Ticks || at > opened + s_maxRecordDelayTicks)
                {
                    continue;
                }

                if (best < 0L || (at <= opened ? at > best || best > opened : best > opened && at < best))
                {
                    best = at;
                }
            }

            return best >= 0L && RemoveLocked(key, best);
        }
    }

    private void DropLocked(int maxLeft)
    {
        while (_byAge.TryPeek(out (ReadKey Key, long AtTicks, long AddedAt) oldest)
            && (_byAge.Count > maxLeft || Stopwatch.GetElapsedTime(oldest.AddedAt) > s_keepTime))
        {
            _ = _byAge.Dequeue();
            _ = RemoveLocked(oldest.Key, oldest.AtTicks);
        }
    }

    private bool RemoveLocked(ReadKey key, long at)
    {
        if (!_byName.TryGetValue(key, out List<long>? times) || !times.Remove(at))
        {
            return false;
        }

        if (times.Count == 0)
        {
            _ = _byName.Remove(key);
        }

        return true;
    }

    private static int HashLastPart(string path)
    {
        // The names in kernel events are trimmed when they are read, and some keys of Windows end with a space.
        ReadOnlySpan<char> trimmed = path.AsSpan().Trim().TrimEnd('\\');
        return string.GetHashCode(trimmed[(trimmed.LastIndexOf('\\') + 1)..], StringComparison.OrdinalIgnoreCase);
    }
}
