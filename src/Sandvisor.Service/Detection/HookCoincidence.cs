using System.Collections.Frozen;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Same-page, same-generation temporal context only. The hook contract lacks a reliable target ID.
/// Require exactly one candidate in BOTH directions. No target equivalence or causality is implied.
/// </summary>
internal static class HookCoincidence
{
    internal const long Radius = TimeSpan.TicksPerMillisecond * 250;
    private readonly record struct Key(int Pid, ulong Generation, string Operation);

    internal static Dictionary<long, OpenEvent> Find(IEnumerable<OpenEvent> calls,
        IReadOnlyList<OpenEvent> events, IReadOnlyList<TelemetryNetworkEvent> network, long previous,
        Func<int, ulong, DateTimeOffset, bool> isLive)
    {
        var operations = new Dictionary<Key, List<OpenEvent>>();
        var requests = new Dictionary<Key, List<OpenEvent>>();
        foreach (OpenEvent call in calls)
        {
            string operation = call.Fields["operation"];
            // HTTP session setup is not a socket connect. Only an explicit move can accompany a rename.
            if (call.Fields["outcome"] == "failure"
                || operation == "network.connect" && call.Fields["api"] is not ("connect" or "WSAConnect")
                || operation == "file.move" && call.Fields["api"] != "MoveFileWithProgressW")
            {
                continue;
            }
            Add(requests, call, operation);
        }

        // The common projection omits the socket source and operation. Consult the original page
        // only for admitted sequence IDs. An incomplete TCP row can compete but cannot earn a link.
        var connects = new HashSet<long>();
        foreach (TelemetryNetworkEvent socket in network)
        {
            if (socket is { Operation: "Connect" } && socket.Sequence > previous
                && requests.ContainsKey(new(socket.ProcessId, socket.ProcessStartKey, "network.connect"))
                && SocketEvidenceAdapter.HasValidTuple(socket))
            {
                connects.Add(socket.Sequence);
            }
        }
        foreach (OpenEvent item in events)
        {
            if (item.Sequence <= previous)
            {
                continue;
            }
            string? operation = item.Event switch
            {
                "file.delete" or "registry.set" or "registry.delete" => item.Event,
                "registry.createKey" => "registry.createkey",
                "registry.deleteKey" => "registry.deletekey",
                "file.rename" => "file.move",
                "network.observe" when item.Fields.GetValueOrDefault("protocol") == "TCP" => "network.connect",
                _ => null,
            };
            if (operation is not null && requests.ContainsKey(new(item.ProcessId, item.ProcessStartKey, operation))
                && isLive(item.ProcessId, item.ProcessStartKey, item.TimestampUtc))
            {
                Add(operations, item, operation);
            }
        }

        var result = new Dictionary<long, OpenEvent>();
        foreach (var (key, group) in requests)
        {
            if (!operations.TryGetValue(key, out var candidates))
            {
                continue;
            }
            group.Sort(static (a, b) => a.TimestampUtc.CompareTo(b.TimestampUtc));
            candidates.Sort(static (a, b) => a.TimestampUtc.CompareTo(b.TimestampUtc));
            foreach (var call in group)
            {
                if (Unique(candidates, call.TimestampUtc.UtcTicks) is { } witness
                    && (witness.Event != "network.observe" || connects.Contains(witness.Sequence))
                    && Unique(group, witness.TimestampUtc.UtcTicks) == call)
                {
                    result.Add(call.Sequence, witness with { Fields = FrozenDictionary<string, string>.Empty });
                }
            }
        }
        return result;
    }

    private static void Add(Dictionary<Key, List<OpenEvent>> entries, OpenEvent item, string operation)
    {
        var key = new Key(item.ProcessId, item.ProcessStartKey, operation);
        if (!entries.TryGetValue(key, out var list))
        {
            entries[key] = list = [];
        }
        list.Add(item);
    }

    // Binary search keeps a burst with thousands of same-timestamp candidates subquadratic.
    private static OpenEvent? Unique(List<OpenEvent> sorted, long ticks)
    {
        int lo = 0, hi = sorted.Count;
        while (lo < hi)
        {
            int mid = (lo + hi) / 2;
            if (sorted[mid].TimestampUtc.UtcTicks < ticks - Radius)
            {
                lo = mid + 1;
            }
            else
            {
                hi = mid;
            }
        }
        return lo < sorted.Count && sorted[lo].TimestampUtc.UtcTicks <= ticks + Radius
            && (lo + 1 == sorted.Count || sorted[lo + 1].TimestampUtc.UtcTicks > ticks + Radius)
            ? sorted[lo] : null;
    }
}
