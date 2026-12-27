using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Service.Detection;

/// <summary>Only retain process generation and lifetime. A revision is scoped to one guest agent.</summary>
internal sealed class GuestProcessLifetimes
{
    internal readonly record struct Lifetime(int Pid, DateTimeOffset Start, DateTimeOffset? Exit);
    private readonly Dictionary<ulong, Lifetime> _actors = [];
    private long? _revision;
    private long? _prefixRevision;

    internal bool TryGet(ulong key, out Lifetime actor) => _actors.TryGetValue(key, out actor);

    internal void Invalidate() => _actors.Clear();

    // A missing snapshot is reusable only at a known unchanged revision. Validate the whole
    // snapshot before advancing the watermark so a corrupt high revision cannot prevent recovery.
    internal bool Update(GuestTelemetryBatch batch, out bool changed)
    {
        changed = false;
        long? prefix = batch.ProcessPrefixRevision;
        long? incoming = batch.ProcessRevision ?? prefix;
        if (prefix is null && _prefixRevision is null && batch.Processes is { Count: 0 }
            && _revision.HasValue && _revision == batch.ProcessRevision)
        {
            return true;
        }
        _actors.Clear();
        if (batch.Processes is null or { Count: > TelemetryStreamProtocol.MaxProcessesPerBatch }
            || incoming < 0 || (prefix.HasValue && (batch.ProcessRevision.HasValue || prefix <= 0 || prefix <= _revision))
            || ((_prefixRevision ?? _revision) is long minimum && (!incoming.HasValue || incoming < minimum)))
        {
            return false;
        }

        foreach (var process in batch.Processes)
        {
            if (process is not { Source: TelemetrySource.LiveKernel, ProcessId: > 4,
                    ProcessStartKey: > 0 and <= long.MaxValue })
            {
                continue;
            }
            if (process.StartedAtUtc <= DateTimeOffset.UnixEpoch || process.ExitedAtUtc < process.StartedAtUtc
                || process.IsAlive == process.ExitedAtUtc.HasValue
                || !_actors.TryAdd(process.ProcessStartKey, new(process.ProcessId, process.StartedAtUtc, process.ExitedAtUtc)))
            {
                _actors.Clear();
                return false;
            }
        }
        _prefixRevision = prefix;
        _revision = batch.ProcessRevision ?? _revision;
        changed = _actors.Count > 0;
        return true;
    }
}
