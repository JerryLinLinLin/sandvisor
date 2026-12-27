using System.Diagnostics.CodeAnalysis;
using System.Net;
using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Detection;

/// <summary>
/// One bounded in-memory receiver per Inspector epoch. Owned by the database writer lock.
/// Keep only process lifetimes from the latest guest revision, never command lines or paths.
/// </summary>
internal sealed class SocketEvidenceAdapter(Guid run, Guid epoch, string agent)
{
    private const int MaxTuples = 4096;
    private const int MaxHealthMetrics = 512;
    private readonly GuestProcessLifetimes _actors = new();
    private readonly Queue<(ulong StartKey, ProcessTupleEvidence Evidence)> _events = new();
    private readonly string _clientBootToken = Guid.NewGuid().ToString("N");
    private long _lost;
    private int _lastSlice;
    private bool _complete = true;

    internal bool Matches(Guid expectedRun, Guid expectedEpoch, string expectedAgent) =>
        run == expectedRun && epoch == expectedEpoch && agent == expectedAgent;

    internal SocketEvidenceStatus Status => new(run, epoch, _complete, _events.Count, _lost);

    internal ProcessNetworkTelemetry ClientSnapshot() => Snapshot(_clientBootToken);

    internal static bool HasValidTuple(TelemetryNetworkEvent item) =>
        item is { Source: TelemetrySource.LiveKernel, ProcessId: > 4, ProcessStartKey: > 0,
            LocalPort: > 0, RemotePort: > 0, BytesSent: >= 0, IsBlocked: false }
        && (item.Protocol, item.Operation) is ("TCP", "Connect") or ("UDP", "Send")
        && ValidAddress(item.LocalAddress, out IPAddress? local)
        && ValidAddress(item.RemoteEndpoint, out IPAddress? remote)
        && local.AddressFamily == remote.AddressFamily;

    private ProcessNetworkTelemetry Snapshot(string bootId) =>
        new(run, epoch, _complete, _lost, false, _events.Select(static item => item.Evidence).ToArray(), bootId);

    // Offline standalone page. Only the caller can attest to uninterrupted delivery and aliases.
    internal static ProcessNetworkTelemetry Project(
        NetworkCorrelationScope scope, GuestTelemetryBatch batch, int sliceIndex, bool sourceComplete,
        IReadOnlyDictionary<ulong, string> actorAliases, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(batch);
        ArgumentNullException.ThrowIfNull(actorAliases);
        var receiver = new SocketEvidenceAdapter(scope.Run, scope.Epoch, scope.BootId ?? string.Empty);
        receiver.Append(batch, sliceIndex, sourceComplete, 0, null, actorAliases, cancellationToken);
        return receiver.Snapshot(scope.BootId ?? string.Empty);
    }

    internal void Observe(GuestTelemetryBatch batch, ObservationSlice slice, long previous)
    {
        bool advanced = slice.Index > _lastSlice;
        if (slice.Index < _lastSlice || slice.Index > _lastSlice + 1)
        {
            _complete = false;
        }
        Append(batch, slice.Index, !slice.Partial, previous, advanced ? slice.Connections : 0, null, default);
        _lastSlice = slice.Index;
    }

    private void Append(GuestTelemetryBatch batch, int sliceIndex, bool sourceComplete, long previous,
        int? expectedConnections, IReadOnlyDictionary<ulong, string>? aliases, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (run == Guid.Empty || epoch == Guid.Empty || run == epoch || sliceIndex <= 0
            || batch.LastSequence < previous || batch.AgentInstanceId is not { Length: > 0 and <= 128 }
            || batch.AgentInstanceId != agent || !GuestControlClient.TryNormalizeAgentInstanceId(agent, out string? safe)
            || safe != agent || batch.Processes is not { Count: <= SandboxTelemetryDatabase.MaxBatchProcesses }
            || aliases?.Count > SandboxTelemetryDatabase.MaxBatchProcesses || batch.ProcessRevision < 0
            || batch.Network is not { Count: <= SandboxTelemetryDatabase.MaxBatchNetworkEvents }
            || batch.HealthMetrics?.Count > MaxHealthMetrics)
        {
            _complete = false;
            _actors.Invalidate();
            return;
        }

        _complete &= sourceComplete;
        foreach (TelemetryHealthMetric metric in batch.HealthMetrics ?? [])
        {
            if (metric is null)
            {
                _complete = false;
                continue;
            }
            _complete &= metric.EventsLost == 0 && metric.RealTimeBuffersLost == 0
                && metric.RingDropped == 0 && !metric.BulkSheddingActive;
            // Counters may recur across reports. Do not sum cumulative snapshots.
            _lost = Math.Max(_lost, metric.EventsLost);
        }

        if (!_actors.Update(batch, out bool changed))
        {
            _complete = false;
            return;
        }
        if (changed)
        {
            ApplyLifetimeUpdates();
        }
        while (_events.TryPeek(out var oldest) && oldest.Evidence.SliceIndex <= sliceIndex - ObservationWindow.Capacity)
        {
            _events.Dequeue();
            _complete = false;
        }

        // Validate ordering before emitting anything. A duplicate invalidates the earlier
        // candidate as well, even when that candidate had a valid endpoint tuple.
        long sequence = 0;
        foreach (var socket in batch.Network)
        {
            if (socket is null || socket.Sequence <= sequence || socket.Sequence > batch.LastSequence)
            {
                _complete = false;
                return;
            }
            sequence = socket.Sequence;
        }
        int ordinal = 0;
        foreach (TelemetryNetworkEvent item in batch.Network)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (item.Sequence <= previous)
            {
                continue; // Replayed prefix is not part of this Inspector slice.
            }
            ordinal++;
            if (!HasValidTuple(item) || !_actors.TryGet(item.ProcessStartKey, out var actor)
                || actor.Pid != item.ProcessId || actor.Start > item.TimestampUtc
                || actor.Exit is { } end && Microseconds(end) <= Microseconds(item.TimestampUtc))
            {
                _complete = false;
                continue;
            }

            // Use the same generation alias as InspectorHistory for the live stream.
            string? alias = aliases is null
                ? InspectorHistory.ActorAlias(run, actor.Pid, item.ProcessStartKey)
                : aliases.GetValueOrDefault(item.ProcessStartKey);
            if (alias is not { Length: > 0 and <= 64 }
                || !alias.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                _complete = false;
                continue;
            }
            if (_events.Count == MaxTuples)
            {
                _events.Dequeue();
                _complete = false;
            }
            bool tcp = item.Protocol == "TCP";
            _events.Enqueue((item.ProcessStartKey, new ProcessTupleEvidence(
                Microseconds(item.TimestampUtc), actor.Pid, Microseconds(actor.Start), alias,
                tcp ? NetworkTransport.Tcp : NetworkTransport.Udp, tcp ? NetworkOperation.Connect : NetworkOperation.Send,
                item.LocalAddress!, item.LocalPort!.Value, item.RemoteEndpoint, item.RemotePort,
                actor.Exit is { } exit ? Microseconds(exit) : null, SliceIndex: sliceIndex, SocketOrdinal: ordinal)));
        }
        if (expectedConnections.HasValue && expectedConnections != ordinal)
        {
            _complete = false;
        }
    }

    private void ApplyLifetimeUpdates()
    {
        int remaining = _events.Count;
        while (remaining-- > 0)
        {
            var (key, item) = _events.Dequeue();
            if (_actors.TryGet(key, out var actor))
            {
                long? exit = actor.Exit is { } end ? Microseconds(end) : null;
                if (actor.Pid != item.ProcessId || Microseconds(actor.Start) != item.ProcessStartUs
                    || exit <= item.TimestampUs || item.ProcessExitUs.HasValue && item.ProcessExitUs != exit)
                {
                    _complete = false;
                    continue;
                }
                if (item.ProcessExitUs != exit)
                {
                    item = item with { ProcessExitUs = exit };
                }
            }
            _events.Enqueue((key, item));
        }
    }

    private static long Microseconds(DateTimeOffset utc) =>
        (utc - DateTimeOffset.UnixEpoch).Ticks / TimeSpan.TicksPerMicrosecond;

    private static bool ValidAddress([NotNullWhen(true)] string? value, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        return value is { Length: > 0 and <= 45 } && !value.Contains('%', StringComparison.Ordinal)
            && IPAddress.TryParse(value, out address) && address.ToString() == value
            && !address.IsIPv4MappedToIPv6 && !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any);
    }
}
