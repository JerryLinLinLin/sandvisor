using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using Sandvisor.Analysis;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>Projects only newly consumed observations. A repeated process snapshot is not a new start.</summary>
internal sealed class InspectorHistory
{
    private const int MaxActors = 4096;
    private const int MaxSignals = 16;
    private readonly Dictionary<(int Pid, ulong StartKey), long> _starts = [];
    private readonly Queue<ObservationSlice> _slices = new();
    private readonly Dictionary<(string Actor, string Code, string Kind, bool Suspicious), int> _signals = [];
    private readonly Guid _run;
    private readonly Guid _epoch;
    private bool _truncated;
    private int _index;
    private DateTimeOffset _last;
    private bool _partial;
    private int _processes;
    private int _reads;
    private int _writes;
    private int _renames;
    private int _registry;
    private int _network;
    private int _api;
    private (int Pid, ulong Key, string? Alias) _lastActor;

    internal InspectorHistory(ObservationWindow? saved, OpenRuleSession.StartMarker[][]? markers)
    {
        if (saved is { Version: ObservationWindow.CurrentVersion, Slices.Count: > 0 and <= ObservationWindow.Capacity })
        {
            ObservationSlice first = saved.Slices[0];
            _run = first.Run;
            _epoch = first.Epoch;
            _index = first.Index - 1;
            foreach (ObservationSlice slice in saved.Slices)
            {
                if (slice.Run != _run || slice.Epoch != _epoch || slice.Index != ++_index
                    || slice.Index < 1 || slice.Index >= int.MaxValue || slice.EndUtc <= _last
                    || slice.Signals is not { Count: <= MaxSignals })
                {
                    throw new InvalidDataException("Inconsistent observation history.");
                }
                _last = slice.EndUtc;
                _slices.Enqueue(slice);
            }
            _truncated = saved.Truncated;
            _partial = true; // The matcher's temporal state cannot be restored across a database reopen.
        }
        else
        {
            _run = Guid.NewGuid();
            _epoch = Guid.NewGuid();
        }
        if (markers is { Length: > 0 })
        {
            foreach (OpenRuleSession.StartMarker start in markers[0].Take(MaxActors))
            {
                _starts.TryAdd((start.Pid, start.Key), start.Ticks);
            }
        }
    }

    internal Guid Run => _run;
    internal int StartCount => _starts.Count;

    internal OpenRuleSession.StartMarker[] CaptureStarts() =>
        _starts.Select(static entry => new OpenRuleSession.StartMarker(
            entry.Key.Pid, entry.Key.StartKey, entry.Value, 0, null)).ToArray();

    internal void MarkGap() => _partial = true;

    internal void Observe(OpenEvent item)
    {
        switch (item.Event)
        {
            case "process.start":
                if (_starts.Count < MaxActors)
                {
                    if (_starts.TryAdd((item.ProcessId, item.ProcessStartKey), item.TimestampUtc.UtcTicks))
                    {
                        _processes++;
                    }
                }
                else if (!_starts.ContainsKey((item.ProcessId, item.ProcessStartKey)))
                {
                    MarkGap();
                }
                break;
            case "file.read": _reads++; break;
            case "file.create":
            case "file.write": _writes++; break;
            case "file.rename": _renames++; break;
            case "registry.set":
            case "registry.delete":
            case "registry.createKey":
            case "registry.deleteKey": _registry++; break;
            case "network.observe": _network++; break;
            case OpenEventAdapter.ApiCursor: _api++; break;
        }
    }

    // Keep raw guest process identifiers out of prompts while allowing the Inspector to link both feeds.
    internal static string ActorAlias(Guid run, int pid, ulong startKey)
    {
        Span<byte> input = stackalloc byte[28];
        run.TryWriteBytes(input);
        BinaryPrimitives.WriteInt32LittleEndian(input[16..], pid);
        BinaryPrimitives.WriteUInt64LittleEndian(input[20..], startKey);
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(input, digest);
        return "P" + Convert.ToHexStringLower(digest[..12]);
    }

    internal void Record(OpenHit hit, ulong key, string kind)
    {
        if (hit.ProcessId <= 0 || key == 0)
        {
            MarkGap();
            return;
        }
        // Consecutive hits commonly belong to the same generation. Cache just one alias.
        if (_lastActor.Alias is null || _lastActor.Pid != hit.ProcessId || _lastActor.Key != key)
        {
            _lastActor = (hit.ProcessId, key, ActorAlias(_run, hit.ProcessId, key));
        }
        string actor = _lastActor.Alias;
        var signal = (actor, hit.Id, kind.ToLowerInvariant(), hit.Severity != "info");
        if (_signals.TryGetValue(signal, out int count))
        {
            _signals[signal] = count + 1;
        }
        else if (_signals.Count < MaxSignals)
        {
            _signals.Add(signal, 1);
        }
        else
        {
            // Do not let a burst of routine API requests crowd a later warning out of the model.
            MarkGap();
            if (hit.Severity != "info")
            {
                foreach (var old in _signals.Keys)
                {
                    if (!old.Suspicious)
                    {
                        _signals.Remove(old);
                        _signals.Add(signal, 1);
                        break;
                    }
                }
            }
        }
    }

    internal bool Flush(HookSummary? hooks = null)
    {
        _partial |= hooks?.Partial == true;
        if (hooks is not null && !hooks.IsValid(_api))
        {
            // Never checkpoint an inconsistent projection, even after a truncated batch.
            MarkGap();
            hooks = null;
        }
        if (hooks is null && !_partial && _processes + _reads + _writes + _renames + _registry + _network + _api == 0 && _signals.Count == 0)
        {
            return false;
        }
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (now <= _last)
        {
            _partial = true;
            now = _last.AddTicks(1);
        }
        _last = now;
        int index = checked(++_index);
        var signals = new List<BehaviorSignal>(_signals.Count);
        foreach (var (key, count) in _signals)
        {
            string reference = string.Create(CultureInfo.InvariantCulture, $"S{index}-{signals.Count + 1}");
            signals.Add(new(reference, key.Actor, key.Code, key.Kind, count, key.Suspicious,
                BehaviorCategories.TechniquesFor(key.Code)));
        }
        if (_slices.Count == ObservationWindow.Capacity)
        {
            _slices.Dequeue();
            _truncated = true;
        }
        _slices.Enqueue(new ObservationSlice(_run, _epoch, index, now, _partial, _processes, _reads, _writes,
            _renames, _registry, _network, signals.ToArray()) { ApiCalls = _api, Hooks = hooks });
        _signals.Clear();
        _partial = false;
        _processes = _reads = _writes = _renames = _registry = _network = _api = 0;
        return true;
    }

    internal ObservationWindow Snapshot() =>
        new(ObservationWindow.CurrentVersion, _truncated, _slices.ToArray());
}
