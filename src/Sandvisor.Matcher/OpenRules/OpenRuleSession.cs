using System.Collections;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>Single-reader state. Feed one ordered epoch, calling Gap for any known loss.</summary>
public sealed class OpenRuleSession
{
    // Save only process identity, field presence and unresolved rule bits. The
    // caller binds these markers to the exact pack, guest and collector epoch.
    public sealed record StartMarker(int Pid, ulong Key, long Ticks, int Fields, byte[]? Pending);
    public int StartRevision { get; private set; }
    public bool TracksProcessStarts => _rules.GetPlan("process.start") is not null;

    public StartMarker[] CaptureStarts()
    {
        var result = new StartMarker[_starts.Count];
        int index = 0;
        foreach (var ((pid, key), state) in _starts)
        {
            byte[]? pending = null;
            if (state.GapNumber == _gapNumber && state.Pending is { } bits)
            {
                pending = new byte[(bits.Length + 7) / 8];
                bits.CopyTo(pending, 0);
            }
            result[index++] = new(pid, key, state.Ticks, state.Fields, pending);
        }
        return result;
    }

    public void RestoreStarts(StartMarker[] markers)
    {
        if (_starts.Count > 0 || _lastSequence != 0 || _lastSignalSequence != 0 || markers is not { Length: <= MaxStarts })
        {
            throw new InvalidDataException();
        }
        var identities = new HashSet<(int, ulong)>();
        foreach (var marker in markers)
        {
            if (marker is not { Pid: > 0, Key: > 0 and <= long.MaxValue, Ticks: > 0, Fields: >= 0 } || marker.Fields > MaxStartMask
                || !identities.Add((marker.Pid, marker.Key))
                || marker.Ticks > DateTimeOffset.MaxValue.Ticks
                || marker.Pending is { Length: > 0 } bytes && bytes.Length != (2 * _rules.TotalCount + 7) / 8)
            {
                throw new InvalidDataException();
            }
        }
        Gap();
        foreach (var marker in markers)
        {
            _starts.Add((marker.Pid, marker.Key), new(marker.Ticks, _gapNumber, marker.Fields)
            {
                Restored = true,
                Pending = marker.Pending is { Length: > 0 } bits ? new BitArray(bits) : null,
            });
        }
    }

    private const int MaxStarts = 4_096;
    private const int MaxWindows = 2_048;
    private readonly OpenRuleSet _rules;
    private readonly Dictionary<(int Pid, ulong Key), StartState> _starts = [];
    private long _gapNumber;
    private readonly Dictionary<WindowKey, LinkedListNode<Window>> _windows = [];
    private readonly LinkedList<Window> _recent = [];
    private long _lastSequence;
    private long _lastSignalSequence;

    private readonly record struct WindowKey(int Index, int Pid, ulong Key);

    // Remember only field presence and unresolved predicates, never guest strings.
    // Separate bits for a rule and its lead allow both to refer to process.start.
    private sealed class StartState(long ticks, long gapNumber, int fields)
    {
        internal long Ticks { get; } = ticks;
        internal long GapNumber { get; } = gapNumber;
        internal int Fields { get; set; } = fields;
        internal bool Restored { get; init; }
        internal BitArray? Pending { get; set; }
    }

    private sealed class Window(WindowKey key)
    {
        internal WindowKey Key { get; } = key;
        internal long LastTicks { get; set; }
        internal Queue<long>? Times { get; set; }
        internal List<DistinctEntry>? Values { get; set; }
    }

    private readonly OpenSequenceState? _sequences;
    private readonly OpenGraphState? _graphs;
    private readonly OpenFileRateSession? _rates;
    private readonly OpenActivityState? _activities;
    private bool _hasGap;

    internal OpenRuleSession(OpenRuleSet rules)
    {
        _rules = rules;
        _sequences = rules.UsesSequences || rules.UsesActivityGraphs ? new() : null;
        _activities = rules.UsesActivityGraphs ? new(_sequences!) : null;
        _graphs = rules.UsesProcessGraphs ? new() : null;
        _rates = rules.FileRates?.Start();
    }

    public int LastSearchSteps { get; private set; }
    public bool Partial => HasGap || _missingFields || _sequences?.Partial == true || _graphs?.Partial == true || _activities?.Partial == true;
    public bool HasGap
    {
        get => _hasGap || _sequences?.HasGap == true || _graphs?.HasGap == true || _rates?.Partial == true || _activities?.HasGap == true;
        private set => _hasGap = value;
    }
    private bool _missingFields;

    public void Gap()
    {
        // A gap does not start a new epoch. Keep replay protection across losses.
        HasGap = true;
        _gapNumber++;
        _sequences?.Gap();
        _graphs?.Gap();
        _rates?.Gap();
        _activities?.Gap();
        _windows.Clear();
        _recent.Clear();
    }

    /// <summary>Hook loss invalidates only correlations that consume hook evidence.</summary>
    public void GapApi()
    {
        if (!_rules.UsesApiEvents)
        {
            return;
        }
        HasGap = true;
        if (_rules.ApiCorrelations.Count == 0)
        {
            return;
        }
        foreach (int index in _rules.ApiCorrelations)
        {
            _sequences?.Forget(index);
        }
        LinkedListNode<Window>? node = _recent.First;
        while (node is not null)
        {
            LinkedListNode<Window>? next = node.Next;
            if (_rules.ApiCorrelations.Contains(node.Value.Key.Index))
            {
                _windows.Remove(node.Value.Key);
                _recent.Remove(node);
            }
            node = next;
        }
    }

    /// <summary>Signal IDs advance independently of operations. A signal can only satisfy a single event.</summary>
    public IReadOnlyList<OpenHit> ObserveSignal(OpenEvent item)
    {
        LastSearchSteps = 0;
        if (_rules.GetPlan(ApiSignal) is null)
        {
            return [];
        }
        if (item is not { Event: ApiSignal } || !Valid(item, _lastSignalSequence))
        {
            HasGap = true;
            return [];
        }
        _lastSignalSequence = item.Sequence;
        return Evaluate(item);
    }

    public IReadOnlyList<OpenHit> Observe(OpenEvent item)
    {
        if (item is { Event: ApiSignal })
        {
            return ObserveSignal(item);
        }
        LastSearchSteps = 0;
        if (item is null || !Valid(item, _lastSequence))
        {
            Gap();
            return [];
        }
        if (item.Sequence > 0)
        {
            _lastSequence = item.Sequence;
        }
        return Evaluate(item);
    }

    private IReadOnlyList<OpenHit> Evaluate(OpenEvent item)
    {
        if (_rules.GetPlan(item.Event) is not { } plan)
        {
            return Array.Empty<OpenHit>();
        }
        bool lateParent = _sequences?.Track(item) == true;
        StartState? start = null;
        bool enrichment = false;
        bool lineageOnly = false;
        if (item.Event == "process.start")
        {
            // Process snapshots can repeat at every poll without a durable sequence.
            var identity = (item.ProcessId, item.ProcessStartKey);
            int fields = StartFields(item.Fields);
            if (_starts.TryGetValue(identity, out start))
            {
                lineageOnly = start.GapNumber != _gapNumber || start.Restored;
                bool newFields = (fields & ~start.Fields) != 0;
                bool refresh = _graphs?.LifetimeChanged(item) == true;
                if (!refresh && !lateParent && (!newFields || start.GapNumber != _gapNumber ||
                    (start.Pending is null && _sequences is null && _graphs is null)))
                {
                    return [];
                }
                if (start.Ticks != item.TimestampUtc.UtcTicks || (!lineageOnly && (fields & start.Fields) != start.Fields))
                {
                    // An inconsistent snapshot invalidates any joins that depend on it.
                    Gap();
                    return [];
                }
                // Enrichment cannot retroactively insert an event in an ordered chain.
                if (_sequences is not null && (newFields || lateParent) &&
                    plan.Current.Any(static r => r.Sequence is not null || r.ActivityGraph is not null))
                {
                    HasGap = true;
                }
                if (newFields && start.GapNumber == _gapNumber)
                {
                    StartRevision++;
                    start.Fields = fields;
                }
                enrichment = true;
            }
            else
            {
                if (_starts.Count >= MaxStarts)
                {
                    HasGap = true;
                    return [];
                }
                start = new(item.TimestampUtc.UtcTicks, _gapNumber, fields);
                StartRevision++;
                _starts.Add(identity, start);
            }
        }

        if (start is not null)
        {
            _graphs?.BeginStart(item);
        }

        _activities?.Begin(item);
        List<OpenHit>? hits = null;
        var rateHits = plan.UsesRates ? _rates?.Observe(item) : null;
        foreach (var rule in plan.Current)
        {
            OpenActivityState.Proof? proof = null;
            ulong[]? witnesses = null;
            bool match = rule switch
            {
                { ActivityGraph: { } activity } => !enrichment &&
                    (proof = _activities!.Observe(rule.Index, activity, rule.WithinSeconds, item)) is not null,
                { FileRate: not null } => rateHits is { Count: > 0 } && (rateHits[0].Id == rule.Index ||
                    rateHits.Count > 1 && rateHits[1].Id == rule.Index),
                { Graph: { } graph } => _graphs!.Observe(rule.Index, graph, rule.WithinSeconds, item, out witnesses, lineageOnly),
                { Sequence: { } steps } => !enrichment && _sequences!.Observe(rule.Index, steps, rule.WithinSeconds, item),
                _ => Accept(rule, item, start, enrichment, lead: false)
                    && (rule.WithinSeconds == 0 || Correlate(rule, item, lead: false)),
            };
            if (!match)
            {
                continue;
            }
            var terminal = witnesses is null ? default : _graphs!.Terminal(witnesses);
            (hits ??= []).Add(new(rule.Id, rule.Title, rule.Severity, item.Event, item.Sequence,
                witnesses is null ? item.TimestampUtc.ToUniversalTime() : new DateTimeOffset(terminal.Started, TimeSpan.Zero),
                witnesses is null ? item.ProcessId : terminal.Pid)
            {
                GraphProcessStartKeys = witnesses,
                ActivityProcessStartKeys = proof?.Actors,
                ActivitySequences = proof?.Sequences,
                ArtifactBinding = rule.ActivityGraph?.Identity,
                IsSingleEvent = rule.Where is not null && rule.WithinSeconds == 0,
                Group = rule.Group,
                GroupTitle = rule.GroupTitle,
                Description = rule.Description,
            });
        }
        if (start is not null && _graphs is not null)
        {
            LastSearchSteps = _graphs.SearchSteps;
        }
        LastSearchSteps += _activities?.SearchSteps ?? 0;
        // A record must never serve as its own "after" prerequisite.
        foreach (var rule in plan.Leads)
        {
            if (Accept(rule, item, start, enrichment, lead: true))
            {
                Correlate(rule, item, lead: true);
            }
        }
        return hits is null ? [] : hits;
    }

    // Bit positions are checkpoint data. Append new fields at the end.
    private static readonly string[] s_startFields =
    [
        "process", "imagePath", "commandLine", "creationMethod", "originalFileName", "signer", "signatureStatus",
        "companyName", "productName", "imageSha256", "integrityLevel", "fileDescription", "managed", "imageFolder",
        "role", "fileKind", "internalName", "productVersion", "fileVersion",
        "signatureType", "signatureValid", "removableVolume", "systemAccount", "administrator",
    ];
    // The on-disk marker reserves one non-negative Int32. Never silently wrap
    // its bit positions if the event catalog outgrows this checkpoint format.
    private static int MaxStartMask => s_startFields.Length <= 31
        ? (int)((1U << s_startFields.Length) - 1U)
        : throw new InvalidOperationException("The process checkpoint needs a wider field mask.");

    private static int StartFields(IReadOnlyDictionary<string, string> fields)
    {
        _ = MaxStartMask;
        int mask = 0;
        foreach (var (field, value) in fields)
        {
            if (!string.IsNullOrEmpty(value))
            {
                int index = Array.IndexOf(s_startFields, field);
                if (index >= 0)
                {
                    mask |= 1 << index;
                }
            }
        }
        return mask;
    }

    private bool Accept(Rule rule, OpenEvent item, StartState? start, bool enrichment, bool lead)
    {
        int bit = lead ? rule.Index + _rules.TotalCount : rule.Index;
        if (enrichment && (start!.GapNumber != _gapNumber || start.Pending?[bit] != true))
        {
            return false;
        }
        bool? matches = (lead ? rule.After!.Where : rule.Where!).Match(item);
        bool? excluded = matches != false && !lead && rule.Except is { } except
            ? except.Match(item) : false;
        bool unresolved = matches != false && excluded != true && (matches is null || excluded is null);
        // A missing field on an immutable event cannot be enriched later.
        // Keep unrelated evidence and temporal windows intact.
        if (unresolved && (start is null || _rules.Version >= 2))
        {
            _missingFields = true;
        }
        if (start is not null && (unresolved || enrichment))
        {
            (start.Pending ??= new BitArray(2 * _rules.TotalCount))[bit] = unresolved;
        }
        if (matches != true || excluded != false)
        {
            return false;
        }
        if (enrichment && rule.WithinSeconds > 0)
        {
            // Late evidence cannot retroactively seed, refresh or count a temporal event.
            HasGap = true;
            return false;
        }
        return true;
    }

    private static bool Valid(OpenEvent item, long lastSequence)
    {
        if (!KnownEventV2(item.Event) || item.ProcessId < 0 || item.TimestampUtc == default ||
            item.ProcessStartKey > long.MaxValue || item.ParentProcessId < 0 || item.ParentProcessStartKey > long.MaxValue ||
            (item.ParentProcessId == 0 && item.ParentProcessStartKey != 0) ||
            (item.Event != "process.start" && (item.ParentProcessId != 0 || item.ParentProcessStartKey != 0 || item.ProcessExitTicks != null)) ||
            (item.ProcessExitTicks is { } exit && (exit < item.TimestampUtc.UtcTicks || exit > DateTimeOffset.MaxValue.Ticks)) ||
            ((item.ArtifactId == 0) != (item.ArtifactVersion == 0)) || (item.ArtifactId != 0 && !SupportsArtifact(item.Event)) ||
            item.Sequence < 0 || (item.Sequence > 0 && item.Sequence <= lastSequence) ||
            (item.Sequence == 0 && item.Event != "process.start") ||
            (item.Event is "process.start" or ApiCall or ApiSignal && (item.ProcessId == 0 || item.ProcessStartKey == 0)) ||
            item.Fields is null || item.Fields.Count > s_startFields.Length)
        {
            return false;
        }
        bool api = item.Event is ApiCall or ApiSignal;
        if (api && !item.Fields.ContainsKey("api"))
        {
            return false;
        }
        foreach (var (field, value) in item.Fields)
        {
            if (!AllowsInput(item.Event, field) || value is null ||
                (api ? !ValidApiField(item.Event, field, value) : value.Length > 32_768 || value.Contains('\0')))
            {
                return false;
            }
        }
        return true;
    }

    private static bool ValidApiField(string name, string field, string value) => field switch
    {
        "outcome" or "trust" when name == ApiSignal => value == "unknown",
        "outcome" => value is "success" or "failure" or "unknown",
        "trust" => value is "system" or "app" or "other" or "unknown",
        _ => value.Length is > 0 and <= 96 && value[0] is not ('.' or '-') &&
            value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'),
    };

    private readonly record struct DistinctEntry(Guid Digest, long Ticks);

    // Keep only the most recent observation for each of the threshold most recent
    // distinct values. Removing any older value cannot change a threshold crossing.
    private static bool CountDistinct(Window state, Rule rule, OpenEvent item, long earliest, string value)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(MemoryMarshal.AsBytes(value.AsSpan()), digest);
        var key = new Guid(digest[..16]);
        var entries = state.Values ??= [];
        int stale = 0;
        while (stale < entries.Count && entries[stale].Ticks < earliest)
        {
            stale++;
        }
        entries.RemoveRange(0, stale);
        bool alreadyMet = entries.Count == rule.Count;
        int remove = alreadyMet ? 0 : -1;
        for (int i = 0; i < entries.Count; i++)
        {
            if (entries[i].Digest == key)
            {
                remove = i;
                break;
            }
        }
        if (remove >= 0)
        {
            entries.RemoveAt(remove);
        }
        entries.Add(new(key, item.TimestampUtc.UtcTicks));
        return !alreadyMet && entries.Count == rule.Count;
    }

    private bool Correlate(Rule rule, OpenEvent item, bool lead)
    {
        if (item.ProcessId == 0 || item.ProcessStartKey == 0)
        {
            HasGap = true;
            return false;
        }

        string? value = null;
        if (rule.DistinctBy is { } field)
        {
            value = OpenExpression.ReadField(item, field);
            if (string.IsNullOrEmpty(value))
            {
                _missingFields = true;
                return false;
            }
            if (item.Event != ObservedObject || field != "name")
            {
                value = value.ToUpperInvariant();
            }
        }
        var key = new WindowKey(rule.Index, item.ProcessId, item.ProcessStartKey);
        long now = item.TimestampUtc.UtcTicks;
        long earliest = now - rule.WithinSeconds * TimeSpan.TicksPerSecond;
        if (_windows.TryGetValue(key, out var node))
        {
            _recent.Remove(node);
            if (now < node.Value.LastTicks || node.Value.LastTicks < earliest)
            {
                // A late record must never match a future prerequisite.
                HasGap |= now < node.Value.LastTicks;
                _windows.Remove(key);
                node = null;
            }
        }
        if (node != null)
        {
            _recent.AddLast(node);
            if (!lead && rule.After is not null)
            {
                return true;
            }
        }
        else
        {
            if (!lead && rule.After is not null)
            {
                return false;
            }
            if (_windows.Count >= MaxWindows)
            {
                _windows.Remove(_recent.First!.Value.Key);
                _recent.RemoveFirst();
                HasGap = true;
            }
            node = _recent.AddLast(new Window(key));
            _windows.Add(key, node);
        }
        node.Value.LastTicks = now;
        if (lead)
        {
            return false;
        }

        if (value is not null)
        {
            return CountDistinct(node.Value, rule, item, earliest, value);
        }

        // Keep only the most recent threshold events. Fire on crossing, not every extra record.
        var times = node.Value.Times ??= new Queue<long>(rule.Count);
        while (times.TryPeek(out long first) && first < earliest)
        {
            times.Dequeue();
        }
        bool alreadyMet = times.Count == rule.Count;
        if (alreadyMet)
        {
            times.Dequeue();
        }
        times.Enqueue(now);
        return !alreadyMet && times.Count == rule.Count;
    }
}
