using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Orchestration;
using EventCategoryMask = Sandvisor.Matcher.OpenRules.EventCategoryMask;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Per-boot guest observations before rule evaluation. Only fixed vocabulary and local counters
/// cross the decision boundary. Guest sequence orders streams within a page, never across pages.
/// </summary>
internal sealed partial class DecisionEvidence
{
    private readonly record struct Observation(
        int Actor, string Action, string Target, string Outcome, int Pair = 0, string Relevance = "unknown",
        string? RenameTo = null);
    private readonly record struct Run(int Batch, Observation Item, int Count, long FirstSequence, long InterleavedEnd = 0);

    // All generated text is ASCII. A dense hook table can use additional space
    // while leaving room for the slice and launch headers in the 4096-byte input.
    private const int NormalChars = 2200;
    private const int MaxChars = 3100;
    private const int ReservedRecentChars = 200;
    private const int MaxActors = 512;
    private const int MaxPaths = 512;
    private const int MaxPathChars = 1024;

    private readonly OriginHistory _origins = new();
    private readonly HashSet<Guid> _changedPaths = [];
    private readonly Run[] _runs = new Run[64];
    private int _batch;
    private int _next;
    private int _retained;
    private bool _trimmed;
    private bool _loss;
    private bool _uncertainOrder;
    private long _replayed;
    private string? _agent;
    private GuestGapTracker? _standaloneGaps;
    private readonly SequenceWindow _fileSequences = new();
    private readonly SequenceWindow _apiSequences = new();
    private readonly SequenceWindow _registrySequences = new();
    private readonly SequenceWindow _networkSequences = new();
    private long _reads;
    private long _browserStoreReads;
    private long _creates;
    private long _writes;
    private long _renames;
    private long _deletes;
    private long _userDataChanges;
    private long _startupChanges;
    private long _changedNew;
    private long _changedAfterRead;
    private long _changedUnknown;
    private long _persistenceWrites;
    private long _publicNetwork;
    private long _publicSent;
    private long _privateNetwork;
    private long _blocked;
    private long _apiRecords;
    private long _possiblePairs;
    private long _truncatedHooks;
    private readonly Dictionary<string, HookCounts> _hookCounts = new(StringComparer.Ordinal);

    public void Observe(GuestTelemetryBatch batch) => Observe(batch, null);

    internal void Observe(GuestTelemetryBatch batch, EventCategoryMask? pageGaps)
    {
        ArgumentNullException.ThrowIfNull(batch);
        if (_batch < int.MaxValue)
        {
            _batch++;
        }

        bool hadLoss = _loss;
        bool validAgent = GuestControlClient.TryNormalizeAgentInstanceId(batch.AgentInstanceId, out string? agent);
        if (agent is not null)
        {
            // Keep only a local epoch digest so that saved replay filters need
            // no guest strings. It is never rendered in the decision context.
            agent = Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(agent)));
        }

        bool agentChanged = !validAgent || (agent is not null && _agent is not null && agent != _agent);
        if (agentChanged)
        {
            // Saved-state resume can replace a guest agent without changing the boot.
            // Its event counters restart. Never recycle aliases in the retained timeline.
            _loss = true;
            _origins.Clear();
            _actors.Clear();
            _processes.Clear();
            ClearRelevance();
            _lifetimes.Clear();
            _fileSequences.Clear();
            _restoredLaunchFloor = 0;
            _apiSequences.Clear();
            _registrySequences.Clear();
            _networkSequences.Clear();
        }

        _agent = agent ?? _agent;
        long previousGuestSequence = agentChanged ? 0 : _guestSequence;
        _guestSequence = Math.Max(previousGuestSequence, batch.LastSequence);
        EventCategoryMask gaps = pageGaps ?? (_standaloneGaps ??= new GuestGapTracker()).Observe(batch, agentChanged);
        bool kernelGap = !validAgent || (gaps & EventCategoryMask.Process) != 0;
        if (kernelGap)
        {
            // A missed exit or launch makes cached PID-only associations unsafe.
            _lifetimes.Clear();
            _processes.Clear();
            ClearRelevance();
        }

        bool fileGap = kernelGap || (gaps & (EventCategoryMask.FileRead | EventCategoryMask.FileMutation)) != 0;
        LaunchCoverageGap = fileGap || agentChanged;
        if (LaunchCoverageGap)
        {
            _lastLaunchUncertainty = DateTimeOffset.UtcNow;
            _origins.Clear();
        }

        bool apiGap = (gaps & EventCategoryMask.ApiCall) != 0;
        _loss |= gaps != EventCategoryMask.None;

        if (validAgent)
        {
            ObserveProcesses(batch.Processes ?? []);
        }

        // The guest paginates four sequence-ordered streams. Merge their heads with constant space.
        IReadOnlyList<TelemetryFileEvent> files = batch.Files ?? [];
        IReadOnlyList<TelemetryRegistryEvent> registry = batch.Registry ?? [];
        IReadOnlyList<TelemetryNetworkEvent> network = batch.Network ?? [];
        IReadOnlyList<TelemetryApiEvent> apis = batch.ApiEvents ?? [];
        // Late or repeated sequences suppress pairing. Previously counted file rows
        // cannot invalidate a known origin merely by being retransmitted.
        bool orderedFiles = true;
        bool replayedFiles = false;
        long previousFile = _fileSequences.Highest;
        foreach (TelemetryFileEvent item in files)
        {
            if (_fileSequences.HasSeen(item.Sequence))
            {
                replayedFiles = true;
                continue;
            }

            orderedFiles &= item.Sequence > previousFile;
            previousFile = item.Sequence;
        }

        bool orderedApis = true;
        long previousApi = _apiSequences.Highest;
        int fileIndex = 0;
        foreach (TelemetryApiEvent item in apis)
        {
            // File and API records share the guest sequence counter.
            while (fileIndex < files.Count && files[fileIndex].Sequence < item.Sequence)
            {
                fileIndex++;
            }

            orderedApis &= item.Sequence > previousApi
                && (fileIndex == files.Count || files[fileIndex].Sequence != item.Sequence);
            previousApi = item.Sequence;
        }

        _uncertainOrder |= !orderedApis;
        bool pageGap = agentChanged || fileGap || apiGap || !orderedFiles || !orderedApis
            || (gaps & (EventCategoryMask.Registry | EventCategoryMask.Network)) != 0;
        PrepareScriptLinks(pageGap);
        _groupBackground = !pageGap && !replayedFiles && _batch < int.MaxValue;
        bool trackHistory = _groupBackground && (gaps & EventCategoryMask.ApiSignal) == 0;
        PrepareConsequences(trackHistory, batch, previousGuestSequence);
        if (!trackHistory)
        {
            ClearFileHistory();
        }

        if (!orderedFiles)
        {
            _uncertainOrder = true;
            _origins.Clear();
        }

        FilePairs? pairs = fileGap || apiGap || replayedFiles || !orderedFiles || !orderedApis
            ? null : FindFilePairs(files, apis);
        _possiblePairs += pairs?.Files.Count ?? 0;
        int f = 0;
        int r = 0;
        int n = 0;
        int a = 0;
        long previous = 0;
        while (f < files.Count || r < registry.Count || n < network.Count || a < apis.Count)
        {
            long file = f < files.Count ? files[f].Sequence : long.MaxValue;
            long reg = r < registry.Count ? registry[r].Sequence : long.MaxValue;
            long net = n < network.Count ? network[n].Sequence : long.MaxValue;
            long api = a < apis.Count ? apis[a].Sequence : long.MaxValue;
            long first = Math.Min(Math.Min(file, reg), Math.Min(net, api));
            _groupBackground &= first > previous;
            _uncertainOrder |= first <= previous;
            previous = first;
            if (f < files.Count && first == file)
            {
                if (Accept(_fileSequences, file))
                {
                    ObserveFile(files[f], pairs?.Files.GetValueOrDefault(f) ?? 0, orderedFiles && !fileGap,
                        trackHistory && _groupBackground);
                }

                f++;
            }
            else if (r < registry.Count && first == reg)
            {
                if (Accept(_registrySequences, reg))
                {
                    ObserveRegistry(registry[r]);
                }

                r++;
            }
            else if (n < network.Count && first == net)
            {
                if (Accept(_networkSequences, net))
                {
                    ObserveNetwork(network[n]);
                }

                n++;
            }
            else
            {
                if (Accept(_apiSequences, api))
                {
                    ObserveApi(apis[a], pairs?.Apis.GetValueOrDefault(a) ?? 0, !kernelGap);
                }

                a++;
            }
        }

        if (!_groupBackground)
        {
            ClearFileHistory();
        }

        CompleteConsequences();
        if (!hadLoss && _loss)
        {
            NoveltyRevision++;
        }
    }

    private bool Accept(SequenceWindow window, long sequence)
    {
        if (window.TryAdd(sequence, out bool evicted))
        {
            return true;
        }

        if (evicted)
        {
            _loss = true;
        }
        else
        {
            _replayed++;
        }

        _groupBackground = false;
        _uncertainOrder = true;
        return false;
    }

    private void AppendProtectionContext(StringBuilder output)
    {
        if (_browserStoreReads > 0)
        {
            output.Append(CultureInfo.InvariantCulture, $"browser_login_store_reads={_browserStoreReads} (path class only)\n");
        }

        long protectedCount = _hookCounts.GetValueOrDefault("CryptProtectData")?.Ok ?? 0;
        long unprotectedCount = _hookCounts.GetValueOrDefault("CryptUnprotectData")?.Ok ?? 0;
        if (protectedCount > 0 || unprotectedCount > 0)
        {
            output.Append(CultureInfo.InvariantCulture,
                $"DPAPI successful calls (protect data/unprotect data)={protectedCount}/{unprotectedCount}. Sent bytes do not identify content.\n");
        }
    }

    private void AppendCapacity(StringBuilder output)
    {
        _origins.AppendCoverage(output);
        if (ActorCapacityReached)
        {
            output.Append("actor_capacity_reached=1 further attribution limited\n");
        }
    }

    private void AppendTotals(StringBuilder output)
    {
        output.Append(CultureInfo.InvariantCulture,
            $"Unverified guest totals. batches={_batch} loss_reported={(_loss ? 1 : 0)}\n");
        output.Append(CultureInfo.InvariantCulture,
            $"reads={_reads} creates={_creates} changes(new/prior-read/unknown)={_changedNew}/{_changedAfterRead}/{_changedUnknown}");
        output.Append(CultureInfo.InvariantCulture,
            $" distinct_changed_paths>={_changedPaths.Count} persistence_key_writes={_persistenceWrites}\n");
        output.Append(CultureInfo.InvariantCulture,
            $"changes(write/rename/delete)={_writes}/{_renames}/{_deletes} user-data={_userDataChanges} startup={_startupChanges}\n");
        output.Append(CultureInfo.InvariantCulture,
            $"network(public/private)={_publicNetwork}/{_privateNetwork} blocked={_blocked} api_records={_apiRecords}\n");
        output.Append(CultureInfo.InvariantCulture,
            $"public_sent={_publicSent} hooks_truncated={_truncatedHooks} order_uncertain={(_uncertainOrder ? 1 : 0)}\n");
        AppendCapacity(output);
        AppendWorkflows(output);
        AppendProtectionContext(output);
        AppendConsequences(output);
        AppendScripts(output);
        AppendProcessRoles(output);
        AppendFileHistory(output);

        if (_replayed > 0)
        {
            output.Append(CultureInfo.InvariantCulture, $"repeated_sequences_ignored={_replayed}\n");
        }

        output.Append("API records can overlap effects or nested calls. Do not sum as actions.\n");
        if (_possiblePairs > 0)
        {
            output.Append(CultureInfo.InvariantCulture,
                $"file_effects={_creates + _writes + _renames + _deletes} possible_etw_hook_pairs={_possiblePairs} (each pair? counts once per batch)\n");
        }
    }

    private bool ActorCapacityReached => _lifetimes.Incomplete || _nextActor >= MaxActors;

    internal bool HasCoverageLoss => _loss || _truncatedHooks > 0 || _resumed || _uncertainOrder || _historyTrimmed
        || ActorCapacityReached;

    public string Render(int maxBytes = MaxChars) => Render(maxBytes, out _);

    internal string Render(int maxBytes, out bool limitedCoverage)
    {
        // Sampling the recent tail is expected. Losing cumulative totals affects
        // this comparison only, so a narrower rendering must not change later ones.
        limitedCoverage = HasCoverageLoss;
        // All fields come from a closed ASCII vocabulary or invariant integers.
        int limit = Math.Clamp(maxBytes, 0, JuliusScoringEngine.MaxDecisionPromptUtf8Bytes);
        const string TrimFlag = "trimmed=0\n";
        const string Recent = "Recent b=batch p=actor p?=unlinked. ";
        var output = new StringBuilder(MaxChars);
        AppendTotals(output);
        if (_resumed)
        {
            output.Append("resumed=1 prior_tail_unavailable=1 actor_links_reset=1\n");
        }
        var roles = new StringBuilder();
        AppendRelevance(roles);
        var hooks = new StringBuilder();
        AppendHookCounts(hooks, int.MaxValue);

        var lines = new List<RecentRow>(_retained);
        int tailLength = 0;
        for (int i = 1; i <= _retained; i++)
        {
            Run run = _runs[(_next + _runs.Length - i) % _runs.Length];
            Observation item = run.Item;
            string actor = item.Actor == 0 ? "?" : item.Actor.ToString(CultureInfo.InvariantCulture);
            string pair = item.Pair > 0 ? string.Create(CultureInfo.InvariantCulture, $" pair?{item.Pair}") : "";
            string destination = item.RenameTo is null ? "" : " to=" + item.RenameTo;
            string label = item.Relevance == "unknown" ? "" : " scope=" + item.Relevance;
            string span = run.InterleavedEnd == 0 ? "" : string.Create(CultureInfo.InvariantCulture,
                $" interleaved s{run.FirstSequence}..s{run.InterleavedEnd}");
            string line = string.Create(CultureInfo.InvariantCulture,
                $"b{run.Batch} p{actor} {item.Action} {item.Target} {item.Outcome}{pair}{destination}{label} x{run.Count}{span}\n");
            lines.Add(new(line, run.Batch, run.InterleavedEnd != 0));
            tailLength += line.Length;
        }

        // Always leave room for the newest complete run. Under small budgets
        // retain loss and ordering warnings even if the full totals cannot fit.
        bool trimmed = _trimmed;
        int last = lines.Count > 0 ? lines[0].Text.Length : 0;
        int overhead = Recent.Length + TrimFlag.Length;
        int reserve = Math.Min(tailLength, Math.Max(last, ReservedRecentChars));
        // The episode reserve is only needed when a run is missing. Never
        // remove cumulative context if every complete observation already fits.
        bool fitsAll = !_trimmed && output.Length + overhead + roles.Length + hooks.Length + tailLength <= limit;
        if (!fitsAll && output.Length + overhead + reserve + ReservedEpisodeChars > limit)
        {
            trimmed = true;
            limitedCoverage = true;
            output.Clear();
            AppendCoverage(output);
            AppendCapacity(output);
            // Losing the protect/unprotect distinction or script context can
            // change the meaning of a send. Prefer complete facts to a legend.
            int contextLimit = limit - overhead - reserve - (_trimmed ? ReservedEpisodeChars : 0);
            int coverage = output.Length;
            AppendProtectionContext(output);
            if (output.Length > contextLimit)
            {
                output.Length = coverage;
            }

            int beforeLinks = output.Length;
            AppendConsequences(output);
            if (output.Length > contextLimit)
            {
                output.Length = beforeLinks;
            }

            AppendWorkflows(output, contextLimit);
            int beforeScripts = output.Length;
            AppendScripts(output);
            if (output.Length > contextLimit)
            {
                output.Length = beforeScripts;
            }

            AppendProcessRoles(output, contextLimit - output.Length);
            AppendFileHistory(output, contextLimit - output.Length);
        }

        if (output.Length + overhead > limit)
        {
            limitedCoverage = true;
            return limit >= TrimFlag.Length ? "trimmed=1\n" : "";
        }

        int available = limit - overhead - output.Length;
        bool needEpisodes = !fitsAll && (_trimmed || roles.Length + hooks.Length + tailLength > Math.Min(available,
            NormalChars - output.Length - overhead));
        int episodeReserve = needEpisodes ? Math.Min(ReservedEpisodeChars, Math.Max(0, available - reserve)) : 0;
        // A fully observed catalog can itself use most of the budget. Prefer
        // the complete outcome table over the optional grouping legend.
        if (roles.Length + hooks.Length + reserve + episodeReserve <= available)
        {
            output.Append(roles);
            available -= roles.Length;
        }
        else
        {
            trimmed = true;
        }

        int hookLimit = needEpisodes ? available - reserve - episodeReserve : available - last;

        if (hooks.Length > hookLimit)
        {
            hooks.Clear();
            bool omittedHooks = AppendHookCounts(hooks, available - reserve - episodeReserve);
            if (hooks.Length > available - reserve - episodeReserve)
            {
                hooks.Clear();
                omittedHooks = true;
            }

            trimmed |= omittedHooks;
            limitedCoverage |= omittedHooks;
        }

        output.Append(hooks);
        available -= hooks.Length;
        int recentReserve = Math.Max(last, Math.Min(reserve, available - episodeReserve));
        if (needEpisodes)
        {
            int space = Math.Min(MaxEpisodeChars, available - recentReserve);
            string episodes = FormatEpisodes(space, out bool omitted);
            trimmed |= omitted;
            output.Append(episodes);
        }

        int recentLimit = fitsAll ? limit : Math.Min(limit, Math.Max(NormalChars, output.Length + overhead + recentReserve));
        int remaining = recentLimit - output.Length - overhead;
        int count = 0;
        while (count < lines.Count && lines[count].Text.Length <= remaining)
        {
            remaining -= lines[count++].Text.Length;
        }

        output.Append(Recent);
        output.Append(trimmed || count < lines.Count ? "trimmed=1\n" : TrimFlag);
        // Select complete rows at their original cost. Savings never admit older observations.
        Span<RecentRow> selected = CollectionsMarshal.AsSpan(lines)[..count];
        selected.Reverse();
        AppendRecent(output, selected);

        return output.ToString();
    }

    private void Add(Observation item, DateTimeOffset at, long sequence = 0, int hookId = 0,
        string? status = null, int targetActor = 0, uint flags = 0)
    {
        item = item with { Relevance = Classify(item.Actor, at) };
        int last = (_next + _runs.Length - 1) % _runs.Length;
        Run previous = _runs[last];
        bool adjacent = _retained > 0 && previous.Item == item && previous.Batch == _batch
            && previous.Count < int.MaxValue;
        ObserveGrouping(item, adjacent);
        long first = _groupBackground && sequence > 0 && CanGroupBackground(item, flags) ? sequence : 0;
        if (adjacent && (first > 0 || previous.InterleavedEnd == 0))
        {
            _runs[last] = previous with
            {
                Count = previous.Count + 1,
                FirstSequence = first == 0 ? 0 : previous.FirstSequence,
                InterleavedEnd = previous.InterleavedEnd == 0 ? 0 : sequence,
            };
            return;
        }

        RememberEpisode(item, sequence, hookId, status, targetActor);
        if (first > 0 && FoldBackground(last, item, sequence))
        {
            return;
        }

        _trimmed |= _retained == _runs.Length;
        _retained = Math.Min(_runs.Length, _retained + 1);
        _runs[_next] = new(_batch, item, 1, first);
        _next = (_next + 1) % _runs.Length;
    }

    private void ObserveFile(TelemetryFileEvent file, int pair, bool ordered, bool trackHistory)
    {
        int actor = Actor(file.ProcessId, file.ProcessStartKey, file.TimestampUtc);
        // HookRingConsumer can save a payload locally and report its path alongside the
        // MemoryPayloadCapture API record. This is a collector artifact, not an application write.
        if (file.Source == TelemetrySource.UserApiHook
            && string.Equals(file.Action, "MemoryCapture", StringComparison.OrdinalIgnoreCase))
        {
            Add(new(actor, "hook-artifact", "memory", "saved"), file.TimestampUtc, file.Sequence);
            return;
        }

        if (file.Source != TelemetrySource.LiveKernel)
        {
            Add(new(actor, "file-other", Target(file.Path), "unverified"), file.TimestampUtc, file.Sequence);
            return;
        }

        string action = DetectionEventAdapter.MapFileActionToEventName(file.Action) switch
        {
            "file.create" => "create",
            "file.write" => "write",
            "file.rename" => "rename",
            "file.delete" => "delete",
            "file.read" => "read",
            _ when string.Equals(file.Action, "ReadRequested", StringComparison.OrdinalIgnoreCase) => "read-request",
            _ => "other",
        };
        ObserveRoleFile(actor, file, action);
        Guid path = Fingerprint(file.Path);
        Guid source = action == "rename" ? Fingerprint(file.OldPath) : path;
        if (action is "create" or "write" or "delete" or "rename")
        {
            RememberLaunchMutation(path, file.TimestampUtc);
            if (source != path)
            {
                RememberLaunchMutation(source, file.TimestampUtc);
            }
        }

        // Rename origins refer to the old name. A missing source cannot be inferred from the destination.
        string target = Target(action == "rename" ? file.OldPath : file.Path);
        string? renameTo = action == "rename" ? Target(file.Path) : null;
        string origin = _origins.Lookup(source);
        if (trackHistory)
        {
            // Only the short-lived actor links require a validated drive path.
            // Path-level totals also cover shares and other kernel namespaces.
            Guid historyPath = HistoryPath(file.Path, path);
            if (action == "read" && historyPath != Guid.Empty)
            {
                ObserveRead(actor, file, target);
            }

            Guid historySource = action == "rename" ? HistoryPath(file.OldPath, source) : historyPath;
            ObserveFileHistory(actor, file, action, target, historyPath, historySource, origin);
        }

        if (action == "read")
        {
            _reads++;
            if (target == "browser-login-store")
            {
                _browserStoreReads++;
            }
            if (ordered && origin == "unknown")
            {
                _origins.Remember(path, "prior-read");
            }
        }
        else if (action == "create")
        {
            _creates++;
            origin = "new";
            if (ordered)
            {
                _origins.Remember(path, origin);
            }
        }
        else if (action is "write" or "delete" or "rename")
        {
            switch (action)
            {
                case "write":
                    _writes++;
                    break;
                case "rename":
                    _renames++;
                    break;
                case "delete":
                    _deletes++;
                    break;
            }

            // Each counter counts affected events once, including a move into that class.
            if (target == "user-data" || renameTo == "user-data")
            {
                _userDataChanges++;
            }
            if (target == "startup" || renameTo == "startup")
            {
                _startupChanges++;
            }

            if (source != Guid.Empty && _changedPaths.Count < MaxPaths)
            {
                _changedPaths.Add(source);
            }

            switch (origin)
            {
                case "new":
                    _changedNew++;
                    break;
                case "prior-read":
                    _changedAfterRead++;
                    break;
                default:
                    _changedUnknown++;
                    break;
            }

            if (action is "delete" or "rename")
            {
                _origins.Remove(source);
                if (ordered && action == "rename")
                {
                    _origins.Remember(path, origin);
                }
            }
        }

        if (action is "create" or "write" or "rename" or "delete")
        {
            ObserveScriptEffect(actor, file.TimestampUtc, file.Sequence, "file-change");
        }

        Add(new(actor, action, target, origin, pair, RenameTo: renameTo == target ? null : renameTo),
            file.TimestampUtc, file.Sequence);
    }

    private static Guid Fingerprint(string? path)
    {
        if (path is not { Length: > 0 and <= MaxPathChars })
        {
            return Guid.Empty;
        }

        Span<char> normalized = stackalloc char[path.Length];
        int length = path.AsSpan().ToUpperInvariant(normalized);
        if (length <= 0)
        {
            return Guid.Empty;
        }

        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(MemoryMarshal.AsBytes(normalized[..length]), hash);
        return new Guid(hash[..16]);
    }

    private static string Target(string? path)
    {
        if (path is not { Length: > 0 and <= MaxPathChars })
        {
            return "unknown";
        }

        if (path.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase))
        {
            return "startup";
        }

        if (path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase))
        {
            return "temp";
        }

        if (path.Contains(@"\Program Files\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase))
        {
            return "program-files";
        }

        if (path.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase))
        {
            return "windows";
        }

        if (path.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase)
            && ((path.Contains(@"\User Data\", StringComparison.OrdinalIgnoreCase)
                    && path.EndsWith(@"\Login Data", StringComparison.OrdinalIgnoreCase))
                || (path.Contains(@"\Mozilla\Firefox\Profiles\", StringComparison.OrdinalIgnoreCase)
                    && path.EndsWith(@"\logins.json", StringComparison.OrdinalIgnoreCase))))
        {
            return "browser-login-store";
        }

        if (path.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase))
        {
            return "appdata";
        }

        // An application inside an arbitrary directory named Documents does not establish
        // a profile path. Retain explicit drive-root folders used by redirected profiles.
        if (ValidatedDrivePath(path, MaxPathChars) is { } drive
            && (IsUserDocumentLocation(drive)
                || drive.AsSpan(3).StartsWith(@"Documents\", StringComparison.OrdinalIgnoreCase)
                || drive.AsSpan(3).StartsWith(@"Desktop\", StringComparison.OrdinalIgnoreCase)
                || drive.AsSpan(3).StartsWith(@"Pictures\", StringComparison.OrdinalIgnoreCase)))
        {
            return "user-data";
        }

        return path.StartsWith(@"\\", StringComparison.Ordinal) ? "share" : "other";
    }

    private void ObserveRegistry(TelemetryRegistryEvent reg)
    {
        string action = reg.Action switch
        {
            "SetValue" => "reg-set",
            "CreateKey" => "reg-create",
            "DeleteKey" or "DeleteValue" => "reg-delete",
            _ => "reg-other",
        };
        string target = "other";
        if (reg.KeyPath is { Length: <= MaxPathChars } key)
        {
            if (key.EndsWith(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase)
                || key.EndsWith(@"\CurrentVersion\RunOnce", StringComparison.OrdinalIgnoreCase))
            {
                target = "autorun";
            }
            else if (key.Contains(@"\CurrentControlSet\Services\", StringComparison.OrdinalIgnoreCase))
            {
                target = "service";
            }
            else if (key.Contains(@"\Schedule\TaskCache\", StringComparison.OrdinalIgnoreCase))
            {
                target = "task";
            }
            else if (key.EndsWith(@"\CurrentVersion\Winlogon", StringComparison.OrdinalIgnoreCase))
            {
                target = "winlogon";
            }
        }

        if (target != "other" && action is "reg-set" or "reg-create")
        {
            _persistenceWrites++;
            CountRegistryTarget(target);
        }

        // A policy value write does not establish an effective setting, user intent or persistence.
        target = BrowserPolicyEvidence.Target(reg) ?? target;
        int actor = Actor(reg.ProcessId, reg.ProcessStartKey, reg.TimestampUtc);
        if (reg.Source == TelemetrySource.LiveKernel && action != "reg-other")
        {
            ObserveRoleRegistry(actor, reg, target);
            ObserveScriptEffect(actor, reg.TimestampUtc, reg.Sequence, "registry-change");
        }

        Add(new(actor, action, target, "-"), reg.TimestampUtc, reg.Sequence);
    }

    private void ObserveNetwork(TelemetryNetworkEvent network)
    {
        string scope = Scope(network.RemoteEndpoint);
        if (scope == "public")
        {
            _publicNetwork++;
            if (!network.IsBlocked && network.BytesSent > 0)
            {
                _publicSent++;
            }
        }
        else if (scope == "private")
        {
            _privateNetwork++;
        }

        if (network.IsBlocked)
        {
            _blocked++;
        }

        string outcome = network.IsBlocked ? "blocked" : network.BytesSent > 0 ? "sent" : "observed";
        int actor = Actor(network.ProcessId, network.ProcessStartKey, network.TimestampUtc);
        if (network.Source == TelemetrySource.LiveKernel && outcome == "sent")
        {
            ObserveSend(actor, network, scope);
            ObserveScriptEffect(actor, network.TimestampUtc, network.Sequence, "network-send");
        }

        Add(new(actor, "network", scope, outcome), network.TimestampUtc, network.Sequence);
    }

    private static string Scope(string? endpoint)
    {
        if (endpoint is not { Length: > 0 and <= 64 } || !IPAddress.TryParse(endpoint, out IPAddress? ip))
        {
            return "unknown";
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return "loopback";
        }

        Span<byte> bytes = stackalloc byte[16];
        ip.TryWriteBytes(bytes, out int length);
        if (length == 16)
        {
            if (ip.IsIPv6UniqueLocal || ip.IsIPv6LinkLocal)
            {
                return "private";
            }

            return bytes[0] is >= 0x20 and < 0x40 && bytes is not [0x20, 1, 0x0d, 0xb8, ..]
                ? "public" : "special";
        }

        return bytes switch
        {
            [10, ..] or [172, >= 16 and <= 31, ..] or [192, 168, ..] or [169, 254, ..] => "private",
            [0 or >= 224, ..] or [100, >= 64 and <= 127, ..] or [192, 0, 0 or 2, ..]
                or [198, 18 or 19, ..] or [198, 51, 100, ..] or [203, 0, 113, ..] => "special",
            _ => "public",
        };
    }

    private void ObserveApi(TelemetryApiEvent api, int pair, bool allowTargetLink)
    {
        _apiRecords++;
        int actor = Actor(api.ProcessId, api.ProcessStartKey, api.TimestampUtc);
        if (api.Source != TelemetrySource.UserApiHook)
        {
            Add(api is { Source: TelemetrySource.LiveKernel, ApiName: "DotNetModuleLoad", Category: "Script" }
                ? new(actor, "etw", "DotNetModuleLoad", "observed")
                : new(actor, "api", "other", "unknown"), api.TimestampUtc, api.Sequence);
            return;
        }

        // Hook ABI v2 marks truncated argument payloads independently of the return value.
        const uint Truncated = 0x0040;
        if ((api.Flags & Truncated) != 0)
        {
            _truncatedHooks++;
        }

        if (api.ApiName == "MemoryPayloadCapture")
        {
            Add(new(actor, "hook", "MemoryPayloadCapture", "observed"), api.TimestampUtc, api.Sequence);
            return;
        }

        HookApiObservation decoded = HookApiObservation.Decode(api);
        if (decoded is { Symbol: "CryptUnprotectData", Outcome: "ok" })
        {
            ObserveUnprotect(actor, api);
        }

        if (decoded.Category == "Script")
        {
            ObserveScriptApi(api, actor, decoded.Symbol);
        }

        if (decoded.Symbol != "other")
        {
            _checkpointIds[decoded.Symbol] = api.ApiId;
        }

        if (!_hookCounts.TryGetValue(decoded.Symbol, out HookCounts? counts))
        {
            counts = new HookCounts();
            _hookCounts.Add(decoded.Symbol, counts);
        }

        int targetActor = 0;
        string relative = "";
        string outcome = decoded.Outcome;
        if (HookProcessTarget.TryGetPid(api, out int pid))
        {
            relative = pid == api.ProcessId ? "self" : "different";
            string target = allowTargetLink
                ? DescribeTarget(api, actor, pid, relative, decoded.Outcome == "ok", out targetActor)
                : relative + " generation=?";
            if (targetActor == 0)
            {
                targetActor = relative == "self" ? UnresolvedSelf : UnresolvedDifferent;
            }
            outcome += " target=" + target;
        }

        counts.Observe(decoded.Outcome, relative);
        Add(new(actor, "hook/" + decoded.Category, decoded.Symbol, outcome, pair), api.TimestampUtc, api.Sequence,
            decoded.Symbol == "other" ? 0 : (int)api.ApiId, decoded.Outcome, targetActor, api.Flags);
    }
}
