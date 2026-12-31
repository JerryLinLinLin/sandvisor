using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>One observation within a single VM and agent epoch.</summary>
public sealed record OpenEvent(
    string Event,
    long Sequence,
    DateTimeOffset TimestampUtc,
    int ProcessId,
    ulong ProcessStartKey,
    IReadOnlyDictionary<string, string> Fields)
{
    /// <summary>How long a record can take to arrive. The kernel hands out its buffers once a second.</summary>
    public static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(5);

    // Scoped to this capture epoch. Zero means missing, never a wildcard.
    public int ParentProcessId { get; init; }

    public ulong ParentProcessStartKey { get; init; }

    public long? ProcessExitTicks { get; init; }

    public ulong ArtifactId { get; init; }

    public ulong ArtifactVersion { get; init; }

    /// <summary>The other process that this event acts on. Zero when there is none or it is not known.</summary>
    public int TargetProcessId { get; init; }

    /// <summary>Whether the code behind an API event belongs to a loaded module. False when that is not known.</summary>
    public bool IsCallerInModule { get; init; }

    /// <summary>
    /// Whether the guest agent knows this process start before the kernel reports it. Its parent is then only the one that
    /// the process names, and what came before the start can still be on its way.
    /// </summary>
    public bool IsStartPending { get; init; }

    /// <summary>
    /// Whether the kernel now confirms a start that was pending before. Rules look at such a start a second time.
    /// </summary>
    public bool IsStartConfirmation { get; init; }

    /// <summary>
    /// Whether records from before this start came after it, for example the write of the file that it runs. Rules then
    /// look at the start again.
    /// </summary>
    public bool IsRepeatedStart { get; init; }

    internal bool IsLookedAtAgain => IsStartConfirmation || IsRepeatedStart;

    /// <summary>
    /// Whether that confirmation put the process under another program than before. What its start showed is then
    /// reported again, because the first report blames the parent that the process had named.
    /// </summary>
    public bool HasOtherCreator { get; init; }

    /// <summary>
    /// The same event as rules have to read it when the process turns out not to be the program it appears to be.
    /// Null when that makes no difference. A match that needs this reading is <see cref="OpenHit.IsConditional"/>.
    /// </summary>
    public OpenEvent? IfImpostor { get; init; }

    /// <summary>Authoritative provenance boundary. Defaults to <see cref="EventTrustLevel.GuestReported"/>.</summary>
    public EventTrustLevel TrustLevel { get; init; } = EventTrustLevel.GuestReported;

    /// <summary>
    /// True for host-verified audit observations without a guest process (<c>pid == 0</c>),
    /// such as WFP/VPN network alerts and offline VHDX/Hive diffs. Exempt from guest <c>Gap()</c>.
    /// </summary>
    public bool IsHostAudit => TrustLevel == EventTrustLevel.HostVerified && ProcessId == 0;

    public override string ToString() => nameof(OpenEvent);
}

/// <summary>Only authored labels and provenance. Guest fields are never copied to the hit.</summary>
public sealed record OpenHit(
    string Id,
    string Title,
    string Severity,
    string Event,
    long Sequence,
    DateTimeOffset TimestampUtc,
    int ProcessId)
{
    public AstaRuleLayer Layer { get; init; } = AstaRuleLayer.Generic;

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PackId { get; init; }

    public EventTrustLevel TrustLevel { get; init; } = EventTrustLevel.GuestReported;

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; init; }

    [JsonIgnore]
    public bool IsSingleEvent { get; init; }

    /// <summary>
    /// Whether the match holds only if a process in it is not the program it appears to be. The rule itself cannot
    /// answer that. Single-event and sequence rules report such matches, all other rules ignore them.
    /// </summary>
    [JsonIgnore]
    public bool IsConditional { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ArtifactBinding { get; init; }

    /// <summary>Actor keys and operation sequences in activity order. Zero denotes a process snapshot.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ulong[]? ActivityProcessStartKeys { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long[]? ActivitySequences { get; init; }

    public string? Group { get; init; }

    public string? GroupTitle { get; init; }

    /// <summary>Process generations in graph node order. The last node owns the hit.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ulong>? GraphProcessStartKeys { get; init; }
}

/// <summary>Immutable rules compiled from a versioned document. Create an independent session for each capture epoch.</summary>
public sealed class OpenRuleSet
{
    internal sealed class EventPlan
    {
        internal bool UsesRates { get; set; }

        internal int RateCost { get; set; }

        internal int Cost { get; set; }

        internal int SuspiciousCost { get; set; }

        internal int InfoCost { get; set; }

        internal List<Rule> Current { get; } = [];

        internal List<Rule> Leads { get; } = [];

        internal List<Rule> SuspiciousCurrent { get; } = [];

        internal List<Rule> SuspiciousLeads { get; } = [];

        internal List<Rule> InfoCurrent { get; } = [];

        internal List<Rule> InfoLeads { get; } = [];

        internal void Add(Rule rule, int cost)
        {
            Current.Add(rule);
            Cost += cost;
            if (rule.IsSuspiciousOrHigher)
            {
                SuspiciousCurrent.Add(rule);
                SuspiciousCost += cost;
            }
            else
            {
                InfoCurrent.Add(rule);
                InfoCost += cost;
            }
        }

        internal void AddLead(Rule rule, int cost)
        {
            Leads.Add(rule);
            Cost += cost;
            if (rule.IsSuspiciousOrHigher)
            {
                SuspiciousLeads.Add(rule);
                SuspiciousCost += cost;
            }
            else
            {
                InfoLeads.Add(rule);
                InfoCost += cost;
            }
        }
    }

    internal sealed record Rule(
        int Index,
        string Id,
        string Title,
        string? Description,
        string? Group,
        string? GroupTitle,
        string Severity,
        bool Enabled,
        string Event,
        OpenExpression? Where,
        OpenExpression? Except,
        Lead? After,
        int Count,
        int WithinSeconds,
        OpenStep[]? Sequence = null,
        OpenGraph? Graph = null,
        string? DistinctBy = null,
        OpenFileRate? FileRate = null,
        OpenActivityGraph? ActivityGraph = null,
        RuleRole Role = RuleRole.Observation,
        EventTrustLevel RequiredTrust = EventTrustLevel.GuestReported,
        string? PrimaryTactic = null,
        string[]? AttackIds = null,
        RuleAxisContribution[]? RadarAxes = null,
        double? BaseWeight = null,
        int HardCeiling = RuleCatalogMetadata.NoHardCeiling,
        string[]? CoversHostSignals = null,
        bool IsRedline = false,
        bool IsLowConfidenceNoise = false,
        string? BenignContext = null,
        string? MaliciousContext = null,
        Dictionary<string, OpenRuleLocalizedText>? I18n = null)
    {
        internal bool IsSuspiciousOrHigher => Severity is "suspicious" or "malicious";

        internal bool IsGraph => Graph is not null || ActivityGraph is not null;

        internal bool IsStateful => WithinSeconds > 0 || FileRate is not null || Sequence is not null
            || Graph is not null || ActivityGraph is not null;
    }

    internal sealed record Lead(string Event, OpenExpression Where);

    internal sealed record Condition(string Field, string Operator, string[] Choices, bool ExactCase = false)
    {
        internal string Name => Operator == "equals" ? Field : Field + "|" + Operator;
    }

    public const int MaxBytes = 1_048_576;
    public const int MaxRules = 512;
    public const int MaxBuiltInSources = 8;
    public const int MaxCustomSources = 4;
    public const int MaxSources = MaxBuiltInSources + MaxCustomSources;
    public const int MaxBuiltInGraphs = 128;
    public const int MaxCustomGraphs = 64;
    public const int MaxTotalRules = MaxRules * MaxSources;

    internal const string ObservedObject = "object.observed";
    internal const string ApiCall = "api.call";
    internal const string ApiSignal = "api.signal";
    internal const string HostSignal = "host.signal";
    internal const string DiskFile = "disk.file";
    internal const string DiskRegistry = "disk.registry";
    internal const string ProcessCpu = "process.cpu";
    internal const string DnsQuery = "dns.query";
    internal const string WmiQuery = "wmi.query";
    internal const string WmiExec = "wmi.exec";
    internal const string WmiSubscription = "wmi.subscription";
    internal const string ServiceEvent = "service.event";
    internal const string TaskEvent = "task.event";
    internal const string ProcessAccess = "process.access";
    internal const string ThreadContext = "thread.context";
    internal const string BitsEvent = "bits.event";

    private readonly string[] _ids;
    private readonly HashSet<string> _idSet;
    private readonly HashSet<string> _groupKeySet;
    private readonly OpenRule[] _descriptors;
    private readonly EventCategoryMask[] _ruleCategories;
    private readonly byte[]? _canonical;
    private readonly int _encodedByteLength;
    private readonly Dictionary<string, EventPlan> _plans = new(StringComparer.Ordinal);
    private readonly HashSet<int> _apiCorrelations = [];

    private OpenRuleSet(
        OpenRuleJson.Document document,
        AstaRuleLayer layer,
        string? packId,
        ReadOnlyMemory<byte>? rawBuiltInUtf8,
        bool retainCanonical)
    {
        Version = document.Version;
        Layer = layer;
        PackId = packId ?? document.PackId;
        PackName = document.Name;
        PackDescription = document.Description;
        FileRates = OpenFileRatePlan.Compile(document, layer);
        Rule[] rules = document.Rules;

        if (retainCanonical || rawBuiltInUtf8 is null)
        {
            byte[] encoded = OpenRuleJson.Encode(document);
            _canonical = encoded;
            _encodedByteLength = encoded.Length;
            Sha256 = Convert.ToHexString(SHA256.HashData(encoded));
        }
        else
        {
            // Built-in embedded packs hash raw embedded UTF-8 directly without retaining duplicate RAM copies.
            _canonical = null;
            _encodedByteLength = rawBuiltInUtf8.Value.Length;
            Sha256 = Convert.ToHexString(SHA256.HashData(rawBuiltInUtf8.Value.Span));
        }

        _ids = Array.ConvertAll(rules, static rule => rule.Id);
        _idSet = new HashSet<string>(_ids, StringComparer.OrdinalIgnoreCase);
        _groupKeySet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _descriptors = new OpenRule[rules.Length];
        _ruleCategories = new EventCategoryMask[rules.Length];

        bool allEnabledProfiles = true;
        bool allEnabledHostVerified = true;

        foreach (Rule rule in rules)
        {
            if (rule.Group is { } groupKey)
            {
                _groupKeySet.Add(groupKey);
            }

            EventCategoryMask categories = ComputeRuleCategories(rule);
            _ruleCategories[rule.Index] = categories;
            _descriptors[rule.Index] = new OpenRule(
                rule.Index,
                rule.Id,
                rule.Title,
                rule.Description,
                rule.Group,
                rule.GroupTitle,
                rule.Severity,
                rule.Enabled,
                rule.Event,
                layer,
                rule.IsStateful,
                rule.IsGraph,
                categories,
                rule.Role,
                rule.RequiredTrust,
                rule.PrimaryTactic,
                rule.AttackIds,
                rule.RadarAxes,
                rule.BaseWeight,
                rule.HardCeiling,
                rule.CoversHostSignals,
                rule.IsRedline,
                rule.IsLowConfidenceNoise,
                rule.BenignContext,
                rule.MaliciousContext,
                rule.I18n);

            if (!rule.Enabled)
            {
                continue;
            }

            Count++;
            allEnabledProfiles &= rule.Role is RuleRole.Profile or RuleRole.Descriptor;
            allEnabledHostVerified &= rule.RequiredTrust == EventTrustLevel.HostVerified;
            UsedCategories |= categories;
            UsesHostAuditEvents |= rule.RequiredTrust == EventTrustLevel.HostVerified
                || (categories & (EventCategoryMask.HostVerified | EventCategoryMask.DiskDiff)) != EventCategoryMask.None;

            if (rule.WithinSeconds > 0 && (rule.Event == ApiCall || rule.After?.Event == ApiCall
                || rule.Sequence?.Any(static step => step.MatchesEvent(ApiCall) || step.MatchesEvent(ApiSignal)) == true))
            {
                _apiCorrelations.Add(rule.Index);
            }

            if (rule.FileRate is { } fileRate)
            {
                EventPlan ratePlan = Plan(rule.Event);
                int perRuleRateCost = FileRates?.PerTrackPatternCost ?? 1;
                int rateCost = ratePlan.UsesRates ? perRuleRateCost : Math.Max(8, perRuleRateCost);
                ratePlan.Add(rule, rateCost);
                ratePlan.RateCost += rateCost;
                ratePlan.UsesRates = true;
                if (fileRate.ExcludeCreatedInSession)
                {
                    EventPlan createPlan = Plan("file.create");
                    if (!createPlan.UsesRates)
                    {
                        int createCost = Math.Max(1, FileRates?.CreateObserveCost ?? 1);
                        createPlan.UsesRates = true;
                        createPlan.RateCost += createCost;
                        createPlan.Cost += createCost;
                        createPlan.SuspiciousCost += createCost;
                    }
                }

                ConditionalInputCount++;
                continue;
            }

            if (rule.ActivityGraph is { } activity)
            {
                GraphCount++;
                UsesActivityGraphs = true;
                if (!UsesPathWriters && activity.Identity == "path"
                    && activity.Actions.Any(static action => OpenActivityState.IsWriter(action.Event)))
                {
                    // An intervening replacement matters even when it meets no rule predicate.
                    UsesPathWriters = true;
                    Plan("file.create").Cost++;
                    Plan("file.write").Cost++;
                    Plan("file.delete").Cost++;
                    Plan("file.rename").Cost += 2;
                }

                Plan("process.start");
                ConditionalInputCount++;
                UsesDirectLogAccess |= activity.Actions.Any(static a => a.Where.TargetsLog || a.Except?.TargetsLog == true);
                foreach (IGrouping<string, OpenActivityGraph.Action> group in activity.Actions.GroupBy(static a => a.Event, StringComparer.Ordinal))
                {
                    Plan(group.Key).Add(rule, group.Sum(static a => a.Cost));
                }

                continue;
            }

            if (rule.Sequence is { } steps)
            {
                UsesSequences = true;
                Plan("process.start");
                if (steps.Any(static s => s.SameArtifact || s.Relation != "sameProcess"
                    || s.EnumerateBranches().Any(static b => Optional(b.Event, b.Where, b.Except))))
                {
                    ConditionalInputCount++;
                }

                UsesDirectLogAccess |= steps.Any(
                    static s => s.EnumerateBranches().Any(static b => b.Where.TargetsLog || b.Except?.TargetsLog == true));

                var stepCostsByEvent = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (OpenStep step in steps)
                {
                    int relationCost = step.RelationCost;
                    foreach (IGrouping<string, OpenStepBranch> branchGroup in step.EnumerateBranches().GroupBy(static b => b.Event, StringComparer.Ordinal))
                    {
                        int branchCost = branchGroup.Sum(static b => b.Cost) + relationCost;
                        stepCostsByEvent[branchGroup.Key] = stepCostsByEvent.GetValueOrDefault(branchGroup.Key, 0) + branchCost;
                    }
                }

                foreach ((string eventName, int cost) in stepCostsByEvent)
                {
                    Plan(eventName).Add(rule, cost);
                }

                continue;
            }

            if (rule.Graph is { } graph)
            {
                GraphCount++;
                UsesProcessGraphs = true;
                if (graph.UsesOptionalInput)
                {
                    ConditionalInputCount++;
                }

                Plan("process.start").Add(rule, graph.Cost);
                continue;
            }

            OpenExpression predicate = rule.Where!;
            UsesDirectLogAccess |= predicate.TargetsLog || rule.After?.Where.TargetsLog == true
                || (Version >= 2 && rule.Except?.TargetsLog == true);
            if (Version == 1
                ? LegacyOptional(rule)
                : Optional(rule.Event, predicate, rule.Except)
                    || (rule.After is { } lead && Optional(lead.Event, lead.Where, null))
                    || rule.DistinctBy is not null)
            {
                ConditionalInputCount++;
            }

            Plan(rule.Event).Add(
                rule,
                Version == 1
                    ? 1
                    : predicate.Cost + (rule.Except?.Cost ?? 0) + (rule.DistinctBy is null ? 0 : rule.Count));
            if (rule.After is { } after)
            {
                Plan(after.Event).AddLead(rule, after.Where.Cost);
            }
        }

        IsProfileOnly = Count > 0 && allEnabledProfiles;
        IsHostVerifiedOnly = Count > 0 && allEnabledHostVerified;

        if (layer == AstaRuleLayer.Custom && GraphCount > MaxCustomGraphs)
        {
            throw new InvalidDataException($"Custom rule pack exceeds maximum of {MaxCustomGraphs} enabled graphs.");
        }

        EventPlan Plan(string name)
        {
            if (!_plans.TryGetValue(name, out EventPlan? plan))
            {
                plan = new EventPlan();
                _plans.Add(name, plan);
            }

            return plan;
        }
    }

    public int Version { get; }

    public AstaRuleLayer Layer { get; }

    public string? PackId { get; }

    public string? PackName { get; }

    public string? PackDescription { get; }

    public bool IsProfileOnly { get; }

    public bool IsHostVerifiedOnly { get; }

    public IReadOnlyList<OpenRule> Rules => _descriptors;

    public IReadOnlySet<string> RuleIds => _idSet;

    public IReadOnlySet<string> GroupKeys => _groupKeySet;

    public EventCategoryMask UsedCategories { get; }

    public bool UsesHostAuditEvents { get; }

    public bool UsesFileReads => _plans.ContainsKey("file.read");

    public bool UsesApiEvents => _plans.ContainsKey(ApiCall) || _plans.ContainsKey(ApiSignal);

    public bool UsesDirectLogAccess { get; }

    public int ConditionalInputCount { get; }

    public int Count { get; }

    public int TotalCount => _ids.Length;

    public int EnabledGraphCount => GraphCount;

    public string Sha256 { get; }

    internal OpenFileRatePlan? FileRates { get; }

    internal bool UsesSequences { get; }

    internal bool UsesActivityGraphs { get; }

    internal bool UsesProcessGraphs { get; }

    internal int GraphCount { get; }

    internal IReadOnlySet<int> ApiCorrelations => _apiCorrelations;

    private bool UsesPathWriters { get; }

    /// <summary>Conservative batch charge, including list expansions and expensive predicates.</summary>
    public int EvaluationCost(string name) => GetPlan(name)?.Cost ?? 0;

    internal int EvaluationCost(string name, bool suspiciousOnly)
    {
        if (GetPlan(name) is not { } plan)
        {
            return 0;
        }

        return suspiciousOnly ? plan.SuspiciousCost : plan.InfoCost;
    }

    /// <summary>Count applicable rules by event kind, independent of unrelated packs.</summary>
    public int CandidateCount(string name) =>
        GetPlan(name) is { } plan ? plan.Current.Count + plan.Leads.Count : 0;

    public static OpenRuleSet Parse(
        ReadOnlyMemory<byte> json,
        AstaRuleLayer layer = AstaRuleLayer.Custom,
        string? packId = null)
    {
        bool isBuiltIn = layer != AstaRuleLayer.Custom;
        return new OpenRuleSet(
            OpenRuleJson.Decode(json, enableAll: false, isBuiltIn: isBuiltIn),
            layer,
            packId,
            rawBuiltInUtf8: isBuiltIn ? json : null,
            retainCanonical: !isBuiltIn);
    }

    /// <summary>Explicit opt-in. Revalidate costs, selection and digest after enabling optional rules.</summary>
    public static OpenRuleSet ParseWithAllRules(
        ReadOnlyMemory<byte> json,
        AstaRuleLayer layer = AstaRuleLayer.Custom,
        string? packId = null)
    {
        bool isBuiltIn = layer != AstaRuleLayer.Custom;
        return new OpenRuleSet(
            OpenRuleJson.Decode(json, enableAll: true, isBuiltIn: isBuiltIn),
            layer,
            packId,
            rawBuiltInUtf8: isBuiltIn ? json : null,
            retainCanonical: !isBuiltIn);
    }

    internal static OpenRuleSet ParseBuiltInEmbedded(
        ReadOnlyMemory<byte> rawUtf8,
        AstaRuleLayer layer,
        string packId) =>
        new(
            OpenRuleJson.Decode(rawUtf8, enableAll: false, isBuiltIn: true),
            layer,
            packId,
            rawBuiltInUtf8: rawUtf8,
            retainCanonical: false);

    public byte[] Export()
    {
        if (_canonical is not null)
        {
            return (byte[])_canonical.Clone();
        }

        if (!string.IsNullOrWhiteSpace(PackId) && BuiltInRulePackRegistry.TryGetDescriptor(PackId, out _))
        {
            return BuiltInRulePackRegistry.GetRawUtf8(PackId).ToArray();
        }

        throw new InvalidOperationException("Built-in rule sets loaded without canonical retention must be exported from BuiltInRulePackRegistry.");
    }

    public OpenRuleSession CreateSession() => new(this);

    /// <summary>
    /// Validates a combined built-in + custom pack selection: enforces built-in/custom slot caps,
    /// combined custom graph cap (&lt;= 64), duplicate rule ID rejection across all packs, and
    /// built-in <c>rule_id</c> / <c>group_key</c> collision rejection for every custom pack.
    /// </summary>
    public static void ValidateSelection(IEnumerable<OpenRuleSet> sources)
    {
        ArgumentNullException.ThrowIfNull(sources);
        var allSources = sources as IReadOnlyList<OpenRuleSet> ?? sources.ToList();

        var ruleOwners = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var builtInReservedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int builtInCount = 0;
        int customCount = 0;
        int builtInGraphs = 0;
        int customGraphs = 0;

        for (int i = 0; i < allSources.Count; i++)
        {
            OpenRuleSet source = allSources[i];
            ArgumentNullException.ThrowIfNull(source);
            int slot = i + 1;

            if (source.Layer == AstaRuleLayer.Custom)
            {
                if (++customCount > MaxCustomSources)
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Select at most {MaxCustomSources} custom rule packs."));
                }

                if ((customGraphs += source.GraphCount) > MaxCustomGraphs)
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Custom rule packs may enable at most {MaxCustomGraphs} graphs in total."));
                }

                if (source.TotalCount > MaxRules || source._encodedByteLength > MaxBytes)
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Custom rule pack exceeds {MaxRules} rules or {MaxBytes} bytes."));
                }
            }
            else
            {
                if (++builtInCount > MaxBuiltInSources)
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Select at most {MaxBuiltInSources} built-in rule packs."));
                }

                if ((builtInGraphs += source.GraphCount) > MaxBuiltInGraphs)
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Built-in rule packs may enable at most {MaxBuiltInGraphs} graphs in total."));
                }

                foreach (string id in source._ids)
                {
                    builtInReservedKeys.Add(id);
                }

                foreach (string groupKey in source._groupKeySet)
                {
                    builtInReservedKeys.Add(groupKey);
                }
            }

            foreach (string id in source._ids)
            {
                if (!ruleOwners.TryAdd(id, slot))
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Duplicate rule ID {id} in sources {ruleOwners[id]} and {slot}. Rename the rule or omit one source."));
                }
            }
        }

        // Enforce that no custom pack rule_id or group_key collides with any built-in pack.
        for (int i = 0; i < allSources.Count; i++)
        {
            OpenRuleSet source = allSources[i];
            if (source.Layer != AstaRuleLayer.Custom)
            {
                continue;
            }

            foreach (string id in source._ids)
            {
                if (builtInReservedKeys.Contains(id) || IsReservedSyntheticRulePrefix(id))
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Custom rule ID {id} collides with a built-in or reserved system rule identifier."));
                }
            }

            foreach (string groupKey in source._groupKeySet)
            {
                if (builtInReservedKeys.Contains(groupKey) || IsReservedSyntheticRulePrefix(groupKey))
                {
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Custom group key {groupKey} collides with a built-in or reserved system group key."));
                }
            }
        }
    }

    private static bool IsReservedSyntheticRulePrefix(string identifier) =>
        identifier.StartsWith("HostAudit.", StringComparison.OrdinalIgnoreCase)
        || identifier.StartsWith("HostSignature.", StringComparison.OrdinalIgnoreCase)
        || identifier.StartsWith("HookCoincidence.", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Validates a candidate administrator-imported custom pack against all built-in packs
    /// and any already-installed custom packs before writing to disk.
    /// </summary>
    public static void ValidateCustomPack(
        OpenRuleSet candidate,
        IEnumerable<OpenRuleSet> builtInPacks,
        IEnumerable<OpenRuleSet>? existingCustomPacks = null)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(builtInPacks);

        if (candidate.Layer != AstaRuleLayer.Custom)
        {
            throw new InvalidDataException("Imported candidate must use the Custom layer.");
        }

        var combined = new List<OpenRuleSet>();
        combined.AddRange(builtInPacks);
        if (existingCustomPacks is not null)
        {
            combined.AddRange(existingCustomPacks);
        }

        combined.Add(candidate);
        ValidateSelection(combined);
    }

    internal EventPlan? GetPlan(string name) => _plans.GetValueOrDefault(name);

    internal EventCategoryMask CategoriesOfRule(int ruleIndex) =>
        (uint)ruleIndex < (uint)_ruleCategories.Length ? _ruleCategories[ruleIndex] : EventCategoryMask.None;

    internal static EventCategoryMask CategoryOf(string eventName) => eventName switch
    {
        "process.start" => EventCategoryMask.Process,
        ProcessCpu => EventCategoryMask.ProcessCpu,
        "file.read" => EventCategoryMask.FileRead,
        "file.create" or "file.write" or "file.delete" or "file.rename" => EventCategoryMask.FileMutation,
        "registry.set" or "registry.delete" or "registry.createKey" or "registry.deleteKey" => EventCategoryMask.Registry,
        "network.observe" => EventCategoryMask.Network,
        ApiCall => EventCategoryMask.ApiCall,
        ApiSignal => EventCategoryMask.ApiSignal,
        "object.create" or ObservedObject => EventCategoryMask.KernelObject,
        "module.load" => EventCategoryMask.Module,
        "script.observe" => EventCategoryMask.Script,
        DnsQuery => EventCategoryMask.Dns,
        WmiQuery or WmiExec or WmiSubscription => EventCategoryMask.Wmi,
        ServiceEvent => EventCategoryMask.Service,
        TaskEvent => EventCategoryMask.Task,
        ProcessAccess or ThreadContext => EventCategoryMask.ProcessAccess,
        BitsEvent => EventCategoryMask.Bits,
        HostSignal => EventCategoryMask.HostVerified,
        DiskFile or DiskRegistry => EventCategoryMask.DiskDiff,
        _ => EventCategoryMask.None,
    };

    internal static bool KnownEventV2(string name) =>
        KnownEvent(name) || name is "module.load" or "script.observe" or ApiCall or ApiSignal
            or HostSignal or DiskFile or DiskRegistry or ProcessCpu
            or DnsQuery or WmiQuery or WmiExec or WmiSubscription
            or ServiceEvent or TaskEvent or ProcessAccess or ThreadContext or BitsEvent;

    internal static bool SupportsArtifact(string name) =>
        name.StartsWith("file.", StringComparison.Ordinal)
        || name is "process.start" or "module.load" or "script.observe" or DiskFile;

    internal static bool AllowsV2(string name, string field) =>
        field == "trustLevel"
        || AllowsInput(name, field)
        || ((SupportsArtifact(name) || name == ProcessCpu)
            && field is "fileName" or "stem" or "directory" or "extension" or "nameLength" or "stream")
        || (name is "file.rename" or DiskFile
            && field is "oldFileName" or "oldStem" or "oldDirectory" or "oldExtension" or "oldNameLength" or "oldStream")
        || (name == "file.rename" && field == "extensionChanged")
        || (name is "process.start" or "script.observe" or WmiExec or TaskEvent or ServiceEvent or BitsEvent
            && field == "commandLength")
        || (name == "process.start" && field == "arguments");

    // Derived fields must be calculated locally. A replay cannot override just the leaf.
    internal static bool AllowsInput(string name, string field) => name switch
    {
        ApiCall => field is "api" or "category" or "operation" or "outcome" or "trust"
            or "module" or "tag" or "port" or "sourcePort" or "endpoint" or "domain" or "path"
            or "ioctl" or "flags" or "isRemote" or "isPrivateIp" or "isRawIp" or "isKnownDohResolver"
            or "isPeHeader" or "process" or "targetProcess" or "accessMask" or "pipeName"
            or "driverName" or "serviceName" or "taskName" or "wmiClass" or "wmiQuery"
            or "remoteUrl" or "localPath" or "httpVerb" or "clsid" or "privilegeName"
            or "fileAttributes" or "hookType" or "isGlobal" or "contentTags" or "scriptKind" or "dataSizeBytes",
        ApiSignal => field is "api" or "category" or "operation" or "outcome" or "trust" or "source"
            or "process" or "tag" or "module" or "targetProcess" or "hookType" or "clsid" or "privilegeName",
        HostSignal => field is "signal" or "category" or "severity" or "source" or "summary"
            or "protocol" or "endpoint" or "port" or "domain" or "path" or "key" or "process"
            or "reason" or "blocked" or "tag" or "isRawIp" or "isKnownDohResolver"
            or "unattributedByGuest" or "isPeHeader" or "isSystemVersionDowngrade"
            or "signatureStatus" or "signatureValid" or "signatureLevel" or "signatureType"
            or "signer" or "staticCapabilities" or "structuralFlags" or "entropy" or "dataSizeBytes",
        DiskFile => field is "path" or "oldPath" or "action" or "sizeBytes" or "sha256" or "entropy"
            or "fileKind" or "managed" or "originalFileName" or "fileDescription" or "productName"
            or "isExtractable" or "source" or "process" or "documentHeaderLost"
            or "signatureStatus" or "signatureValid" or "signatureLevel" or "signatureType" or "signer"
            or "isPeHeader" or "isSystemVersionDowngrade" or "fileAttributes"
            or "staticCapabilities" or "structuralFlags" or "fileVersion" or "productVersion",
        DiskRegistry => field is "key" or "value" or "data" or "action" or "registryType"
            or "registryNumber" or "dataBytes" or "dataSizeBytes" or "isPersistence" or "source"
            or "process" or "clsid" or "serviceName" or "taskName",
        ProcessCpu => field is "process" or "imagePath" or "cpuPercent" or "sustainedSeconds"
            or "userMs" or "kernelMs" or "sampleMs" or "coreCount" or "workingSetBytes",
        DnsQuery => field is "process" or "domain" or "dnsQueryType" or "dnsStatus" or "endpoint"
            or "outcome" or "isRawIp" or "isKnownDohResolver" or "source" or "tag" or "dataSizeBytes",
        WmiQuery => field is "process" or "wmiClass" or "wmiQuery" or "action" or "target"
            or "detail" or "outcome" or "namespace",
        WmiExec => field is "process" or "wmiClass" or "wmiQuery" or "commandLine" or "action"
            or "target" or "detail" or "outcome" or "targetProcess" or "namespace",
        WmiSubscription => field is "process" or "wmiClass" or "wmiQuery" or "action" or "target"
            or "detail" or "commandLine" or "name" or "namespace" or "tag",
        ServiceEvent => field is "process" or "serviceName" or "driverName" or "action" or "path"
            or "imagePath" or "commandLine" or "startType" or "serviceType" or "outcome" or "detail" or "target",
        TaskEvent => field is "process" or "taskName" or "action" or "path" or "commandLine"
            or "detail" or "target" or "outcome" or "user",
        ProcessAccess => field is "process" or "targetProcess" or "accessMask" or "action"
            or "detail" or "outcome" or "flags" or "tag" or "path",
        ThreadContext => field is "process" or "targetProcess" or "accessMask" or "action"
            or "detail" or "outcome" or "flags" or "tag",
        BitsEvent => field is "process" or "action" or "remoteUrl" or "localPath" or "commandLine"
            or "jobName" or "detail" or "target" or "outcome" or "domain",
        _ when Allows(name, field) => true,
        "process.start" => field is "creationMethod" or "originalFileName" or "signer" or "signatureStatus"
            or "companyName" or "productName" or "imageSha256" or "integrityLevel" or "fileDescription" or "managed"
            or "imageFolder" or "role" or "fileKind" or "internalName" or "productVersion" or "fileVersion"
            or "signatureType" or "signatureValid" or "signatureLevel" or "removableVolume" or "systemAccount"
            or "administrator" or "parentProcess" or "parentImagePath" or "isPeHeader" or "fileAttributes",
        "registry.set" => field is "registryType" or "registryNumber" or "dataBytes" or "dataSizeBytes"
            or "isPersistence" or "clsid",
        "module.load" => field is "path" or "signer" or "signatureStatus" or "originalFileName" or "imageSha256"
            or "signatureType" or "signatureValid" or "signatureLevel" or "removableVolume"
            or "driverName" or "module" or "isSystemVersionDowngrade" or "isPeHeader" or "targetProcess",
        "script.observe" => field is "path" or "interpreter" or "content" or "commandLine"
            or "scriptKind" or "contentTags" or "dataSizeBytes" or "outcome" or "tag" or "remoteUrl",
        "file.read" =>
            field is "sizeBytes" or "sha256" or "fileKind" or "managed" or "originalFileName" or "fileDescription"
                or "productName" or "productVersion" or "fileVersion" or "isPlan9Share" or "isOwningBrowser"
                or "fileAttributes" or "isPeHeader" or "pipeName",
        "file.write" or "file.create" or "file.delete" or "file.rename" =>
            field is "sizeBytes" or "sha256" or "fileKind" or "managed" or "originalFileName" or "fileDescription"
                or "productName" or "productVersion" or "fileVersion" or "isPlan9Share"
                or "fileAttributes" or "isPeHeader" or "isSystemVersionDowngrade" or "entropy"
                or "documentHeaderLost" or "pipeName" or "driverName",
        "network.observe" => field is "blocked" or "bytesSent" or "isPrivateIp" or "direction" or "source"
            or "sourcePort" or "outcome" or "isRawIp" or "isKnownDohResolver" or "unattributedByGuest"
            or "dnsQueryType" or "dnsStatus" or "remoteUrl" or "httpVerb" or "dataSizeBytes" or "tag",
        "object.create" or ObservedObject => field is "pipeName" or "targetProcess" or "accessMask"
            or "action" or "path",
        _ => false,
    };

    internal static bool KnownEvent(string name) => name is "process.start"
        or "registry.set" or "registry.delete" or "registry.createKey" or "registry.deleteKey"
        or "file.read" or "file.write" or "file.create" or "file.delete" or "file.rename"
        or "network.observe" or "object.create" or ObservedObject;

    internal static bool Allows(string name, string field) => field == "process" || name switch
    {
        "process.start" => field is "imagePath" or "commandLine",
        "registry.set" => field is "key" or "value" or "data",
        "registry.delete" => field is "key" or "value",
        "registry.createKey" or "registry.deleteKey" => field == "key",
        "file.read" or "file.write" or "file.create" or "file.delete" => field == "path",
        "file.rename" => field is "path" or "oldPath",
        "network.observe" => field is "protocol" or "endpoint" or "port" or "domain",
        "object.create" or ObservedObject => field is "name" or "kind",
        _ => false,
    };

    private static EventCategoryMask ComputeRuleCategories(Rule rule)
    {
        EventCategoryMask mask = CategoryOf(rule.Event);
        if (rule.RequiredTrust == EventTrustLevel.HostVerified)
        {
            mask |= EventCategoryMask.HostVerified;
        }

        if (rule.FileRate is not null)
        {
            mask |= EventCategoryMask.FileMutation;
        }

        if (rule.After is { } after)
        {
            mask |= CategoryOf(after.Event);
        }

        if (rule.Graph is not null)
        {
            mask |= EventCategoryMask.Process;
        }

        if (rule.Sequence is { } steps)
        {
            foreach (OpenStep step in steps)
            {
                foreach (OpenStepBranch branch in step.EnumerateBranches())
                {
                    mask |= CategoryOf(branch.Event);
                }

                if (step.Relation != "sameProcess")
                {
                    mask |= EventCategoryMask.Process;
                }
            }
        }

        if (rule.ActivityGraph is { } activity)
        {
            mask |= EventCategoryMask.Process;
            foreach (OpenActivityGraph.Action action in activity.Actions)
            {
                mask |= CategoryOf(action.Event);
            }
        }

        return mask;
    }

    private static bool Optional(string name, OpenExpression where, OpenExpression? except) =>
        !KnownEvent(name) || where.UsesOptionalInput || except?.UsesOptionalInput == true;

    private static bool LegacyOptional(Rule rule) =>
        NeedsOptionalInput(rule.Event, rule.Where!.LegacyTerms!)
        || (rule.Except is { } except && NeedsOptionalInput(rule.Event, except.LegacyTerms!))
        || (rule.After is { } lead && NeedsOptionalInput(lead.Event, lead.Where.LegacyTerms!));

    private static bool NeedsOptionalInput(string name, Condition[] terms) =>
        name is "object.create" or ObservedObject or "file.read" || terms.Any(term =>
            term.Field == "data"
            || (name == "file.delete" && term.Field == "path"
                && term.Choices.Any(static path => path.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase))));
}
