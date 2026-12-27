using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>One observation within a single VM and agent epoch.</summary>
public sealed record OpenEvent(string Event, long Sequence, DateTimeOffset TimestampUtc, int ProcessId,
    ulong ProcessStartKey, IReadOnlyDictionary<string, string> Fields)
{
    // Scoped to this capture epoch. Zero means missing, never a wildcard.
    public int ParentProcessId { get; init; }
    public ulong ParentProcessStartKey { get; init; }
    public long? ProcessExitTicks { get; init; }
    public ulong ArtifactId { get; init; }
    public ulong ArtifactVersion { get; init; }

    public override string ToString() => nameof(OpenEvent);
}

/// <summary>Only authored labels and provenance. Guest fields are never copied to the hit.</summary>
public sealed record OpenHit(string Id, string Title, string Severity, string Event, long Sequence,
    DateTimeOffset TimestampUtc, int ProcessId)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; init; }

    [JsonIgnore]
    public bool IsSingleEvent { get; init; }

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
    public const int MaxBytes = 1_048_576;
    public const int MaxRules = 512;
    public const int MaxSources = 4;
    public const int MaxTotalRules = MaxRules * MaxSources;
    internal const string ObservedObject = "object.observed";
    internal const string ApiCall = "api.call";
    internal const string ApiSignal = "api.signal";

    private readonly string[] _ids;
    private readonly byte[] _canonical;
    private readonly Dictionary<string, EventPlan> _plans = new(StringComparer.Ordinal);
    private readonly HashSet<int> _apiCorrelations = [];

    private OpenRuleSet(OpenRuleJson.Document document)
    {
        Version = document.Version;
        FileRates = OpenFileRatePlan.Compile(document);
        var rules = document.Rules;
        _canonical = OpenRuleJson.Encode(document);
        Sha256 = Convert.ToHexString(SHA256.HashData(_canonical));
        _ids = Array.ConvertAll(rules, static rule => rule.Id);
        foreach (var rule in rules)
        {
            if (!rule.Enabled)
            {
                continue;
            }
            Count++;
            if (rule.WithinSeconds > 0 && (rule.Event == ApiCall || rule.After?.Event == ApiCall ||
                rule.Sequence?.Any(static step => step.Event == ApiCall) == true))
            {
                _apiCorrelations.Add(rule.Index);
            }
            if (rule.FileRate is not null)
            {
                var ratePlan = Plan(rule.Event);
                ratePlan.Add(rule, ratePlan.UsesRates ? 1 : 8);
                ratePlan.UsesRates = true;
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
                foreach (var group in activity.Actions.GroupBy(static a => a.Event, StringComparer.Ordinal))
                {
                    Plan(group.Key).Add(rule, group.Sum(static a => a.Cost));
                }
                continue;
            }
            if (rule.Sequence is { } steps)
            {
                UsesSequences = true;
                Plan("process.start");
                if (steps.Any(static s => s.SameArtifact || s.Relation != "sameProcess" ||
                    Optional(s.Event, s.Where, s.Except)))
                {
                    ConditionalInputCount++;
                }
                UsesDirectLogAccess |= steps.Any(static s => s.Where.TargetsLog || s.Except?.TargetsLog == true);
                foreach (var group in steps.GroupBy(static step => step.Event, StringComparer.Ordinal))
                {
                    Plan(group.Key).Add(rule, group.Sum(static s => s.Cost));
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
            var predicate = rule.Where!;
            UsesDirectLogAccess |= predicate.TargetsLog || rule.After?.Where.TargetsLog == true
                || (Version == 2 && rule.Except?.TargetsLog == true);
            if (Version == 1 ? LegacyOptional(rule) :
                Optional(rule.Event, predicate, rule.Except) || rule.After is { } lead && Optional(lead.Event, lead.Where, null)
                || rule.DistinctBy is not null)
            {
                ConditionalInputCount++;
            }
            Plan(rule.Event).Add(rule, Version == 1 ? 1 : predicate.Cost + (rule.Except?.Cost ?? 0)
                + (rule.DistinctBy is null ? 0 : rule.Count));
            if (rule.After is { } after)
            {
                var plan = Plan(after.Event);
                plan.Leads.Add(rule);
                plan.Cost += after.Where.Cost;
            }
        }

        EventPlan Plan(string name)
        {
            if (!_plans.TryGetValue(name, out var plan))
            {
                plan = new();
                _plans.Add(name, plan);
            }
            return plan;
        }
    }

    internal OpenFileRatePlan? FileRates { get; }
    public int Version { get; }
    internal bool UsesSequences { get; }
    internal bool UsesActivityGraphs { get; }
    private bool UsesPathWriters { get; }
    internal bool UsesProcessGraphs { get; }
    internal int GraphCount { get; }
    internal IReadOnlySet<int> ApiCorrelations => _apiCorrelations;

    private static bool Optional(string name, OpenExpression where, OpenExpression? except) =>
        !KnownEvent(name) || where.UsesOptionalInput || except?.UsesOptionalInput == true;

    private static bool LegacyOptional(Rule rule) =>
        NeedsOptionalInput(rule.Event, rule.Where!.LegacyTerms!) ||
        (rule.Except is { } except && NeedsOptionalInput(rule.Event, except.LegacyTerms!)) ||
        (rule.After is { } lead && NeedsOptionalInput(lead.Event, lead.Where.LegacyTerms!));

    // A static warning for known guest-dependent inputs, independent of observed loss.
    // Count each enabled rule once, including exclusions and sequence prerequisites.
    private static bool NeedsOptionalInput(string name, Condition[] terms) =>
        name is "object.create" or ObservedObject or "file.read" || terms.Any(term => term.Field == "data" ||
            (name == "file.delete" && term.Field == "path" &&
             term.Choices.Any(static path => path.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase))));

    /// <summary>Conservative batch charge, including list expansions and expensive predicates.</summary>
    public int EvaluationCost(string name) => GetPlan(name)?.Cost ?? 0;

    /// <summary>Count applicable rules by event kind, independent of unrelated packs.</summary>
    public int CandidateCount(string name) =>
        GetPlan(name) is { } plan ? plan.Current.Count + plan.Leads.Count : 0;

    public bool UsesFileReads => _plans.ContainsKey("file.read");
    public bool UsesApiEvents => _plans.ContainsKey(ApiCall) || _plans.ContainsKey(ApiSignal);
    public bool UsesDirectLogAccess { get; }
    public int ConditionalInputCount { get; }
    public int Count { get; }
    public int TotalCount => _ids.Length;
    public string Sha256 { get; }
    public static OpenRuleSet Parse(ReadOnlyMemory<byte> json) => new(OpenRuleJson.Decode(json));

    /// <summary>Explicit opt-in. Revalidate costs, selection and digest after enabling optional rules.</summary>
    public static OpenRuleSet ParseWithAllRules(ReadOnlyMemory<byte> json) =>
        new(OpenRuleJson.Decode(json, enableAll: true));
    public byte[] Export() => (byte[])_canonical.Clone();
    public OpenRuleSession CreateSession() => new(this);

    /// <summary>
    /// Validate a profile as a whole before starting any session. IDs stay reserved even
    /// when a member is off, so enabling an example cannot introduce an ambiguous hit.
    /// An empty selection explicitly disables matching.
    /// </summary>
    public static void ValidateSelection(IEnumerable<OpenRuleSet> sources)
    {
        ArgumentNullException.ThrowIfNull(sources);
        var owners = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        int index = 0;
        int graphs = 0;
        foreach (OpenRuleSet source in sources)
        {
            ArgumentNullException.ThrowIfNull(source);
            if (++index > MaxSources)
            {
                throw new InvalidDataException(FormattableString.Invariant($"Select at most {MaxSources} rule files."));
            }
            if ((graphs += source.GraphCount) > 128)
            {
                throw new InvalidDataException("Select at most 128 enabled process graphs in total.");
            }
            foreach (string id in source._ids)
            {
                if (!owners.TryAdd(id, index))
                {
                    // IDs have already passed the bounded ASCII identifier grammar.
                    throw new InvalidDataException(FormattableString.Invariant(
                        $"Duplicate rule ID {id} in sources {owners[id]} and {index}. Rename the rule or omit one source."));
                }
            }
        }
    }

    internal EventPlan? GetPlan(string name) => _plans.GetValueOrDefault(name);

    internal sealed class EventPlan
    {
        internal bool UsesRates { get; set; }
        internal int Cost { get; set; }
        internal void Add(Rule rule, int cost)
        {
            Current.Add(rule);
            Cost += cost;
        }

        internal List<Rule> Current { get; } = [];
        internal List<Rule> Leads { get; } = [];
    }

    internal sealed record Rule(int Index, string Id, string Title, string? Description, string? Group, string? GroupTitle,
        string Severity, bool Enabled, string Event,
        OpenExpression? Where, OpenExpression? Except, Lead? After, int Count, int WithinSeconds,
        OpenStep[]? Sequence = null, OpenGraph? Graph = null, string? DistinctBy = null, OpenFileRate? FileRate = null,
        OpenActivityGraph? ActivityGraph = null);

    internal sealed record Lead(string Event, OpenExpression Where);

    internal sealed record Condition(string Field, string Operator, string[] Choices, bool ExactCase = false)
    {
        internal string Name => Operator == "equals" ? Field : Field + "|" + Operator;
    }

    internal static bool KnownEventV2(string name) =>
        KnownEvent(name) || name is "module.load" or "script.observe" or ApiCall or ApiSignal;

    internal static bool SupportsArtifact(string name) =>
        name.StartsWith("file.", StringComparison.Ordinal) || name is "process.start" or "module.load" or "script.observe";

    internal static bool AllowsV2(string name, string field) => AllowsInput(name, field) ||
        (SupportsArtifact(name) && field is "fileName" or "stem" or "directory" or "extension" or "nameLength" or "stream") ||
        (name == "file.rename" && field is "oldFileName" or "oldStem" or "oldDirectory" or "oldExtension" or "oldNameLength" or "oldStream") ||
        (name is "process.start" or "script.observe" && field == "commandLength") ||
        (name == "process.start" && field == "arguments");

    // Derived fields must be calculated locally. A replay cannot override just the leaf.
    internal static bool AllowsInput(string name, string field) => name switch
    {
        // The actor is identified by PID and generation. Never accept a guest process name or arguments here.
        ApiCall or ApiSignal => field is "api" or "category" or "operation" or "outcome" or "trust",
        _ when Allows(name, field) => true,
        "process.start" => field is "creationMethod" or "originalFileName" or "signer" or "signatureStatus"
            or "companyName" or "productName" or "imageSha256" or "integrityLevel" or "fileDescription" or "managed"
            or "imageFolder" or "role" or "fileKind" or "internalName" or "productVersion" or "fileVersion"
            or "signatureType" or "signatureValid" or "removableVolume" or "systemAccount" or "administrator",
        "registry.set" => field is "registryType" or "registryNumber" or "dataBytes",
        "module.load" => field is "path" or "signer" or "signatureStatus" or "originalFileName" or "imageSha256"
            or "signatureType" or "signatureValid" or "removableVolume",
        "script.observe" => field is "path" or "interpreter" or "content" or "commandLine",
        "file.read" or "file.write" or "file.create" or "file.delete" or "file.rename" =>
            field is "sizeBytes" or "sha256" or "fileKind" or "managed" or "originalFileName" or "fileDescription"
            or "productName" or "productVersion" or "fileVersion",
        "network.observe" => field is "blocked" or "bytesSent",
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
}
