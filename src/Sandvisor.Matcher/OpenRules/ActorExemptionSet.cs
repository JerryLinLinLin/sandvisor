using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json;
using static Sandvisor.Matcher.OpenRules.OpenRuleJson;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Loads the built-in list of actor exemptions (<c>Sandvisor.Exceptions.json</c>). The list is not part of
/// any rule pack and imported packs cannot extend it. One invalid entry rejects the whole file.
/// </summary>
/// <remarks>
/// A program started through Explorer, WMI, or a scheduled task does not show who asked for it. Every entry must
/// therefore be harmless even when malware started the signed program: either the behavior itself is, or the rule
/// already ignored every program of that name and the entry makes it stricter.
/// </remarks>
public sealed class ActorExemptionSet
{
    /// <summary>Kept small on purpose: a rule that needs many exemptions is a rule that needs fixing.</summary>
    public const int MaxExemptions = 5;

    private const string ResourceName = "Sandvisor.Matcher.Rules.Sandvisor.Exceptions.json";
    private const int MaxIdentities = 16;
    private const int MaxListItems = 16;
    private const int MaxTextChars = 600;
    private const int MaxBehaviorLiterals = 256;
    private const string InjectionTechnique = "T1055";
    private const string DisableToolsTechnique = "T1562.001";

    // Techniques that stay at full strength no matter who appears to be behind them: credential dumping,
    // rootkits, injection, data destruction, ransomware, recovery removal, trust subversion, disabled
    // defenses, and in-memory loading.
    private static readonly string[] s_neverExemptTechniques =
        ["T1003", "T1014", InjectionTechnique, "T1485", "T1486", "T1490", "T1553", "T1562", "T1620"];

    private static readonly string[] s_translatedLocales = ["zh-CN", "zh-TW", "ja-JP"];

    private static readonly Lazy<ActorExemptionSet> s_builtIn =
        new(LoadBuiltIn, LazyThreadSafetyMode.ExecutionAndPublication);

    private readonly FrozenDictionary<string, ActorExemption[]> _byRuleId;

    private ActorExemptionSet(ActorExemption[] exemptions)
    {
        All = exemptions;
        _byRuleId = exemptions
            .SelectMany(static exemption => exemption.RuleIds, static (exemption, ruleId) => (exemption, ruleId))
            .GroupBy(static pair => pair.ruleId, static pair => pair.exemption, StringComparer.OrdinalIgnoreCase)
            .ToFrozenDictionary(static group => group.Key, static group => group.ToArray(), StringComparer.OrdinalIgnoreCase);
    }

    public static ActorExemptionSet BuiltIn => s_builtIn.Value;

    public IReadOnlyList<ActorExemption> All { get; }

    public IReadOnlyList<ActorExemption> ForRule(string ruleId) =>
        _byRuleId.TryGetValue(ruleId, out ActorExemption[]? exemptions) ? exemptions : [];

    /// <summary>
    /// Parses and validates an exemption file against the rules it refers to.
    /// </summary>
    /// <exception cref="InvalidDataException">Any entry is incomplete or targets a rule that may not be exempted.</exception>
    public static ActorExemptionSet Parse(ReadOnlyMemory<byte> utf8, IReadOnlyList<OpenRuleSet> ruleSets)
    {
        ArgumentNullException.ThrowIfNull(ruleSets);
        try
        {
            using JsonDocument document = JsonDocument.Parse(
                utf8,
                new JsonDocumentOptions { MaxDepth = 16, AllowDuplicateProperties = false });
            JsonElement root = document.RootElement;
            ObjectFields(root, "version", "identities", "exceptions");
            Require(Integer(root, "version") == 1, "Unsupported exception file version.");

            Dictionary<string, ActorExemption.Identity> identities = ReadIdentities(Required(root, "identities"));
            FrozenDictionary<string, OpenRule> rules = ruleSets
                .SelectMany(static set => set.Rules)
                .ToFrozenDictionary(static rule => rule.Id, StringComparer.OrdinalIgnoreCase);

            JsonElement entries = Required(root, "exceptions");
            Require(
                entries.ValueKind == JsonValueKind.Array && entries.GetArrayLength() <= MaxExemptions,
                "Too many exceptions.");
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var exemptions = new List<ActorExemption>(entries.GetArrayLength());
            foreach (JsonElement entry in entries.EnumerateArray())
            {
                ActorExemption exemption = ReadExemption(entry, identities, rules);
                Require(ids.Add(exemption.Id), "Duplicate exception ID.");
                exemptions.Add(exemption);
            }

            return new ActorExemptionSet([.. exemptions]);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            throw new InvalidDataException("The exception file is not valid.", ex);
        }
    }

    private static ActorExemptionSet LoadBuiltIn()
    {
        using Stream stream = typeof(ActorExemptionSet).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidDataException($"Missing embedded resource '{ResourceName}'.");
        byte[] utf8 = new byte[checked((int)stream.Length)];
        stream.ReadExactly(utf8);
        return Parse(utf8, BuiltInRulePackRegistry.AllRuleSets);
    }

    private static Dictionary<string, ActorExemption.Identity> ReadIdentities(JsonElement element)
    {
        Require(
            element.ValueKind == JsonValueKind.Object && element.GetPropertyCount() <= MaxIdentities,
            "Invalid identity list.");
        var identities = new Dictionary<string, ActorExemption.Identity>(StringComparer.Ordinal);
        foreach (JsonProperty property in element.EnumerateObject())
        {
            // The signer organization is what identifies the program. Anyone can buy a certificate or pick a
            // file name, so neither a tier nor a name is enough, and all three are always required.
            ObjectFields(property.Value, "names", "tier", "signerOrg");
            string[] names = ReadStrings(Required(property.Value, "names"), 260);
            Require(names.All(static name => name == Path.GetFileName(name)), "An identity name must be a file name.");
            ActorSignerTier[] tiers = Array.ConvertAll(ReadStrings(Required(property.Value, "tier"), 32), ParseTier);
            string[] signerOrgs = ReadStrings(Required(property.Value, "signerOrg"), 64);
            identities.Add(
                property.Name,
                new ActorExemption.Identity(
                    names.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
                    tiers.ToFrozenSet(),
                    signerOrgs.ToFrozenSet(StringComparer.OrdinalIgnoreCase)));
        }

        return identities;
    }

    private static ActorExemption ReadExemption(
        JsonElement entry,
        Dictionary<string, ActorExemption.Identity> identities,
        FrozenDictionary<string, OpenRule> rules)
    {
        ObjectFields(
            entry,
            "id", "rules", "actors", "scope", "behavior", "owner", "reviewBy", "proof", "title", "reason", "i18n");

        string id = Text(Required(entry, "id"), 48);
        Require(id.All(static c => char.IsAsciiLetterOrDigit(c) || c == '.'), "Invalid exception ID.");

        ActorExemptionScope scope = Text(Required(entry, "scope"), 16) switch
        {
            "action" => ActorExemptionScope.Action,
            "ownProcess" => ActorExemptionScope.OwnProcess,
            "ownChild" => ActorExemptionScope.OwnChild,
            _ => throw new InvalidDataException("Invalid exception scope."),
        };

        string[] ruleIds = ReadStrings(Required(entry, "rules"), 128);
        JsonElement behavior = Required(entry, "behavior");
        var behaviorByEvent = new Dictionary<string, OpenExpression>(StringComparer.Ordinal);
        foreach (string ruleId in ruleIds)
        {
            Require(rules.TryGetValue(ruleId, out OpenRule? rule), $"Unknown rule '{ruleId}'.");
            RequireExemptible(rule!, scope);
            if (!behaviorByEvent.ContainsKey(rule!.Event))
            {
                int budget = MaxBehaviorLiterals;
                behaviorByEvent.Add(
                    rule.Event,
                    OpenExpression.Parse(behavior, rule.Event, FrozenDictionary<string, string[]>.Empty, ref budget));
            }
        }

        ActorExemption.Identity[] actors = Array.ConvertAll(
            ReadStrings(Required(entry, "actors"), 64),
            name => identities.TryGetValue(name, out ActorExemption.Identity? identity)
                ? identity
                : throw new InvalidDataException($"Unknown identity '{name}'."));

        JsonElement proof = Required(entry, "proof");
        ObjectFields(proof, "benign", "hostile");

        Require(
            DateOnly.TryParseExact(
                Text(Required(entry, "reviewBy"), 10),
                "yyyy-MM-dd",
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out DateOnly reviewBy),
            "Invalid review date.");

        return new ActorExemption(
            id,
            ruleIds,
            actors,
            behaviorByEvent.ToFrozenDictionary(StringComparer.Ordinal),
            scope,
            VisibleText(Required(entry, "owner"), 64),
            reviewBy,
            benignProof: VisibleText(Required(proof, "benign"), 128),
            hostileProof: VisibleText(Required(proof, "hostile"), 128),
            ReadTexts(entry));
    }

    /// <summary>
    /// Rejects every rule whose match must keep its full strength even for a signed program, and every rule
    /// for which the single triggering event cannot be identified reliably.
    /// </summary>
    private static void RequireExemptible(OpenRule rule, ActorExemptionScope scope)
    {
        Require(
            rule.RequiredTrust != EventTrustLevel.HostVerified,
            $"Host-verified rule '{rule.Id}' cannot have exceptions.");
        Require(!rule.IsStateful, $"Multi-event rule '{rule.Id}' cannot have exceptions.");

        // These carry no sequence number, so a match cannot be traced back to one exact event.
        Require(
            rule.Event is not (OpenRuleSet.HostSignal or OpenRuleSet.DiskFile or OpenRuleSet.DiskRegistry
                or OpenRuleSet.ProcessCpu or "process.start"),
            $"Rule '{rule.Id}' uses an event that cannot have exceptions.");
        Require(
            !(rule.RadarAxes ?? []).Any(static axis => axis.Axis == BehaviorAxis.Ransomware),
            $"Ransomware rule '{rule.Id}' cannot have exceptions.");

        // Only the narrow scopes, which also prove whose memory was touched, reach rules about injection and
        // changed system code. Each of them reaches nothing else.
        IReadOnlyList<string> techniques = rule.AttackIds ?? [];
        bool isCritical = rule.IsRedline || rule.HardCeiling != RuleCatalogMetadata.NoHardCeiling;
        bool isAllowed = scope switch
        {
            ActorExemptionScope.OwnChild => techniques.Count > 0
                && techniques.All(static technique => technique.StartsWith(InjectionTechnique, StringComparison.OrdinalIgnoreCase)),
            ActorExemptionScope.OwnProcess => !isCritical
                && techniques.Count > 0
                && techniques.All(static technique => technique.Equals(DisableToolsTechnique, StringComparison.OrdinalIgnoreCase)),
            _ => !isCritical
                && rule.Event != OpenRuleSet.ApiSignal
                && !techniques.Any(static technique => s_neverExemptTechniques.Any(
                    prefix => technique.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))),
        };
        Require(isAllowed, $"Rule '{rule.Id}' cannot have an exception of this scope.");
    }

    private static FrozenDictionary<string, LocalizedRuleText> ReadTexts(JsonElement entry)
    {
        JsonElement i18n = Required(entry, "i18n");
        ObjectFields(i18n, s_translatedLocales);
        var texts = new Dictionary<string, LocalizedRuleText>(StringComparer.Ordinal)
        {
            [RuleLocalizationCatalog.DefaultLocale] = ReadText(entry),
        };
        foreach (string locale in s_translatedLocales)
        {
            JsonElement translated = Required(i18n, locale);
            ObjectFields(translated, "title", "reason");
            texts.Add(locale, ReadText(translated));
        }

        return texts.ToFrozenDictionary(StringComparer.Ordinal);
    }

    private static LocalizedRuleText ReadText(JsonElement element)
    {
        string title = VisibleText(Required(element, "title"), 160);
        string reason = VisibleText(Required(element, "reason"), MaxTextChars);
        return new LocalizedRuleText(title, title, reason, BenignContext: reason, MaliciousContext: string.Empty);
    }

    private static string VisibleText(JsonElement element, int limit)
    {
        string text = Text(element, limit);
        Require(!string.IsNullOrWhiteSpace(text), "Expected visible text.");
        return text;
    }

    private static string[] ReadStrings(JsonElement element, int limit)
    {
        Require(
            element.ValueKind == JsonValueKind.Array && element.GetArrayLength() is > 0 and <= MaxListItems,
            "Expected a short, nonempty list.");
        return [.. element.EnumerateArray().Select(item => VisibleText(item, limit))];
    }

    private static ActorSignerTier ParseTier(string tier) => tier switch
    {
        nameof(ActorSignerTier.MicrosoftApp) => ActorSignerTier.MicrosoftApp,
        nameof(ActorSignerTier.TrustedVendor) => ActorSignerTier.TrustedVendor,
        _ => throw new InvalidDataException("Invalid signer tier."),
    };
}
