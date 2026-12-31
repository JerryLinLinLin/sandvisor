using System.Collections.Frozen;
using System.IO.Compression;
using System.Reflection;
using System.Text.Json;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Fully resolved localized presentation and dual-perspective context for one detection rule.
/// </summary>
public sealed record LocalizedRuleText(
    string Title,
    string GroupTitle,
    string Description,
    string BenignContext,
    string MaliciousContext);

/// <summary>
/// Fully resolved localized name and description for one built-in rule pack.
/// </summary>
public sealed record LocalizedPackText(
    string Name,
    string Description);

/// <summary>
/// Lazy single-locale localization catalog for built-in detection rules, groups, and packs across
/// <c>en-US</c>, <c>zh-CN</c>, <c>zh-TW</c>, and <c>ja-JP</c>. Resolving <c>en-US</c> reads
/// directly from compiled rule metadata (0 ms startup, 0 KB extra RAM). Non-English locales are
/// decompressed from embedded Brotli sidecars on demand and replace any previously loaded locale.
/// </summary>
public static class RuleLocalizationCatalog
{
    public const string DefaultLocale = "en-US";
    public const string SimplifiedChineseLocale = "zh-CN";
    public const string TraditionalChineseLocale = "zh-TW";
    public const string JapaneseLocale = "ja-JP";

    private const string ResourcePrefix = "Sandvisor.Matcher.Rules.Locales.";

    private sealed record LocaleGroupEntry(
        string GroupTitle,
        string? BenignContext,
        string? MaliciousContext);

    private sealed record LocaleRuleEntry(
        string Title,
        string Description,
        string? GroupTitle,
        string? BenignContext,
        string? MaliciousContext);

    private sealed record LocaleTable(
        string Locale,
        FrozenDictionary<string, LocalizedPackText> Packs,
        FrozenDictionary<string, LocaleGroupEntry> Groups,
        FrozenDictionary<string, LocaleRuleEntry> Rules);

    private sealed record CanonicalRuleIndex(
        FrozenDictionary<string, (OpenRule Rule, string GroupKey)> BuiltInRules,
        LocalizedRuleText CoincidenceText);

    private static readonly string[] s_supportedLocales =
    [
        DefaultLocale,
        SimplifiedChineseLocale,
        TraditionalChineseLocale,
        JapaneseLocale,
    ];

    private static readonly Lock s_localeLock = new();
    private static readonly Lazy<CanonicalRuleIndex> s_canonicalIndex =
        new(BuildCanonicalIndex, LazyThreadSafetyMode.ExecutionAndPublication);

    private static string? s_loadedLocale;
    private static LocaleTable? s_loadedTable;

    public static IReadOnlyList<string> SupportedLocales => s_supportedLocales;

    public static string? LoadedSidecarLocale
    {
        get
        {
            lock (s_localeLock)
            {
                return s_loadedLocale;
            }
        }
    }

    public static string NormalizeLocale(string? languageCode)
    {
        if (string.IsNullOrWhiteSpace(languageCode))
        {
            return DefaultLocale;
        }

        string trimmed = languageCode.Trim().Replace('_', '-');
        if (trimmed.Equals(DefaultLocale, StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("en", StringComparison.OrdinalIgnoreCase))
        {
            return DefaultLocale;
        }

        if (trimmed.Equals(TraditionalChineseLocale, StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("zh-Hant", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("zh-Hant-", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("zh-HK", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("zh-MO", StringComparison.OrdinalIgnoreCase))
        {
            return TraditionalChineseLocale;
        }

        if (trimmed.Equals(SimplifiedChineseLocale, StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("zh", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("zh-", StringComparison.OrdinalIgnoreCase))
        {
            return SimplifiedChineseLocale;
        }

        if (trimmed.Equals(JapaneseLocale, StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("ja", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("ja-", StringComparison.OrdinalIgnoreCase))
        {
            return JapaneseLocale;
        }

        return DefaultLocale;
    }

    /// <summary>Evicts any cached non-English locale sidecar from memory.</summary>
    public static void UnloadSidecar()
    {
        lock (s_localeLock)
        {
            s_loadedLocale = null;
            s_loadedTable = null;
        }
    }

    public static bool TryGetPackText(string? packId, string? languageCode, out LocalizedPackText? text)
    {
        if (string.IsNullOrWhiteSpace(packId))
        {
            text = null;
            return false;
        }

        string trimmed = packId.Trim();
        if (!BuiltInRulePackRegistry.TryGetDescriptor(trimmed, out RulePackDescriptor? descriptor)
            || descriptor is null)
        {
            if (BuiltInRulePackRegistry.TryMapLegacyPackId(trimmed, out string? mapped)
                && mapped is not null
                && BuiltInRulePackRegistry.TryGetDescriptor(mapped, out descriptor)
                && descriptor is not null)
            {
                trimmed = descriptor.PackId;
            }
            else
            {
                text = null;
                return false;
            }
        }
        else
        {
            trimmed = descriptor.PackId;
        }

        string locale = NormalizeLocale(languageCode);
        if (locale != DefaultLocale)
        {
            LocaleTable table = EnsureLocaleLoaded(locale);
            if (table.Packs.TryGetValue(trimmed, out LocalizedPackText? localized))
            {
                text = localized;
                return true;
            }
        }

        text = new LocalizedPackText(
            descriptor.Name,
            descriptor.Description ?? descriptor.Name);
        return true;
    }

    public static LocalizedPackText GetPackText(string packId, string? languageCode = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packId);
        return TryGetPackText(packId, languageCode, out LocalizedPackText? text) && text is not null
            ? text
            : throw new KeyNotFoundException($"Unknown built-in rule pack '{packId}'.");
    }

    public static bool TryGetRuleText(
        string? ruleId,
        string? languageCode,
        out LocalizedRuleText? text,
        OpenRule? customRule = null)
    {
        string locale = NormalizeLocale(languageCode);

        if (customRule is not null)
        {
            text = ResolveCustomRuleText(customRule, locale);
            return true;
        }

        if (string.IsNullOrWhiteSpace(ruleId))
        {
            text = null;
            return false;
        }

        string canonicalId = ruleId.Trim();
        if (canonicalId.StartsWith(ActorExemption.FindingRuleIdPrefix, StringComparison.OrdinalIgnoreCase))
        {
            // A finding stored by a release whose entry has since been removed keeps its stored text.
            text = ActorExemptionSet.BuiltIn.All
                .FirstOrDefault(exemption => canonicalId.Equals(exemption.FindingRuleId, StringComparison.OrdinalIgnoreCase))
                ?.GetText(locale);
            return text is not null;
        }

        if (RuleCatalogMetadata.TryResolveLegacyRuleId(canonicalId, out string? mappedId)
            && !string.IsNullOrWhiteSpace(mappedId))
        {
            canonicalId = mappedId;
        }

        CanonicalRuleIndex index = s_canonicalIndex.Value;
        bool isCoincidence = canonicalId.Equals(
            RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId,
            StringComparison.OrdinalIgnoreCase);

        if (isCoincidence)
        {
            if (locale == DefaultLocale)
            {
                text = index.CoincidenceText;
                return true;
            }

            LocaleTable table = EnsureLocaleLoaded(locale);
            if (TryResolveFromTable(
                table,
                RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId,
                RuleCatalogMetadata.RemoteInjectionCoincidenceGroupKey,
                index.CoincidenceText,
                out LocalizedRuleText? localizedCoincidence))
            {
                text = localizedCoincidence;
                return true;
            }

            text = index.CoincidenceText;
            return true;
        }

        if (!index.BuiltInRules.TryGetValue(canonicalId, out (OpenRule Rule, string GroupKey) builtIn))
        {
            text = null;
            return false;
        }

        LocalizedRuleText canonicalText = BuildCanonicalRuleText(builtIn.Rule);
        if (locale == DefaultLocale)
        {
            text = canonicalText;
            return true;
        }

        LocaleTable localeTable = EnsureLocaleLoaded(locale);
        if (TryResolveFromTable(localeTable, builtIn.Rule.Id, builtIn.GroupKey, canonicalText, out LocalizedRuleText? localized))
        {
            text = localized;
            return true;
        }

        text = canonicalText;
        return true;
    }

    public static LocalizedRuleText GetRuleText(
        string ruleId,
        string? languageCode = null,
        OpenRule? customRule = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ruleId);
        return TryGetRuleText(ruleId, languageCode, out LocalizedRuleText? text, customRule) && text is not null
            ? text
            : throw new KeyNotFoundException($"Unknown detection rule '{ruleId}'.");
    }

    /// <summary>
    /// Verifies 100% non-empty localization parity for all 6 packs, all built-in rules, all groups,
    /// and the synthetic coincidence signal across all 4 supported locales (<c>en-US</c>, <c>zh-CN</c>,
    /// <c>zh-TW</c>, <c>ja-JP</c>). Restores prior cache state when finished.
    /// </summary>
    public static void ValidateAllLocales()
    {
        string? previousLocale = LoadedSidecarLocale;
        try
        {
            IReadOnlyList<RulePackDescriptor> packs = BuiltInRulePackRegistry.AllDescriptors;
            IReadOnlyList<OpenRuleSet> ruleSets = BuiltInRulePackRegistry.AllRuleSets;

            for (int l = 0; l < s_supportedLocales.Length; l++)
            {
                string locale = s_supportedLocales[l];
                LocaleTable? sidecar = locale == DefaultLocale ? null : LoadLocaleTableFromResource(locale);

                for (int p = 0; p < packs.Count; p++)
                {
                    RulePackDescriptor pack = packs[p];
                    if (sidecar is null)
                    {
                        RequireNonEmpty(pack.Name, locale, pack.PackId, "pack.name");
                        RequireNonEmpty(pack.Description, locale, pack.PackId, "pack.description");
                    }
                    else
                    {
                        if (!sidecar.Packs.TryGetValue(pack.PackId, out LocalizedPackText? locPack))
                        {
                            throw new InvalidDataException($"Locale '{locale}' is missing pack '{pack.PackId}'.");
                        }

                        RequireNonEmpty(locPack.Name, locale, pack.PackId, "pack.name");
                        RequireNonEmpty(locPack.Description, locale, pack.PackId, "pack.description");
                    }
                }

                for (int s = 0; s < ruleSets.Count; s++)
                {
                    IReadOnlyList<OpenRule> rules = ruleSets[s].Rules;
                    for (int r = 0; r < rules.Count; r++)
                    {
                        OpenRule rule = rules[r];
                        string groupKey = rule.Group ?? rule.Id;
                        LocalizedRuleText canonical = BuildCanonicalRuleText(rule);
                        if (sidecar is null)
                        {
                            RequireFullText(canonical, locale, rule.Id);
                        }
                        else
                        {
                            if (!sidecar.Rules.TryGetValue(rule.Id, out LocaleRuleEntry? ruleEntry))
                            {
                                throw new InvalidDataException($"Locale '{locale}' is missing rule '{rule.Id}'.");
                            }

                            sidecar.Groups.TryGetValue(groupKey, out LocaleGroupEntry? groupEntry);
                            string? resolvedGroupTitle = ruleEntry.GroupTitle ?? groupEntry?.GroupTitle;
                            string? resolvedBenign = ruleEntry.BenignContext ?? groupEntry?.BenignContext;
                            string? resolvedMalicious = ruleEntry.MaliciousContext ?? groupEntry?.MaliciousContext;

                            RequireNonEmpty(ruleEntry.Title, locale, rule.Id, "title");
                            RequireNonEmpty(resolvedGroupTitle, locale, rule.Id, "groupTitle");
                            RequireNonEmpty(ruleEntry.Description, locale, rule.Id, "description");
                            RequireNonEmpty(resolvedBenign, locale, rule.Id, "benignContext");
                            RequireNonEmpty(resolvedMalicious, locale, rule.Id, "maliciousContext");
                        }
                    }
                }

                // Verify synthetic HookCoincidence.RemoteInjectionPair parity.
                if (sidecar is null)
                {
                    RequireFullText(s_canonicalIndex.Value.CoincidenceText, locale, RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId);
                }
                else
                {
                    if (!sidecar.Rules.TryGetValue(RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId, out LocaleRuleEntry? cRule))
                    {
                        throw new InvalidDataException(
                            $"Locale '{locale}' is missing '{RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId}'.");
                    }

                    sidecar.Groups.TryGetValue(RuleCatalogMetadata.RemoteInjectionCoincidenceGroupKey, out LocaleGroupEntry? cGroup);
                    RequireNonEmpty(cRule.Title, locale, RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId, "title");
                    RequireNonEmpty(cRule.GroupTitle ?? cGroup?.GroupTitle, locale, RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId, "groupTitle");
                    RequireNonEmpty(cRule.Description, locale, RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId, "description");
                    RequireNonEmpty(cRule.BenignContext ?? cGroup?.BenignContext, locale, RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId, "benignContext");
                    RequireNonEmpty(cRule.MaliciousContext ?? cGroup?.MaliciousContext, locale, RuleCatalogMetadata.RemoteInjectionCoincidenceRuleId, "maliciousContext");
                }
            }
        }
        finally
        {
            if (previousLocale is null)
            {
                UnloadSidecar();
            }
            else
            {
                _ = EnsureLocaleLoaded(previousLocale);
            }
        }
    }

    private static LocalizedRuleText ResolveCustomRuleText(OpenRule rule, string locale)
    {
        OpenRuleLocalizedText? loc = null;
        if (rule.I18n is { Count: > 0 } i18n)
        {
            if (!i18n.TryGetValue(locale, out loc))
            {
                string prefix = locale.Length >= 2 ? locale[..2] : locale;
                foreach ((string key, OpenRuleLocalizedText candidate) in i18n)
                {
                    if (key.Equals(prefix, StringComparison.OrdinalIgnoreCase)
                        || key.StartsWith(prefix + "-", StringComparison.OrdinalIgnoreCase))
                    {
                        loc = candidate;
                        break;
                    }
                }
            }
        }

        string title = !string.IsNullOrWhiteSpace(loc?.Title) ? loc.Title : rule.Title;
        string groupTitle = !string.IsNullOrWhiteSpace(loc?.GroupTitle)
            ? loc.GroupTitle
            : (!string.IsNullOrWhiteSpace(rule.GroupTitle) ? rule.GroupTitle : title);
        string description = !string.IsNullOrWhiteSpace(loc?.Description)
            ? loc.Description
            : (!string.IsNullOrWhiteSpace(rule.Description) ? rule.Description : title);
        string benignContext = !string.IsNullOrWhiteSpace(loc?.BenignContext)
            ? loc.BenignContext
            : (rule.BenignContext ?? string.Empty);
        string maliciousContext = !string.IsNullOrWhiteSpace(loc?.MaliciousContext)
            ? loc.MaliciousContext
            : (rule.MaliciousContext ?? string.Empty);

        return new LocalizedRuleText(title, groupTitle, description, benignContext, maliciousContext);
    }

    private static LocalizedRuleText BuildCanonicalRuleText(OpenRule rule) =>
        new(
            Title: rule.Title,
            GroupTitle: rule.GroupTitle ?? rule.Title,
            Description: rule.Description ?? rule.Title,
            BenignContext: rule.BenignContext ?? string.Empty,
            MaliciousContext: rule.MaliciousContext ?? string.Empty);

    private static bool TryResolveFromTable(
        LocaleTable table,
        string ruleId,
        string groupKey,
        LocalizedRuleText fallback,
        out LocalizedRuleText? resolved)
    {
        bool hasRule = table.Rules.TryGetValue(ruleId, out LocaleRuleEntry? ruleEntry);
        bool hasGroup = table.Groups.TryGetValue(groupKey, out LocaleGroupEntry? groupEntry);
        if (!hasRule && !hasGroup)
        {
            resolved = null;
            return false;
        }

        string title = !string.IsNullOrWhiteSpace(ruleEntry?.Title) ? ruleEntry.Title : fallback.Title;
        string groupTitle = !string.IsNullOrWhiteSpace(ruleEntry?.GroupTitle)
            ? ruleEntry.GroupTitle
            : (!string.IsNullOrWhiteSpace(groupEntry?.GroupTitle) ? groupEntry.GroupTitle : fallback.GroupTitle);
        string description = !string.IsNullOrWhiteSpace(ruleEntry?.Description)
            ? ruleEntry.Description
            : fallback.Description;
        string benign = !string.IsNullOrWhiteSpace(ruleEntry?.BenignContext)
            ? ruleEntry.BenignContext
            : (!string.IsNullOrWhiteSpace(groupEntry?.BenignContext) ? groupEntry.BenignContext : fallback.BenignContext);
        string malicious = !string.IsNullOrWhiteSpace(ruleEntry?.MaliciousContext)
            ? ruleEntry.MaliciousContext
            : (!string.IsNullOrWhiteSpace(groupEntry?.MaliciousContext) ? groupEntry.MaliciousContext : fallback.MaliciousContext);

        resolved = new LocalizedRuleText(title, groupTitle, description, benign, malicious);
        return true;
    }

    private static LocaleTable EnsureLocaleLoaded(string normalizedLocale)
    {
        lock (s_localeLock)
        {
            if (s_loadedTable is not null
                && string.Equals(s_loadedLocale, normalizedLocale, StringComparison.Ordinal))
            {
                return s_loadedTable;
            }

            // Replace previously cached locale so at most one non-English sidecar stays resident.
            LocaleTable loaded = LoadLocaleTableFromResource(normalizedLocale);
            s_loadedLocale = normalizedLocale;
            s_loadedTable = loaded;
            return loaded;
        }
    }

    private static LocaleTable LoadLocaleTableFromResource(string normalizedLocale)
    {
        Assembly assembly = typeof(RuleLocalizationCatalog).Assembly;
        string brotliName = ResourcePrefix + normalizedLocale + ".json.br";
        string gzipName = ResourcePrefix + normalizedLocale + ".json.gz";
        string plainName = ResourcePrefix + normalizedLocale + ".json";

        using Stream? brotliStream = assembly.GetManifestResourceStream(brotliName);
        if (brotliStream is not null)
        {
            using var brotli = new BrotliStream(brotliStream, CompressionMode.Decompress, leaveOpen: false);
            return ParseLocaleStream(brotli, normalizedLocale);
        }

        using Stream? gzipStream = assembly.GetManifestResourceStream(gzipName);
        if (gzipStream is not null)
        {
            using var gzip = new GZipStream(gzipStream, CompressionMode.Decompress, leaveOpen: false);
            return ParseLocaleStream(gzip, normalizedLocale);
        }

        using Stream plain = assembly.GetManifestResourceStream(plainName)
            ?? throw new InvalidDataException($"Missing embedded rule localization resource for '{normalizedLocale}'.");
        return ParseLocaleStream(plain, normalizedLocale);
    }

    private static LocaleTable ParseLocaleStream(Stream stream, string expectedLocale)
    {
        using JsonDocument doc = JsonDocument.Parse(
            stream,
            new JsonDocumentOptions { MaxDepth = 16, AllowDuplicateProperties = false });
        JsonElement root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException($"Invalid localization root object for '{expectedLocale}'.");
        }

        var packs = new Dictionary<string, LocalizedPackText>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("packs", out JsonElement packsEl) && packsEl.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty entry in packsEl.EnumerateObject())
            {
                JsonElement obj = entry.Value;
                string name = ReadOptionalString(obj, "name") ?? entry.Name;
                string description = ReadOptionalString(obj, "description") ?? name;
                packs[entry.Name] = new LocalizedPackText(name, description);
            }
        }

        var groups = new Dictionary<string, LocaleGroupEntry>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("groups", out JsonElement groupsEl) && groupsEl.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty entry in groupsEl.EnumerateObject())
            {
                JsonElement obj = entry.Value;
                string groupTitle = ReadOptionalString(obj, "groupTitle") ?? entry.Name;
                groups[entry.Name] = new LocaleGroupEntry(
                    groupTitle,
                    ReadOptionalString(obj, "benignContext"),
                    ReadOptionalString(obj, "maliciousContext"));
            }
        }

        var rules = new Dictionary<string, LocaleRuleEntry>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("rules", out JsonElement rulesEl) && rulesEl.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty entry in rulesEl.EnumerateObject())
            {
                JsonElement obj = entry.Value;
                string title = ReadOptionalString(obj, "title") ?? entry.Name;
                string description = ReadOptionalString(obj, "description") ?? title;
                rules[entry.Name] = new LocaleRuleEntry(
                    title,
                    description,
                    ReadOptionalString(obj, "groupTitle"),
                    ReadOptionalString(obj, "benignContext"),
                    ReadOptionalString(obj, "maliciousContext"));
            }
        }

        return new LocaleTable(
            expectedLocale,
            packs.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
            groups.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
            rules.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase));
    }

    private static string? ReadOptionalString(JsonElement obj, string propertyName)
    {
        if (obj.ValueKind == JsonValueKind.Object
            && obj.TryGetProperty(propertyName, out JsonElement value)
            && value.ValueKind == JsonValueKind.String)
        {
            string? text = value.GetString();
            if (!string.IsNullOrWhiteSpace(text))
            {
                return text;
            }
        }

        return null;
    }

    private static CanonicalRuleIndex BuildCanonicalIndex()
    {
        IReadOnlyList<OpenRuleSet> ruleSets = BuiltInRulePackRegistry.AllRuleSets;
        var map = new Dictionary<string, (OpenRule Rule, string GroupKey)>(600, StringComparer.OrdinalIgnoreCase);
        for (int s = 0; s < ruleSets.Count; s++)
        {
            IReadOnlyList<OpenRule> rules = ruleSets[s].Rules;
            for (int r = 0; r < rules.Count; r++)
            {
                OpenRule rule = rules[r];
                map[rule.Id] = (rule, rule.Group ?? rule.Id);
            }
        }

        var coincidence = new LocalizedRuleText(
            Title: "Cross-batch remote memory write paired with remote execution primitive",
            GroupTitle: "Remote process injection pair",
            Description: "A process wrote into another process's virtual memory and triggered remote thread, APC, or context execution on the same target PID within 500 ms.",
            BenignContext: "Rarely seen in legitimate debuggers, crash-reporting injection agents, or anti-cheat/accessibility instrumentation that attach to another running process.",
            MaliciousContext: "Classic cross-process code injection used by loaders, stealers, and C2 implants to execute shellcode or reflective payloads inside trusted host processes.");

        return new CanonicalRuleIndex(
            map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
            coincidence);
    }

    private static void RequireNonEmpty(string? value, string locale, string id, string field)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidDataException($"Locale '{locale}' has empty '{field}' for '{id}'.");
        }
    }

    private static void RequireFullText(LocalizedRuleText text, string locale, string id)
    {
        RequireNonEmpty(text.Title, locale, id, "title");
        RequireNonEmpty(text.GroupTitle, locale, id, "groupTitle");
        RequireNonEmpty(text.Description, locale, id, "description");
        RequireNonEmpty(text.BenignContext, locale, id, "benignContext");
        RequireNonEmpty(text.MaliciousContext, locale, id, "maliciousContext");
    }
}
