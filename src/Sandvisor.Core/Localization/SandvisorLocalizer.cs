using System.Collections.Frozen;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json.Serialization;

namespace Sandvisor.Core.Localization;

/// <summary>
/// Native AOT-safe multi-locale string catalog loaded dynamically from embedded JSON
/// locale files with BCP-47 culture resolution, per-key fallback, and live runtime switching.
/// </summary>
public static partial class SandvisorLocalizer
{
    private sealed class LanguageScope(string? previous) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (!_disposed)
            {
                _disposed = true;
                s_scopedLanguage.Value = previous;
            }
        }
    }

    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class LocaleJsonContext : JsonSerializerContext;

    public static event Action? LanguageChanged;

    public const string AutoLanguageCode = "auto";
    public const string EnglishLanguageCode = "en-US";
    public const string SimplifiedChineseLanguageCode = "zh-CN";
    public const string TraditionalChineseLanguageCode = "zh-TW";
    public const string JapaneseLanguageCode = "ja-JP";

    private const int MaxFallbackChainDepth = 4;

    private static readonly LanguageDescriptor[] s_knownLanguageDescriptors =
    [
        new LanguageDescriptor(EnglishLanguageCode, "English", ["en"], EnglishLanguageCode),
        new LanguageDescriptor(SimplifiedChineseLanguageCode, "简体中文", ["zh-Hans", "zh-CN", "zh-SG"], EnglishLanguageCode),
        new LanguageDescriptor(TraditionalChineseLanguageCode, "繁體中文", ["zh-Hant", "zh-TW", "zh-HK", "zh-MO"], EnglishLanguageCode),
        new LanguageDescriptor(JapaneseLanguageCode, "日本語", ["ja"], EnglishLanguageCode),
    ];

    private static readonly FrozenDictionary<string, FrozenDictionary<string, string>> s_catalogs =
        LoadCoreCatalogs();
    private static readonly FrozenDictionary<string, string> s_neutralCatalog =
        GetNeutralCatalog(s_catalogs);
    private static readonly ReadOnlyCollection<LanguageDescriptor> s_supportedLanguages =
        BuildSupportedLanguages(s_catalogs);
    private static readonly FrozenDictionary<string, LanguageDescriptor> s_descriptorsByCode =
        BuildDescriptorIndex(s_supportedLanguages);
    private static readonly ReadOnlyCollection<string> s_supportedLanguageCodes =
        BuildSupportedLanguageCodes(s_supportedLanguages);
    private static readonly AsyncLocal<string?> s_scopedLanguage = new();
    private static readonly Lock s_languageLock = new();

    private static string s_configuredLanguage = AutoLanguageCode;
    private static string s_effectiveLanguage = ResolveEffectiveLanguage(AutoLanguageCode);

    public static IReadOnlyList<LanguageDescriptor> SupportedLanguages => s_supportedLanguages;

    public static IReadOnlyList<string> SupportedLanguageCodes => s_supportedLanguageCodes;

    public static string ConfiguredLanguage
    {
        get
        {
            lock (s_languageLock)
            {
                return s_configuredLanguage;
            }
        }
    }

    public static string EffectiveLanguage
    {
        get
        {
            string? scoped = s_scopedLanguage.Value;
            if (scoped is not null)
            {
                return scoped;
            }

            lock (s_languageLock)
            {
                return s_effectiveLanguage;
            }
        }
    }

    public static LanguageDescriptor? GetLanguageDescriptor(string? languageCode)
    {
        if (string.IsNullOrWhiteSpace(languageCode))
        {
            return null;
        }

        return s_descriptorsByCode.TryGetValue(languageCode.Trim(), out LanguageDescriptor? descriptor)
            ? descriptor
            : null;
    }

    public static IDisposable BeginScope(string? languageCode)
    {
        string? previous = s_scopedLanguage.Value;
        if (!string.IsNullOrWhiteSpace(languageCode))
        {
            s_scopedLanguage.Value = ResolveEffectiveLanguage(languageCode);
        }

        return new LanguageScope(previous);
    }

    public static void SetLanguage(string? languageCode)
    {
        string normalized = NormalizeConfiguredLanguage(languageCode);
        string effective = ResolveEffectiveLanguage(normalized);

        bool changed;
        lock (s_languageLock)
        {
            changed = !string.Equals(s_configuredLanguage, normalized, StringComparison.Ordinal)
                || !string.Equals(s_effectiveLanguage, effective, StringComparison.Ordinal);

            s_configuredLanguage = normalized;
            s_effectiveLanguage = effective;
        }

        if (changed)
        {
            LanguageChanged?.Invoke();
        }
    }

    public static string Get(string key)
    {
        return LookupFromCatalogs(s_catalogs, EffectiveLanguage, key);
    }

    public static string LookupFromCatalogs(
        IReadOnlyDictionary<string, FrozenDictionary<string, string>> catalogs,
        string languageCode,
        string key,
        IReadOnlyList<LanguageDescriptor>? supportedLanguages = null,
        string neutralCode = EnglishLanguageCode)
    {
        ArgumentNullException.ThrowIfNull(catalogs);

        if (string.IsNullOrEmpty(key))
        {
            return key ?? string.Empty;
        }

        string currentCode = string.IsNullOrWhiteSpace(languageCode) ? neutralCode : languageCode;

        for (int depth = 0; depth < MaxFallbackChainDepth; depth++)
        {
            if (catalogs.TryGetValue(currentCode, out FrozenDictionary<string, string>? catalog)
                && catalog.TryGetValue(key, out string? value)
                && !string.IsNullOrEmpty(value))
            {
                return value;
            }

            LanguageDescriptor? descriptor = FindDescriptor(currentCode, supportedLanguages);
            if (descriptor is null
                || string.IsNullOrWhiteSpace(descriptor.FallbackCode)
                || string.Equals(descriptor.FallbackCode, currentCode, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            currentCode = descriptor.FallbackCode;
        }

        if (catalogs.TryGetValue(neutralCode, out FrozenDictionary<string, string>? neutral)
            && neutral.TryGetValue(key, out string? neutralValue)
            && !string.IsNullOrEmpty(neutralValue))
        {
            return neutralValue;
        }

        return key;
    }

    public static bool HasKey(string key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return false;
        }

        if (s_neutralCatalog.ContainsKey(key))
        {
            return true;
        }

        foreach (FrozenDictionary<string, string> catalog in s_catalogs.Values)
        {
            if (catalog.ContainsKey(key))
            {
                return true;
            }
        }

        return false;
    }

    public static string Format(string key, params object[] args)
    {
        string template = Get(key);
        if (args.Length == 0)
        {
            return template;
        }

        return string.Format(CultureInfo.CurrentCulture, template, args);
    }

    public static string FormatOrFallback(string? key, IReadOnlyList<string>? args, string fallback)
    {
        if (string.IsNullOrWhiteSpace(key) || !HasKey(key))
        {
            return fallback;
        }

        string template = Get(key);
        if (args is null || args.Count == 0)
        {
            return template;
        }

        object[] boxed = new object[args.Count];
        for (int i = 0; i < args.Count; i++)
        {
            string rawArg = args[i];
            boxed[i] = HasKey(rawArg) ? Get(rawArg) : rawArg;
        }

        try
        {
            return string.Format(CultureInfo.CurrentCulture, template, boxed);
        }
        catch (FormatException)
        {
            return fallback;
        }
    }

    public static string ResolveEffectiveLanguage(string? configuredCode)
    {
        if (string.IsNullOrWhiteSpace(configuredCode)
            || string.Equals(configuredCode.Trim(), AutoLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return ResolveLanguageCode(CultureInfo.CurrentUICulture.Name, s_supportedLanguages);
        }

        return ResolveLanguageCode(configuredCode, s_supportedLanguages);
    }

    public static string ResolveLanguageCode(
        string? cultureName,
        IReadOnlyList<LanguageDescriptor> supportedLanguages,
        string defaultCode = EnglishLanguageCode)
    {
        ArgumentNullException.ThrowIfNull(supportedLanguages);

        if (string.IsNullOrWhiteSpace(cultureName))
        {
            return defaultCode;
        }

        string normalized = cultureName.Trim().Replace('_', '-');

        // 1. Exact BCP-47 code match.
        for (int i = 0; i < supportedLanguages.Count; i++)
        {
            if (string.Equals(supportedLanguages[i].Code, normalized, StringComparison.OrdinalIgnoreCase))
            {
                return supportedLanguages[i].Code;
            }
        }

        // 2. Longest subtag-boundary match against CulturePrefixes.
        string? bestPrefixMatch = null;
        int bestPrefixLength = -1;
        for (int i = 0; i < supportedLanguages.Count; i++)
        {
            LanguageDescriptor descriptor = supportedLanguages[i];
            for (int j = 0; j < descriptor.CulturePrefixes.Count; j++)
            {
                string prefix = descriptor.CulturePrefixes[j];
                if (string.IsNullOrWhiteSpace(prefix))
                {
                    continue;
                }

                if (MatchesBcp47Prefix(normalized, prefix) && prefix.Length > bestPrefixLength)
                {
                    bestPrefixMatch = descriptor.Code;
                    bestPrefixLength = prefix.Length;
                }
            }
        }

        if (bestPrefixMatch is not null)
        {
            return bestPrefixMatch;
        }

        // 3. Unambiguous primary ISO language subtag match for descriptors that do not
        // declare narrower subtag-specific prefixes (preventing zh-TW/zh-Hant/zh-HK from
        // being routed to zh-CN when zh-TW is not loaded).
        ReadOnlySpan<char> primarySubtag = ExtractPrimarySubtag(normalized);
        if (!primarySubtag.IsEmpty)
        {
            string? uniqueMatch = null;
            int matchCount = 0;

            for (int i = 0; i < supportedLanguages.Count; i++)
            {
                LanguageDescriptor descriptor = supportedLanguages[i];
                if (!ExtractPrimarySubtag(descriptor.Code).Equals(primarySubtag, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (HasRestrictiveSubtagPrefixes(descriptor, primarySubtag))
                {
                    continue;
                }

                uniqueMatch = descriptor.Code;
                matchCount++;
            }

            if (matchCount == 1 && uniqueMatch is not null)
            {
                return uniqueMatch;
            }
        }

        // 4. Neutral fallback.
        return defaultCode;
    }

    public static string NormalizeConfiguredLanguage(string? languageCode)
    {
        if (string.IsNullOrWhiteSpace(languageCode)
            || string.Equals(languageCode.Trim(), AutoLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return AutoLanguageCode;
        }

        return ResolveLanguageCode(languageCode, s_supportedLanguages);
    }

    private static LanguageDescriptor? FindDescriptor(
        string code,
        IReadOnlyList<LanguageDescriptor>? supportedLanguages)
    {
        if (supportedLanguages is null)
        {
            return s_descriptorsByCode.TryGetValue(code, out LanguageDescriptor? known) ? known : null;
        }

        for (int i = 0; i < supportedLanguages.Count; i++)
        {
            if (string.Equals(supportedLanguages[i].Code, code, StringComparison.OrdinalIgnoreCase))
            {
                return supportedLanguages[i];
            }
        }

        return null;
    }

    private static bool MatchesBcp47Prefix(string tag, string prefix)
    {
        if (string.Equals(tag, prefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return tag.Length > prefix.Length
            && tag.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            && tag[prefix.Length] == '-';
    }

    private static ReadOnlySpan<char> ExtractPrimarySubtag(string tag)
    {
        ReadOnlySpan<char> span = tag.AsSpan();
        int dashIndex = span.IndexOf('-');
        return dashIndex > 0 ? span[..dashIndex] : span;
    }

    private static bool HasRestrictiveSubtagPrefixes(LanguageDescriptor descriptor, ReadOnlySpan<char> primarySubtag)
    {
        if (descriptor.CulturePrefixes.Count == 0)
        {
            return false;
        }

        for (int i = 0; i < descriptor.CulturePrefixes.Count; i++)
        {
            if (descriptor.CulturePrefixes[i].AsSpan().Equals(primarySubtag, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static FrozenDictionary<string, FrozenDictionary<string, string>> LoadCoreCatalogs()
    {
        FrozenDictionary<string, FrozenDictionary<string, string>> catalogs =
            LocaleCatalogLoader.LoadEmbeddedJsonLocales(
                typeof(SandvisorLocalizer).Assembly,
                "Locales",
                LocaleJsonContext.Default.DictionaryStringString);

        if (!catalogs.ContainsKey(EnglishLanguageCode))
        {
            throw new InvalidOperationException(
                $"Embedded neutral locale resource '{EnglishLanguageCode}.json' was not found.");
        }

        return catalogs;
    }

    private static FrozenDictionary<string, string> GetNeutralCatalog(
        FrozenDictionary<string, FrozenDictionary<string, string>> catalogs)
    {
        return catalogs[EnglishLanguageCode];
    }

    private static ReadOnlyCollection<LanguageDescriptor> BuildSupportedLanguages(
        FrozenDictionary<string, FrozenDictionary<string, string>> catalogs)
    {
        var result = new List<LanguageDescriptor>(catalogs.Count);
        var addedCodes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < s_knownLanguageDescriptors.Length; i++)
        {
            LanguageDescriptor descriptor = s_knownLanguageDescriptors[i];
            if (catalogs.ContainsKey(descriptor.Code) && addedCodes.Add(descriptor.Code))
            {
                result.Add(descriptor);
            }
        }

        var extraCodes = new List<string>();
        foreach (string code in catalogs.Keys)
        {
            if (addedCodes.Add(code))
            {
                extraCodes.Add(code);
            }
        }

        extraCodes.Sort(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < extraCodes.Count; i++)
        {
            string code = extraCodes[i];
            result.Add(new LanguageDescriptor(code, ResolveNativeName(code), [], EnglishLanguageCode));
        }

        return result.AsReadOnly();
    }

    private static FrozenDictionary<string, LanguageDescriptor> BuildDescriptorIndex(
        ReadOnlyCollection<LanguageDescriptor> descriptors)
    {
        var map = new Dictionary<string, LanguageDescriptor>(descriptors.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < descriptors.Count; i++)
        {
            map[descriptors[i].Code] = descriptors[i];
        }

        return map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private static ReadOnlyCollection<string> BuildSupportedLanguageCodes(ReadOnlyCollection<LanguageDescriptor> descriptors)
    {
        var codes = new List<string>(descriptors.Count + 1)
        {
            AutoLanguageCode,
        };

        for (int i = 0; i < descriptors.Count; i++)
        {
            codes.Add(descriptors[i].Code);
        }

        return codes.AsReadOnly();
    }

    private static string ResolveNativeName(string languageCode)
    {
        try
        {
            string nativeName = CultureInfo.GetCultureInfo(languageCode).NativeName;
            return string.IsNullOrWhiteSpace(nativeName) ? languageCode : nativeName;
        }
        catch (CultureNotFoundException)
        {
            return languageCode;
        }
    }
}
