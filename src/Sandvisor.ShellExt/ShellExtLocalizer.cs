using System.Collections.Frozen;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sandvisor.ShellExt;

/// <summary>
/// Self-contained Native AOT-safe multi-locale string loader for the Explorer context menu
/// shell extension, honoring the per-user <c>HKCU\Software\Sandvisor\UiLanguage</c> setting
/// in real time and falling back to <see cref="CultureInfo.CurrentUICulture"/> when set to
/// <c>auto</c> or absent.
/// </summary>
internal static partial class ShellExtLocalizer
{
    private sealed record LocaleRule(
        string Code,
        IReadOnlyList<string> CulturePrefixes,
        string FallbackCode = EnglishLanguageCode);

    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class ShellLocaleJsonContext : JsonSerializerContext;

    internal const string RegistrySubKeyPath = @"Software\Sandvisor";
    internal const string RegistryValueName = "UiLanguage";

    private const string AutoLanguageCode = "auto";
    private const string EnglishLanguageCode = "en-US";
    private const string SimplifiedChineseLanguageCode = "zh-CN";
    private const string TraditionalChineseLanguageCode = "zh-TW";
    private const string JapaneseLanguageCode = "ja-JP";
    private const string LocalesMarker = ".Locales.";
    private const string JsonExtension = ".json";
    private const int MaxFallbackChainDepth = 4;
    private const int MaxRegistryLanguageChars = 64;

    private static readonly LocaleRule[] s_knownRules =
    [
        new LocaleRule(EnglishLanguageCode, ["en"], EnglishLanguageCode),
        new LocaleRule(SimplifiedChineseLanguageCode, ["zh-Hans", "zh-CN", "zh-SG"], EnglishLanguageCode),
        new LocaleRule(TraditionalChineseLanguageCode, ["zh-Hant", "zh-TW", "zh-HK", "zh-MO"], EnglishLanguageCode),
        new LocaleRule(JapaneseLanguageCode, ["ja"], EnglishLanguageCode),
    ];

    private static readonly FrozenDictionary<string, FrozenDictionary<string, string>> s_catalogs =
        LoadAllLocales();
    private static readonly ReadOnlyCollection<LocaleRule> s_supportedRules =
        BuildSupportedRules(s_catalogs);
    private static readonly FrozenDictionary<string, LocaleRule> s_rulesByCode =
        BuildRuleIndex(s_supportedRules);

    public static string Format(string key, params object[] args)
    {
        string template = Get(key);
        if (args.Length == 0)
        {
            return template;
        }

        try
        {
            return string.Format(CultureInfo.CurrentCulture, template, args);
        }
        catch (FormatException)
        {
            return template;
        }
    }

    public static string Get(string key)
    {
        return Get(key, RegistrySubKeyPath, systemCultureName: null);
    }

    internal static string Get(string key, string registrySubKeyPath, string? systemCultureName = null)
    {
        if (string.IsNullOrEmpty(key))
        {
            return key ?? string.Empty;
        }

        string activeCode = ResolveEffectiveLanguage(registrySubKeyPath, systemCultureName);
        string currentCode = activeCode;

        for (int depth = 0; depth < MaxFallbackChainDepth; depth++)
        {
            if (s_catalogs.TryGetValue(currentCode, out FrozenDictionary<string, string>? catalog)
                && catalog.TryGetValue(key, out string? value)
                && !string.IsNullOrEmpty(value))
            {
                return value;
            }

            if (!s_rulesByCode.TryGetValue(currentCode, out LocaleRule? rule)
                || string.IsNullOrWhiteSpace(rule.FallbackCode)
                || string.Equals(rule.FallbackCode, currentCode, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            currentCode = rule.FallbackCode;
        }

        if (s_catalogs.TryGetValue(EnglishLanguageCode, out FrozenDictionary<string, string>? neutral)
            && neutral.TryGetValue(key, out string? fallback)
            && !string.IsNullOrEmpty(fallback))
        {
            return fallback;
        }

        return key;
    }

    internal static string ResolveEffectiveLanguage(
        string registrySubKeyPath = RegistrySubKeyPath,
        string? systemCultureName = null)
    {
        string? configured = TryReadConfiguredLanguage(registrySubKeyPath);
        if (!string.IsNullOrWhiteSpace(configured)
            && !string.Equals(configured.Trim(), AutoLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return ResolveLanguageCode(configured);
        }

        return ResolveLanguageCode(systemCultureName ?? CultureInfo.CurrentUICulture.Name);
    }

    internal static unsafe string? TryReadConfiguredLanguage(string registrySubKeyPath = RegistrySubKeyPath)
    {
        if (string.IsNullOrWhiteSpace(registrySubKeyPath))
        {
            return null;
        }

        char* buffer = stackalloc char[MaxRegistryLanguageChars];
        uint cbData = MaxRegistryLanguageChars * sizeof(char);

        int status = Advapi32.RegGetValueW(
            Advapi32.HKeyCurrentUser,
            registrySubKeyPath,
            RegistryValueName,
            Advapi32.RrfRtRegSz | Advapi32.RrfNoExpand | Advapi32.RrfSubkeyWow6464Key,
            0,
            buffer,
            ref cbData);

        if (status != Advapi32.ErrorSuccess)
        {
            return null;
        }

        int charCount = Math.Min((int)(cbData / sizeof(char)), MaxRegistryLanguageChars);
        if (charCount <= 0)
        {
            return null;
        }

        ReadOnlySpan<char> span = new(buffer, charCount);
        int nullIndex = span.IndexOf('\0');
        if (nullIndex >= 0)
        {
            span = span[..nullIndex];
        }

        return span.IsEmpty ? null : new string(span);
    }

    private static string ResolveLanguageCode(string? cultureName)
    {
        if (string.IsNullOrWhiteSpace(cultureName))
        {
            return EnglishLanguageCode;
        }

        string normalized = cultureName.Trim().Replace('_', '-');

        // 1. Exact BCP-47 code match.
        for (int i = 0; i < s_supportedRules.Count; i++)
        {
            if (string.Equals(s_supportedRules[i].Code, normalized, StringComparison.OrdinalIgnoreCase))
            {
                return s_supportedRules[i].Code;
            }
        }

        // 2. Longest subtag-boundary CulturePrefixes match.
        string? bestPrefixMatch = null;
        int bestPrefixLength = -1;
        for (int i = 0; i < s_supportedRules.Count; i++)
        {
            LocaleRule rule = s_supportedRules[i];
            for (int j = 0; j < rule.CulturePrefixes.Count; j++)
            {
                string prefix = rule.CulturePrefixes[j];
                if (MatchesBcp47Prefix(normalized, prefix) && prefix.Length > bestPrefixLength)
                {
                    bestPrefixMatch = rule.Code;
                    bestPrefixLength = prefix.Length;
                }
            }
        }

        if (bestPrefixMatch is not null)
        {
            return bestPrefixMatch;
        }

        // 3. Unambiguous primary ISO language subtag match for non-subtag-restricted locales.
        ReadOnlySpan<char> primarySubtag = ExtractPrimarySubtag(normalized);
        if (!primarySubtag.IsEmpty)
        {
            string? uniqueMatch = null;
            int matchCount = 0;

            for (int i = 0; i < s_supportedRules.Count; i++)
            {
                LocaleRule rule = s_supportedRules[i];
                if (!ExtractPrimarySubtag(rule.Code).Equals(primarySubtag, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (HasRestrictiveSubtagPrefixes(rule, primarySubtag))
                {
                    continue;
                }

                uniqueMatch = rule.Code;
                matchCount++;
            }

            if (matchCount == 1 && uniqueMatch is not null)
            {
                return uniqueMatch;
            }
        }

        return EnglishLanguageCode;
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

    private static bool HasRestrictiveSubtagPrefixes(LocaleRule rule, ReadOnlySpan<char> primarySubtag)
    {
        if (rule.CulturePrefixes.Count == 0)
        {
            return false;
        }

        for (int i = 0; i < rule.CulturePrefixes.Count; i++)
        {
            if (rule.CulturePrefixes[i].AsSpan().Equals(primarySubtag, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static FrozenDictionary<string, FrozenDictionary<string, string>> LoadAllLocales()
    {
        Assembly assembly = typeof(ShellExtLocalizer).Assembly;
        string[] resourceNames = assembly.GetManifestResourceNames();
        var catalogs = new Dictionary<string, FrozenDictionary<string, string>>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < resourceNames.Length; i++)
        {
            string resourceName = resourceNames[i];
            if (!resourceName.EndsWith(JsonExtension, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int markerIndex = resourceName.LastIndexOf(LocalesMarker, StringComparison.OrdinalIgnoreCase);
            if (markerIndex < 0)
            {
                continue;
            }

            int codeStart = markerIndex + LocalesMarker.Length;
            int codeLength = resourceName.Length - codeStart - JsonExtension.Length;
            if (codeLength <= 0)
            {
                continue;
            }

            string localeCode = resourceName.Substring(codeStart, codeLength);
            if (string.IsNullOrWhiteSpace(localeCode) || localeCode.Contains('.'))
            {
                continue;
            }

            using Stream? stream = assembly.GetManifestResourceStream(resourceName);
            if (stream is null)
            {
                continue;
            }

            Dictionary<string, string>? parsed = JsonSerializer.Deserialize(
                stream,
                ShellLocaleJsonContext.Default.DictionaryStringString);

            catalogs[localeCode] = parsed is { Count: > 0 }
                ? parsed.ToFrozenDictionary(StringComparer.Ordinal)
                : FrozenDictionary<string, string>.Empty;
        }

        return catalogs.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private static ReadOnlyCollection<LocaleRule> BuildSupportedRules(
        FrozenDictionary<string, FrozenDictionary<string, string>> catalogs)
    {
        var rules = new List<LocaleRule>(catalogs.Count);
        var added = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < s_knownRules.Length; i++)
        {
            LocaleRule known = s_knownRules[i];
            if (catalogs.ContainsKey(known.Code) && added.Add(known.Code))
            {
                rules.Add(known);
            }
        }

        var extraCodes = new List<string>();
        foreach (string code in catalogs.Keys)
        {
            if (added.Add(code))
            {
                extraCodes.Add(code);
            }
        }

        extraCodes.Sort(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < extraCodes.Count; i++)
        {
            rules.Add(new LocaleRule(extraCodes[i], [], EnglishLanguageCode));
        }

        return rules.AsReadOnly();
    }

    private static FrozenDictionary<string, LocaleRule> BuildRuleIndex(ReadOnlyCollection<LocaleRule> rules)
    {
        var map = new Dictionary<string, LocaleRule>(rules.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < rules.Count; i++)
        {
            map[rules[i].Code] = rules[i];
        }

        return map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }
}

internal static unsafe partial class Advapi32
{
    internal const uint RrfRtRegSz = 0x00000002u;
    internal const uint RrfSubkeyWow6464Key = 0x00010000u;
    internal const uint RrfNoExpand = 0x10000000u;
    internal const int ErrorSuccess = 0;

    internal static readonly nint HKeyCurrentUser = (nint)unchecked((int)0x80000001);

    [LibraryImport("advapi32.dll", EntryPoint = "RegGetValueW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int RegGetValueW(
        nint hkey,
        string? lpSubKey,
        string? lpValue,
        uint dwFlags,
        nint pdwType,
        char* pvData,
        ref uint pcbData);
}
