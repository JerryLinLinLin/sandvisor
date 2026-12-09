using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sandvisor.Core.Localization;

/// <summary>
/// Native AOT-safe i18n string catalog supporting English (en-US, neutral default)
/// and Simplified Chinese (zh-CN), loaded from embedded JSON locale files with zero
/// reflection and live runtime language switching.
/// </summary>
public static partial class SandvisorLocalizer
{
    public const string AutoLanguageCode = "auto";
    public const string EnglishLanguageCode = "en-US";
    public const string SimplifiedChineseLanguageCode = "zh-CN";

    private static readonly Dictionary<string, string> s_englishStrings = LoadLocale("en-US");
    private static readonly Dictionary<string, string> s_simplifiedChineseStrings = LoadLocale("zh-CN");
    private static readonly AsyncLocal<string?> s_scopedLanguage = new();

    private static string s_configuredLanguage = AutoLanguageCode;
    private static string s_effectiveLanguage = ResolveEffectiveLanguage(AutoLanguageCode);

    public static event Action? LanguageChanged;

    public static string ConfiguredLanguage => s_configuredLanguage;

    public static string EffectiveLanguage => s_scopedLanguage.Value ?? s_effectiveLanguage;

    public static IDisposable BeginScope(string? languageCode)
    {
        string? previous = s_scopedLanguage.Value;
        if (!string.IsNullOrWhiteSpace(languageCode))
        {
            s_scopedLanguage.Value = ResolveEffectiveLanguage(languageCode);
        }

        return new LanguageScope(previous);
    }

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

    public static IReadOnlyList<string> SupportedLanguageCodes { get; } =
    [
        AutoLanguageCode,
        EnglishLanguageCode,
        SimplifiedChineseLanguageCode,
    ];

    public static void SetLanguage(string? languageCode)
    {
        string normalized = NormalizeConfiguredCode(languageCode);
        string effective = ResolveEffectiveLanguage(normalized);

        bool changed = !string.Equals(s_configuredLanguage, normalized, StringComparison.Ordinal)
            || !string.Equals(s_effectiveLanguage, effective, StringComparison.Ordinal);

        s_configuredLanguage = normalized;
        s_effectiveLanguage = effective;

        if (changed)
        {
            LanguageChanged?.Invoke();
        }
    }

    public static string Get(string key)
    {
        string effective = EffectiveLanguage;
        Dictionary<string, string> active = string.Equals(effective, SimplifiedChineseLanguageCode, StringComparison.OrdinalIgnoreCase)
            ? s_simplifiedChineseStrings
            : s_englishStrings;

        if (active.TryGetValue(key, out string? value))
        {
            return value;
        }

        return s_englishStrings.TryGetValue(key, out string? neutral) ? neutral : key;
    }

    public static bool HasKey(string key)
    {
        return !string.IsNullOrWhiteSpace(key)
            && (s_englishStrings.ContainsKey(key) || s_simplifiedChineseStrings.ContainsKey(key));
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
            || string.Equals(configuredCode, AutoLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            CultureInfo uiCulture = CultureInfo.CurrentUICulture;
            return IsSimplifiedChinese(uiCulture) ? SimplifiedChineseLanguageCode : EnglishLanguageCode;
        }

        return configuredCode.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
            ? SimplifiedChineseLanguageCode
            : EnglishLanguageCode;
    }

    private static string NormalizeConfiguredCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code) || string.Equals(code, AutoLanguageCode, StringComparison.OrdinalIgnoreCase))
        {
            return AutoLanguageCode;
        }

        return code.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
            ? SimplifiedChineseLanguageCode
            : EnglishLanguageCode;
    }

    private static bool IsSimplifiedChinese(CultureInfo culture)
    {
        string name = culture.Name;
        return name.StartsWith("zh-Hans", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "zh-CN", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "zh-SG", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "zh", StringComparison.OrdinalIgnoreCase);
    }

    private static Dictionary<string, string> LoadLocale(string localeCode)
    {
        Assembly assembly = typeof(SandvisorLocalizer).Assembly;
        string suffix = $".{localeCode}.json";
        string? resourceName = assembly
            .GetManifestResourceNames()
            .FirstOrDefault(name => name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));

        if (resourceName is null)
        {
            throw new InvalidOperationException($"Embedded locale resource ending with '{suffix}' was not found.");
        }

        using Stream? stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            throw new InvalidOperationException($"Failed to open embedded locale stream '{resourceName}'.");
        }

        Dictionary<string, string>? parsed = JsonSerializer.Deserialize(
            stream,
            LocaleJsonContext.Default.DictionaryStringString);

        return parsed ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class LocaleJsonContext : JsonSerializerContext;
}
