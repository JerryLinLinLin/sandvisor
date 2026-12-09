using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sandvisor.ShellExt;

internal static partial class ShellExtLocalizer
{
    private static readonly Dictionary<string, string> s_english = LoadLocale("en-US");
    private static readonly Dictionary<string, string> s_simplifiedChinese = LoadLocale("zh-CN");

    public static string Get(string key)
    {
        string uiName = CultureInfo.CurrentUICulture.Name;
        bool useZhCn = uiName.StartsWith("zh-Hans", StringComparison.OrdinalIgnoreCase)
            || string.Equals(uiName, "zh-CN", StringComparison.OrdinalIgnoreCase)
            || string.Equals(uiName, "zh-SG", StringComparison.OrdinalIgnoreCase)
            || string.Equals(uiName, "zh", StringComparison.OrdinalIgnoreCase);

        Dictionary<string, string> catalog = useZhCn ? s_simplifiedChinese : s_english;
        if (catalog.TryGetValue(key, out string? value))
        {
            return value;
        }

        return s_english.TryGetValue(key, out string? fallback) ? fallback : key;
    }

    private static Dictionary<string, string> LoadLocale(string localeCode)
    {
        Assembly assembly = typeof(ShellExtLocalizer).Assembly;
        string suffix = $".{localeCode}.json";
        string? resourceName = assembly
            .GetManifestResourceNames()
            .FirstOrDefault(name => name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));

        if (resourceName is null)
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        using Stream? stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        return JsonSerializer.Deserialize(stream, ShellLocaleJsonContext.Default.DictionaryStringString)
            ?? new Dictionary<string, string>(StringComparer.Ordinal);
    }

    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class ShellLocaleJsonContext : JsonSerializerContext;
}
