using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json.Serialization;
using Sandvisor.Core.Localization;

namespace Sandvisor.App.Localization;

/// <summary>
/// Pure .NET (zero-Avalonia) embedded localization catalog loader for <c>Sandvisor.App</c>.
/// Shared by both the lightweight Win32 tray host and the Avalonia <see cref="Loc"/> binding facade
/// so the tray daemon never loads Avalonia or Skia assemblies.
/// </summary>
internal static partial class AppStrings
{
    private static readonly FrozenDictionary<string, FrozenDictionary<string, string>> s_appCatalogs =
        LocaleCatalogLoader.LoadEmbeddedJsonLocales(
            typeof(AppStrings).Assembly,
            "AppLocales",
            AppLocaleJsonContext.Default.DictionaryStringString,
            StringComparer.OrdinalIgnoreCase);

    public static bool HasKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return false;
        }

        foreach (FrozenDictionary<string, string> catalog in s_appCatalogs.Values)
        {
            if (catalog.ContainsKey(key))
            {
                return true;
            }
        }

        return false;
    }

    public static string Get(string key)
    {
        return SandvisorLocalizer.LookupFromCatalogs(
            s_appCatalogs,
            SandvisorLocalizer.EffectiveLanguage,
            key);
    }

    public static string Format(string key, params object?[] args)
    {
        return string.Format(CultureInfo.CurrentCulture, Get(key), args);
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
            if (SandvisorLocalizer.HasKey(rawArg))
            {
                boxed[i] = SandvisorLocalizer.Get(rawArg);
            }
            else if (HasKey(rawArg))
            {
                boxed[i] = Get(rawArg);
            }
            else
            {
                boxed[i] = rawArg;
            }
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

    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class AppLocaleJsonContext : JsonSerializerContext;
}
