using System.Collections.Frozen;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace Sandvisor.Core.Localization;

/// <summary>
/// Discovers and loads embedded JSON localization catalogs in a Native AOT-safe manner.
/// </summary>
public static class LocaleCatalogLoader
{
    private const string JsonExtension = ".json";

    public static FrozenDictionary<string, FrozenDictionary<string, string>> LoadEmbeddedJsonLocales(
        Assembly assembly,
        string resourceMarker,
        JsonTypeInfo<Dictionary<string, string>> typeInfo,
        StringComparer? keyComparer = null)
    {
        ArgumentNullException.ThrowIfNull(assembly);
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceMarker);
        ArgumentNullException.ThrowIfNull(typeInfo);

        string normalizedMarker = NormalizeMarker(resourceMarker);
        string barePrefix = normalizedMarker[1..];
        StringComparer effectiveKeyComparer = keyComparer ?? StringComparer.Ordinal;

        var catalogs = new Dictionary<string, FrozenDictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        string[] resourceNames = assembly.GetManifestResourceNames();

        for (int i = 0; i < resourceNames.Length; i++)
        {
            string resourceName = resourceNames[i];
            if (!TryExtractLocaleCode(resourceName, normalizedMarker, barePrefix, out string localeCode))
            {
                continue;
            }

            using Stream? stream = assembly.GetManifestResourceStream(resourceName);
            if (stream is null)
            {
                throw new InvalidOperationException($"Failed to open embedded locale stream '{resourceName}'.");
            }

            Dictionary<string, string>? parsed = JsonSerializer.Deserialize(stream, typeInfo);
            FrozenDictionary<string, string> frozen = parsed is { Count: > 0 }
                ? parsed.ToFrozenDictionary(effectiveKeyComparer)
                : FrozenDictionary<string, string>.Empty;

            catalogs[localeCode] = frozen;
        }

        return catalogs.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private static string NormalizeMarker(string resourceMarker)
    {
        string trimmed = resourceMarker.Trim();
        bool startsWithDot = trimmed.StartsWith('.');
        bool endsWithDot = trimmed.EndsWith('.');
        if (startsWithDot && endsWithDot)
        {
            return trimmed;
        }

        if (startsWithDot)
        {
            return $"{trimmed}.";
        }

        if (endsWithDot)
        {
            return $".{trimmed}";
        }

        return $".{trimmed}.";
    }

    private static bool TryExtractLocaleCode(
        string resourceName,
        string normalizedMarker,
        string barePrefix,
        out string localeCode)
    {
        localeCode = string.Empty;
        if (!resourceName.EndsWith(JsonExtension, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        int codeStart;
        int markerIndex = resourceName.LastIndexOf(normalizedMarker, StringComparison.OrdinalIgnoreCase);
        if (markerIndex >= 0)
        {
            codeStart = markerIndex + normalizedMarker.Length;
        }
        else if (resourceName.StartsWith(barePrefix, StringComparison.OrdinalIgnoreCase))
        {
            codeStart = barePrefix.Length;
        }
        else
        {
            return false;
        }

        int codeLength = resourceName.Length - codeStart - JsonExtension.Length;
        if (codeLength <= 0)
        {
            return false;
        }

        string candidate = resourceName.Substring(codeStart, codeLength);
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Contains('.'))
        {
            return false;
        }

        localeCode = candidate;
        return true;
    }
}
