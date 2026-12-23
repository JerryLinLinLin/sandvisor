using System.Globalization;

namespace Sandvisor.Core.Software;

/// <summary>
/// Conservative version comparator tailored for Windows ARP <c>DisplayVersion</c> and WinGet manifest
/// version strings. Normalizes leading <c>v</c> prefixes, trailing zero segments (e.g. <c>24.09 == 24.09.00.0</c>),
/// and common parenthetical suffixes, reporting an update only when <paramref name="latestVersion"/> is
/// strictly greater than <paramref name="installedVersion"/> to prevent infinite false-positive upgrade loops.
/// </summary>
public static class WingetVersionComparer
{
    public static bool IsUpdateAvailable(string? installedVersion, string? latestVersion)
    {
        if (string.IsNullOrWhiteSpace(installedVersion) || string.IsNullOrWhiteSpace(latestVersion))
        {
            return false;
        }

        string normalizedInstalled = NormalizeRawVersion(installedVersion);
        string normalizedLatest = NormalizeRawVersion(latestVersion);
        if (string.IsNullOrEmpty(normalizedInstalled) || string.IsNullOrEmpty(normalizedLatest))
        {
            return false;
        }

        if (string.Equals(normalizedInstalled, normalizedLatest, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!TryParseNumericSegments(normalizedInstalled, out List<ulong>? instParts, out string? instSuffix)
            || !TryParseNumericSegments(normalizedLatest, out List<ulong>? latParts, out string? latSuffix))
        {
            return false;
        }

        int maxSegments = Math.Max(instParts.Count, latParts.Count);
        for (int i = 0; i < maxSegments; i++)
        {
            ulong instVal = i < instParts.Count ? instParts[i] : 0;
            ulong latVal = i < latParts.Count ? latParts[i] : 0;
            if (latVal != instVal)
            {
                return latVal > instVal;
            }
        }

        // Numeric parts are equal: stable release (empty suffix) beats prerelease suffix (e.g. -beta, -rc).
        if (!string.IsNullOrEmpty(instSuffix) && string.IsNullOrEmpty(latSuffix))
        {
            return true;
        }

        return false;
    }

    public static string NormalizeDisplayVersion(string? rawVersion)
    {
        return NormalizeRawVersion(rawVersion);
    }

    private static string NormalizeRawVersion(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string s = raw.Trim();
        if (s.StartsWith('<')
            || s.StartsWith('>')
            || s.Equals("Unknown", StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        if (s.Length > 1 && (s[0] == 'v' || s[0] == 'V') && char.IsAsciiDigit(s[1]))
        {
            s = s[1..];
        }

        // Strip trailing parenthetical metadata such as "12.5 (x64)" or "1.2.3 (Service Pack 1)".
        int parenIndex = s.IndexOf('(');
        if (parenIndex > 0)
        {
            s = s[..parenIndex].Trim();
        }

        // Strip whitespace-separated architecture/build notes such as "24.09 x64".
        int spaceIndex = s.IndexOf(' ');
        if (spaceIndex > 0)
        {
            s = s[..spaceIndex].Trim();
        }

        return s;
    }

    private static bool TryParseNumericSegments(
        string normalized,
        out List<ulong> segments,
        out string suffix)
    {
        segments = [];
        suffix = string.Empty;

        string core = normalized;
        int dashIndex = core.IndexOf('-');
        if (dashIndex > 0)
        {
            suffix = core[(dashIndex + 1)..].Trim();
            core = core[..dashIndex];
        }

        int plusIndex = core.IndexOf('+');
        if (plusIndex > 0)
        {
            core = core[..plusIndex];
        }

        string[] rawParts = core.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (rawParts.Length == 0 || rawParts.Length > 8)
        {
            return false;
        }

        for (int i = 0; i < rawParts.Length; i++)
        {
            string part = rawParts[i];
            if (!ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out ulong value))
            {
                // Allow a single trailing alphanumeric suffix on the last segment (e.g. "24.09a").
                if (i == rawParts.Length - 1)
                {
                    int digits = 0;
                    while (digits < part.Length && char.IsAsciiDigit(part[digits]))
                    {
                        digits++;
                    }

                    if (digits > 0
                        && ulong.TryParse(part.AsSpan(0, digits), NumberStyles.None, CultureInfo.InvariantCulture, out ulong prefixVal))
                    {
                        segments.Add(prefixVal);
                        suffix = string.IsNullOrEmpty(suffix) ? part[digits..] : suffix;
                        continue;
                    }
                }

                return false;
            }

            segments.Add(value);
        }

        return segments.Count > 0;
    }
}
