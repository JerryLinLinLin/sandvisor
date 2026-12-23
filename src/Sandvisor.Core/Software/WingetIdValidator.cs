using System.Text.RegularExpressions;

namespace Sandvisor.Core.Software;

/// <summary>
/// Strictly validates WinGet package identifiers across IPC, UI, Service, and GuestAgent
/// boundaries to prevent command-line option injection or shell metacharacter smuggling.
/// </summary>
public static partial class WingetIdValidator
{
    public const int MaxLength = 128;

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(msix|msixbundle|appx)$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex SafeBootstrapFileNameRegex();

    private static readonly HashSet<string> s_windowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    };

    public static bool IsSafeBootstrapFileName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        string trimmed = fileName.Trim();
        if (trimmed.Contains("..", StringComparison.Ordinal)
            || trimmed.Contains('\\', StringComparison.Ordinal)
            || trimmed.Contains('/', StringComparison.Ordinal)
            || !SafeBootstrapFileNameRegex().IsMatch(trimmed))
        {
            return false;
        }

        string stem = Path.GetFileNameWithoutExtension(trimmed);
        return !s_windowsReservedNames.Contains(stem);
    }

    public static bool IsValid(string? wingetId)
    {
        return TryNormalize(wingetId, out _);
    }

    public static bool TryNormalize(string? rawWingetId, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(rawWingetId))
        {
            return false;
        }

        string trimmed = rawWingetId.Trim();
        if (trimmed.Length is < 3 or > MaxLength)
        {
            return false;
        }

        // Reject leading hyphens, path traversal dots, or missing Publisher.Package separator.
        if (trimmed[0] == '-'
            || trimmed[^1] == '.'
            || !trimmed.Contains('.', StringComparison.Ordinal)
            || trimmed.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        if (!ValidIdRegex().IsMatch(trimmed))
        {
            return false;
        }

        // Ensure every dot-delimited segment is non-empty.
        ReadOnlySpan<char> span = trimmed.AsSpan();
        int start = 0;
        while (start < span.Length)
        {
            int dot = span[start..].IndexOf('.');
            ReadOnlySpan<char> segment = dot < 0 ? span[start..] : span.Slice(start, dot);
            if (segment.IsEmpty)
            {
                return false;
            }

            if (dot < 0)
            {
                break;
            }

            start += dot + 1;
        }

        normalized = trimmed;
        return true;
    }

    public static string SanitizeIconKey(string? rawKey)
    {
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return string.Empty;
        }

        string trimmed = rawKey.Trim();
        Span<char> buffer = stackalloc char[Math.Min(trimmed.Length, 96)];
        int written = 0;
        for (int i = 0; i < trimmed.Length && written < buffer.Length; i++)
        {
            char ch = trimmed[i];
            if (char.IsAsciiLetterOrDigit(ch))
            {
                buffer[written++] = char.ToLowerInvariant(ch);
            }
            else if (ch is '.' or '-' or '_')
            {
                buffer[written++] = '-';
            }
        }

        string result = new string(buffer[..written]).Trim('-');
        if (result.Length == 0
            || result.Contains("..", StringComparison.Ordinal)
            || s_windowsReservedNames.Contains(result))
        {
            return string.Empty;
        }

        return result;
    }
}
