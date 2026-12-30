using System.Buffers;
using System.IO.Enumeration;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Match a drive-qualified guest path without resolving environment variables or looking
/// up files on the host. Compile Win32 expressions once, separately for each component.
/// </summary>
internal sealed class WindowsPathPattern
{
    private readonly char _drive;
    private readonly string[] _parts;
    private readonly int _recursive;
    private readonly bool _ignoreCase;

    internal WindowsPathPattern(string pattern, bool caseSensitive)
    {
        if (pattern.Length < 4 || (pattern[0] != '?' && !char.IsAsciiLetter(pattern[0]))
            || pattern[1] != ':' || pattern[2] != '\\')
        {
            throw new InvalidDataException("Expected a Windows path with a drive letter or ?: prefix.");
        }

        _drive = pattern[0];
        _ignoreCase = !caseSensitive;
        _parts = pattern[3..].Split('\\');
        _recursive = -1;
        for (int i = 0; i < _parts.Length; i++)
        {
            string part = _parts[i];
            if (part == "**" && _recursive < 0 && i < _parts.Length - 1)
            {
                // One variable-length directory span gives a unique alignment
                // between prefix and suffix. No recursive search is needed.
                _recursive = i;
                continue;
            }

            if (!GuestDrivePath.ValidPart(part) || part.Contains("**", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Invalid Windows path component or recursive wildcard.");
            }

            _parts[i] = FileSystemName.TranslateWin32Expression(part);
        }
    }

    internal bool Match(ReadOnlySpan<char> path)
    {
        bool matched = _drive == '?' || (_ignoreCase
            ? char.ToUpperInvariant(_drive) == char.ToUpperInvariant(path[0])
            : _drive == path[0]);
        ReadOnlySpan<char> tail = path[3..];
        int extra = tail.Count('\\') + 1 - _parts.Length;
        matched &= _recursive < 0 ? extra == 0 : extra >= -1;
        int index = 0;
        foreach (Range range in tail.Split('\\'))
        {
            ReadOnlySpan<char> part = tail[range];
            int position = index++;
            if (!matched)
            {
                return false;
            }

            if (_recursive >= 0 && position >= _recursive)
            {
                if (position <= _recursive + extra)
                {
                    continue;
                }

                position -= extra;
            }

            matched = FileSystemName.MatchesWin32Expression(_parts[position], part, _ignoreCase);
        }

        return matched;
    }
}

/// <summary>Use the same guest path boundaries for predicates and activity correlation.</summary>
internal static class GuestDrivePath
{
    private static readonly SearchValues<char> s_invalid = SearchValues.Create(":/\"<>|");

    /// <summary>
    /// Strips canonical NTFS default-data-stream suffixes (<c>::$DATA</c> or <c>:$DATA</c>)
    /// that refer to the exact same file body as the bare path, while leaving named alternate
    /// data streams (e.g. <c>:Zone.Identifier</c>) intact.
    /// </summary>
    internal static string StripDefaultDataStream(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return path;
        }

        if (path.EndsWith("::$DATA", StringComparison.OrdinalIgnoreCase) && path.Length > 7)
        {
            return path[..^7];
        }

        if (path.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase) && path.Length > 6)
        {
            return path[..^6];
        }

        return path;
    }

    internal static string? Normalize(string? path)
    {
        if (path is null)
        {
            return null;
        }

        while (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            path = path[4..];
        }

        path = StripDefaultDataStream(path);

        if (path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
        {
            return null;
        }

        ReadOnlySpan<char> tail = path.AsSpan(3);
        foreach (Range range in tail.Split('\\'))
        {
            ReadOnlySpan<char> part = tail[range];
            if (!ValidPart(part) || part.ContainsAny('*', '?'))
            {
                return null;
            }
        }

        return path;
    }

    internal static bool ValidPart(ReadOnlySpan<char> part) =>
        !part.IsEmpty && part[^1] is not ('.' or ' ') && !part.ContainsAny(s_invalid)
        && !part.ContainsAnyInRange('\0', '\u001F');
}
