using System.Globalization;

namespace Sandvisor.Core.Versioning;

/// <summary>
/// Strict SemVer 2.0.0 parser and precedence comparer (<see cref="StringComparison.Ordinal"/> for
/// alphanumeric pre-release identifiers, no leading zeros on numeric segments), plus a lenient
/// parser reserved exclusively for legacy Windows uninstall registry <c>DisplayVersion</c> strings.
/// </summary>
public readonly struct SemVer2 : IComparable<SemVer2>, IEquatable<SemVer2>
{
    private readonly string[] _prereleaseIdentifiers;

    private SemVer2(int major, int minor, int patch, string[] prereleaseIdentifiers)
    {
        Major = major;
        Minor = minor;
        Patch = patch;
        _prereleaseIdentifiers = prereleaseIdentifiers;
    }

    public int Major { get; }

    public int Minor { get; }

    public int Patch { get; }

    public IReadOnlyList<string> PrereleaseIdentifiers => _prereleaseIdentifiers ?? [];

    public bool IsPrerelease => _prereleaseIdentifiers is { Length: > 0 };

    public string NormalizedString => IsPrerelease
        ? string.Create(
            CultureInfo.InvariantCulture,
            $"{Major}.{Minor}.{Patch}-{string.Join('.', _prereleaseIdentifiers)}")
        : string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}.{Patch}");

    public static bool TryParseStrict(string? rawVersion, out SemVer2 result)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(rawVersion))
        {
            return false;
        }

        ReadOnlySpan<char> span = rawVersion.AsSpan().Trim();
        if (span.Length > 0 && span[0] is 'v' or 'V')
        {
            span = span[1..];
        }

        if (span.IsEmpty)
        {
            return false;
        }

        // Strip optional +build metadata (validate characters per SemVer 2.0.0)
        int plusIndex = span.IndexOf('+');
        if (plusIndex >= 0)
        {
            ReadOnlySpan<char> buildSpan = span[(plusIndex + 1)..];
            if (!IsValidDotSeparatedIdentifiers(buildSpan, rejectLeadingZeroNumeric: false))
            {
                return false;
            }

            span = span[..plusIndex];
        }

        string[] prereleaseIdentifiers = [];
        int dashIndex = span.IndexOf('-');
        if (dashIndex >= 0)
        {
            ReadOnlySpan<char> preSpan = span[(dashIndex + 1)..];
            if (!IsValidDotSeparatedIdentifiers(preSpan, rejectLeadingZeroNumeric: true))
            {
                return false;
            }

            prereleaseIdentifiers = preSpan.ToString().Split('.');
            span = span[..dashIndex];
        }

        int dot1 = span.IndexOf('.');
        if (dot1 <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> rest1 = span[(dot1 + 1)..];
        int dot2 = rest1.IndexOf('.');
        if (dot2 <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> majorSpan = span[..dot1];
        ReadOnlySpan<char> minorSpan = rest1[..dot2];
        ReadOnlySpan<char> patchSpan = rest1[(dot2 + 1)..];

        if (patchSpan.IsEmpty || patchSpan.IndexOf('.') >= 0)
        {
            return false;
        }

        if (!TryParseStrictCoreSegment(majorSpan, out int major)
            || !TryParseStrictCoreSegment(minorSpan, out int minor)
            || !TryParseStrictCoreSegment(patchSpan, out int patch))
        {
            return false;
        }

        result = new SemVer2(major, minor, patch, prereleaseIdentifiers);
        return true;
    }

    /// <summary>
    /// Lenient parser accepting 2-part or 4-part Windows version strings (e.g. <c>1.2.3.0</c> or <c>1.2</c>)
    /// for reading historical registry <c>DisplayVersion</c> or assembly versions.
    /// </summary>
    public static bool TryParseLenient(string? rawVersion, out SemVer2 result)
    {
        if (TryParseStrict(rawVersion, out result))
        {
            return true;
        }

        result = default;
        if (string.IsNullOrWhiteSpace(rawVersion))
        {
            return false;
        }

        string candidate = rawVersion.Trim();
        if (candidate.StartsWith('v') || candidate.StartsWith('V'))
        {
            candidate = candidate[1..];
        }

        int plusIndex = candidate.IndexOf('+');
        if (plusIndex >= 0)
        {
            candidate = candidate[..plusIndex];
        }

        string corePart = candidate;
        string[] prereleaseIdentifiers = [];
        int dashIndex = candidate.IndexOf('-');
        if (dashIndex >= 0)
        {
            corePart = candidate[..dashIndex];
            string prePart = candidate[(dashIndex + 1)..];
            if (!IsValidDotSeparatedIdentifiers(prePart.AsSpan(), rejectLeadingZeroNumeric: false))
            {
                return false;
            }

            prereleaseIdentifiers = prePart.Split('.');
        }

        if (!Version.TryParse(corePart, out Version? parsed))
        {
            return false;
        }

        result = new SemVer2(
            Math.Max(0, parsed.Major),
            Math.Max(0, parsed.Minor),
            Math.Max(0, parsed.Build),
            prereleaseIdentifiers);
        return true;
    }

    public static bool TryCompareStrict(string? left, string? right, out int comparison)
    {
        if (TryParseStrict(left, out SemVer2 leftVer) && TryParseStrict(right, out SemVer2 rightVer))
        {
            comparison = leftVer.CompareTo(rightVer);
            return true;
        }

        comparison = 0;
        return false;
    }

    public int CompareTo(SemVer2 other)
    {
        int cmp = Major.CompareTo(other.Major);
        if (cmp != 0)
        {
            return cmp;
        }

        cmp = Minor.CompareTo(other.Minor);
        if (cmp != 0)
        {
            return cmp;
        }

        cmp = Patch.CompareTo(other.Patch);
        if (cmp != 0)
        {
            return cmp;
        }

        string[] leftPre = _prereleaseIdentifiers ?? [];
        string[] rightPre = other._prereleaseIdentifiers ?? [];

        bool leftHasPre = leftPre.Length > 0;
        bool rightHasPre = rightPre.Length > 0;
        if (!leftHasPre && !rightHasPre)
        {
            return 0;
        }

        if (!leftHasPre)
        {
            return 1;
        }

        if (!rightHasPre)
        {
            return -1;
        }

        int sharedLength = Math.Min(leftPre.Length, rightPre.Length);
        for (int i = 0; i < sharedLength; i++)
        {
            int idCmp = ComparePrereleaseIdentifier(leftPre[i], rightPre[i]);
            if (idCmp != 0)
            {
                return idCmp;
            }
        }

        return leftPre.Length.CompareTo(rightPre.Length);
    }

    public bool Equals(SemVer2 other) => CompareTo(other) == 0;

    public override bool Equals(object? obj) => obj is SemVer2 other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Major);
        hash.Add(Minor);
        hash.Add(Patch);
        if (_prereleaseIdentifiers is not null)
        {
            for (int i = 0; i < _prereleaseIdentifiers.Length; i++)
            {
                hash.Add(_prereleaseIdentifiers[i], StringComparer.Ordinal);
            }
        }

        return hash.ToHashCode();
    }

    public override string ToString() => NormalizedString;

    public static bool operator ==(SemVer2 left, SemVer2 right) => left.Equals(right);

    public static bool operator !=(SemVer2 left, SemVer2 right) => !left.Equals(right);

    public static bool operator <(SemVer2 left, SemVer2 right) => left.CompareTo(right) < 0;

    public static bool operator <=(SemVer2 left, SemVer2 right) => left.CompareTo(right) <= 0;

    public static bool operator >(SemVer2 left, SemVer2 right) => left.CompareTo(right) > 0;

    public static bool operator >=(SemVer2 left, SemVer2 right) => left.CompareTo(right) >= 0;

    private static bool TryParseStrictCoreSegment(ReadOnlySpan<char> segment, out int value)
    {
        value = 0;
        if (segment.IsEmpty || (segment.Length > 1 && segment[0] == '0'))
        {
            return false;
        }

        for (int i = 0; i < segment.Length; i++)
        {
            if (!char.IsAsciiDigit(segment[i]))
            {
                return false;
            }
        }

        return int.TryParse(segment, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= 0;
    }

    private static bool IsValidDotSeparatedIdentifiers(ReadOnlySpan<char> span, bool rejectLeadingZeroNumeric)
    {
        if (span.IsEmpty)
        {
            return false;
        }

        ReadOnlySpan<char> remaining = span;
        while (true)
        {
            int dot = remaining.IndexOf('.');
            ReadOnlySpan<char> part = dot >= 0 ? remaining[..dot] : remaining;
            if (part.IsEmpty)
            {
                return false;
            }

            bool allDigits = true;
            for (int i = 0; i < part.Length; i++)
            {
                char ch = part[i];
                if (!char.IsAsciiLetterOrDigit(ch) && ch != '-')
                {
                    return false;
                }

                if (!char.IsAsciiDigit(ch))
                {
                    allDigits = false;
                }
            }

            if (rejectLeadingZeroNumeric && allDigits && part.Length > 1 && part[0] == '0')
            {
                return false;
            }

            if (dot < 0)
            {
                return true;
            }

            remaining = remaining[(dot + 1)..];
        }
    }

    private static int ComparePrereleaseIdentifier(string left, string right)
    {
        bool leftIsNumeric = IsAsciiDigits(left);
        bool rightIsNumeric = IsAsciiDigits(right);

        if (leftIsNumeric && rightIsNumeric)
        {
            ReadOnlySpan<char> leftTrimmed = left.AsSpan().TrimStart('0');
            ReadOnlySpan<char> rightTrimmed = right.AsSpan().TrimStart('0');
            int lenCmp = leftTrimmed.Length.CompareTo(rightTrimmed.Length);
            if (lenCmp != 0)
            {
                return lenCmp;
            }

            return leftTrimmed.CompareTo(rightTrimmed, StringComparison.Ordinal);
        }

        if (leftIsNumeric != rightIsNumeric)
        {
            return leftIsNumeric ? -1 : 1;
        }

        // SemVer 2.0.0 §11.4.2: ASCII sort order (Ordinal).
        return string.Compare(left, right, StringComparison.Ordinal);
    }

    private static bool IsAsciiDigits(string value)
    {
        if (value.Length == 0)
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            if (!char.IsAsciiDigit(value[i]))
            {
                return false;
            }
        }

        return true;
    }
}
