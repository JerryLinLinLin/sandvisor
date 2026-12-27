using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Sandvisor.Analysis;

internal readonly record struct CanonicalEndpoint : IComparable<CanonicalEndpoint>
{
    private readonly byte[] _addressBytes;

    private CanonicalEndpoint(byte[] addressBytes, string addressText, int port)
    {
        _addressBytes = addressBytes;
        Address = addressText;
        Port = port;
    }

    public string Address { get; }

    public int Port { get; }

    public AddressFamily Family => _addressBytes.Length == 4
        ? AddressFamily.InterNetwork
        : AddressFamily.InterNetworkV6;

    public static bool TryCreate(string? rawAddress, int port, out CanonicalEndpoint endpoint)
    {
        endpoint = default;
        if (port is < 1 or > 65535 || !NetworkValidation.TryCanonicalizeIp(rawAddress, out IPAddress? parsed, out string? canonical))
        {
            return false;
        }

        endpoint = new CanonicalEndpoint(parsed!.GetAddressBytes(), canonical!, port);
        return true;
    }

    public bool Equals(CanonicalEndpoint other)
    {
        return Port == other.Port
            && _addressBytes is not null
            && other._addressBytes is not null
            && _addressBytes.AsSpan().SequenceEqual(other._addressBytes);
    }

    public override int GetHashCode()
    {
        HashCode hash = new();
        hash.AddBytes(_addressBytes);
        hash.Add(Port);
        return hash.ToHashCode();
    }

    public int CompareTo(CanonicalEndpoint other)
    {
        int lenCompare = _addressBytes.Length.CompareTo(other._addressBytes.Length);
        if (lenCompare != 0)
        {
            return lenCompare;
        }

        int bytesCompare = _addressBytes.AsSpan().SequenceCompareTo(other._addressBytes);
        return bytesCompare != 0 ? bytesCompare : Port.CompareTo(other.Port);
    }
}

internal readonly record struct DirectedEndpoints(CanonicalEndpoint Local, CanonicalEndpoint Remote);

internal readonly record struct CanonicalEndpointPair(CanonicalEndpoint Low, CanonicalEndpoint High)
    : IComparable<CanonicalEndpointPair>
{
    public static bool TryCreate(
        string? addressA,
        int portA,
        string? addressB,
        int portB,
        out CanonicalEndpointPair pair,
        out DirectedEndpoints directed)
    {
        pair = default;
        directed = default;
        if (!CanonicalEndpoint.TryCreate(addressA, portA, out CanonicalEndpoint first)
            || !CanonicalEndpoint.TryCreate(addressB, portB, out CanonicalEndpoint second)
            || first.Family != second.Family)
        {
            return false;
        }

        directed = new DirectedEndpoints(first, second);
        pair = first.CompareTo(second) <= 0
            ? new CanonicalEndpointPair(first, second)
            : new CanonicalEndpointPair(second, first);
        return true;
    }

    public int CompareTo(CanonicalEndpointPair other)
    {
        int lowCompare = Low.CompareTo(other.Low);
        return lowCompare != 0 ? lowCompare : High.CompareTo(other.High);
    }
}

internal readonly record struct BidirectionalFlowKey(NetworkTransport Transport, CanonicalEndpointPair Endpoints)
    : IComparable<BidirectionalFlowKey>
{
    public int CompareTo(BidirectionalFlowKey other)
    {
        int transportCompare = Transport.CompareTo(other.Transport);
        return transportCompare != 0 ? transportCompare : Endpoints.CompareTo(other.Endpoints);
    }
}

internal static class NetworkValidation
{
    public const int MaxIpLength = 64;
    public const int MaxTokenLength = 128;
    public const int MaxActorAliasLength = 64;
    public const int MaxInterfaceIdLength = 64;
    public const int MaxImageNameLength = 256;
    public const int MaxTitleLength = 160;
    public const int MaxCategoryLength = 96;
    public const int MinimumUserProcessId = 5;

    public static bool IsLowercaseSha256(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        foreach (char ch in value)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsSafeToken(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength)
        {
            return false;
        }

        if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]))
        {
            return false;
        }

        foreach (char ch in value)
        {
            if (ch < 0x20 || ch == 0x7F || IsUnsafeFormattingChar(ch))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsValidActorAlias(string? value)
    {
        if (!IsSafeToken(value, MaxActorAliasLength))
        {
            return false;
        }

        foreach (char ch in value!)
        {
            if (char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsSupportedInterfaceId(string? value)
    {
        if (!IsSafeToken(value, MaxInterfaceIdLength))
        {
            return false;
        }

        string trimmed = value!;
        if (trimmed.Equals("unknown", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("none", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("any", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("*", StringComparison.Ordinal)
            || trimmed.Equals("unverified", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (trimmed[0] == '-' && int.TryParse(trimmed, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int numeric) && numeric < 0)
        {
            return false;
        }

        return true;
    }

    public static bool TryCanonicalizeIp(string? raw, out IPAddress? parsed, out string? canonical)
    {
        parsed = null;
        canonical = null;
        if (string.IsNullOrEmpty(raw)
            || raw.Length > MaxIpLength
            || raw.Contains('%', StringComparison.Ordinal)
            || char.IsWhiteSpace(raw[0])
            || char.IsWhiteSpace(raw[^1]))
        {
            return false;
        }

        if (!IPAddress.TryParse(raw, out IPAddress? address))
        {
            return false;
        }

        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            canonical = address.ToString();
            if (!string.Equals(raw, canonical, StringComparison.Ordinal))
            {
                return false;
            }
        }
        else if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
        {
            canonical = string.Create(CultureInfo.InvariantCulture, $"::ffff:{address.MapToIPv4()}");
        }
        else
        {
            canonical = address.ToString();
        }

        parsed = address;
        return true;
    }

    public static string FormatSuricataAlertId(int gid, int signatureId, int revision)
    {
        return string.Create(CultureInfo.InvariantCulture, $"suricata:{gid}:{signatureId}:{revision}");
    }

    public static bool IsValidSuricataAlertId(string? value)
    {
        if (string.IsNullOrEmpty(value) || !value.StartsWith("suricata:", StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> rest = value.AsSpan("suricata:".Length);
        int firstColon = rest.IndexOf(':');
        if (firstColon <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> gidSpan = rest[..firstColon];
        ReadOnlySpan<char> afterGid = rest[(firstColon + 1)..];
        int secondColon = afterGid.IndexOf(':');
        if (secondColon <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> sidSpan = afterGid[..secondColon];
        ReadOnlySpan<char> revSpan = afterGid[(secondColon + 1)..];
        if (revSpan.IsEmpty || revSpan.Contains(':'))
        {
            return false;
        }

        return TryParseNonNegativeAsciiInt(gidSpan, out _)
            && TryParseNonNegativeAsciiInt(sidSpan, out int sid)
            && sid >= 1
            && TryParseNonNegativeAsciiInt(revSpan, out _);
    }

    public static string SanitizeDisplayText(string? raw, int maxLength, string fallback)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return Truncate(fallback, maxLength);
        }

        StringBuilder builder = new(Math.Min(raw.Length, maxLength));
        bool pendingSpace = false;
        foreach (char ch in raw)
        {
            if (ch is < (char)0x20 or >= (char)0x7F || IsUnsafeFormattingChar(ch))
            {
                pendingSpace = builder.Length > 0;
                continue;
            }

            if (ch == ' ')
            {
                pendingSpace = builder.Length > 0;
                continue;
            }

            if (pendingSpace)
            {
                if (builder.Length + 1 >= maxLength)
                {
                    break;
                }

                builder.Append(' ');
                pendingSpace = false;
            }

            if (builder.Length >= maxLength)
            {
                break;
            }

            builder.Append(ch);
        }

        return builder.Length > 0 ? builder.ToString() : Truncate(fallback, maxLength);
    }

    private static bool TryParseNonNegativeAsciiInt(ReadOnlySpan<char> span, out int value)
    {
        value = 0;
        if (span.IsEmpty || (span.Length > 1 && span[0] == '0'))
        {
            return false;
        }

        foreach (char ch in span)
        {
            if (ch is < '0' or > '9')
            {
                return false;
            }
        }

        return int.TryParse(span, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= 0;
    }

    private static bool IsUnsafeFormattingChar(char ch)
    {
        return ch is '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F'
            or (>= '\u202A' and <= '\u202E')
            or (>= '\u2066' and <= '\u2069')
            or '\uFEFF';
    }

    private static string Truncate(string value, int maxLength)
    {
        return value.Length <= maxLength ? value : value[..maxLength];
    }
}
