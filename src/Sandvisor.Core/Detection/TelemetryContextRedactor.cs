using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Core.Detection;

/// <summary>
/// Shared, deterministic, Native AOT-safe redaction and structural sanitization helper
/// used by both <see cref="JuliusScoringEngine"/> (Zone 2 <c>&lt;untrusted_sandbox_context&gt;</c>)
/// and <see cref="NeroReportEngine"/> (analysis LLM payloads).
/// <para>
/// Enforces the strict pipeline order: <b>Redact FIRST -&gt; Sanitize SECOND -&gt; Truncate THIRD</b>
/// so secrets straddling truncation boundaries are never leaked and Zone 2 structural tags
/// can never be escaped (<c>&lt;</c> and <c>&gt;</c> are unconditionally neutralized to <c>[</c>/<c>]</c>).
/// </para>
/// </summary>
public static partial class TelemetryContextRedactor
{
    private static readonly DiagnosticRedactor s_defaultRedactor = new();

    public static IReadOnlyList<string>? NormalizeMappedHostPrefixes(IReadOnlyList<string>? prefixes)
    {
        if (prefixes is null || prefixes.Count == 0)
        {
            return null;
        }

        var list = new List<string>(prefixes.Count);
        for (int i = 0; i < prefixes.Count; i++)
        {
            string? raw = prefixes[i];
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string normalized = raw.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
            if (normalized.Length >= 3)
            {
                list.Add(normalized);
            }
        }

        if (list.Count == 0)
        {
            return null;
        }

        list.Sort(static (a, b) => b.Length.CompareTo(a.Length));
        return list;
    }

    public static string StripMappedHostPrefixes(string text, IReadOnlyList<string>? prefixes)
    {
        if (string.IsNullOrEmpty(text) || prefixes is null || prefixes.Count == 0)
        {
            return text;
        }

        string result = text;
        for (int i = 0; i < prefixes.Count; i++)
        {
            string prefix = prefixes[i];
            if (result.Contains(prefix, StringComparison.OrdinalIgnoreCase))
            {
                result = result.Replace(prefix, "[HOST_SHARE]", StringComparison.OrdinalIgnoreCase);
            }

            if (result.Contains('/') && prefix.Contains('\\'))
            {
                string forwardSlash = prefix.Replace('\\', '/');
                if (result.Contains(forwardSlash, StringComparison.OrdinalIgnoreCase))
                {
                    result = result.Replace(forwardSlash, "[HOST_SHARE]", StringComparison.OrdinalIgnoreCase);
                }
            }
        }

        return result;
    }

    /// <summary>
    /// Returns <see langword="true"/> when <paramref name="endpoint"/> parses as a private RFC 1918,
    /// RFC 6598 CGNAT (<c>100.64.0.0/10</c>), loopback, link-local, or IPv6 ULA/link-local address.
    /// </summary>
    public static bool IsPrivateOrLinkLocalEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        string candidate = ExtractHostFromEndpoint(endpoint);
        if (!IPAddress.TryParse(candidate, out IPAddress? ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!ip.TryWriteBytes(b, out int written) || written != 4)
            {
                return false;
            }

            return b[0] == 10
                || b[0] == 127
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && b[1] is >= 64 and <= 127);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
            {
                return true;
            }

            Span<byte> b = stackalloc byte[16];
            return ip.TryWriteBytes(b, out int written) && written == 16 && (b[0] & 0xFE) == 0xFC;
        }

        return false;
    }

    public static bool IsCloudMetadataEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        string host = ExtractHostFromEndpoint(endpoint);
        return string.Equals(host, "169.254.169.254", StringComparison.Ordinal)
            || string.Equals(host, "169.254.170.2", StringComparison.Ordinal)
            || string.Equals(host, "fd00:ec2::254", StringComparison.OrdinalIgnoreCase);
    }

    public static string StripControlAndFormatChars(
        string value,
        int maxChars,
        bool preserveNewlines = false)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        int limit = Math.Max(1, maxChars);
        var sb = new StringBuilder(Math.Min(value.Length, limit));
        for (int i = 0; i < value.Length && sb.Length < limit; i++)
        {
            char c = value[i];
            if (preserveNewlines && c == '\n')
            {
                sb.Append('\n');
                continue;
            }

            if (c is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
                continue;
            }

            UnicodeCategory category = CharUnicodeInfo.GetUnicodeCategory(c);
            if (category is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate)
            {
                continue;
            }

            sb.Append(c);
        }

        return sb.ToString().Trim();
    }

    /// <summary>
    /// Redacts host PII/secrets FIRST, neutralizes Unicode control/format/BiDi chars and all
    /// angle brackets (<c>&lt;</c> -&gt; <c>[</c>, <c>&gt;</c> -&gt; <c>]</c>) SECOND so XML-like
    /// tag breakout from <c>&lt;untrusted_sandbox_context&gt;</c> is structurally impossible,
    /// and applies head+tail truncation THIRD to prevent prefix-padding evasion.
    /// Fields that only the host may write (<c>class=</c>, <c>chain=</c> and the like) lose their equals
    /// sign, so a file name or command line cannot pass for one.
    /// </summary>
    public static string RedactAndSanitizeForZone2(
        string? raw,
        int maxChars,
        IReadOnlyList<string>? normalizedMappedHostPrefixes = null,
        bool useHeadTailTruncation = true,
        DiagnosticRedactor? redactor = null)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        // Step 1: Redact FIRST (before any truncation so boundary-straddling secrets are caught).
        string text = StripMappedHostPrefixes(raw, normalizedMappedHostPrefixes);
        DiagnosticRedactor activeRedactor = redactor ?? s_defaultRedactor;
        text = activeRedactor.RedactText(text);
        text = ScrubInlinePrivateAndImdsIpLiterals(text);

        // Step 2: Sanitize SECOND (strip Control/Format/BiDi/Surrogate, collapse whitespace + U+2028/U+2029, neutralize '<'/'>').
        var sb = new StringBuilder(text.Length);
        bool prevSpace = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = FoldToAscii(text[i]);
            if (c is '\r' or '\n' or '\t' or ' ' or '\u2028' or '\u2029')
            {
                if (!prevSpace && sb.Length > 0)
                {
                    sb.Append(' ');
                    prevSpace = true;
                }

                continue;
            }

            UnicodeCategory category = CharUnicodeInfo.GetUnicodeCategory(c);
            if (category is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                continue;
            }

            if (c == '<')
            {
                sb.Append('[');
            }
            else if (c == '>')
            {
                sb.Append(']');
            }
            else if (c == '"')
            {
                sb.Append('\'');
            }
            else
            {
                sb.Append(c);
            }

            prevSpace = false;
        }

        string cleaned = HostOnlyFieldRegex().Replace(sb.ToString().Trim(), "$1:");
        if (cleaned.Length == 0)
        {
            return string.Empty;
        }

        // Step 3: Truncate THIRD.
        int limit = Math.Max(8, maxChars);
        if (cleaned.Length <= limit)
        {
            return cleaned;
        }

        return useHeadTailTruncation
            ? HeadTailTruncate(cleaned, limit)
            : cleaned[..limit];
    }

    [GeneratedRegex(@"(class|chain|tier|trust|src|sev|org|mixed|signer_ok)\s*=|(?<=\[)(?<1>R)(?=\d)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HostOnlyFieldRegex();

    /// <summary>Maps fullwidth characters and look-alike equals signs to the ASCII characters that they imitate.</summary>
    private static char FoldToAscii(char c) => c switch
    {
        >= '\uFF01' and <= '\uFF5E' => (char)(c - 0xFEE0),
        '\uFE66' or '\u207C' or '\u208C' or '\uA78A' => '=',
        _ => c,
    };

    public static string HeadTailTruncate(string text, int maxChars)
    {
        if (string.IsNullOrEmpty(text) || text.Length <= maxChars)
        {
            return text;
        }

        if (maxChars <= 16)
        {
            return text[..maxChars];
        }

        const string Ellipsis = "...";
        int available = maxChars - Ellipsis.Length;
        int headLen = (available * 62) / 100;
        int tailLen = available - headLen;
        return string.Concat(text.AsSpan(0, headLen), Ellipsis, text.AsSpan(text.Length - tailLen, tailLen));
    }

    public static string SanitizeNetworkDestinationForZone2(
        string? domainOrEndpoint,
        ushort port,
        bool isBlocked,
        IReadOnlyList<string>? normalizedMappedHostPrefixes = null,
        DiagnosticRedactor? redactor = null)
    {
        if (string.IsNullOrWhiteSpace(domainOrEndpoint))
        {
            return port > 0 ? $"[UNKNOWN]:{port}" : "[UNKNOWN]";
        }

        if (IsCloudMetadataEndpoint(domainOrEndpoint))
        {
            return port > 0 ? $"[CLOUD_IMDS]:{port}" : "[CLOUD_IMDS]";
        }

        if (IsPrivateOrLinkLocalEndpoint(domainOrEndpoint))
        {
            string tag = isBlocked ? "[BLOCKED_PRIVATE_LAN]" : "[PRIVATE_LAN_IP]";
            return port > 0 ? $"{tag}:{port}" : tag;
        }

        string clean = RedactAndSanitizeForZone2(
            domainOrEndpoint,
            maxChars: 56,
            normalizedMappedHostPrefixes,
            useHeadTailTruncation: false,
            redactor);
        if (clean.Length == 0)
        {
            clean = "[UNKNOWN]";
        }

        return port > 0 ? $"{clean}:{port}" : clean;
    }

    /// <summary>
    /// Sanitizes an endpoint, URL, or prefixed network token (<c>bits:http://...</c>, <c>dns:...</c>)
    /// by replacing private LAN IP hosts with <c>[PRIVATE_LAN_IP]</c> and cloud IMDS hosts with
    /// <c>[CLOUD_IMDS]</c> before inclusion in Zone 2 prompts or rule evidence.
    /// </summary>
    public static string SanitizeUrlOrEndpointPrivateAndImdsHosts(string? text, bool isBlocked = false)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        string trimmed = text.Trim();
        string prefix = string.Empty;
        string body = trimmed;
        if (trimmed.StartsWith("bits:", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("dns:", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("url:", StringComparison.OrdinalIgnoreCase))
        {
            int colonIdx = trimmed.IndexOf(':');
            prefix = trimmed[..(colonIdx + 1)];
            body = trimmed[(colonIdx + 1)..].Trim();
        }

        if (Uri.TryCreate(body, UriKind.Absolute, out Uri? uri)
            && !string.IsNullOrWhiteSpace(uri.Host))
        {
            string host = uri.DnsSafeHost;
            string? replacement = null;
            if (IsCloudMetadataEndpoint(host))
            {
                replacement = "[CLOUD_IMDS]";
            }
            else if (IsPrivateOrLinkLocalEndpoint(host))
            {
                replacement = isBlocked ? "[BLOCKED_PRIVATE_LAN]" : "[PRIVATE_LAN_IP]";
            }

            if (replacement is not null)
            {
                string portPart = uri.IsDefaultPort || uri.Port <= 0 ? string.Empty : $":{uri.Port}";
                string pathPart = string.IsNullOrEmpty(uri.AbsolutePath) ? string.Empty : uri.AbsolutePath;
                return string.Concat(prefix, uri.Scheme, "://", replacement, portPart, pathPart);
            }

            return trimmed;
        }

        if (IsCloudMetadataEndpoint(body))
        {
            return string.Concat(prefix, "[CLOUD_IMDS]");
        }

        if (IsPrivateOrLinkLocalEndpoint(body))
        {
            return string.Concat(prefix, isBlocked ? "[BLOCKED_PRIVATE_LAN]" : "[PRIVATE_LAN_IP]");
        }

        return trimmed;
    }

    /// <summary>
    /// Replaces inline RFC 1918, CGNAT, loopback, link-local, ULA, and cloud IMDS IP literals
    /// embedded inside free-form command lines or paths with <c>[PRIVATE_LAN_IP]</c> or <c>[CLOUD_IMDS]</c>.
    /// </summary>
    public static string ScrubInlinePrivateAndImdsIpLiterals(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        // Fast-path: check whether text contains any '.' (IPv4) or ':' (IPv6) before scanning tokens.
        if (text.IndexOf('.') < 0 && text.IndexOf(':') < 0)
        {
            return text;
        }

        StringBuilder? sb = null;
        int i = 0;
        int len = text.Length;
        while (i < len)
        {
            // Match bracketed IPv6 literal e.g. [fd00:ec2::254]
            if (text[i] == '[')
            {
                int close = text.IndexOf(']', i + 1);
                if (close > i + 2 && close - i <= 48)
                {
                    string inner = text[(i + 1)..close];
                    if (inner.Contains(':') && IPAddress.TryParse(inner, out IPAddress? v6)
                        && v6.AddressFamily == AddressFamily.InterNetworkV6)
                    {
                        string? tag = IsCloudMetadataEndpoint(inner)
                            ? "[CLOUD_IMDS]"
                            : (IsPrivateOrLinkLocalEndpoint(inner) ? "[PRIVATE_LAN_IP]" : null);
                        if (tag is not null)
                        {
                            sb ??= new StringBuilder(len);
                            if (sb.Length == 0 && i > 0)
                            {
                                sb.Append(text, 0, i);
                            }

                            sb.Append(tag);
                            i = close + 1;
                            continue;
                        }
                    }
                }
            }

            // Match IPv4 literal at a non-alphanumeric boundary (e.g. 192.168.1.50, 169.254.169.254, 100.64.1.2)
            if (char.IsAsciiDigit(text[i])
                && (i == 0 || (!char.IsAsciiLetterOrDigit(text[i - 1]) && text[i - 1] != '.')))
            {
                int end = i;
                int dotCount = 0;
                while (end < len && end - i < 16 && (char.IsAsciiDigit(text[end]) || text[end] == '.'))
                {
                    if (text[end] == '.')
                    {
                        dotCount++;
                    }

                    end++;
                }

                bool validEndBoundary = end == len || (!char.IsAsciiLetterOrDigit(text[end]) && text[end] != '.');
                if (dotCount == 3 && validEndBoundary && end - i >= 7)
                {
                    string candidate = text[i..end];
                    if (IPAddress.TryParse(candidate, out IPAddress? v4)
                        && v4.AddressFamily == AddressFamily.InterNetwork)
                    {
                        string? tag = IsCloudMetadataEndpoint(candidate)
                            ? "[CLOUD_IMDS]"
                            : (IsPrivateOrLinkLocalEndpoint(candidate) ? "[PRIVATE_LAN_IP]" : null);
                        if (tag is not null)
                        {
                            sb ??= new StringBuilder(len);
                            if (sb.Length == 0 && i > 0)
                            {
                                sb.Append(text, 0, i);
                            }

                            sb.Append(tag);
                            i = end;
                            continue;
                        }
                    }
                }
            }

            // Match unbracketed AWS IPv6 IMDS literal fd00:ec2::254
            if ((text[i] is 'f' or 'F')
                && i + 13 <= len
                && text.AsSpan(i).StartsWith("fd00:ec2::254", StringComparison.OrdinalIgnoreCase))
            {
                sb ??= new StringBuilder(len);
                if (sb.Length == 0 && i > 0)
                {
                    sb.Append(text, 0, i);
                }

                sb.Append("[CLOUD_IMDS]");
                i += 13;
                continue;
            }

            sb?.Append(text[i]);
            i++;
        }

        return sb is not null ? sb.ToString() : text;
    }

    private static string ExtractHostFromEndpoint(string endpoint)
    {
        string candidate = endpoint.Trim();
        if (candidate.StartsWith("bits:", StringComparison.OrdinalIgnoreCase))
        {
            candidate = candidate[5..].Trim();
        }
        else if (candidate.StartsWith("dns:", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith("url:", StringComparison.OrdinalIgnoreCase))
        {
            candidate = candidate[4..].Trim();
        }

        if (Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri)
            && !string.IsNullOrWhiteSpace(uri.DnsSafeHost))
        {
            return uri.DnsSafeHost;
        }

        if (candidate.StartsWith('['))
        {
            int closeBracket = candidate.IndexOf(']');
            if (closeBracket > 1)
            {
                return candidate[1..closeBracket];
            }
        }
        else
        {
            int colon = candidate.LastIndexOf(':');
            if (colon > 0 && candidate.IndexOf(':') == colon)
            {
                return candidate[..colon];
            }
        }

        return candidate;
    }
}
