using System.Globalization;
using System.Net;
using Sandvisor.Core.Detection;

namespace Sandvisor.Core.Networking;

/// <summary>
/// Shared validation, normalization, and privilege-classification rules for Sandvisor host
/// outbound proxy URIs across user-context clients (<c>Sandvisor.App</c>, <c>Sandvisor.Cli</c>)
/// and <c>Sandvisor.Service</c> (<c>LocalSystem</c>).
/// Supports unauthenticated <c>http</c>, <c>https</c>, and <c>socks5</c> proxies (normalizing
/// <c>socks5h</c> to <c>socks5</c>, since .NET 10 <c>SocketsHttpHandler</c> resolves hostnames
/// remotely over SOCKS5 via <c>ATYP_DOMAIN_NAME</c> and rejects the literal <c>socks5h</c> scheme).
/// </summary>
public static class HostProxyPolicy
{
    public const int MaxProxyUrlChars = 512;

    public static bool IsLoopbackHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        string trimmed = host.Trim().Trim('[', ']');
        if (string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase)
            || trimmed.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? ip))
        {
            IPAddress unwrapped = HardenedModelHttpHandler.UnwrapAddress(ip);
            return IPAddress.IsLoopback(unwrapped);
        }

        return false;
    }

    public static bool IsLoopbackTarget(Uri? targetUri) =>
        targetUri is not null && IsLoopbackHost(targetUri.DnsSafeHost);

    public static bool RequiresAdminAuthorization(Uri normalizedProxyUri)
    {
        ArgumentNullException.ThrowIfNull(normalizedProxyUri);

        string host = normalizedProxyUri.DnsSafeHost.Trim('[', ']');
        if (IPAddress.TryParse(host, out IPAddress? literal))
        {
            IPAddress unwrapped = HardenedModelHttpHandler.UnwrapAddress(literal);
            return HardenedModelHttpHandler.IsPrivateLanIp(unwrapped);
        }

        return !IsLoopbackHost(host);
    }

    public static bool IsLiteralPrivateLanProxy(Uri normalizedProxyUri)
    {
        ArgumentNullException.ThrowIfNull(normalizedProxyUri);

        string host = normalizedProxyUri.DnsSafeHost.Trim('[', ']');
        if (!IPAddress.TryParse(host, out IPAddress? literal))
        {
            return false;
        }

        IPAddress unwrapped = HardenedModelHttpHandler.UnwrapAddress(literal);
        return HardenedModelHttpHandler.IsPrivateLanIp(unwrapped);
    }

    public static string NormalizeForStorage(Uri normalizedProxyUri)
    {
        ArgumentNullException.ThrowIfNull(normalizedProxyUri);
        return normalizedProxyUri.AbsoluteUri.TrimEnd('/');
    }

    public static bool AreSameProxyUrl(string? leftRaw, string? rightRaw)
    {
        bool leftEmpty = string.IsNullOrWhiteSpace(leftRaw);
        bool rightEmpty = string.IsNullOrWhiteSpace(rightRaw);
        if (leftEmpty && rightEmpty)
        {
            return true;
        }

        if (leftEmpty || rightEmpty)
        {
            return false;
        }

        if (!TryNormalizeAndValidateCustomProxyUrl(
                leftRaw,
                allowPrivateLanProxy: true,
                out Uri? leftUri,
                out _,
                out _)
            || leftUri is null)
        {
            return false;
        }

        if (!TryNormalizeAndValidateCustomProxyUrl(
                rightRaw,
                allowPrivateLanProxy: true,
                out Uri? rightUri,
                out _,
                out _)
            || rightUri is null)
        {
            return false;
        }

        return string.Equals(
            NormalizeForStorage(leftUri),
            NormalizeForStorage(rightUri),
            StringComparison.OrdinalIgnoreCase);
    }

    public static Uri? ValidateCustomProxyUri(string? proxyUrl, bool allowPrivateLanProxy)
    {
        if (string.IsNullOrWhiteSpace(proxyUrl))
        {
            return null;
        }

        if (TryNormalizeAndValidateCustomProxyUrl(
            proxyUrl,
            allowPrivateLanProxy,
            out Uri? normalizedUri,
            out bool requiresPrivateLan,
            out string? errorMessage))
        {
            return normalizedUri;
        }

        if (requiresPrivateLan)
        {
            throw new InvalidOperationException(
                errorMessage ?? "Non-loopback private LAN proxy endpoints require administrator authorization.");
        }

        if (errorMessage is not null
            && (errorMessage.Contains("IP address", StringComparison.OrdinalIgnoreCase)
                || errorMessage.Contains("permitted", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException(errorMessage);
        }

        throw new ArgumentException(errorMessage ?? "Proxy URL must be a valid absolute URI.", nameof(proxyUrl));
    }

    public static bool TryNormalizeAndValidateCustomProxyUrl(
        string? rawProxyUrl,
        bool allowPrivateLanProxy,
        out Uri? normalizedUri,
        out bool requiresPrivateLanAuthorization,
        out string? errorMessage)
    {
        normalizedUri = null;
        requiresPrivateLanAuthorization = false;
        errorMessage = null;

        if (string.IsNullOrWhiteSpace(rawProxyUrl))
        {
            errorMessage = "Proxy URL is required.";
            return false;
        }

        string trimmed = rawProxyUrl.Trim();
        if (trimmed.Length > MaxProxyUrlChars)
        {
            errorMessage = string.Create(
                CultureInfo.InvariantCulture,
                $"Proxy URL exceeds maximum length ({MaxProxyUrlChars} characters).");
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                errorMessage = "Proxy URL must not contain whitespace or control characters.";
                return false;
            }
        }

        // Reject raw '@' outright because .NET Uri.TryCreate("http://@127.0.0.1:7890") produces empty
        // UserInfo while preserving '@' in AbsoluteUri.
        if (trimmed.Contains('@', StringComparison.Ordinal))
        {
            errorMessage = "Proxy URL must not embed credentials.";
            return false;
        }

        string candidate = trimmed;
        bool synthesizedHttpScheme = false;
        if (!candidate.Contains("://", StringComparison.Ordinal))
        {
            // Allow convenient bare host:port / [ipv6]:port syntax (e.g., 127.0.0.1:7890).
            if (!LooksLikeBareHostAndPort(candidate))
            {
                errorMessage = "Proxy URL must use http, https, or socks5 (for example, http://127.0.0.1:7890).";
                return false;
            }

            candidate = "http://" + candidate;
            synthesizedHttpScheme = true;
        }

        if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? parsed))
        {
            errorMessage = "Proxy URL must be a valid absolute URI (for example, http://127.0.0.1:7890).";
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo))
        {
            errorMessage = "Proxy URL must not embed credentials.";
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment))
        {
            errorMessage = "Proxy URL must not contain query parameters or fragments.";
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.AbsolutePath)
            && !string.Equals(parsed.AbsolutePath, "/", StringComparison.Ordinal))
        {
            errorMessage = "Proxy URL must not contain a URL path.";
            return false;
        }

        string scheme = parsed.Scheme.ToLowerInvariant();
        if (scheme is not ("http" or "https" or "socks5" or "socks5h"))
        {
            errorMessage = "Proxy URL must use http, https, or socks5.";
            return false;
        }

        // Normalize socks5h -> socks5 because .NET 10 SocketsHttpHandler sends ATYP_DOMAIN_NAME
        // (remote DNS resolution) for socks5:// and throws NotSupportedException on socks5h://.
        string normalizedScheme = scheme == "socks5h" ? "socks5" : scheme;

        string rawHost = parsed.DnsSafeHost.Trim('[', ']');
        if (string.IsNullOrWhiteSpace(rawHost))
        {
            errorMessage = "Proxy URL is missing a valid host.";
            return false;
        }

        int port = parsed.Port;
        if (port is < 1 or > 65535)
        {
            errorMessage = "Proxy URL must specify a valid port between 1 and 65535.";
            return false;
        }

        // For synthesized bare host:port input, ensure an explicit valid port was parsed (not default 80 from malformed input).
        if (synthesizedHttpScheme && !HasExplicitNumericPort(trimmed))
        {
            errorMessage = "Proxy URL must specify a valid port between 1 and 65535.";
            return false;
        }

        string canonicalHost;
        if (IPAddress.TryParse(rawHost, out IPAddress? literalAddress))
        {
            if (HardenedModelHttpHandler.IsAlwaysForbiddenIp(literalAddress))
            {
                errorMessage = $"Proxy IP address '{literalAddress}' is not permitted.";
                return false;
            }

            IPAddress unwrapped = HardenedModelHttpHandler.UnwrapAddress(literalAddress);
            if (HardenedModelHttpHandler.IsAlwaysForbiddenIp(unwrapped))
            {
                errorMessage = $"Proxy IP address '{unwrapped}' is not permitted.";
                return false;
            }

            bool isLoopback = IPAddress.IsLoopback(unwrapped);
            bool isPublic = HardenedModelHttpHandler.IsPublicUnicastIp(unwrapped);
            bool isPrivateLan = HardenedModelHttpHandler.IsPrivateLanIp(unwrapped);

            if (!isLoopback && !isPublic)
            {
                if (isPrivateLan)
                {
                    if (!allowPrivateLanProxy)
                    {
                        requiresPrivateLanAuthorization = true;
                        errorMessage = "Non-loopback private LAN proxy endpoints require administrator authorization.";
                        return false;
                    }
                }
                else
                {
                    errorMessage = $"Proxy IP address '{unwrapped}' is outside permitted ranges.";
                    return false;
                }
            }

            canonicalHost = unwrapped.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? $"[{unwrapped}]"
                : unwrapped.ToString();
        }
        else
        {
            if (rawHost.Contains(':', StringComparison.Ordinal))
            {
                errorMessage = "Proxy URL host is invalid.";
                return false;
            }

            canonicalHost = rawHost.ToLowerInvariant();
        }

        string canonicalText = string.Create(
            CultureInfo.InvariantCulture,
            $"{normalizedScheme}://{canonicalHost}:{port}");
        if (!Uri.TryCreate(canonicalText, UriKind.Absolute, out Uri? canonicalUri))
        {
            errorMessage = "Proxy URL must be a valid absolute URI.";
            return false;
        }

        normalizedUri = canonicalUri;
        return true;
    }

    private static bool LooksLikeBareHostAndPort(string candidate)
    {
        if (candidate.Contains('/', StringComparison.Ordinal)
            || candidate.Contains('?', StringComparison.Ordinal)
            || candidate.Contains('#', StringComparison.Ordinal))
        {
            return false;
        }

        return HasExplicitNumericPort(candidate);
    }

    private static bool HasExplicitNumericPort(string hostAndPort)
    {
        int colonIndex = hostAndPort.LastIndexOf(':');
        if (colonIndex <= 0 || colonIndex == hostAndPort.Length - 1)
        {
            return false;
        }

        if (hostAndPort[0] == '[')
        {
            int closingBracket = hostAndPort.IndexOf(']');
            if (closingBracket <= 1 || closingBracket + 1 != colonIndex)
            {
                return false;
            }
        }
        else if (hostAndPort.IndexOf(':') != colonIndex)
        {
            // Unbracketed IPv6 literal without explicit scheme/brackets is ambiguous.
            return false;
        }

        ReadOnlySpan<char> portSpan = hostAndPort.AsSpan(colonIndex + 1);
        return ushort.TryParse(portSpan, NumberStyles.None, CultureInfo.InvariantCulture, out ushort parsedPort)
            && parsedPort >= 1;
    }
}
