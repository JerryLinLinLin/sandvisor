using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.RegularExpressions;
using Sandvisor.Core.Networking;

namespace Sandvisor.Core.Detection;

public sealed record HardenedModelHttpOptions(
    Uri BaseUri,
    ModelEndpointClass EndpointClass,
    bool AllowPrivateLanGateway = false,
    Uri? ExplicitProxyUri = null,
    TimeSpan? ConnectTimeout = null,
    Func<string, CancellationToken, Task<IPAddress[]>>? DnsResolverOverride = null,
    bool AllowPrivateLanProxy = false);

/// <summary>
/// Shared hardened <see cref="SocketsHttpHandler"/> factory and URL/model/response validator
/// for all 7 AI model protocols. Enforces zero ambient proxy/WPAD, zero redirects, zero cookies,
/// zero NTLM/default credentials, strict TLS 1.2/1.3, DNS-rebinding-resistant IP validation in
/// <see cref="SocketsHttpHandler.ConnectCallback"/>, and bounded response reading.
/// </summary>
public static partial class HardenedModelHttpHandler
{
    public const int DefaultJuliusMaxResponseBytes = 256 * 1024;
    public const int DefaultNeroMaxResponseBytes = 2 * 1024 * 1024;

    private static readonly TimeSpan s_defaultConnectTimeout = TimeSpan.FromSeconds(10);

    public static string ValidateModelId(string? modelId)
    {
        if (string.IsNullOrWhiteSpace(modelId))
        {
            throw new ArgumentException("Model identifier is required.", nameof(modelId));
        }

        string trimmed = modelId.Trim();
        if (!ModelIdRegex().IsMatch(trimmed))
        {
            throw new ArgumentException(
                "Model identifier must start with an alphanumeric character and contain only letters, digits, '.', '_', ':', or '-' (max 128 characters).",
                nameof(modelId));
        }

        return trimmed;
    }

    public static void ValidateAndClassifyBaseUrl(
        string? baseUrl,
        bool allowPrivateLanGateway,
        out Uri normalizedUri,
        out ModelEndpointClass endpointClass)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            throw new ArgumentException("Model endpoint URL is required.", nameof(baseUrl));
        }

        string trimmed = baseUrl.Trim().TrimEnd('/');
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? parsed))
        {
            throw new ArgumentException("Model endpoint URL must be a valid absolute URI.", nameof(baseUrl));
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo))
        {
            throw new ArgumentException("Model endpoint URL must not contain embedded user credentials.", nameof(baseUrl));
        }

        if (!string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment))
        {
            throw new ArgumentException("Model endpoint URL must not contain query parameters or fragments.", nameof(baseUrl));
        }

        bool isHttps = string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isHttp = string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        if (!isHttps && !isHttp)
        {
            throw new ArgumentException("Model endpoint URL must use HTTPS (or HTTP for loopback/authorized local gateways).", nameof(baseUrl));
        }

        string host = parsed.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new ArgumentException("Model endpoint URL is missing a valid host.", nameof(baseUrl));
        }

        if (IPAddress.TryParse(host, out IPAddress? literalAddress))
        {
            if (IsAlwaysForbiddenIp(literalAddress))
            {
                throw new InvalidOperationException($"Model endpoint IP address '{literalAddress}' is not permitted.");
            }

            IPAddress unwrapped = UnwrapAddress(literalAddress);
            if (IsAlwaysForbiddenIp(unwrapped))
            {
                throw new InvalidOperationException($"Model endpoint IP address '{unwrapped}' is not permitted.");
            }

            if (IPAddress.IsLoopback(unwrapped))
            {
                endpointClass = ModelEndpointClass.LoopbackLocal;
            }
            else if (IsPrivateLanIp(unwrapped))
            {
                if (!allowPrivateLanGateway)
                {
                    throw new InvalidOperationException(
                        "Private LAN model endpoints require explicit administrator authorization.");
                }

                endpointClass = ModelEndpointClass.PrivateLanGateway;
            }
            else if (IsPublicUnicastIp(unwrapped))
            {
                if (!isHttps)
                {
                    throw new InvalidOperationException("Public cloud model endpoints must use HTTPS.");
                }

                endpointClass = ModelEndpointClass.CloudPublic;
            }
            else
            {
                throw new InvalidOperationException($"Model endpoint IP address '{unwrapped}' is outside permitted ranges.");
            }
        }
        else
        {
            bool isLoopbackHost = string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);

            if (isLoopbackHost)
            {
                endpointClass = ModelEndpointClass.LoopbackLocal;
            }
            else if (allowPrivateLanGateway)
            {
                endpointClass = ModelEndpointClass.PrivateLanGateway;
            }
            else
            {
                if (!isHttps)
                {
                    throw new InvalidOperationException("Public cloud model endpoints must use HTTPS.");
                }

                endpointClass = ModelEndpointClass.CloudPublic;
            }
        }

        normalizedUri = parsed;
    }

    public static Uri? ValidateProxyUri(string? proxyUrl, bool allowPrivateLanGateway) =>
        HostProxyPolicy.ValidateCustomProxyUri(proxyUrl, allowPrivateLanGateway);

    public static SocketsHttpHandler CreateHandler(HardenedModelHttpOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Strictly restrict proxy routing to HTTPS CloudPublic model endpoints so LoopbackLocal,
        // PrivateLanGateway, and any plaintext HTTP endpoint always connect direct (preventing
        // plaintext DPAPI API-key exfiltration or LAN SSRF via user-writable HKCU proxies).
        bool isTargetHttps = string.Equals(options.BaseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool useProxy = options.ExplicitProxyUri is not null
            && options.EndpointClass == ModelEndpointClass.CloudPublic
            && isTargetHttps;

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            Credentials = null,
            DefaultProxyCredentials = null,
            PreAuthenticate = false,
            UseProxy = useProxy,
            Proxy = useProxy
                ? new WebProxy(options.ExplicitProxyUri!) { UseDefaultCredentials = false }
                : null,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            ConnectTimeout = options.ConnectTimeout ?? s_defaultConnectTimeout,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
            MaxConnectionsPerServer = 4,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            },
            ConnectCallback = (context, cancellationToken) =>
                ConnectValidatedAsync(context, options, cancellationToken),
        };

        return handler;
    }

    public static HttpClient CreateClient(HardenedModelHttpOptions options, TimeSpan timeout)
    {
        SocketsHttpHandler handler = CreateHandler(options);
        var client = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout,
        };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Sandvisor", "1.0"));
        return client;
    }

    public static async Task<byte[]> ReadBoundedBytesAsync(
        HttpContent content,
        int maxBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        if (content.Headers.ContentLength is long declaredLength && declaredLength > maxBytes)
        {
            throw new InvalidDataException(
                $"Model HTTP response Content-Length ({declaredLength} bytes) exceeds hard limit ({maxBytes} bytes).");
        }

        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var ms = new MemoryStream(Math.Min(maxBytes, 16 * 1024));
        byte[] buffer = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            int total = 0;
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > maxBytes)
                {
                    throw new InvalidDataException(
                        $"Model HTTP response body exceeded hard limit ({maxBytes} bytes).");
                }

                ms.Write(buffer, 0, read);
            }

            return ms.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    public static IPAddress[] ValidateResolvedAddresses(
        IPAddress[] rawAddresses,
        ModelEndpointClass endpointClass,
        bool isProxyConnection,
        bool allowPrivateLanGateway,
        bool isHttps = true,
        bool allowBenchmarkingFakeIp = false)
    {
        ArgumentNullException.ThrowIfNull(rawAddresses);

        if (rawAddresses.Length == 0)
        {
            throw new InvalidOperationException("DNS resolution returned no IP addresses for model endpoint.");
        }

        bool canAcceptBenchmarkingFakeIp = allowBenchmarkingFakeIp
            && !isProxyConnection
            && endpointClass == ModelEndpointClass.CloudPublic
            && isHttps;

        bool hasIpv4BenchmarkingFakeIp = false;
        if (canAcceptBenchmarkingFakeIp)
        {
            for (int i = 0; i < rawAddresses.Length; i++)
            {
                IPAddress candidate = rawAddresses[i];
                if (!candidate.IsIPv4MappedToIPv6 && IsBenchmarkingFakeIp(candidate))
                {
                    hasIpv4BenchmarkingFakeIp = true;
                    break;
                }
            }
        }

        var validated = new List<IPAddress>(rawAddresses.Length);
        for (int i = 0; i < rawAddresses.Length; i++)
        {
            IPAddress raw = rawAddresses[i];
            bool isAllowedFakeIp = canAcceptBenchmarkingFakeIp
                && !raw.IsIPv4MappedToIPv6
                && IsBenchmarkingFakeIp(raw);

            if (!isAllowedFakeIp && IsAlwaysForbiddenIp(raw))
            {
                throw new InvalidOperationException(
                    $"Blocked model connection to forbidden IP address '{raw}'.");
            }

            IPAddress unwrapped = UnwrapAddress(raw);
            if (!isAllowedFakeIp && IsAlwaysForbiddenIp(unwrapped))
            {
                throw new InvalidOperationException(
                    $"Blocked model connection to forbidden IP address '{unwrapped}'.");
            }

            if (isProxyConnection)
            {
                bool proxyAllowed = IPAddress.IsLoopback(unwrapped)
                    || IsPublicUnicastIp(unwrapped)
                    || (allowPrivateLanGateway && IsPrivateLanIp(unwrapped));
                if (!proxyAllowed)
                {
                    throw new InvalidOperationException(
                        $"Blocked model proxy connection to disallowed IP address '{unwrapped}'.");
                }
            }
            else
            {
                switch (endpointClass)
                {
                    case ModelEndpointClass.LoopbackLocal:
                        if (!IPAddress.IsLoopback(unwrapped))
                        {
                            throw new InvalidOperationException(
                                $"Loopback model endpoint resolved to non-loopback address '{unwrapped}'.");
                        }

                        break;

                    case ModelEndpointClass.CloudPublic:
                        if (isAllowedFakeIp)
                        {
                            // Host TUN/Fake-IP proxy (e.g., Clash/Mihomo/sing-box 198.18.0.0/15)
                            // on a domain-based HTTPS endpoint protected by strict TLS cert validation.
                            break;
                        }

                        if (!IsPublicUnicastIp(unwrapped))
                        {
                            // Dual-stack TUN/Fake-IP configurations often return an IPv4 198.18.x.x A record
                            // alongside a companion IPv6 ULA (fc00::/7) Fake-IP AAAA record. Skip the IPv6 ULA
                            // record cleanly when a validated IPv4 Fake-IP is present, while continuing to block
                            // all private IPv4 and standalone ULA addresses.
                            if (hasIpv4BenchmarkingFakeIp
                                && unwrapped.AddressFamily == AddressFamily.InterNetworkV6
                                && IsPrivateLanIp(unwrapped))
                            {
                                continue;
                            }

                            throw new InvalidOperationException(
                                $"Blocked cloud model connection to non-public address '{unwrapped}'.");
                        }

                        break;

                    case ModelEndpointClass.PrivateLanGateway:
                        if (!allowPrivateLanGateway
                            || IPAddress.IsLoopback(unwrapped)
                            || (!IsPrivateLanIp(unwrapped) && (!isHttps || !IsPublicUnicastIp(unwrapped))))
                        {
                            throw new InvalidOperationException(
                                $"Blocked private LAN gateway connection to disallowed address '{unwrapped}'.");
                        }

                        break;

                    default:
                        throw new InvalidOperationException($"Unsupported endpoint classification '{endpointClass}'.");
                }
            }

            validated.Add(unwrapped);
        }

        if (validated.Count == 0)
        {
            throw new InvalidOperationException("DNS resolution returned no permitted IP addresses for model endpoint.");
        }

        return validated.ToArray();
    }

    public static bool IsBenchmarkingFakeIp(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6 || address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        Span<byte> b = stackalloc byte[4];
        return address.TryWriteBytes(b, out _) && b[0] == 198 && (b[1] & 0xFE) == 18;
    }

    public static IPAddress UnwrapAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    public static bool IsAlwaysForbiddenIp(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        // ::ffff:0:0/96 (IPv4-mapped IPv6) is always forbidden to prevent IPv4 smuggling.
        if (address.IsIPv4MappedToIPv6)
        {
            return true;
        }

        IPAddress ip = UnwrapAddress(address);

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!ip.TryWriteBytes(b, out _))
            {
                return true;
            }

            // 0.0.0.0/8 ("this network", includes 0.0.0.0)
            if (b[0] == 0)
            {
                return true;
            }

            // 169.254.0.0/16 (link-local & cloud IMDS 169.254.169.254)
            if (b[0] == 169 && b[1] == 254)
            {
                return true;
            }

            // 100.100.100.200 (Alibaba Cloud IMDS — blocked even under allowPrivateLanGateway)
            if (b[0] == 100 && b[1] == 100 && b[2] == 100 && b[3] == 200)
            {
                return true;
            }

            // 198.18.0.0/15 (RFC 2544 benchmarking)
            if (b[0] == 198 && (b[1] & 0xFE) == 18)
            {
                return true;
            }

            // 192.88.99.0/24 (RFC 7526 6to4 relay anycast)
            if (b[0] == 192 && b[1] == 88 && b[2] == 99)
            {
                return true;
            }

            // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast 255.255.255.255)
            if (b[0] >= 224)
            {
                return true;
            }

            // IETF protocol assignments & documentation TEST-NETs
            if ((b[0] == 192 && b[1] == 0 && b[2] is 0 or 2)
                || (b[0] == 198 && b[1] == 51 && b[2] == 100)
                || (b[0] == 203 && b[1] == 0 && b[2] == 113))
            {
                return true;
            }

            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.Equals(IPAddress.IPv6Any)
                || ip.Equals(IPAddress.IPv6None)
                || ip.IsIPv6LinkLocal
                || ip.IsIPv6Multicast
                || ip.IsIPv6SiteLocal)
            {
                return true;
            }

            Span<byte> b = stackalloc byte[16];
            if (!ip.TryWriteBytes(b, out _))
            {
                return true;
            }

            // AWS EC2 IPv6 IMDS (fd00:ec2::254) — always forbidden even under allowPrivateLanGateway
            if (b[0] == 0xFD && b[1] == 0x00 && b[2] == 0x0E && b[3] == 0xC2
                && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0
                && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0
                && b[12] == 0 && b[13] == 0 && b[14] == 0x02 && b[15] == 0x54)
            {
                return true;
            }

            // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0
                && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0
                && b[8] == 0xFF && b[9] == 0xFF && b[10] == 0 && b[11] == 0)
            {
                return true;
            }

            // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) prevent IPv4 smuggling.
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B)
            {
                return true;
            }

            // Discard-only 100::/64
            if (b[0] == 0x01 && b[1] == 0x00
                && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0)
            {
                return true;
            }

            // 6to4 tunneling 2002::/16 (embeds arbitrary IPv4 addresses)
            if (b[0] == 0x20 && b[1] == 0x02)
            {
                return true;
            }

            // Teredo 2001::/32
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00)
            {
                return true;
            }

            // Benchmarking 2001:2::/48
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x02
                && b[4] == 0x00 && b[5] == 0x00)
            {
                return true;
            }

            // ORCHID 2001:10::/28 and ORCHIDv2 2001:20::/28
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00
                && ((b[3] & 0xF0) == 0x10 || (b[3] & 0xF0) == 0x20))
            {
                return true;
            }

            // Documentation 2001:db8::/32
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8)
            {
                return true;
            }

            return false;
        }

        return true;
    }

    public static bool IsPrivateLanIp(IPAddress address)
    {
        IPAddress ip = UnwrapAddress(address);

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!ip.TryWriteBytes(b, out _))
            {
                return false;
            }

            // 10.0.0.0/8
            if (b[0] == 10)
            {
                return true;
            }

            // 172.16.0.0/12
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            {
                return true;
            }

            // 192.168.0.0/16
            if (b[0] == 192 && b[1] == 168)
            {
                return true;
            }

            // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
            {
                return true;
            }

            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> b = stackalloc byte[16];
            if (!ip.TryWriteBytes(b, out _))
            {
                return false;
            }

            // fc00::/7 (Unique Local Address)
            return (b[0] & 0xFE) == 0xFC;
        }

        return false;
    }

    public static bool IsPublicUnicastIp(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (IsAlwaysForbiddenIp(address))
        {
            return false;
        }

        IPAddress ip = UnwrapAddress(address);
        if (IPAddress.IsLoopback(ip) || IsAlwaysForbiddenIp(ip) || IsPrivateLanIp(ip))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> b = stackalloc byte[16];
            if (!ip.TryWriteBytes(b, out _))
            {
                return false;
            }

            // Global Unicast 2000::/3
            return (b[0] & 0xE0) == 0x20;
        }

        return false;
    }

    private static async ValueTask<Stream> ConnectValidatedAsync(
        SocketsHttpConnectionContext context,
        HardenedModelHttpOptions options,
        CancellationToken cancellationToken)
    {
        string connectHost = context.DnsEndPoint.Host;
        int connectPort = context.DnsEndPoint.Port;
        bool isTargetHttps = string.Equals(options.BaseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool useProxy = options.ExplicitProxyUri is not null
            && options.EndpointClass == ModelEndpointClass.CloudPublic
            && isTargetHttps;
        bool isProxyConnection = useProxy && MatchesProxyEndPoint(context.DnsEndPoint, options.ExplicitProxyUri!);

        // When dialing an HTTPS CloudPublic domain through an HTTP CONNECT or SOCKS5 proxy,
        // delegate target domain DNS resolution to the proxy (essential in DNS-poisoned, Fake-IP,
        // or proxy-only networks). Literal forbidden/private/loopback target IPs and non-HTTPS
        // schemes were already rejected in ValidateAndClassifyBaseUrl, TLS certificate validation
        // protects the upstream server identity, and the proxy host IP itself is validated below.
        bool allowBenchmarkingFakeIp = !isProxyConnection
            && options.EndpointClass == ModelEndpointClass.CloudPublic
            && isTargetHttps
            && !IPAddress.TryParse(connectHost.Trim('[', ']'), out _);

        IPAddress[] rawAddresses = await ResolveHostAddressesAsync(
            connectHost,
            options.DnsResolverOverride,
            cancellationToken).ConfigureAwait(false);

        IPAddress[] validatedAddresses = ValidateResolvedAddresses(
            rawAddresses,
            options.EndpointClass,
            isProxyConnection,
            isProxyConnection ? options.AllowPrivateLanProxy : options.AllowPrivateLanGateway,
            isHttps: isProxyConnection || isTargetHttps,
            allowBenchmarkingFakeIp: allowBenchmarkingFakeIp);

        Exception? lastConnectException = null;
        for (int i = 0; i < validatedAddresses.Length; i++)
        {
            IPAddress ip = validatedAddresses[i];
            var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true,
            };

            try
            {
                await socket.ConnectAsync(new IPEndPoint(ip, connectPort), cancellationToken)
                    .ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                socket.Dispose();
                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                lastConnectException = ex;
            }
        }

        throw new HttpRequestException(
            $"Unable to connect to validated model endpoint '{connectHost}:{connectPort}'.",
            lastConnectException);
    }

    private static async Task<IPAddress[]> ResolveHostAddressesAsync(
        string host,
        Func<string, CancellationToken, Task<IPAddress[]>>? dnsResolverOverride,
        CancellationToken cancellationToken)
    {
        string normalizedHost = host.Trim('[', ']');
        if (IPAddress.TryParse(normalizedHost, out IPAddress? literal))
        {
            return [literal];
        }

        return dnsResolverOverride is not null
            ? await dnsResolverOverride(normalizedHost, cancellationToken).ConfigureAwait(false)
            : await Dns.GetHostAddressesAsync(normalizedHost, cancellationToken).ConfigureAwait(false);
    }

    private static bool MatchesProxyEndPoint(DnsEndPoint endpoint, Uri proxyUri)
    {
        if (endpoint.Port != proxyUri.Port)
        {
            return false;
        }

        string endpointHost = endpoint.Host.Trim('[', ']');
        string proxyHost = proxyUri.DnsSafeHost.Trim('[', ']');
        if (string.Equals(endpointHost, proxyHost, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(endpointHost, out IPAddress? endpointIp)
            && IPAddress.TryParse(proxyHost, out IPAddress? proxyIp))
        {
            return UnwrapAddress(endpointIp).Equals(UnwrapAddress(proxyIp));
        }

        return false;
    }

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex ModelIdRegex();
}
