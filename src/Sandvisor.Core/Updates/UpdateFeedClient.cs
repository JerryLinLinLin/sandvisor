using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Versioning;

namespace Sandvisor.Core.Updates;

public sealed record FeedFetchResult(
    bool NotModified,
    UpdateManifest? Manifest,
    string? ETag);

public sealed record DownloadProgressReport(
    long DownloadedBytes,
    long TotalBytes,
    int Percent);

public sealed record ReleaseNotesFetchResult(
    string? ReleaseNotes,
    DateTimeOffset? PublishedAtUtc);

/// <summary>
/// Ephemeral HTTPS feed &amp; installer downloader for Sandvisor auto-updates.
/// Instantiates and disposes <see cref="SocketsHttpHandler"/> per operation so idle tray memory
/// stays minimal and live user <c>HKCU</c> proxy toggles take effect immediately.
/// </summary>
public sealed partial class UpdateFeedClient
{
    public const string DefaultFeedBaseUrl = "https://jerrylinlinlin.github.io/sandvisor/updates/";
    public const string DefaultReleasesPageUrl = "https://github.com/JerryLinLinLin/sandvisor/releases";
    public const string DefaultReleaseDownloadBaseUrl = "https://github.com/JerryLinLinLin/sandvisor/releases/download/";
    public const string DefaultReleaseTagBaseUrl = "https://github.com/JerryLinLinLin/sandvisor/releases/tag/";
    public const string DefaultReleaseApiBaseUrl = "https://api.github.com/repos/JerryLinLinLin/sandvisor/releases/tags/";

    public const long MaxManifestBytes = 256 * 1024;
    public const long MaxInstallerBytes = 512L * 1024 * 1024;
    private const int MaxRedirects = 5;

    private static readonly string[] s_allowedDownloadHosts =
    [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ];

    private readonly string _feedBaseUrl;
    private readonly string _downloadBaseUrl;
    private readonly string _releaseApiBaseUrl;
    private readonly bool _allowInsecureLoopbackForTesting;
    private readonly Func<HostProxySettingsSnapshot>? _proxySettingsProvider;

    public UpdateFeedClient(
        string? feedBaseUrl = null,
        string? downloadBaseUrl = null,
        bool allowInsecureLoopbackForTesting = false,
        string? releaseApiBaseUrl = null,
        Func<HostProxySettingsSnapshot>? proxySettingsProvider = null)
    {
        _feedBaseUrl = EnsureTrailingSlash(string.IsNullOrWhiteSpace(feedBaseUrl) ? DefaultFeedBaseUrl : feedBaseUrl.Trim());
        _downloadBaseUrl = EnsureTrailingSlash(string.IsNullOrWhiteSpace(downloadBaseUrl) ? DefaultReleaseDownloadBaseUrl : downloadBaseUrl.Trim());
        _releaseApiBaseUrl = EnsureTrailingSlash(string.IsNullOrWhiteSpace(releaseApiBaseUrl) ? DefaultReleaseApiBaseUrl : releaseApiBaseUrl.Trim());
        _allowInsecureLoopbackForTesting = allowInsecureLoopbackForTesting;
        _proxySettingsProvider = proxySettingsProvider;
    }

    public static string BuildReleaseNotesUrl(string verifiedVersion)
    {
        if (!SemVer2.TryParseStrict(verifiedVersion, out SemVer2 parsed))
        {
            return DefaultReleasesPageUrl;
        }

        return $"{DefaultReleaseTagBaseUrl}v{parsed.NormalizedString}";
    }

    public static string BuildExpectedInstallerFileName(string verifiedVersion)
    {
        if (!SemVer2.TryParseStrict(verifiedVersion, out SemVer2 parsed))
        {
            throw new ArgumentException($"Invalid SemVer 2.0.0 version '{verifiedVersion}'.", nameof(verifiedVersion));
        }

        return $"Sandvisor-Setup-{parsed.NormalizedString}-win-x64.exe";
    }

    public Uri BuildManifestUri(UpdateChannel channel)
    {
        string fileName = channel == UpdateChannel.Prerelease ? "prerelease.json" : "stable.json";
        var uri = new Uri(_feedBaseUrl + fileName, UriKind.Absolute);
        ValidateUriAllowed(uri, UriValidationKind.Manifest);
        return uri;
    }

    public Uri BuildInstallerDownloadUri(string verifiedVersion)
    {
        if (!SemVer2.TryParseStrict(verifiedVersion, out SemVer2 parsed))
        {
            throw new ArgumentException($"Invalid SemVer 2.0.0 version '{verifiedVersion}'.", nameof(verifiedVersion));
        }

        string fileName = $"Sandvisor-Setup-{parsed.NormalizedString}-win-x64.exe";
        var uri = new Uri($"{_downloadBaseUrl}v{parsed.NormalizedString}/{fileName}", UriKind.Absolute);
        ValidateUriAllowed(uri, UriValidationKind.Download);
        return uri;
    }

    public Uri BuildReleaseApiUri(string verifiedVersion)
    {
        if (!SemVer2.TryParseStrict(verifiedVersion, out SemVer2 parsed))
        {
            throw new ArgumentException($"Invalid SemVer 2.0.0 version '{verifiedVersion}'.", nameof(verifiedVersion));
        }

        var uri = new Uri($"{_releaseApiBaseUrl}v{parsed.NormalizedString}", UriKind.Absolute);
        ValidateUriAllowed(uri, UriValidationKind.ReleaseApi);
        return uri;
    }

    public async Task<FeedFetchResult> FetchManifestAsync(
        UpdateChannel channel,
        string? previousETag,
        CancellationToken cancellationToken = default)
    {
        Uri manifestUri = BuildManifestUri(channel);

        using HttpClient client = CreateEphemeralHttpClient(TimeSpan.FromSeconds(25));
        using var request = new HttpRequestMessage(HttpMethod.Get, manifestUri);
        if (!string.IsNullOrWhiteSpace(previousETag)
            && EntityTagHeaderValue.TryParse(previousETag.Trim(), out EntityTagHeaderValue? parsedTag))
        {
            request.Headers.IfNoneMatch.Add(parsedTag);
        }

        using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
            client,
            request,
            UriValidationKind.Manifest,
            cancellationToken).ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            return new FeedFetchResult(NotModified: true, Manifest: null, ETag: previousETag);
        }

        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long declaredLength && declaredLength > MaxManifestBytes)
        {
            throw new InvalidDataException($"Update manifest size ({declaredLength} bytes) exceeded maximum allowed limit.");
        }

        byte[] payloadBytes = await ReadBoundedBytesAsync(response.Content, MaxManifestBytes, cancellationToken)
            .ConfigureAwait(false);

        UpdateManifest manifest = JsonSerializer.Deserialize(
                payloadBytes,
                SandvisorUpdateJsonContext.Default.UpdateManifest)
            ?? throw new InvalidDataException("Update manifest JSON deserialized to null.");

        ValidateManifestStructure(manifest, channel);
        string? sanitizedNotes = UpdateReleaseNotesParser.SanitizeRawNotes(manifest.ReleaseNotes);
        if (!string.Equals(sanitizedNotes, manifest.ReleaseNotes, StringComparison.Ordinal))
        {
            manifest = manifest with { ReleaseNotes = sanitizedNotes };
        }

        string? newETag = response.Headers.ETag?.ToString();
        return new FeedFetchResult(NotModified: false, Manifest: manifest, ETag: newETag);
    }

    public async Task<ReleaseNotesFetchResult?> FetchReleaseNotesFallbackAsync(
        string verifiedVersion,
        CancellationToken cancellationToken = default)
    {
        if (!SemVer2.TryParseStrict(verifiedVersion, out SemVer2 parsed))
        {
            return null;
        }

        Uri apiUri = BuildReleaseApiUri(parsed.NormalizedString);

        try
        {
            using HttpClient client = CreateEphemeralHttpClient(TimeSpan.FromSeconds(12));
            using var request = new HttpRequestMessage(HttpMethod.Get, apiUri);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            request.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");

            using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
                client,
                request,
                UriValidationKind.ReleaseApi,
                cancellationToken).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            if (response.Content.Headers.ContentLength is long declaredLength && declaredLength > MaxManifestBytes)
            {
                return null;
            }

            byte[] payloadBytes = await ReadBoundedBytesAsync(response.Content, MaxManifestBytes, cancellationToken)
                .ConfigureAwait(false);

            GitHubReleaseDto? dto = JsonSerializer.Deserialize(
                payloadBytes,
                SandvisorUpdateJsonContext.Default.GitHubReleaseDto);
            if (dto is null)
            {
                return null;
            }

            string? sanitized = UpdateReleaseNotesParser.SanitizeRawNotes(dto.Body);
            return new ReleaseNotesFetchResult(sanitized, dto.PublishedAt);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidDataException or JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    public async Task<string> DownloadInstallerAsync(
        UpdateManifest manifest,
        string destinationTempFilePath,
        IProgress<DownloadProgressReport>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationTempFilePath);

        long expectedSize = manifest.Asset.SizeBytes;
        if (expectedSize <= 0 || expectedSize > MaxInstallerBytes)
        {
            throw new InvalidDataException($"Installer size ({expectedSize} bytes) is outside permitted bounds.");
        }

        Uri downloadUri = BuildInstallerDownloadUri(manifest.Version);
        string? parentDir = Path.GetDirectoryName(Path.GetFullPath(destinationTempFilePath));
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        using HttpClient client = CreateEphemeralHttpClient(TimeSpan.FromMinutes(10));
        using var request = new HttpRequestMessage(HttpMethod.Get, downloadUri);
        using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
            client,
            request,
            UriValidationKind.Download,
            cancellationToken).ConfigureAwait(false);

        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long declaredLength
            && (declaredLength <= 0 || declaredLength > MaxInstallerBytes || declaredLength != expectedSize))
        {
            throw new InvalidDataException(
                $"Installer Content-Length ({declaredLength}) does not match expected size ({expectedSize}).");
        }

        try
        {
            await using Stream networkStream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            await using var fileStream = new FileStream(
                destinationTempFilePath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 81920,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            byte[] buffer = new byte[81920];
            long totalRead = 0;
            int lastReportedPercent = -1;
            long lastReportTickMs = Environment.TickCount64;

            while (true)
            {
                int read = await networkStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > expectedSize || totalRead > MaxInstallerBytes)
                {
                    throw new InvalidDataException("Downloaded installer exceeded expected manifest size.");
                }

                await fileStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                hasher.AppendData(buffer, 0, read);

                int percent = (int)Math.Clamp((totalRead * 100L) / expectedSize, 0, 100);
                long nowMs = Environment.TickCount64;
                if (percent != lastReportedPercent && (nowMs - lastReportTickMs >= 120 || percent == 100))
                {
                    lastReportedPercent = percent;
                    lastReportTickMs = nowMs;
                    progress?.Report(new DownloadProgressReport(totalRead, expectedSize, percent));
                }
            }

            if (totalRead != expectedSize)
            {
                throw new InvalidDataException(
                    $"Incomplete installer download: received {totalRead} bytes, expected {expectedSize} bytes.");
            }

            await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);

            string computedSha256 = Convert.ToHexStringLower(hasher.GetHashAndReset());
            string expectedSha256 = manifest.Asset.Sha256.Trim().ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(
                    System.Text.Encoding.ASCII.GetBytes(computedSha256),
                    System.Text.Encoding.ASCII.GetBytes(expectedSha256)))
            {
                throw new InvalidDataException("Downloaded installer SHA-256 hash did not match manifest.");
            }

            progress?.Report(new DownloadProgressReport(expectedSize, expectedSize, 100));
            return computedSha256;
        }
        catch
        {
            TryDeleteFileBestEffort(destinationTempFilePath);
            throw;
        }
    }

    public static long TryGetAvailableDiskFreeBytes(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return -1;
        }

        try
        {
            string fullPath = Path.GetFullPath(directoryPath);
            string? target = Directory.Exists(fullPath) ? fullPath : Path.GetPathRoot(fullPath);
            if (string.IsNullOrWhiteSpace(target))
            {
                return -1;
            }

            return Kernel32.GetDiskFreeSpaceExW(target, out ulong freeBytesAvailable, out _, out _)
                ? (long)Math.Min(freeBytesAvailable, long.MaxValue)
                : -1;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return -1;
        }
    }

    private static void ValidateManifestStructure(UpdateManifest manifest, UpdateChannel requestedChannel)
    {
        if (manifest.SchemaVersion != 1)
        {
            throw new InvalidDataException($"Unsupported update manifest schemaVersion '{manifest.SchemaVersion}'.");
        }

        string expectedChannelName = requestedChannel == UpdateChannel.Prerelease ? "prerelease" : "stable";
        if (!string.Equals(manifest.Channel?.Trim(), expectedChannelName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Update manifest channel '{manifest.Channel}' did not match requested channel '{expectedChannelName}'.");
        }

        if (!SemVer2.TryParseStrict(manifest.Version, out SemVer2 parsedVersion))
        {
            throw new InvalidDataException($"Update manifest version '{manifest.Version}' is not valid SemVer 2.0.0.");
        }

        if (requestedChannel == UpdateChannel.Stable && parsedVersion.IsPrerelease)
        {
            throw new InvalidDataException(
                $"Stable update manifest unexpectedly listed pre-release version '{parsedVersion}'.");
        }

        if (manifest.Asset is null)
        {
            throw new InvalidDataException("Update manifest is missing asset metadata.");
        }

        string expectedFileName = BuildExpectedInstallerFileName(parsedVersion.NormalizedString);
        if (!string.Equals(manifest.Asset.FileName?.Trim(), expectedFileName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Update manifest asset fileName '{manifest.Asset.FileName}' did not match expected '{expectedFileName}'.");
        }

        if (manifest.Asset.SizeBytes <= 0 || manifest.Asset.SizeBytes > MaxInstallerBytes)
        {
            throw new InvalidDataException($"Update manifest asset size ({manifest.Asset.SizeBytes}) is invalid.");
        }

        string sha = (manifest.Asset.Sha256 ?? string.Empty).Trim();
        if (sha.Length != 64 || !IsLowerOrUpperHex(sha))
        {
            throw new InvalidDataException("Update manifest asset sha256 is malformed.");
        }
    }

    private static bool IsLowerOrUpperHex(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex)
            {
                return false;
            }
        }

        return true;
    }

    private enum UriValidationKind
    {
        Manifest = 0,
        Download = 1,
        ReleaseApi = 2,
    }

    private async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(
        HttpClient client,
        HttpRequestMessage initialRequest,
        UriValidationKind kind,
        CancellationToken cancellationToken)
    {
        HttpRequestMessage currentRequest = initialRequest;
        bool ownsCurrentRequest = false;

        try
        {
            for (int hop = 0; hop <= MaxRedirects; hop++)
            {
                ValidateUriAllowed(currentRequest.RequestUri!, kind);

                HttpResponseMessage response = await client.SendAsync(
                    currentRequest,
                    HttpCompletionOption.ResponseHeadersRead,
                    cancellationToken).ConfigureAwait(false);

                if (IsRedirectStatusCode(response.StatusCode) && response.Headers.Location is Uri location)
                {
                    Uri nextUri = location.IsAbsoluteUri
                        ? location
                        : new Uri(currentRequest.RequestUri!, location);

                    response.Dispose();
                    ValidateUriAllowed(nextUri, kind);

                    if (hop == MaxRedirects)
                    {
                        throw new HttpRequestException("Too many HTTP redirects while fetching update resource.");
                    }

                    if (ownsCurrentRequest)
                    {
                        currentRequest.Dispose();
                    }

                    currentRequest = new HttpRequestMessage(HttpMethod.Get, nextUri);
                    if (kind == UriValidationKind.ReleaseApi)
                    {
                        currentRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                        currentRequest.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
                    }

                    ownsCurrentRequest = true;
                    continue;
                }

                return response;
            }

            throw new HttpRequestException("Redirect resolution terminated unexpectedly.");
        }
        finally
        {
            if (ownsCurrentRequest)
            {
                currentRequest.Dispose();
            }
        }
    }

    private void ValidateUriAllowed(Uri uri, UriValidationKind kind)
    {
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidOperationException("Update URI must not contain user credentials.");
        }

        if (_allowInsecureLoopbackForTesting && uri.IsLoopback && uri.Scheme is "http" or "https")
        {
            return;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Update URI '{uri}' must use HTTPS.");
        }

        if (!uri.IsDefaultPort)
        {
            throw new InvalidOperationException($"Update URI '{uri}' must use the default HTTPS port.");
        }

        if (kind == UriValidationKind.Manifest)
        {
            Uri expectedFeedBase = new(_feedBaseUrl, UriKind.Absolute);
            if (!string.Equals(uri.Host, expectedFeedBase.Host, StringComparison.OrdinalIgnoreCase)
                || !uri.AbsolutePath.StartsWith(expectedFeedBase.AbsolutePath, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Manifest URI '{uri}' is outside the allowed update feed host/path.");
            }

            return;
        }

        if (kind == UriValidationKind.ReleaseApi)
        {
            Uri expectedApiBase = new(_releaseApiBaseUrl, UriKind.Absolute);
            if (!string.Equals(uri.Host, expectedApiBase.Host, StringComparison.OrdinalIgnoreCase)
                || !uri.AbsolutePath.StartsWith(expectedApiBase.AbsolutePath, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Release notes API URI '{uri}' is outside the allowed GitHub Releases API path.");
            }

            return;
        }

        for (int i = 0; i < s_allowedDownloadHosts.Length; i++)
        {
            if (string.Equals(uri.Host, s_allowedDownloadHosts[i], StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase)
                    && !uri.AbsolutePath.StartsWith("/JerryLinLinLin/sandvisor/releases/download/", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"GitHub download URI '{uri}' is outside the Sandvisor repository path.");
                }

                return;
            }
        }

        throw new InvalidOperationException($"Download host '{uri.Host}' is not in the Sandvisor update host allowlist.");
    }

    private HttpClient CreateEphemeralHttpClient(TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            PooledConnectionLifetime = TimeSpan.FromSeconds(15),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(10),
            MaxConnectionsPerServer = 2,
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            },
        };
        SandvisorHostWebProxy.ConfigureUserProxy(handler, _proxySettingsProvider);

        var client = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout,
        };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Sandvisor-Updater", "1.0"));
        return client;
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(
        HttpContent content,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buffer = new byte[8192];
        long total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException($"Response body exceeded maximum allowed size ({maxBytes} bytes).");
            }

            ms.Write(buffer, 0, read);
        }

        return ms.ToArray();
    }

    private static bool IsRedirectStatusCode(HttpStatusCode statusCode)
    {
        return statusCode is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;
    }

    private static string EnsureTrailingSlash(string value)
    {
        return value.EndsWith('/') ? value : value + "/";
    }

    private static void TryDeleteFileBestEffort(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
