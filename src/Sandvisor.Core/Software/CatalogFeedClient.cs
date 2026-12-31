using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Core.Software;

public sealed record CatalogFetchResult(
    bool FromNetwork,
    bool NotModified,
    SoftwareCatalogManifest Manifest,
    string? ETag);

/// <summary>
/// Ephemeral HTTPS client for fetching Sandvisor's curated software catalog manifest and
/// SHA-256-verified 64x64 real application icons hosted on <c>gh-pages</c>, as well as pinned
/// Microsoft WinGet offline bootstrap packages. Runs in the standard desktop user context so
/// live <c>HKCU</c> proxy settings take effect immediately.
/// </summary>
public sealed class CatalogFeedClient
{
    public const string DefaultCatalogBaseUrl = "https://jerrylinlinlin.github.io/sandvisor/catalog/v2/";
    public const string ManifestFileName = "manifest.json";
    public const string CachedManifestFileName = "manifest-v2.json";
    public const string CachedEtagFileName = "manifest-v2.etag";
    public const int CurrentSchemaVersion = CuratedSoftwareCatalogDefaults.CurrentSchemaVersion;
    public const long MaxManifestBytes = 2L * 1024 * 1024;
    public const long MaxIconBytes = 64 * 1024;
    public const int MaxStoreIconDimension = 128;
    public const long MaxBootstrapPackageBytes = 128L * 1024 * 1024;
    private const int MaxRedirects = 5;

    private static readonly string[] s_allowedBootstrapHosts =
    [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "aka.ms",
        "cdn.winget.microsoft.com",
        "download.microsoft.com",
    ];

    private readonly string _catalogBaseUrl;
    private readonly string _cacheDirectory;
    private readonly bool _allowInsecureLoopbackForTesting;
    private readonly Func<HostProxySettingsSnapshot>? _proxySettingsProvider;

    public CatalogFeedClient(
        string? catalogBaseUrl = null,
        string? cacheDirectory = null,
        bool allowInsecureLoopbackForTesting = false,
        Func<HostProxySettingsSnapshot>? proxySettingsProvider = null)
    {
        _catalogBaseUrl = EnsureTrailingSlash(
            string.IsNullOrWhiteSpace(catalogBaseUrl) ? DefaultCatalogBaseUrl : catalogBaseUrl.Trim());
        _cacheDirectory = string.IsNullOrWhiteSpace(cacheDirectory)
            ? GetDefaultUserCacheDirectory()
            : Path.GetFullPath(cacheDirectory);
        _allowInsecureLoopbackForTesting = allowInsecureLoopbackForTesting;
        _proxySettingsProvider = proxySettingsProvider;
    }

    public string CacheDirectory => _cacheDirectory;

    public string IconsCacheDirectory => Path.Combine(_cacheDirectory, "store-icons");

    public string LearnedIconsCacheDirectory => Path.Combine(_cacheDirectory, "learned-icons");

    public string BootstrapCacheDirectory => Path.Combine(_cacheDirectory, "winget-bootstrap");

    public static bool IsValidSha256Hex(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        ReadOnlySpan<char> span = value.AsSpan().Trim();
        if (span.Length != 64)
        {
            return false;
        }

        for (int i = 0; i < span.Length; i++)
        {
            if (!char.IsAsciiHexDigit(span[i]))
            {
                return false;
            }
        }

        return true;
    }

    public static bool IsReparsePoint(string path)
    {
        try
        {
            if (!File.Exists(path) && !Directory.Exists(path))
            {
                return false;
            }

            FileAttributes attrs = File.GetAttributes(path);
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return true;
        }
    }

    public static string GetDefaultUserCacheDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "Sandvisor", "Cache", "StoreCatalog");
    }

    public SoftwareCatalogManifest LoadCachedOrDefaultManifest(out string? cachedETag)
    {
        cachedETag = null;
        if (IsReparsePoint(_cacheDirectory))
        {
            return CuratedSoftwareCatalogDefaults.CreateFallbackManifest();
        }

        string manifestPath = Path.Combine(_cacheDirectory, CachedManifestFileName);
        string etagPath = Path.Combine(_cacheDirectory, CachedEtagFileName);

        try
        {
            if (File.Exists(manifestPath) && !IsReparsePoint(manifestPath))
            {
                var manifestInfo = new FileInfo(manifestPath);
                if (manifestInfo.Length > 0 && manifestInfo.Length <= MaxManifestBytes)
                {
                    byte[] bytes = File.ReadAllBytes(manifestPath);
                    SoftwareCatalogManifest? parsed = JsonSerializer.Deserialize(
                        bytes,
                        SandvisorCatalogJsonContext.Default.SoftwareCatalogManifest);
                    if (parsed is not null)
                    {
                        ValidateManifest(parsed);
                        if (File.Exists(etagPath) && !IsReparsePoint(etagPath))
                        {
                            var etagInfo = new FileInfo(etagPath);
                            if (etagInfo.Length > 0 && etagInfo.Length <= 512)
                            {
                                string rawTag = File.ReadAllText(etagPath).Trim();
                                if (!string.IsNullOrWhiteSpace(rawTag))
                                {
                                    cachedETag = rawTag;
                                }
                            }
                        }

                        return parsed;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            // Fall through to built-in baseline if local cache is unreadable or corrupted.
        }

        cachedETag = null;
        return CuratedSoftwareCatalogDefaults.CreateFallbackManifest();
    }

    public async Task<CatalogFetchResult> FetchManifestAsync(
        string? previousETag = null,
        bool bypassETag = false,
        CancellationToken cancellationToken = default)
    {
        SoftwareCatalogManifest fallback = LoadCachedOrDefaultManifest(out string? diskETag);
        string? effectiveETag = bypassETag
            ? null
            : (!string.IsNullOrWhiteSpace(previousETag) ? previousETag : diskETag);

        Uri manifestUri = BuildCatalogUri(ManifestFileName);
        using HttpClient client = CreateEphemeralHttpClient(TimeSpan.FromSeconds(20));
        using var request = CreateGetRequest(manifestUri);
        if (!string.IsNullOrWhiteSpace(effectiveETag)
            && EntityTagHeaderValue.TryParse(effectiveETag.Trim(), out EntityTagHeaderValue? parsedTag))
        {
            request.Headers.IfNoneMatch.Add(parsedTag);
        }

        using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
            client,
            request,
            allowBootstrapHosts: false,
            cancellationToken).ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            return new CatalogFetchResult(FromNetwork: true, NotModified: true, Manifest: fallback, ETag: effectiveETag);
        }

        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long declaredLength && declaredLength > MaxManifestBytes)
        {
            throw new InvalidDataException($"Catalog manifest size ({declaredLength} bytes) exceeded allowed limit.");
        }

        byte[] payload = await ReadBoundedBytesAsync(response.Content, MaxManifestBytes, cancellationToken)
            .ConfigureAwait(false);

        SoftwareCatalogManifest manifest = JsonSerializer.Deserialize(
                payload,
                SandvisorCatalogJsonContext.Default.SoftwareCatalogManifest)
            ?? throw new InvalidDataException("Catalog manifest deserialized to null.");

        ValidateManifest(manifest);

        string? newETag = response.Headers.ETag?.ToString();
        PersistManifestAtomically(payload, newETag);
        return new CatalogFetchResult(FromNetwork: true, NotModified: false, Manifest: manifest, ETag: newETag);
    }

    public string? TryGetCachedIconPath(string iconKey, string? expectedSha256 = null)
    {
        string safeKey = WingetIdValidator.SanitizeIconKey(iconKey);
        if (string.IsNullOrEmpty(safeKey) || !IsValidSha256Hex(expectedSha256))
        {
            return null;
        }

        if (IsReparsePoint(_cacheDirectory) || IsReparsePoint(IconsCacheDirectory))
        {
            return null;
        }

        string iconPath = Path.Combine(IconsCacheDirectory, $"{safeKey}.png");
        if (!File.Exists(iconPath) || IsReparsePoint(iconPath))
        {
            return null;
        }

        if (!VerifyCachedIconFile(iconPath, expectedSha256!))
        {
            return null;
        }

        return iconPath;
    }

    public HttpClient CreateBatchHttpClient() => CreateEphemeralHttpClient(TimeSpan.FromSeconds(15));

    public Task<string?> EnsureIconCachedAsync(
        SoftwareCatalogEntry entry,
        CancellationToken cancellationToken = default)
        => EnsureIconCachedAsync(entry, sharedClient: null, cancellationToken);

    public async Task<string?> EnsureIconCachedAsync(
        SoftwareCatalogEntry entry,
        HttpClient? sharedClient,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        string safeKey = WingetIdValidator.SanitizeIconKey(entry.IconKey);
        if (string.IsNullOrEmpty(safeKey)
            || string.IsNullOrWhiteSpace(entry.IconRelativePath)
            || !IsValidSha256Hex(entry.IconSha256))
        {
            return null;
        }

        string normalizedSha = entry.IconSha256!.Trim().ToLowerInvariant();
        string? existing = TryGetCachedIconPath(safeKey, normalizedSha);
        if (existing is not null)
        {
            return existing;
        }

        string relativePath = entry.IconRelativePath.Trim().TrimStart('/');
        if (relativePath.Contains("..", StringComparison.Ordinal)
            || relativePath.Contains('\\', StringComparison.Ordinal)
            || !relativePath.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        Uri iconUri = BuildCatalogUri(relativePath);
        HttpClient? ownedClient = sharedClient is null ? CreateEphemeralHttpClient(TimeSpan.FromSeconds(15)) : null;
        HttpClient client = sharedClient ?? ownedClient!;
        try
        {
            using var request = CreateGetRequest(iconUri);
            using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
                client,
                request,
                allowBootstrapHosts: false,
                cancellationToken).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            if (response.Content.Headers.ContentLength is long declaredLength && declaredLength > MaxIconBytes)
            {
                return null;
            }

            byte[] iconBytes = await ReadBoundedBytesAsync(response.Content, MaxIconBytes, cancellationToken)
                .ConfigureAwait(false);

            if (!PngHeaderValidator.IsValidPng(iconBytes, maxBytes: (int)MaxIconBytes, maxDimension: MaxStoreIconDimension))
            {
                return null;
            }

            string actualSha = Convert.ToHexStringLower(SHA256.HashData(iconBytes));
            if (!string.Equals(actualSha, normalizedSha, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            if (IsReparsePoint(_cacheDirectory))
            {
                return null;
            }

            Directory.CreateDirectory(IconsCacheDirectory);
            if (IsReparsePoint(IconsCacheDirectory))
            {
                return null;
            }

            string finalPath = Path.Combine(IconsCacheDirectory, $"{safeKey}.png");
            if (IsReparsePoint(finalPath))
            {
                return null;
            }

            string tempPath = finalPath + $".{Guid.NewGuid():N}.tmp";
            try
            {
                await File.WriteAllBytesAsync(tempPath, iconBytes, cancellationToken).ConfigureAwait(false);
                if (IsReparsePoint(IconsCacheDirectory) || IsReparsePoint(finalPath))
                {
                    return null;
                }

                File.Move(tempPath, finalPath, overwrite: true);
                return finalPath;
            }
            finally
            {
                TryDeleteBestEffort(tempPath);
            }
        }
        finally
        {
            ownedClient?.Dispose();
        }
    }

    public async Task<string> EnsureBootstrapAssetCachedAsync(
        SoftwareCatalogBootstrapAsset asset,
        bool requireMicrosoftSignature = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(asset);

        string fileName = asset.FileName.Trim();
        if (!WingetIdValidator.IsSafeBootstrapFileName(fileName))
        {
            throw new InvalidDataException($"Unsupported bootstrap asset file name '{asset.FileName}'.");
        }

        if (!IsValidSha256Hex(asset.Sha256))
        {
            throw new InvalidDataException($"Bootstrap asset '{fileName}' must declare a 64-char hex SHA-256 hash.");
        }

        if (asset.SizeBytes <= 0 || asset.SizeBytes > MaxBootstrapPackageBytes)
        {
            throw new InvalidDataException($"Bootstrap asset '{fileName}' size ({asset.SizeBytes}) is out of bounds.");
        }

        if (IsReparsePoint(_cacheDirectory))
        {
            throw new IOException($"Catalog cache directory '{_cacheDirectory}' is a reparse point.");
        }

        Directory.CreateDirectory(BootstrapCacheDirectory);
        if (IsReparsePoint(BootstrapCacheDirectory))
        {
            throw new IOException($"Bootstrap cache directory '{BootstrapCacheDirectory}' is a reparse point.");
        }

        string finalPath = Path.Combine(BootstrapCacheDirectory, fileName);
        if (IsReparsePoint(finalPath))
        {
            throw new IOException($"Bootstrap asset path '{finalPath}' is a reparse point.");
        }

        if (File.Exists(finalPath) && VerifyFileSha256(finalPath, asset.Sha256))
        {
            if (!requireMicrosoftSignature || IsVerifiedMicrosoftPackage(finalPath))
            {
                return finalPath;
            }

            TryDeleteBestEffort(finalPath);
        }

        Uri assetUri = new(asset.Url.Trim(), UriKind.Absolute);
        ValidateUriAllowed(assetUri, allowBootstrapHosts: true);

        // Preserve package extension on temp file so WinVerifyTrust (AppxSip.dll) can verify MSIX/Appx signatures.
        string extension = Path.GetExtension(fileName);
        string tempPath = Path.Combine(BootstrapCacheDirectory, $"{Path.GetFileNameWithoutExtension(fileName)}.{Guid.NewGuid():N}{extension}");

        using HttpClient client = CreateEphemeralHttpClient(TimeSpan.FromMinutes(5));
        using var request = new HttpRequestMessage(HttpMethod.Get, assetUri);
        using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
            client,
            request,
            allowBootstrapHosts: true,
            cancellationToken).ConfigureAwait(false);

        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long declared && declared > MaxBootstrapPackageBytes)
        {
            throw new InvalidDataException($"Bootstrap asset '{fileName}' Content-Length ({declared}) exceeded limit.");
        }

        try
        {
            await using Stream netStream = await response.Content.ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            await using var fileStream = new FileStream(
                tempPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 81920,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            byte[] buffer = new byte[81920];
            long totalRead = 0;
            while (true)
            {
                int read = await netStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
                if (totalRead > MaxBootstrapPackageBytes)
                {
                    throw new InvalidDataException($"Bootstrap asset '{fileName}' exceeded maximum download size.");
                }

                hasher.AppendData(buffer, 0, read);
                await fileStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }

            await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
            fileStream.Close();

            string actualSha = Convert.ToHexStringLower(hasher.GetHashAndReset());
            if (!string.Equals(actualSha, asset.Sha256.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    $"Bootstrap asset '{fileName}' SHA-256 mismatch (expected '{asset.Sha256}', actual '{actualSha}').");
            }

            if (requireMicrosoftSignature && !IsVerifiedMicrosoftPackage(tempPath))
            {
                throw new InvalidDataException(
                    $"Bootstrap asset '{fileName}' failed Microsoft Authenticode signature verification.");
            }

            if (IsReparsePoint(BootstrapCacheDirectory) || IsReparsePoint(finalPath))
            {
                throw new IOException($"Bootstrap asset destination '{finalPath}' is a reparse point.");
            }

            File.Move(tempPath, finalPath, overwrite: true);
            return finalPath;
        }
        finally
        {
            TryDeleteBestEffort(tempPath);
        }
    }

    public static bool IsVerifiedMicrosoftPackage(string filePath)
    {
        SignerIdentity? identity = AuthenticodeVerifier.TryGetVerifiedSignerIdentity(filePath);
        if (identity is null)
        {
            return false;
        }

        string? subjectOrg = AuthenticodeVerifier.ExtractDistinguishedNameAttribute(identity.NormalizedSubject, "O");
        string? subjectCn = AuthenticodeVerifier.ExtractDistinguishedNameAttribute(identity.NormalizedSubject, "CN");
        bool validSubject = string.Equals(subjectOrg, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrWhiteSpace(subjectCn)
            && subjectCn.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
        bool validIssuer = string.Equals(identity.IssuerOrganization, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase);
        return validSubject && validIssuer;
    }

    private Uri BuildCatalogUri(string relativePath)
    {
        var uri = new Uri(_catalogBaseUrl + relativePath, UriKind.Absolute);
        ValidateUriAllowed(uri, allowBootstrapHosts: false);
        return uri;
    }

    private void ValidateUriAllowed(Uri uri, bool allowBootstrapHosts)
    {
        if (_allowInsecureLoopbackForTesting
            && uri.IsLoopback
            && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
        {
            return;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Catalog URL '{uri}' must use HTTPS.");
        }

        Uri baseUri = new(_catalogBaseUrl, UriKind.Absolute);
        if (string.Equals(uri.Host, baseUri.Host, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (allowBootstrapHosts)
        {
            for (int i = 0; i < s_allowedBootstrapHosts.Length; i++)
            {
                if (string.Equals(uri.Host, s_allowedBootstrapHosts[i], StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
        }

        throw new InvalidOperationException($"Host '{uri.Host}' is not permitted for software catalog downloads.");
    }

    private async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(
        HttpClient client,
        HttpRequestMessage initialRequest,
        bool allowBootstrapHosts,
        CancellationToken cancellationToken)
    {
        HttpRequestMessage currentRequest = initialRequest;
        for (int redirectCount = 0; redirectCount <= MaxRedirects; redirectCount++)
        {
            HttpResponseMessage response = await client
                .SendAsync(currentRequest, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);

            if (!IsRedirectStatus(response.StatusCode))
            {
                if (!ReferenceEquals(currentRequest, initialRequest))
                {
                    currentRequest.Dispose();
                }

                return response;
            }

            Uri? location = response.Headers.Location;
            Uri? baseUri = currentRequest.RequestUri;
            response.Dispose();

            if (!ReferenceEquals(currentRequest, initialRequest))
            {
                currentRequest.Dispose();
            }

            if (location is null || baseUri is null)
            {
                throw new HttpRequestException("Redirect response missing Location header.");
            }

            Uri nextUri = location.IsAbsoluteUri ? location : new Uri(baseUri, location);
            ValidateUriAllowed(nextUri, allowBootstrapHosts);
            currentRequest = CreateGetRequest(nextUri);
        }

        throw new HttpRequestException("Exceeded maximum redirect hops while fetching catalog resource.");
    }

    private static HttpRequestMessage CreateGetRequest(Uri uri) => new(HttpMethod.Get, uri)
    {
        Version = HttpVersion.Version20,
        VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
    };

    private HttpClient CreateEphemeralHttpClient(TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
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
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Sandvisor", "1.0"));
        return client;
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(
        HttpContent content,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buffer = new byte[16384];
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
                throw new InvalidDataException($"Payload exceeded maximum allowed limit of {maxBytes} bytes.");
            }

            ms.Write(buffer, 0, read);
        }

        return ms.ToArray();
    }

    private static void ValidateManifest(SoftwareCatalogManifest manifest)
    {
        if (manifest.SchemaVersion < CurrentSchemaVersion || manifest.Entries is null || manifest.Entries.Count == 0)
        {
            throw new InvalidDataException(
                $"Catalog manifest schema version ({manifest.SchemaVersion}) is older than required v{CurrentSchemaVersion} or contains no entries.");
        }

        for (int i = 0; i < manifest.Entries.Count; i++)
        {
            SoftwareCatalogEntry entry = manifest.Entries[i];
            if (!WingetIdValidator.IsValid(entry.WingetId))
            {
                throw new InvalidDataException($"Catalog entry contains invalid WinGet ID '{entry.WingetId}'.");
            }
        }
    }

    private void PersistManifestAtomically(byte[] payload, string? etag)
    {
        string? tempPath = null;
        string? etagTemp = null;
        try
        {
            if (IsReparsePoint(_cacheDirectory))
            {
                return;
            }

            Directory.CreateDirectory(_cacheDirectory);
            if (IsReparsePoint(_cacheDirectory))
            {
                return;
            }

            string manifestPath = Path.Combine(_cacheDirectory, CachedManifestFileName);
            string etagPath = Path.Combine(_cacheDirectory, CachedEtagFileName);
            if (IsReparsePoint(manifestPath) || IsReparsePoint(etagPath))
            {
                return;
            }

            tempPath = manifestPath + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllBytes(tempPath, payload);
            File.Move(tempPath, manifestPath, overwrite: true);
            tempPath = null;

            if (!string.IsNullOrWhiteSpace(etag))
            {
                etagTemp = etagPath + $".{Guid.NewGuid():N}.tmp";
                File.WriteAllText(etagTemp, etag.Trim());
                File.Move(etagTemp, etagPath, overwrite: true);
                etagTemp = null;
            }
            else
            {
                TryDeleteBestEffort(etagPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort cache write; caller still has in-memory manifest.
        }
        finally
        {
            if (tempPath is not null)
            {
                TryDeleteBestEffort(tempPath);
            }

            if (etagTemp is not null)
            {
                TryDeleteBestEffort(etagTemp);
            }
        }
    }

    private static bool VerifyCachedIconFile(string path, string expectedSha256)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length <= 0 || info.Length > MaxIconBytes)
            {
                return false;
            }

            byte[] bytes = File.ReadAllBytes(path);
            if (!PngHeaderValidator.IsValidPng(bytes, maxBytes: (int)MaxIconBytes, maxDimension: MaxStoreIconDimension))
            {
                return false;
            }

            string actual = Convert.ToHexStringLower(SHA256.HashData(bytes));
            return string.Equals(actual, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool VerifyFileSha256(string path, string expectedSha256)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            string actual = Convert.ToHexStringLower(SHA256.HashData(stream));
            return string.Equals(actual, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool IsRedirectStatus(HttpStatusCode statusCode)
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

    private static void TryDeleteBestEffort(string path)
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
            // Best-effort temp cleanup.
        }
    }
}
