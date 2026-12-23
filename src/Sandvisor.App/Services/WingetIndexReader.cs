using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

namespace Sandvisor.App.Services;

/// <summary>
/// Host-side, zero-VM-boot WinGet community repository SQLite index reader.
/// Lazily initializes SQLite only inside the <c>--ui</c> process (never on the zero-Avalonia tray daemon),
/// downloads Microsoft's signed <c>source2.msix</c> with strict host allowlisting, Authenticode verification,
/// and ZIP-bomb extraction caps, and queries <c>Public/index.db</c> read-only across both WinGet v2 and v1 schemas.
/// </summary>
public sealed class WingetIndexReader : IDisposable
{
    public const string DefaultSourceMsixUrl = "https://cdn.winget.microsoft.com/cache/source2.msix";
    public const long MaxMsixDownloadBytes = 128L * 1024 * 1024;
    public const long MaxExtractedDbBytes = 256L * 1024 * 1024;
    private const int MaxRedirects = 5;
    private const string IndexDbEntryPath = "Public/index.db";
    private const string CachedDbFileName = "index.db";
    private const string CachedEtagFileName = "source2.etag";
    private static readonly TimeSpan s_defaultCacheTtl = TimeSpan.FromHours(24);
    private static readonly Lock s_sqliteInitLock = new();
    private static bool s_sqliteInitialized;

    private readonly string _sourceMsixUrl;
    private readonly string _cacheDirectory;
    private readonly bool _requireMicrosoftSignature;
    private readonly bool _allowInsecureLoopbackForTesting;
    private readonly SemaphoreSlim _syncGate = new(1, 1);
    private int _disposed;

    public WingetIndexReader(
        string? sourceMsixUrl = null,
        string? cacheDirectory = null,
        bool requireMicrosoftSignature = true,
        bool allowInsecureLoopbackForTesting = false)
    {
        _sourceMsixUrl = string.IsNullOrWhiteSpace(sourceMsixUrl)
            ? DefaultSourceMsixUrl
            : sourceMsixUrl.Trim();
        _cacheDirectory = string.IsNullOrWhiteSpace(cacheDirectory)
            ? GetDefaultCacheDirectory()
            : Path.GetFullPath(cacheDirectory);
        _requireMicrosoftSignature = requireMicrosoftSignature;
        _allowInsecureLoopbackForTesting = allowInsecureLoopbackForTesting;
    }

    public string IndexDbPath => Path.Combine(_cacheDirectory, CachedDbFileName);

    public bool HasCachedIndex => File.Exists(IndexDbPath);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _syncGate.Dispose();
    }

    public static string GetDefaultCacheDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "Sandvisor", "Cache", "WingetIndex");
    }

    public async Task<bool> EnsureIndexAvailableAsync(
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return false;
        }

        bool entered = false;
        try
        {
            await _syncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            entered = true;
            if (Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }

            if (!forceRefresh && IsCacheFresh())
            {
                return true;
            }

            try
            {
                await DownloadAndExtractIndexLockedAsync(cancellationToken).ConfigureAwait(false);
                return File.Exists(IndexDbPath);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or InvalidDataException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                // Graceful offline degradation: keep querying existing cached index.db if present.
                return File.Exists(IndexDbPath);
            }
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        finally
        {
            if (entered)
            {
                try
                {
                    _syncGate.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
    }

    public async Task<IReadOnlyList<WingetCommunityPackage>> SearchAsync(
        string query,
        int maxResults = 15,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return [];
        }

        bool ready = await EnsureIndexAvailableAsync(forceRefresh: false, cancellationToken).ConfigureAwait(false);
        if (!ready)
        {
            return [];
        }

        string trimmed = query.Trim();
        int clampedMax = Math.Clamp(maxResults, 1, 50);

        return await Task.Run(
            () => QuerySearchSync(IndexDbPath, trimmed, clampedMax, cancellationToken),
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyDictionary<string, string>> LookupLatestVersionsAsync(
        IReadOnlyCollection<string> wingetIds,
        bool forceRefresh = false,
        CancellationToken cancellationToken = default)
    {
        if (wingetIds is null || wingetIds.Count == 0)
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        List<string> validIds = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in wingetIds)
        {
            if (WingetIdValidator.TryNormalize(raw, out string normalized) && seen.Add(normalized))
            {
                validIds.Add(normalized);
            }
        }

        if (validIds.Count == 0)
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        bool ready = await EnsureIndexAvailableAsync(forceRefresh, cancellationToken).ConfigureAwait(false);
        if (!ready)
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        return await Task.Run(
            () => QueryLatestVersionsSync(IndexDbPath, validIds, cancellationToken),
            cancellationToken).ConfigureAwait(false);
    }

    internal static IReadOnlyList<WingetCommunityPackage> QuerySearchSync(
        string dbPath,
        string query,
        int maxResults,
        CancellationToken cancellationToken = default)
    {
        EnsureSqliteInitialized();
        using SqliteConnection connection = OpenReadOnlyConnection(dbPath);
        IndexSchemaKind schema = DetectSchemaKind(connection);
        if (schema == IndexSchemaKind.Unknown)
        {
            return [];
        }

        return schema == IndexSchemaKind.V2Packages
            ? SearchV2(connection, query, maxResults, cancellationToken)
            : SearchV1(connection, query, maxResults, cancellationToken);
    }

    internal static IReadOnlyDictionary<string, string> QueryLatestVersionsSync(
        string dbPath,
        IReadOnlyList<string> validIds,
        CancellationToken cancellationToken = default)
    {
        EnsureSqliteInitialized();
        var results = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using SqliteConnection connection = OpenReadOnlyConnection(dbPath);
        IndexSchemaKind schema = DetectSchemaKind(connection);
        if (schema == IndexSchemaKind.Unknown)
        {
            return results;
        }

        if (schema == IndexSchemaKind.V2Packages)
        {
            LookupVersionsV2(connection, validIds, results, cancellationToken);
        }
        else
        {
            LookupVersionsV1(connection, validIds, results, cancellationToken);
        }

        return results;
    }

    private enum IndexSchemaKind
    {
        Unknown = 0,
        V1Manifest = 1,
        V2Packages = 2,
    }

    private static void EnsureSqliteInitialized()
    {
        if (Volatile.Read(ref s_sqliteInitialized))
        {
            return;
        }

        lock (s_sqliteInitLock)
        {
            if (!s_sqliteInitialized)
            {
                SQLitePCL.Batteries_V2.Init();
                Volatile.Write(ref s_sqliteInitialized, true);
            }
        }
    }

    private static SqliteConnection OpenReadOnlyConnection(string dbPath)
    {
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        };
        var connection = new SqliteConnection(builder.ToString());
        connection.Open();
        using SqliteCommand pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA query_only = ON;";
        pragma.ExecuteNonQuery();
        return connection;
    }

    private static IndexSchemaKind DetectSchemaKind(SqliteConnection connection)
    {
        var tables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (SqliteCommand cmd = connection.CreateCommand())
        {
            cmd.CommandText = "SELECT name FROM sqlite_master WHERE type = 'table';";
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (!reader.IsDBNull(0))
                {
                    tables.Add(reader.GetString(0));
                }
            }
        }

        if (tables.Contains("packages"))
        {
            return IndexSchemaKind.V2Packages;
        }

        if (tables.Contains("manifest")
            && tables.Contains("ids")
            && tables.Contains("names")
            && tables.Contains("versions"))
        {
            return IndexSchemaKind.V1Manifest;
        }

        return IndexSchemaKind.Unknown;
    }

    private static List<WingetCommunityPackage> SearchV2(
        SqliteConnection connection,
        string query,
        int maxResults,
        CancellationToken cancellationToken)
    {
        HashSet<string> columns = GetTableColumns(connection, "packages");
        bool hasLatestVersion = columns.Contains("latest_version");
        bool hasVersion = columns.Contains("version");
        bool hasPublisher = columns.Contains("publisher");
        bool hasMoniker = columns.Contains("moniker");
        string versionCol = hasLatestVersion ? "latest_version" : (hasVersion ? "version" : "NULL");
        string publisherCol = hasPublisher ? "publisher" : "NULL";
        string monikerCol = hasMoniker ? "moniker" : "NULL";

        string escapedLike = EscapeLikePattern(query);
        using SqliteCommand cmd = connection.CreateCommand();
        cmd.CommandText =
            $"SELECT id, name, {versionCol}, {monikerCol}, {publisherCol} "
            + "FROM packages "
            + "WHERE id LIKE @contains ESCAPE '\\' OR name LIKE @contains ESCAPE '\\' "
            + (hasMoniker ? "OR moniker LIKE @contains ESCAPE '\\' " : string.Empty)
            + "ORDER BY "
            + "CASE WHEN LOWER(id) = LOWER(@exact) THEN 0 "
            + "WHEN LOWER(name) = LOWER(@exact) THEN 1 "
            + "WHEN id LIKE @prefix ESCAPE '\\' THEN 2 "
            + "WHEN name LIKE @prefix ESCAPE '\\' THEN 3 ELSE 4 END, "
            + "LENGTH(name) ASC "
            + "LIMIT @limit;";
        cmd.Parameters.AddWithValue("@exact", query);
        cmd.Parameters.AddWithValue("@prefix", escapedLike + "%");
        cmd.Parameters.AddWithValue("@contains", "%" + escapedLike + "%");
        cmd.Parameters.AddWithValue("@limit", maxResults);

        var list = new List<WingetCommunityPackage>();
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            cancellationToken.ThrowIfCancellationRequested();
            string id = reader.IsDBNull(0) ? string.Empty : reader.GetString(0);
            if (!WingetIdValidator.IsValid(id))
            {
                continue;
            }

            string name = reader.IsDBNull(1) ? id : reader.GetString(1);
            string? ver = reader.IsDBNull(2) ? null : reader.GetString(2);
            string? moniker = reader.IsDBNull(3) ? null : reader.GetString(3);
            string? publisher = reader.IsDBNull(4) ? null : reader.GetString(4);
            list.Add(new WingetCommunityPackage(id, name, ver, moniker, publisher));
        }

        return list;
    }

    private static List<WingetCommunityPackage> SearchV1(
        SqliteConnection connection,
        string query,
        int maxResults,
        CancellationToken cancellationToken)
    {
        string escapedLike = EscapeLikePattern(query);
        using SqliteCommand cmd = connection.CreateCommand();
        cmd.CommandText =
            "SELECT i.id, n.name, v.version "
            + "FROM manifest m "
            + "JOIN ids i ON m.id = i.rowid "
            + "JOIN names n ON m.name = n.rowid "
            + "JOIN versions v ON m.version = v.rowid "
            + "WHERE i.id LIKE @contains ESCAPE '\\' OR n.name LIKE @contains ESCAPE '\\' "
            + "ORDER BY "
            + "CASE WHEN LOWER(i.id) = LOWER(@exact) THEN 0 "
            + "WHEN LOWER(n.name) = LOWER(@exact) THEN 1 "
            + "WHEN i.id LIKE @prefix ESCAPE '\\' THEN 2 "
            + "WHEN n.name LIKE @prefix ESCAPE '\\' THEN 3 ELSE 4 END, "
            + "m.rowid DESC "
            + "LIMIT @rawLimit;";
        cmd.Parameters.AddWithValue("@exact", query);
        cmd.Parameters.AddWithValue("@prefix", escapedLike + "%");
        cmd.Parameters.AddWithValue("@contains", "%" + escapedLike + "%");
        cmd.Parameters.AddWithValue("@rawLimit", maxResults * 6);

        var byId = new Dictionary<string, WingetCommunityPackage>(StringComparer.OrdinalIgnoreCase);
        var ordered = new List<WingetCommunityPackage>();

        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            cancellationToken.ThrowIfCancellationRequested();
            string id = reader.IsDBNull(0) ? string.Empty : reader.GetString(0);
            if (!WingetIdValidator.IsValid(id))
            {
                continue;
            }

            string name = reader.IsDBNull(1) ? id : reader.GetString(1);
            string? ver = reader.IsDBNull(2) ? null : reader.GetString(2);

            if (!byId.TryGetValue(id, out WingetCommunityPackage? existing))
            {
                var pkg = new WingetCommunityPackage(id, name, ver);
                byId[id] = pkg;
                ordered.Add(pkg);
                if (ordered.Count >= maxResults)
                {
                    break;
                }
            }
            else if (WingetVersionComparer.IsUpdateAvailable(existing.LatestVersion, ver))
            {
                var updated = existing with { LatestVersion = ver };
                byId[id] = updated;
                int idx = ordered.FindIndex(x => string.Equals(x.WingetId, id, StringComparison.OrdinalIgnoreCase));
                if (idx >= 0)
                {
                    ordered[idx] = updated;
                }
            }
        }

        return ordered;
    }

    private static void LookupVersionsV2(
        SqliteConnection connection,
        IReadOnlyList<string> validIds,
        Dictionary<string, string> results,
        CancellationToken cancellationToken)
    {
        HashSet<string> columns = GetTableColumns(connection, "packages");
        string? versionCol = columns.Contains("latest_version")
            ? "latest_version"
            : (columns.Contains("version") ? "version" : null);
        if (versionCol is null)
        {
            return;
        }

        using SqliteCommand cmd = connection.CreateCommand();
        cmd.CommandText = $"SELECT id, {versionCol} FROM packages WHERE LOWER(id) = LOWER(@id) LIMIT 1;";
        SqliteParameter idParam = cmd.Parameters.Add("@id", SqliteType.Text);

        for (int i = 0; i < validIds.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            idParam.Value = validIds[i];
            using SqliteDataReader reader = cmd.ExecuteReader();
            if (reader.Read() && !reader.IsDBNull(1))
            {
                string ver = reader.GetString(1);
                if (!string.IsNullOrWhiteSpace(ver))
                {
                    results[validIds[i]] = ver.Trim();
                }
            }
        }
    }

    private static void LookupVersionsV1(
        SqliteConnection connection,
        IReadOnlyList<string> validIds,
        Dictionary<string, string> results,
        CancellationToken cancellationToken)
    {
        using SqliteCommand cmd = connection.CreateCommand();
        cmd.CommandText =
            "SELECT v.version FROM manifest m "
            + "JOIN ids i ON m.id = i.rowid "
            + "JOIN versions v ON m.version = v.rowid "
            + "WHERE LOWER(i.id) = LOWER(@id);";
        SqliteParameter idParam = cmd.Parameters.Add("@id", SqliteType.Text);

        for (int i = 0; i < validIds.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            idParam.Value = validIds[i];
            string? bestVersion = null;
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (reader.IsDBNull(0))
                {
                    continue;
                }

                string candidate = reader.GetString(0).Trim();
                if (string.IsNullOrWhiteSpace(candidate))
                {
                    continue;
                }

                if (bestVersion is null || WingetVersionComparer.IsUpdateAvailable(bestVersion, candidate))
                {
                    bestVersion = candidate;
                }
            }

            if (bestVersion is not null)
            {
                results[validIds[i]] = bestVersion;
            }
        }
    }

    private static HashSet<string> GetTableColumns(SqliteConnection connection, string tableName)
    {
        var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using SqliteCommand cmd = connection.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info({tableName});";
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            if (!reader.IsDBNull(1))
            {
                cols.Add(reader.GetString(1));
            }
        }

        return cols;
    }

    private bool IsCacheFresh()
    {
        if (!File.Exists(IndexDbPath))
        {
            return false;
        }

        DateTime lastWriteUtc = File.GetLastWriteTimeUtc(IndexDbPath);
        return (DateTime.UtcNow - lastWriteUtc) < s_defaultCacheTtl;
    }

    private async Task DownloadAndExtractIndexLockedAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_cacheDirectory);

        string etagPath = Path.Combine(_cacheDirectory, CachedEtagFileName);
        string? previousETag = File.Exists(etagPath) ? File.ReadAllText(etagPath).Trim() : null;

        var sourceUri = new Uri(_sourceMsixUrl, UriKind.Absolute);
        ValidateAllowedUri(sourceUri);

        using HttpClient client = CreateEphemeralHttpClient();
        using var initialRequest = new HttpRequestMessage(HttpMethod.Get, sourceUri);
        if (!string.IsNullOrWhiteSpace(previousETag)
            && File.Exists(IndexDbPath)
            && EntityTagHeaderValue.TryParse(previousETag, out EntityTagHeaderValue? parsedTag))
        {
            initialRequest.Headers.IfNoneMatch.Add(parsedTag);
        }

        using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
            client,
            initialRequest,
            cancellationToken).ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotModified && File.Exists(IndexDbPath))
        {
            File.SetLastWriteTimeUtc(IndexDbPath, DateTime.UtcNow);
            return;
        }

        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long declaredLength && declaredLength > MaxMsixDownloadBytes)
        {
            throw new InvalidDataException($"WinGet source2.msix size ({declaredLength}) exceeded maximum allowed limit.");
        }

        // Preserve .msix extension so WinVerifyTrust (AppxSip.dll) verifies Authenticode signatures.
        string tempMsixPath = Path.Combine(_cacheDirectory, $"source2.{Guid.NewGuid():N}.msix");
        string tempDbPath = Path.Combine(_cacheDirectory, $"index.{Guid.NewGuid():N}.db.tmp");

        try
        {
            await using (Stream netStream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
            await using (var fileStream = new FileStream(
                tempMsixPath,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 81920,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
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
                    if (totalRead > MaxMsixDownloadBytes)
                    {
                        throw new InvalidDataException("WinGet source2.msix exceeded maximum download limit.");
                    }

                    await fileStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }

                await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            if (_requireMicrosoftSignature && !CatalogFeedClient.IsVerifiedMicrosoftPackage(tempMsixPath))
            {
                throw new InvalidDataException("Downloaded WinGet source2.msix failed Microsoft Authenticode verification.");
            }

            ExtractIndexDbWithCap(tempMsixPath, tempDbPath);
            File.Move(tempDbPath, IndexDbPath, overwrite: true);

            string? newETag = response.Headers.ETag?.ToString();
            if (!string.IsNullOrWhiteSpace(newETag))
            {
                string tempEtag = etagPath + $".{Guid.NewGuid():N}.tmp";
                File.WriteAllText(tempEtag, newETag.Trim());
                File.Move(tempEtag, etagPath, overwrite: true);
            }
        }
        finally
        {
            TryDeleteBestEffort(tempMsixPath);
            TryDeleteBestEffort(tempDbPath);
        }
    }

    internal static void ExtractIndexDbWithCap(string msixPath, string destinationDbPath)
    {
        using ZipArchive archive = ZipFile.OpenRead(msixPath);
        ZipArchiveEntry? dbEntry = null;
        for (int i = 0; i < archive.Entries.Count; i++)
        {
            ZipArchiveEntry candidate = archive.Entries[i];
            if (string.Equals(candidate.FullName.Replace('\\', '/'), IndexDbEntryPath, StringComparison.OrdinalIgnoreCase))
            {
                dbEntry = candidate;
                break;
            }
        }

        if (dbEntry is null)
        {
            throw new InvalidDataException($"WinGet archive did not contain '{IndexDbEntryPath}'.");
        }

        if (dbEntry.Length > MaxExtractedDbBytes)
        {
            throw new InvalidDataException($"Declared index.db size ({dbEntry.Length}) exceeded safety limit.");
        }

        using Stream entryStream = dbEntry.Open();
        using var output = new FileStream(destinationDbPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920);
        byte[] buffer = new byte[81920];
        long totalWritten = 0;
        while (true)
        {
            int read = entryStream.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                break;
            }

            totalWritten += read;
            if (totalWritten > MaxExtractedDbBytes)
            {
                throw new InvalidDataException("Extracted index.db exceeded uncompressed safety limit.");
            }

            output.Write(buffer, 0, read);
        }

        output.Flush();
    }

    private void ValidateAllowedUri(Uri uri)
    {
        if (_allowInsecureLoopbackForTesting
            && uri.IsLoopback
            && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
        {
            return;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"WinGet source URI '{uri}' must use HTTPS.");
        }

        if (!string.Equals(uri.Host, "cdn.winget.microsoft.com", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(uri.Host, "winget.azureedge.net", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Host '{uri.Host}' is not allowed for WinGet index downloads.");
        }
    }

    private async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(
        HttpClient client,
        HttpRequestMessage initialRequest,
        CancellationToken cancellationToken)
    {
        HttpRequestMessage current = initialRequest;
        for (int hops = 0; hops <= MaxRedirects; hops++)
        {
            HttpResponseMessage response = await client
                .SendAsync(current, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);

            bool isRedirect = response.StatusCode is HttpStatusCode.MovedPermanently
                or HttpStatusCode.Found
                or HttpStatusCode.SeeOther
                or HttpStatusCode.TemporaryRedirect
                or HttpStatusCode.PermanentRedirect;

            if (!isRedirect)
            {
                if (!ReferenceEquals(current, initialRequest))
                {
                    current.Dispose();
                }

                return response;
            }

            Uri? location = response.Headers.Location;
            Uri? baseUri = current.RequestUri;
            response.Dispose();
            if (!ReferenceEquals(current, initialRequest))
            {
                current.Dispose();
            }

            if (location is null || baseUri is null)
            {
                throw new HttpRequestException("Redirect missing Location header.");
            }

            Uri next = location.IsAbsoluteUri ? location : new Uri(baseUri, location);
            ValidateAllowedUri(next);
            current = new HttpRequestMessage(HttpMethod.Get, next);
        }

        throw new HttpRequestException("Exceeded maximum redirect hops downloading WinGet index.");
    }

    private static HttpClient CreateEphemeralHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = true,
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            },
        };

        var client = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromMinutes(3),
        };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Sandvisor", "1.0"));
        return client;
    }

    private static string EscapeLikePattern(string value)
    {
        return value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal);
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
