using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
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
    public const long MaxVersionDataBytes = 512L * 1024;
    public const long MaxManifestYamlBytes = 512L * 1024;
    private const int MaxCachedManifestFiles = 256;
    private const int MaxRedirects = 5;
    private const string IndexDbEntryPath = "Public/index.db";
    private const string CachedDbFileName = "index.db";
    private const string CachedEtagFileName = "source2.etag";
    private const string ManifestCacheSubDir = "manifests";
    private static readonly TimeSpan s_defaultCacheTtl = TimeSpan.FromHours(24);
    private static readonly TimeSpan s_manifestCacheTtl = TimeSpan.FromDays(7);
    private static readonly Lock s_sqliteInitLock = new();
    private static bool s_sqliteInitialized;

    private readonly string _sourceMsixUrl;
    private readonly string _cacheDirectory;
    private readonly bool _requireMicrosoftSignature;
    private readonly bool _allowInsecureLoopbackForTesting;
    private readonly Func<HostProxySettingsSnapshot>? _proxySettingsProvider;
    private readonly SemaphoreSlim _syncGate = new(1, 1);
    private int _disposed;

    public WingetIndexReader(
        string? sourceMsixUrl = null,
        string? cacheDirectory = null,
        bool requireMicrosoftSignature = true,
        bool allowInsecureLoopbackForTesting = false,
        Func<HostProxySettingsSnapshot>? proxySettingsProvider = null)
    {
        _sourceMsixUrl = string.IsNullOrWhiteSpace(sourceMsixUrl)
            ? DefaultSourceMsixUrl
            : sourceMsixUrl.Trim();
        _cacheDirectory = string.IsNullOrWhiteSpace(cacheDirectory)
            ? GetDefaultCacheDirectory()
            : Path.GetFullPath(cacheDirectory);
        _requireMicrosoftSignature = requireMicrosoftSignature;
        _allowInsecureLoopbackForTesting = allowInsecureLoopbackForTesting;
        _proxySettingsProvider = proxySettingsProvider;
    }

    public string IndexDbPath => Path.Combine(_cacheDirectory, CachedDbFileName);

    public string ManifestCacheDirectory => Path.Combine(_cacheDirectory, ManifestCacheSubDir);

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

    public async Task<WingetIndexPackageRecord?> LookupPackageRecordAsync(
        string wingetId,
        bool allowNetworkIndexRefresh = true,
        CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0 || !WingetIdValidator.TryNormalize(wingetId, out string normalized))
        {
            return null;
        }

        bool ready = allowNetworkIndexRefresh
            ? await EnsureIndexAvailableAsync(forceRefresh: false, cancellationToken).ConfigureAwait(false)
            : File.Exists(IndexDbPath);
        if (!ready)
        {
            return null;
        }

        return await Task.Run(
            () => QueryPackageRecordSync(IndexDbPath, normalized),
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<WingetPackageDetails?> FetchPackageDetailsAsync(
        string wingetId,
        string preferredLanguage,
        bool allowNetwork = true,
        CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0 || !WingetIdValidator.TryNormalize(wingetId, out string normalized))
        {
            return null;
        }

        WingetIndexPackageRecord? record = await LookupPackageRecordAsync(
            normalized,
            allowNetworkIndexRefresh: allowNetwork,
            cancellationToken).ConfigureAwait(false);

        if (record is null)
        {
            return null;
        }

        string? manifestWebUrl = WingetMergedManifestParser.BuildGitHubManifestUrl(record.WingetId, record.LatestVersion);

        if (string.IsNullOrWhiteSpace(record.PackageHashHex)
            || !CatalogFeedClient.IsValidSha256Hex(record.PackageHashHex))
        {
            return new WingetPackageDetails(
                WingetId: record.WingetId,
                PackageName: record.Name,
                PackageVersion: record.LatestVersion,
                Publisher: record.Publisher,
                ManifestWebUrl: manifestWebUrl,
                Tags: []);
        }

        string hashHex = record.PackageHashHex.Trim().ToLowerInvariant();
        string? cachedYaml = TryReadCachedManifestYaml(record.WingetId, hashHex);
        if (!string.IsNullOrWhiteSpace(cachedYaml))
        {
            return WingetMergedManifestParser.ParseMergedManifest(
                cachedYaml,
                preferredLanguage,
                record.WingetId,
                manifestWebUrl);
        }

        if (!allowNetwork)
        {
            return new WingetPackageDetails(
                WingetId: record.WingetId,
                PackageName: record.Name,
                PackageVersion: record.LatestVersion,
                Publisher: record.Publisher,
                ManifestWebUrl: manifestWebUrl,
                Tags: []);
        }

        Uri cdnBaseUri = GetCdnCacheBaseUri();
        using HttpClient client = CreateEphemeralHttpClient(TimeSpan.FromSeconds(20));

        string versionDataRelative = $"packages/{Uri.EscapeDataString(record.WingetId)}/{hashHex[..8]}/versionData.mszyml";
        var versionDataUri = new Uri(cdnBaseUri, versionDataRelative);
        ValidateAllowedUri(versionDataUri);

        byte[] versionDataCompressed = await DownloadBoundedVerifiedBytesAsync(
            client,
            versionDataUri,
            MaxVersionDataBytes,
            expectedSha256Hex: hashHex,
            cancellationToken).ConfigureAwait(false);

        byte[] versionDataBytes = CabinetDecompressor.DecompressMszip(
            versionDataCompressed,
            maxUncompressedBytes: CabinetDecompressor.DefaultMaxUncompressedBytes);
        string versionDataYaml = Encoding.UTF8.GetString(versionDataBytes);

        if (!WingetMergedManifestParser.TryExtractVersionManifestRef(
                versionDataYaml,
                record.LatestVersion,
                out WingetMergedManifestParser.VersionManifestReference? manifestRef)
            || manifestRef is null)
        {
            throw new InvalidDataException($"WinGet versionData.mszyml for '{record.WingetId}' contained no valid manifest entry.");
        }

        string encodedManifestPath = WingetMergedManifestParser.BuildPercentEncodedRelativePath(manifestRef.RelativePath);
        var manifestUri = new Uri(cdnBaseUri, encodedManifestPath);
        ValidateAllowedUri(manifestUri);

        byte[] manifestBytes = await DownloadBoundedVerifiedBytesAsync(
            client,
            manifestUri,
            MaxManifestYamlBytes,
            expectedSha256Hex: manifestRef.Sha256Hex,
            cancellationToken).ConfigureAwait(false);

        string manifestYaml = Encoding.UTF8.GetString(manifestBytes);
        TryPersistCachedManifestYaml(record.WingetId, hashHex, manifestBytes);

        string? resolvedGitHubUrl = WingetMergedManifestParser.BuildGitHubManifestUrl(
            record.WingetId,
            manifestRef.Version,
            manifestRef.RelativePath);

        return WingetMergedManifestParser.ParseMergedManifest(
            manifestYaml,
            preferredLanguage,
            record.WingetId,
            resolvedGitHubUrl);
    }

    internal static WingetIndexPackageRecord? QueryPackageRecordSync(string dbPath, string normalizedWingetId)
    {
        EnsureSqliteInitialized();
        using SqliteConnection connection = OpenReadOnlyConnection(dbPath);
        IndexSchemaKind schema = DetectSchemaKind(connection);
        if (schema == IndexSchemaKind.Unknown)
        {
            return null;
        }

        if (schema == IndexSchemaKind.V2Packages)
        {
            HashSet<string> columns = GetTableColumns(connection, "packages");
            string versionCol = columns.Contains("latest_version")
                ? "latest_version"
                : (columns.Contains("version") ? "version" : "NULL");
            string monikerCol = columns.Contains("moniker") ? "moniker" : "NULL";
            string publisherCol = columns.Contains("publisher") ? "publisher" : "NULL";
            string hashExpr = columns.Contains("hash")
                ? "CASE WHEN typeof(hash) = 'blob' THEN lower(hex(hash)) WHEN typeof(hash) = 'text' THEN lower(hash) ELSE NULL END"
                : "NULL";

            using SqliteCommand cmd = connection.CreateCommand();
            cmd.CommandText =
                $"SELECT id, name, {versionCol}, {monikerCol}, {publisherCol}, {hashExpr} "
                + "FROM packages WHERE LOWER(id) = LOWER(@id) LIMIT 1;";
            cmd.Parameters.AddWithValue("@id", normalizedWingetId);
            using SqliteDataReader reader = cmd.ExecuteReader();
            if (!reader.Read())
            {
                return null;
            }

            string id = reader.IsDBNull(0) ? normalizedWingetId : reader.GetString(0).Trim();
            string name = reader.IsDBNull(1) ? id : reader.GetString(1).Trim();
            string? ver = reader.IsDBNull(2) ? null : reader.GetString(2).Trim();
            string? moniker = reader.IsDBNull(3) ? null : reader.GetString(3).Trim();
            string? publisher = reader.IsDBNull(4) ? null : reader.GetString(4).Trim();
            string? hashHex = reader.IsDBNull(5) ? null : reader.GetString(5).Trim();
            return new WingetIndexPackageRecord(id, name, ver, moniker, publisher, hashHex);
        }

        using (SqliteCommand cmd = connection.CreateCommand())
        {
            cmd.CommandText =
                "SELECT i.id, n.name, v.version "
                + "FROM manifest m "
                + "JOIN ids i ON m.id = i.rowid "
                + "JOIN names n ON m.name = n.rowid "
                + "JOIN versions v ON m.version = v.rowid "
                + "WHERE LOWER(i.id) = LOWER(@id);";
            cmd.Parameters.AddWithValue("@id", normalizedWingetId);

            string? foundId = null;
            string? foundName = null;
            string? bestVersion = null;
            using SqliteDataReader reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                if (!reader.IsDBNull(0))
                {
                    foundId = reader.GetString(0).Trim();
                }

                if (!reader.IsDBNull(1))
                {
                    foundName = reader.GetString(1).Trim();
                }

                if (!reader.IsDBNull(2))
                {
                    string candidate = reader.GetString(2).Trim();
                    if (bestVersion is null || WingetVersionComparer.IsUpdateAvailable(bestVersion, candidate))
                    {
                        bestVersion = candidate;
                    }
                }
            }

            return foundId is null
                ? null
                : new WingetIndexPackageRecord(foundId, foundName ?? foundId, bestVersion);
        }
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
        if (CatalogFeedClient.IsReparsePoint(_cacheDirectory))
        {
            throw new IOException("Refusing to write WinGet index cache through a reparse point.");
        }

        Directory.CreateDirectory(_cacheDirectory);

        string etagPath = Path.Combine(_cacheDirectory, CachedEtagFileName);
        if (CatalogFeedClient.IsReparsePoint(IndexDbPath) || CatalogFeedClient.IsReparsePoint(etagPath))
        {
            throw new IOException("Refusing to access WinGet index cache files through a reparse point.");
        }

        string? previousETag = null;
        if (File.Exists(etagPath))
        {
            var etagInfo = new FileInfo(etagPath);
            if (etagInfo.Exists && etagInfo.Length > 0 && etagInfo.Length <= 512)
            {
                previousETag = File.ReadAllText(etagPath).Trim();
            }
        }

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
        string? tempEtagPath = null;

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
            if (CatalogFeedClient.IsReparsePoint(IndexDbPath))
            {
                throw new IOException("Refusing to replace WinGet index database through a reparse point.");
            }

            File.Move(tempDbPath, IndexDbPath, overwrite: true);

            string? newETag = response.Headers.ETag?.ToString();
            if (!string.IsNullOrWhiteSpace(newETag) && newETag.Length <= 512)
            {
                if (CatalogFeedClient.IsReparsePoint(etagPath))
                {
                    throw new IOException("Refusing to write WinGet index ETag through a reparse point.");
                }

                tempEtagPath = etagPath + $".{Guid.NewGuid():N}.tmp";
                File.WriteAllText(tempEtagPath, newETag.Trim());
                File.Move(tempEtagPath, etagPath, overwrite: true);
                tempEtagPath = null;
            }
        }
        finally
        {
            TryDeleteBestEffort(tempMsixPath);
            TryDeleteBestEffort(tempDbPath);
            if (tempEtagPath is not null)
            {
                TryDeleteBestEffort(tempEtagPath);
            }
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

    private Uri GetCdnCacheBaseUri()
    {
        var sourceUri = new Uri(_sourceMsixUrl, UriKind.Absolute);
        ValidateAllowedUri(sourceUri);
        string absolute = sourceUri.AbsoluteUri;
        int lastSlash = absolute.LastIndexOf('/');
        string dirUri = lastSlash > 0 ? absolute[..(lastSlash + 1)] : absolute + "/";
        return new Uri(dirUri, UriKind.Absolute);
    }

    private async Task<byte[]> DownloadBoundedVerifiedBytesAsync(
        HttpClient client,
        Uri uri,
        long maxBytes,
        string expectedSha256Hex,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        using HttpResponseMessage response = await SendWithValidatedRedirectsAsync(
            client,
            request,
            cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long declared && declared > maxBytes)
        {
            throw new InvalidDataException($"WinGet CDN resource '{uri}' exceeded allowed limit ({declared} bytes).");
        }

        await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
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
                throw new InvalidDataException($"WinGet CDN resource '{uri}' exceeded maximum size of {maxBytes} bytes.");
            }

            ms.Write(buffer, 0, read);
        }

        byte[] payload = ms.ToArray();
        string actualSha = Convert.ToHexStringLower(SHA256.HashData(payload));
        if (!string.Equals(actualSha, expectedSha256Hex, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"WinGet CDN payload SHA-256 mismatch for '{uri}' (expected '{expectedSha256Hex}', actual '{actualSha}').");
        }

        return payload;
    }

    private string? TryReadCachedManifestYaml(string wingetId, string hashHex)
    {
        if (CatalogFeedClient.IsReparsePoint(_cacheDirectory)
            || CatalogFeedClient.IsReparsePoint(ManifestCacheDirectory))
        {
            return null;
        }

        string path = BuildManifestCachePath(wingetId, hashHex);
        if (!File.Exists(path) || CatalogFeedClient.IsReparsePoint(path))
        {
            return null;
        }

        try
        {
            var info = new FileInfo(path);
            if (!info.Exists
                || info.Length <= 0
                || info.Length > MaxManifestYamlBytes
                || (DateTime.UtcNow - info.LastWriteTimeUtc) > s_manifestCacheTtl)
            {
                return null;
            }

            return File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void TryPersistCachedManifestYaml(string wingetId, string hashHex, byte[] manifestBytes)
    {
        if (manifestBytes.Length == 0
            || manifestBytes.Length > MaxManifestYamlBytes
            || CatalogFeedClient.IsReparsePoint(_cacheDirectory))
        {
            return;
        }

        string? tempPath = null;
        try
        {
            Directory.CreateDirectory(ManifestCacheDirectory);
            if (CatalogFeedClient.IsReparsePoint(ManifestCacheDirectory))
            {
                return;
            }

            string finalPath = BuildManifestCachePath(wingetId, hashHex);
            if (CatalogFeedClient.IsReparsePoint(finalPath))
            {
                return;
            }

            tempPath = finalPath + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllBytes(tempPath, manifestBytes);
            File.Move(tempPath, finalPath, overwrite: true);
            tempPath = null;

            PruneManifestCacheBestEffort();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        finally
        {
            if (tempPath is not null)
            {
                TryDeleteBestEffort(tempPath);
            }
        }
    }

    private void PruneManifestCacheBestEffort()
    {
        try
        {
            var files = new DirectoryInfo(ManifestCacheDirectory).GetFiles("*.yaml");
            if (files.Length <= MaxCachedManifestFiles)
            {
                return;
            }

            Array.Sort(files, static (a, b) => a.LastWriteTimeUtc.CompareTo(b.LastWriteTimeUtc));
            int removeCount = files.Length - MaxCachedManifestFiles;
            for (int i = 0; i < removeCount; i++)
            {
                TryDeleteBestEffort(files[i].FullName);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private string BuildManifestCachePath(string wingetId, string hashHex)
    {
        string safeKey = WingetIdValidator.SanitizeIconKey(wingetId);
        if (string.IsNullOrEmpty(safeKey))
        {
            safeKey = "pkg";
        }

        string shortHash = hashHex.Length >= 16 ? hashHex[..16] : hashHex;
        return Path.Combine(ManifestCacheDirectory, $"{safeKey}_{shortHash}.yaml");
    }

    private HttpClient CreateEphemeralHttpClient() => CreateEphemeralHttpClient(TimeSpan.FromMinutes(3));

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
