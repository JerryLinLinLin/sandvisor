using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed partial class TemplateSoftwareStoreIntegrationTests : IAsyncDisposable
{
    private const ulong TestVhdxVirtualSizeBytes = 16UL * 1024 * 1024;
    private const uint TestVhdxBlockSizeBytes = 1 * 1024 * 1024;

    // Minimal valid 1x1 RGBA PNG (67 bytes) for icon SHA-256 and IPC roundtrip tests.
    private static readonly byte[] s_validPngBytes = Convert.FromBase64String(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==");

    private readonly string _tempRoot;
    private readonly string _originalLanguage;

    public TemplateSoftwareStoreIntegrationTests()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorSwStoreTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public ValueTask DisposeAsync()
    {
        SandvisorLocalizer.SetLanguage(_originalLanguage);
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task CatalogFeedClientFetchesManifestHonorsETagVerifiesIconSha256AndRejectsTamperedOrHttpHosts()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string cacheDir = Path.Combine(_tempRoot, "catalog-cache");
        string validSha = Convert.ToHexStringLower(SHA256.HashData(s_validPngBytes));
        string wrongSha = new('a', 64);

        var manifest = new SoftwareCatalogManifest(
            SchemaVersion: CuratedSoftwareCatalogDefaults.CurrentSchemaVersion,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            Entries:
            [
                new SoftwareCatalogEntry(
                    WingetId: "Google.Chrome",
                    DisplayName: "Google Chrome",
                    Category: CuratedSoftwareCatalogDefaults.CategoryIds.Browser,
                    Summary: new SoftwareCatalogLocalizedText("Web browser"),
                    IconKey: "google-chrome",
                    IconRelativePath: "icons/google-chrome.png",
                    IconSha256: validSha,
                    LatestVersion: "135.0.1"),
                new SoftwareCatalogEntry(
                    WingetId: "Git.Git",
                    DisplayName: "Git",
                    Category: CuratedSoftwareCatalogDefaults.CategoryIds.Dev,
                    Summary: new SoftwareCatalogLocalizedText("SCM"),
                    IconKey: "git-tampered",
                    IconRelativePath: "icons/git-tampered.png",
                    IconSha256: wrongSha),
            ],
            Combos: []);

        byte[] manifestBytes = JsonSerializer.SerializeToUtf8Bytes(
            manifest,
            SandvisorCatalogJsonContext.Default.SoftwareCatalogManifest);
        const string etag = "\"catalog-v2-test\"";

        await using var server = new LoopbackHttpFileServer(
            new Dictionary<string, (byte[] Body, string ContentType, string? ETag)>(StringComparer.OrdinalIgnoreCase)
            {
                ["/catalog/v2/manifest.json"] = (manifestBytes, "application/json", etag),
                ["/catalog/v2/icons/google-chrome.png"] = (s_validPngBytes, "image/png", null),
                ["/catalog/v2/icons/git-tampered.png"] = (s_validPngBytes, "image/png", null),
            });
        server.Start();

        // Seed stale v1 cache files to prove v2 cache/ETag isolation on upgrade from v1.6.0.
        Directory.CreateDirectory(cacheDir);
        await File.WriteAllTextAsync(Path.Combine(cacheDir, "manifest.json"), "{\"schemaVersion\":1,\"entries\":[]}", ct);
        await File.WriteAllTextAsync(Path.Combine(cacheDir, "manifest.etag"), "\"stale-v1-etag\"", ct);

        var client = new CatalogFeedClient(
            catalogBaseUrl: $"{server.BaseUrl}catalog/v2/",
            cacheDirectory: cacheDir,
            allowInsecureLoopbackForTesting: true);

        SoftwareCatalogManifest initialFallback = client.LoadCachedOrDefaultManifest(out string? initialTag);
        Assert.Null(initialTag);
        Assert.Equal(CuratedSoftwareCatalogDefaults.CurrentSchemaVersion, initialFallback.SchemaVersion);
        Assert.True(initialFallback.Entries.Count >= 200);

        CatalogFetchResult first = await client.FetchManifestAsync(cancellationToken: ct);
        Assert.True(first.FromNetwork);
        Assert.False(first.NotModified);
        Assert.Equal(etag, first.ETag);
        Assert.Equal(2, first.Manifest.Entries.Count);

        // Conditional ETag must return 304 NotModified without re-downloading payload.
        CatalogFetchResult second = await client.FetchManifestAsync(first.ETag, cancellationToken: ct);
        Assert.True(second.FromNetwork);
        Assert.True(second.NotModified);
        Assert.Equal(2, second.Manifest.Entries.Count);

        // bypassETag:true must bypass disk manifest-v2.etag and perform a full 200 OK refresh.
        CatalogFetchResult forced = await client.FetchManifestAsync(previousETag: null, bypassETag: true, cancellationToken: ct);
        Assert.True(forced.FromNetwork);
        Assert.False(forced.NotModified);
        Assert.Equal(2, forced.Manifest.Entries.Count);

        // Corrupt manifest-v2.json with a stale manifest-v2.etag must clear cachedETag and recover cleanly via 200 OK.
        await File.WriteAllTextAsync(Path.Combine(cacheDir, CatalogFeedClient.CachedManifestFileName), "{corrupt-json", ct);
        SoftwareCatalogManifest recoveredFallback = client.LoadCachedOrDefaultManifest(out string? recoveredTag);
        Assert.Null(recoveredTag);
        Assert.True(recoveredFallback.Entries.Count > 2);
        CatalogFetchResult recovered = await client.FetchManifestAsync(cancellationToken: ct);
        Assert.False(recovered.NotModified);
        Assert.Equal(2, recovered.Manifest.Entries.Count);

        // Valid SHA-256 icon succeeds and caches locally (using shared batch client too).
        using HttpClient batchClient = client.CreateBatchHttpClient();
        string? cachedValidPath = await client.EnsureIconCachedAsync(first.Manifest.Entries[0], batchClient, ct);
        Assert.NotNull(cachedValidPath);
        Assert.True(File.Exists(cachedValidPath));
        Assert.Equal(cachedValidPath, client.TryGetCachedIconPath("google-chrome", validSha));
        Assert.Null(client.TryGetCachedIconPath("google-chrome", expectedSha256: null));

        // Tampered SHA-256 icon must be hard-rejected and never written to cache.
        string? cachedTamperedPath = await client.EnsureIconCachedAsync(first.Manifest.Entries[1], ct);
        Assert.Null(cachedTamperedPath);
        Assert.Null(client.TryGetCachedIconPath("git-tampered", wrongSha));
        Assert.False(File.Exists(Path.Combine(client.IconsCacheDirectory, "git-tampered.png")));

        // Missing or malformed IconSha256 must skip HTTP completely and refuse caching.
        var missingShaEntry = new SoftwareCatalogEntry(
            WingetId: "Mozilla.Firefox",
            DisplayName: "Firefox",
            Category: CuratedSoftwareCatalogDefaults.CategoryIds.Browser,
            Summary: new SoftwareCatalogLocalizedText("Browser"),
            IconKey: "firefox-nosha",
            IconRelativePath: "icons/google-chrome.png",
            IconSha256: null);
        Assert.Null(await client.EnsureIconCachedAsync(missingShaEntry, ct));
        Assert.Null(await client.EnsureIconCachedAsync(missingShaEntry with { IconSha256 = "not-valid-hex" }, ct));

        // Forged PNG dimension bomb (512x512 IHDR > 128px limit) must be rejected even with matching SHA-256!
        byte[] forgedBombPng = (byte[])s_validPngBytes.Clone();
        BinaryPrimitives.WriteInt32BigEndian(forgedBombPng.AsSpan(16, 4), 512);
        BinaryPrimitives.WriteInt32BigEndian(forgedBombPng.AsSpan(20, 4), 512);
        string bombSha = Convert.ToHexStringLower(SHA256.HashData(forgedBombPng));
        server.SetRoute("/catalog/v2/icons/bomb.png", (forgedBombPng, "image/png", null));
        var bombEntry = new SoftwareCatalogEntry(
            WingetId: "Evil.Bomb",
            DisplayName: "Bomb",
            Category: CuratedSoftwareCatalogDefaults.CategoryIds.Util,
            Summary: new SoftwareCatalogLocalizedText("Bomb"),
            IconKey: "bomb",
            IconRelativePath: "icons/bomb.png",
            IconSha256: bombSha);
        Assert.Null(await client.EnsureIconCachedAsync(bombEntry, ct));
        Assert.False(File.Exists(Path.Combine(client.IconsCacheDirectory, "bomb.png")));

        // TemplateSoftwareIconStore must reject oversized (>128px) PNG headers on BOTH save and disk load.
        string iconStoreRoot = Path.Combine(_tempRoot, "icon-store-test");
        var iconStore = new TemplateSoftwareIconStore(iconStoreRoot);
        byte[] forged256Png = (byte[])s_validPngBytes.Clone();
        BinaryPrimitives.WriteInt32BigEndian(forged256Png.AsSpan(16, 4), 256);
        BinaryPrimitives.WriteInt32BigEndian(forged256Png.AsSpan(20, 4), 256);
        iconStore.SaveExtractedIcons(
            "tpl-png-check",
            [
                new TemplateSoftwareIconEntry("ok-icon", Convert.ToBase64String(s_validPngBytes), NeedsLightBackdrop: false),
                new TemplateSoftwareIconEntry("too-big", Convert.ToBase64String(forged256Png), NeedsLightBackdrop: false),
            ]);
        IReadOnlyList<TemplateSoftwareIconEntry> loadedAfterSave = iconStore.LoadIcons("tpl-png-check").Icons;
        Assert.Single(loadedAfterSave);
        Assert.Equal("ok-icon", loadedAfterSave[0].IconKey);

        // Tamper the on-disk PNG file directly with a forged 256x256 PNG header and verify LoadIcons rejects it.
        string tplIconDir = Path.Combine(iconStoreRoot, TemplateSoftwareIconStore.IconsRootFolderName, "tpl-png-check");
        await File.WriteAllBytesAsync(Path.Combine(tplIconDir, "ok-icon.png"), forged256Png, ct);
        await File.WriteAllBytesAsync(Path.Combine(tplIconDir, "tampered-disk.png"), forged256Png, ct);
        Assert.Empty(iconStore.LoadIcons("tpl-png-check").Icons);

        // Non-HTTPS external host must be rejected when testing override is disabled.
        var strictClient = new CatalogFeedClient(
            catalogBaseUrl: "http://evil.example.com/catalog/v1/",
            cacheDirectory: cacheDir,
            allowInsecureLoopbackForTesting: false);
        await Assert.ThrowsAsync<InvalidOperationException>(() => strictClient.FetchManifestAsync(cancellationToken: ct));
    }

    [Fact]
    public async Task WingetIndexReaderQueriesRealSqliteV2AndV1SchemasAndExtractsSource2Msix()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SQLitePCL.Batteries_V2.Init();

        // 1. Real SQLite v2 ("packages") schema.
        string v2DbPath = Path.Combine(_tempRoot, "index-v2.db");
        using (var conn = new SqliteConnection($"Data Source={v2DbPath};Pooling=false"))
        {
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE packages (
                    id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    latest_version TEXT,
                    moniker TEXT,
                    publisher TEXT
                );
                INSERT INTO packages VALUES ('Microsoft.VisualStudioCode', 'Visual Studio Code', '1.99.2', 'vscode', 'Microsoft');
                INSERT INTO packages VALUES ('7zip.7zip', '7-Zip', '24.09', '7zip', 'Igor Pavlov');
                INSERT INTO packages VALUES ('Invalid;Id', 'Bad Row', '1.0', 'bad', 'Evil');
                """;
            cmd.ExecuteNonQuery();
        }

        IReadOnlyList<WingetCommunityPackage> v2Hits = WingetIndexReader.QuerySearchSync(v2DbPath, "vscode", 10, ct);
        Assert.Single(v2Hits);
        Assert.Equal("Microsoft.VisualStudioCode", v2Hits[0].WingetId);
        Assert.Equal("1.99.2", v2Hits[0].LatestVersion);

        IReadOnlyDictionary<string, string> v2Versions = WingetIndexReader.QueryLatestVersionsSync(
            v2DbPath,
            ["Microsoft.VisualStudioCode", "7zip.7zip"],
            ct);
        Assert.Equal("1.99.2", v2Versions["Microsoft.VisualStudioCode"]);
        Assert.Equal("24.09", v2Versions["7zip.7zip"]);

        // 2. Real SQLite v1 ("manifest"/"ids"/"names"/"versions") schema packaged into synthetic source2.msix over loopback HTTP.
        string v1DbPath = Path.Combine(_tempRoot, "index-v1.db");
        using (var conn = new SqliteConnection($"Data Source={v1DbPath};Pooling=false"))
        {
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE ids (rowid INTEGER PRIMARY KEY, id TEXT NOT NULL);
                CREATE TABLE names (rowid INTEGER PRIMARY KEY, name TEXT NOT NULL);
                CREATE TABLE versions (rowid INTEGER PRIMARY KEY, version TEXT NOT NULL);
                CREATE TABLE manifest (id INTEGER NOT NULL, name INTEGER NOT NULL, version INTEGER NOT NULL);
                INSERT INTO ids VALUES (1, 'Mozilla.Firefox');
                INSERT INTO names VALUES (1, 'Mozilla Firefox');
                INSERT INTO versions VALUES (1, '136.0');
                INSERT INTO versions VALUES (2, '137.0.1');
                INSERT INTO manifest VALUES (1, 1, 1);
                INSERT INTO manifest VALUES (1, 1, 2);
                """;
            cmd.ExecuteNonQuery();
        }

        string msixPath = Path.Combine(_tempRoot, "source2.msix");
        using (var zip = ZipFile.Open(msixPath, ZipArchiveMode.Create))
        {
            zip.CreateEntryFromFile(v1DbPath, "Public/index.db");
        }

        byte[] msixBytes = await File.ReadAllBytesAsync(msixPath, ct);
        await using var server = new LoopbackHttpFileServer(
            new Dictionary<string, (byte[] Body, string ContentType, string? ETag)>(StringComparer.OrdinalIgnoreCase)
            {
                ["/cache/source2.msix"] = (msixBytes, "application/octet-stream", "\"msix-v1\""),
            });
        server.Start();

        using var reader = new WingetIndexReader(
            sourceMsixUrl: $"{server.BaseUrl}cache/source2.msix",
            cacheDirectory: Path.Combine(_tempRoot, "winget-idx-cache"),
            requireMicrosoftSignature: false,
            allowInsecureLoopbackForTesting: true);

        IReadOnlyList<WingetCommunityPackage> v1Hits = await reader.SearchAsync("Firefox", 10, ct);
        Assert.Single(v1Hits);
        Assert.Equal("Mozilla.Firefox", v1Hits[0].WingetId);
        Assert.Equal("137.0.1", v1Hits[0].LatestVersion);

        IReadOnlyDictionary<string, string> v1Versions = await reader.LookupLatestVersionsAsync(["Mozilla.Firefox"], cancellationToken: ct);
        Assert.Equal("137.0.1", v1Versions["Mozilla.Firefox"]);
    }

    [Fact]
    public void CuratedSoftwareCatalogCoversTenStandardCategoriesWithZeroHandwrittenSummariesOrCollisions()
    {
        SoftwareCatalogManifest fallback = CuratedSoftwareCatalogDefaults.CreateFallbackManifest();
        Assert.Equal(CuratedSoftwareCatalogDefaults.CurrentSchemaVersion, fallback.SchemaVersion);

        string[] expectedCategories =
        [
            CuratedSoftwareCatalogDefaults.CategoryIds.Browser,
            CuratedSoftwareCatalogDefaults.CategoryIds.Dev,
            CuratedSoftwareCatalogDefaults.CategoryIds.Ai,
            CuratedSoftwareCatalogDefaults.CategoryIds.Office,
            CuratedSoftwareCatalogDefaults.CategoryIds.Messaging,
            CuratedSoftwareCatalogDefaults.CategoryIds.Security,
            CuratedSoftwareCatalogDefaults.CategoryIds.Media,
            CuratedSoftwareCatalogDefaults.CategoryIds.Creative,
            CuratedSoftwareCatalogDefaults.CategoryIds.Network,
            CuratedSoftwareCatalogDefaults.CategoryIds.Util,
        ];

        HashSet<string> builtInOrIgnored = new(StringComparer.OrdinalIgnoreCase)
        {
            "Microsoft.Edge",
            "Microsoft.Teams",
            "Microsoft.Outlook",
            "Microsoft.365Copilot",
            "WinFsp.WinFsp",
            "Microsoft.AppInstaller",
            "Microsoft.EdgeWebView2Runtime",
        };

        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenIconKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var countsByCategory = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < fallback.Entries.Count; i++)
        {
            SoftwareCatalogEntry entry = fallback.Entries[i];
            Assert.True(WingetIdValidator.IsValid(entry.WingetId), $"Invalid WinGet ID: {entry.WingetId}");
            Assert.True(seenIds.Add(entry.WingetId), $"Duplicate WinGet ID: {entry.WingetId}");
            Assert.True(seenIconKeys.Add(entry.IconKey), $"Duplicate IconKey '{entry.IconKey}' for {entry.WingetId}");
            Assert.DoesNotContain(entry.WingetId, builtInOrIgnored);
            Assert.Null(entry.Summary);
            Assert.False(string.IsNullOrWhiteSpace(entry.DisplayName));
            Assert.False(string.IsNullOrWhiteSpace(entry.Publisher));
            countsByCategory[entry.Category] = countsByCategory.TryGetValue(entry.Category, out int c) ? c + 1 : 1;
        }

        for (int i = 0; i < expectedCategories.Length; i++)
        {
            string cat = expectedCategories[i];
            Assert.True(
                countsByCategory.TryGetValue(cat, out int count) && count >= 20,
                $"Category '{cat}' expected >= 20 curated apps, got {count}.");
        }

        Assert.NotEmpty(fallback.Combos);
        for (int i = 0; i < fallback.Combos.Count; i++)
        {
            SoftwareCatalogCombo combo = fallback.Combos[i];
            Assert.NotEmpty(combo.WingetIds);
            for (int j = 0; j < combo.WingetIds.Count; j++)
            {
                Assert.Contains(combo.WingetIds[j], seenIds);
            }
        }
    }

    [Fact]
    public async Task WingetIndexReaderFetchesSha256VerifiedMszipManifestParsesLocalizedYamlAndCachesLocally()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SQLitePCL.Batteries_V2.Init();

        // Realistic Microsoft yaml-cpp merged manifest with \uXXXX Chinese escapes, zh-Hans-CN script tag,
        // nested AppsAndFeaturesEntries, multi-line ReleaseNotes, and top-level Scope/ReleaseDate inheritance.
        const string mergedYaml = """
            Author: Igor Pavlov
            Copyright: "Copyright \xA9 1999-2026 Igor Pavlov."
            Installers:
            - AppsAndFeaturesEntries:
              - ProductCode: '{23170F69-40C1-2701-2606-000001000000}'
                InstallerType: msi
              Architecture: x86
              InstallerSha256: 5E38F80C3752DE43887E7A99AD10668C14BF64DCC929A636510B54616EA7DEC7
              InstallerType: exe
              InstallerUrl: https://github.com/ip7z/7zip/releases/download/26.06/7z2606.exe
            - AppsAndFeaturesEntries:
              - ProductCode: '{23170F69-40C1-2702-2606-000001000000}'
              Architecture: x64
              InstallerSha256: 9B697F65ECC2D9B0152F5EE96D72DDE522A7827690349D9307935DACF40F42EC
              InstallerType: exe
              InstallerUrl: https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe
            License: LGPL-2.1
            LicenseUrl: https://7-zip.org/license.txt
            Localization:
            - Documentations:
              - DocumentLabel: "\u5E38\u89C1\u95EE\u9898"
                DocumentUrl: https://sparanoid.com/lab/7z/faq.html
              PackageLocale: zh-Hans-CN
              PackageUrl: https://sparanoid.com/lab/7z/download.html
              ShortDescription: "7-Zip \u662F\u4E00\u6B3E\u5F00\u6E90\u538B\u7F29\u8F6F\u4EF6\u3002"
              Tags:
              - "\u538B\u7F29"
              - "\u89E3\u538B"
            ManifestType: merged
            PackageIdentifier: 7zip.7zip
            PackageLocale: en-US
            PackageName: 7-Zip
            PackageUrl: https://7-zip.org/download.html
            PackageVersion: 26.06
            Publisher: Igor Pavlov
            PublisherUrl: https://7-zip.org/
            ReleaseDate: 2026-11-07
            ReleaseNotes: '- Improved split archive support.

              - Security fixes.'
            ReleaseNotesUrl: https://github.com/ip7z/7zip/releases/tag/26.06
            Scope: machine
            ShortDescription: A file archiver with a high compression ratio.
            Description: 7-Zip is a file archiver
              with a high compression ratio for ZIP and 7z formats.
            Tags:
            - archive
            - 7z
            """;

        byte[] manifestBytes = Encoding.UTF8.GetBytes(mergedYaml);
        string manifestSha = Convert.ToHexStringLower(SHA256.HashData(manifestBytes));
        string versionDataYaml = $"sV: 1.0\nvD:\n- v: '26.06'\n  rP: manifests/7/7zip/7zip/26.06/67fd\n  s256H: {manifestSha}\n";
        byte[] versionDataCompressed = TestMszipCompress(Encoding.UTF8.GetBytes(versionDataYaml));
        byte[] versionDataHashBytes = SHA256.HashData(versionDataCompressed);
        string versionDataHashHex = Convert.ToHexStringLower(versionDataHashBytes);

        // Verify CabinetDecompressor rejects empty/corrupt buffers cleanly.
        Assert.Throws<InvalidDataException>(() => CabinetDecompressor.DecompressMszip([]));
        Assert.Throws<InvalidDataException>(() => CabinetDecompressor.DecompressMszip([1, 2, 3, 4]));
        Assert.Throws<InvalidDataException>(() => CabinetDecompressor.DecompressMszip(versionDataCompressed, maxUncompressedBytes: 8));

        // Build synthetic v2 index.db with REAL 32-byte BLOB hash column.
        string dbPath = Path.Combine(_tempRoot, "index-details.db");
        using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=false"))
        {
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE packages (
                    id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    moniker TEXT,
                    latest_version TEXT,
                    hash BLOB
                );
                INSERT INTO packages VALUES ('7zip.7zip', '7-Zip', '7zip', '26.06', @h);
                """;
            cmd.Parameters.Add("@h", SqliteType.Blob).Value = versionDataHashBytes;
            cmd.ExecuteNonQuery();
        }

        string msixPath = Path.Combine(_tempRoot, "source2-details.msix");
        using (var zip = ZipFile.Open(msixPath, ZipArchiveMode.Create))
        {
            zip.CreateEntryFromFile(dbPath, "Public/index.db");
        }

        byte[] msixBytes = await File.ReadAllBytesAsync(msixPath, ct);
        string vdRoute = $"/cache/packages/7zip.7zip/{versionDataHashHex[..8]}/versionData.mszyml";
        const string manifestRoute = "/cache/manifests/7/7zip/7zip/26.06/67fd";

        await using var server = new LoopbackHttpFileServer(
            new Dictionary<string, (byte[] Body, string ContentType, string? ETag)>(StringComparer.OrdinalIgnoreCase)
            {
                ["/cache/source2.msix"] = (msixBytes, "application/octet-stream", "\"idx-det\""),
                [vdRoute] = (versionDataCompressed, "application/octet-stream", null),
                [manifestRoute] = (manifestBytes, "text/plain", null),
            });
        server.Start();

        string cacheDir = Path.Combine(_tempRoot, "winget-details-cache");
        using var reader = new WingetIndexReader(
            sourceMsixUrl: $"{server.BaseUrl}cache/source2.msix",
            cacheDirectory: cacheDir,
            requireMicrosoftSignature: false,
            allowInsecureLoopbackForTesting: true);

        // Fetch in zh-CN: must match zh-Hans-CN localization, decode \uXXXX escapes, prefer x64 installer,
        // inherit top-level Scope/ReleaseDate, and strip CDN shard suffix from GitHub ManifestWebUrl.
        WingetPackageDetails? zhDetails = await reader.FetchPackageDetailsAsync("7zip.7zip", "zh-CN", allowNetwork: true, ct);
        Assert.NotNull(zhDetails);
        Assert.Equal("7zip.7zip", zhDetails.WingetId);
        Assert.Equal("7-Zip", zhDetails.PackageName);
        Assert.Equal("26.06", zhDetails.PackageVersion);
        Assert.Equal("Igor Pavlov", zhDetails.Publisher);
        Assert.Equal("7-Zip 是一款开源压缩软件。", zhDetails.ShortDescription);
        Assert.Equal("7-Zip is a file archiver with a high compression ratio for ZIP and 7z formats.", zhDetails.Description);
        Assert.Equal("LGPL-2.1", zhDetails.License);
        Assert.Equal("https://sparanoid.com/lab/7z/download.html", zhDetails.PackageUrl);
        Assert.Equal("x64", zhDetails.Architecture);
        Assert.Equal("exe", zhDetails.InstallerType);
        Assert.Equal("machine", zhDetails.Scope);
        Assert.Equal("2026-11-07", zhDetails.ReleaseDate);
        Assert.Equal("9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec", zhDetails.InstallerSha256);
        Assert.Equal("https://github.com/microsoft/winget-pkgs/tree/master/manifests/7/7zip/7zip/26.06", zhDetails.ManifestWebUrl);
        Assert.Contains("Improved split archive support.", zhDetails.ReleaseNotes, StringComparison.Ordinal);
        Assert.Contains("Security fixes.", zhDetails.ReleaseNotes, StringComparison.Ordinal);
        Assert.Contains("压缩", zhDetails.Tags!);

        // Second fetch with allowNetwork:false must succeed from local manifest cache and resolve en-US cleanly.
        WingetPackageDetails? enCached = await reader.FetchPackageDetailsAsync("7zip.7zip", "en-US", allowNetwork: false, ct);
        Assert.NotNull(enCached);
        Assert.Equal("A file archiver with a high compression ratio.", enCached.ShortDescription);
        Assert.Equal("https://7-zip.org/download.html", enCached.PackageUrl);

        // Tampered manifest SHA-256 on CDN must be hard-rejected on cache miss.
        Directory.Delete(reader.ManifestCacheDirectory, recursive: true);
        server.SetRoute(manifestRoute, (Encoding.UTF8.GetBytes("PackageIdentifier: 7zip.7zip\nShortDescription: Tampered\n"), "text/plain", null));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            reader.FetchPackageDetailsAsync("7zip.7zip", "en-US", allowNetwork: true, ct));

        // Verify YAML 1.2 explicit indentation block scalar (|-2) and O(N) unclosed quoted scalar safety.
        const string explicitBlockYaml = """
            PackageIdentifier: Acme.BlockTest
            PackageName: BlockTest
            ReleaseNotes: |-2
              Line one
                Indented line two
            """;
        WingetPackageDetails blockParsed = WingetMergedManifestParser.ParseMergedManifest(explicitBlockYaml, "en-US", "Acme.BlockTest");
        Assert.Equal("Line one\n  Indented line two", blockParsed.ReleaseNotes);

        var hostileYaml = new StringBuilder("PackageIdentifier: Acme.Hostile\nShortDescription: \"unclosed\n");
        for (int line = 0; line < 20_000; line++)
        {
            hostileYaml.Append("  a\n");
        }

        WingetPackageDetails hostileParsed = WingetMergedManifestParser.ParseMergedManifest(hostileYaml.ToString(), "en-US", "Acme.Hostile");
        Assert.Equal("Acme.Hostile", hostileParsed.WingetId);
        Assert.False(string.IsNullOrEmpty(hostileParsed.ShortDescription));
    }

    private static byte[] TestMszipCompress(byte[] raw)
    {
        if (!TestCreateCompressor(2, IntPtr.Zero, out IntPtr handle))
        {
            throw new InvalidOperationException("CreateCompressor failed.");
        }

        try
        {
            TestCompress(handle, raw, (nuint)raw.Length, null, 0, out nuint required);
            byte[] output = new byte[(int)required];
            if (!TestCompress(handle, raw, (nuint)raw.Length, output, (nuint)output.Length, out nuint actual))
            {
                throw new InvalidOperationException("Compress failed.");
            }

            return output[..(int)actual];
        }
        finally
        {
            TestCloseCompressor(handle);
        }
    }

    [LibraryImport("cabinet.dll", EntryPoint = "CreateCompressor", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TestCreateCompressor(uint algorithm, IntPtr allocationRoutines, out IntPtr compressorHandle);

    [LibraryImport("cabinet.dll", EntryPoint = "Compress", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TestCompress(IntPtr compressorHandle, byte[] uncompressedData, nuint uncompressedDataSize, byte[]? compressedBuffer, nuint compressedBufferSize, out nuint compressedDataSize);

    [LibraryImport("cabinet.dll", EntryPoint = "CloseCompressor", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TestCloseCompressor(IntPtr compressorHandle);

    [Fact]
    public void WingetValidatorsComparersExitCodesAndGuestParsersHandleEdgeCases()
    {
        // WingetIdValidator strict boundary.
        Assert.True(WingetIdValidator.TryNormalize("  Microsoft.VisualStudioCode  ", out string norm));
        Assert.Equal("Microsoft.VisualStudioCode", norm);
        Assert.True(WingetIdValidator.IsValid("Notepad++.Notepad++"));
        Assert.False(WingetIdValidator.IsValid("Git.Git && calc.exe"));
        Assert.False(WingetIdValidator.IsValid("--silent"));
        Assert.False(WingetIdValidator.IsValid("..\\evil.exe"));
        Assert.False(WingetIdValidator.IsValid("no-dot-id"));

        // Bootstrap filename safety (rejects PowerShell Unicode smart-quote smuggling, wildcards, reserved names).
        Assert.True(WingetIdValidator.IsSafeBootstrapFileName("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle"));
        Assert.False(WingetIdValidator.IsSafeBootstrapFileName("pkg\u2019;Write-Output PWN;#.msix"));
        Assert.False(WingetIdValidator.IsSafeBootstrapFileName("pkg[1].msix"));
        Assert.False(WingetIdValidator.IsSafeBootstrapFileName("nul.msix"));
        Assert.Equal(string.Empty, WingetIdValidator.SanitizeIconKey("CON"));
        Assert.Equal(string.Empty, WingetIdValidator.SanitizeIconKey("nul"));

        // WingetVersionComparer conservative normalization (zero infinite upgrade loops).
        Assert.False(WingetVersionComparer.IsUpdateAvailable("24.09", "24.09.00.0"));
        Assert.False(WingetVersionComparer.IsUpdateAvailable("v1.2.3 (x64)", "1.2.3"));
        Assert.True(WingetVersionComparer.IsUpdateAvailable("1.2.3-rc.1", "1.2.3"));
        Assert.True(WingetVersionComparer.IsUpdateAvailable("1.98.0", "1.99.2"));
        Assert.False(WingetVersionComparer.IsUpdateAvailable("Unknown", "2.0.0"));
        Assert.False(WingetVersionComparer.IsUpdateAvailable("< 1.0.0", "2.0.0"));

        // WingetExitCodes classification.
        Assert.True(WingetExitCodes.IsSuccessForOperation(0, TemplateSoftwareOperationKind.Install, out bool upToDate0, out bool reboot0));
        Assert.False(upToDate0);
        Assert.False(reboot0);

        Assert.True(WingetExitCodes.IsSuccessForOperation(WingetExitCodes.RebootRequired, TemplateSoftwareOperationKind.Install, out _, out bool reboot3010));
        Assert.True(reboot3010);
        Assert.True(WingetExitCodes.IsRebootCode(WingetExitCodes.RebootRequired));
        Assert.True(WingetExitCodes.IsRebootCode(WingetExitCodes.RebootInitiated));

        Assert.True(WingetExitCodes.IsSuccessForOperation(WingetExitCodes.UpdateNotApplicable, TemplateSoftwareOperationKind.Upgrade, out bool upToDateUpgrade, out _));
        Assert.True(upToDateUpgrade);
        Assert.True(WingetExitCodes.IsSuccessForOperation(WingetExitCodes.PackageAlreadyInstalled, TemplateSoftwareOperationKind.Install, out bool upToDateInstall, out _));
        Assert.True(upToDateInstall);

        // Verify canonical WinGet & Windows HRESULT error codes are never swapped.
        Assert.Equal(unchecked((int)0x8A150008), WingetExitCodes.DownloadFailed);
        Assert.Equal(unchecked((int)0x8A150011), WingetExitCodes.InstallerHashMismatch);
        Assert.Equal(unchecked((int)0x80070422), WingetExitCodes.ServiceDisabled);
        Assert.Equal("SoftwareErr.DownloadFailed", WingetExitCodes.MapErrorLocalizationKey(WingetExitCodes.DownloadFailed));
        Assert.Equal("SoftwareErr.HashMismatch", WingetExitCodes.MapErrorLocalizationKey(WingetExitCodes.InstallerHashMismatch));
        Assert.Equal("SoftwareErr.ServiceDisabled", WingetExitCodes.MapErrorLocalizationKey(WingetExitCodes.ServiceDisabled));

        // GuestSoftwareManager DisplayIcon negative resource ID parser.
        Assert.True(GuestSoftwareManager.TryParseDisplayIcon("\"C:\\Program Files\\App\\app.exe\",-101", @"C:\Users\User", out string? path1, out int idx1));
        Assert.Equal(@"C:\Program Files\App\app.exe", path1);
        Assert.Equal(-101, idx1);

        Assert.True(GuestSoftwareManager.TryParseDisplayIcon(@"C:\Tools\tool.exe, 2", @"C:\Users\User", out string? path2, out int idx2));
        Assert.Equal(@"C:\Tools\tool.exe", path2);
        Assert.Equal(2, idx2);

        // GuestSoftwareManager winget list output parser (including real single-space & widest-ID rows).
        string sampleWingetList = """
            Name                                                  Id                                     Version  Available  Source
            -----------------------------------------------------------------------------------------------------------------------
            Git  Git.Git 2.56.1  2.56.1.2
            DB Browser for SQLite                                 DBBrowserForSQLite.DBBrowserForSQLite 3.13.1
            Node.js                                               OpenJS.NodeJS.LTS 22.14.0 winget
            Visual Studio Code   Microsoft.VisualStudioCode   1.99.2   winget
            7-Zip 24.09 (x64)    7zip.7zip                    24.09    winget
            Python 3.12.7        Python.Python.3.12           3.12.7   winget
            """;
        var parsed = new Dictionary<string, (string WingetId, string? Version)>(StringComparer.OrdinalIgnoreCase);
        GuestSoftwareManager.ParseWingetListOutput(sampleWingetList, parsed);
        Assert.Equal(("Git.Git", "2.56.1"), parsed["Git"]);
        Assert.Equal(("DBBrowserForSQLite.DBBrowserForSQLite", "3.13.1"), parsed["DB Browser for SQLite"]);
        Assert.Equal(("OpenJS.NodeJS.LTS", "22.14.0"), parsed["Node.js"]);
        Assert.Equal("Microsoft.VisualStudioCode", parsed["Visual Studio Code"].WingetId);
        Assert.Equal("7zip.7zip", parsed["7-Zip 24.09 (x64)"].WingetId);
        Assert.Equal(("Python.Python.3.12", "3.12.7"), parsed["Python 3.12.7"]);

        // GuestSoftwareManager inventory scan filters WinFsp + UWP runtime frameworks + App Installer
        // across BOTH registry and winget list sources, categorizes Windows inbox apps as "builtin",
        // and preserves curated/user apps including Windows Terminal.
        var realisticRawRecords = new List<GuestSoftwareManager.RawUninstallRecord>
        {
            new("Google Chrome", "144.0.7559.133", "Google LLC", null, null, 0),
            new("Detect It Easy", "3.10", "horsicq", null, null, 0),
            new("Microsoft Edge", "144.0.0.0", "Microsoft Corporation", null, null, 0),
            new("Microsoft Edge WebView2 Runtime", "144.0.0.0", "Microsoft Corporation", null, null, 0),
        };
        var realisticWingetMap = new Dictionary<string, (string WingetId, string? Version)>(StringComparer.OrdinalIgnoreCase)
        {
            ["Google Chrome"] = ("Google.Chrome", "144.0.7559.133"),
            ["WinFsp 2026"] = ("WinFsp.WinFsp", "2.1.25156"),
            ["App Installer"] = ("Microsoft.AppInstaller", "1.26.509.0"),
            ["Microsoft .Net Native Runtime Package …"] = ("Microsoft.DotNet.Native.Runtime.2.2", "2.2.28604.0"),
            ["Microsoft Visual C++ 2015 UWP Desktop …"] = ("Microsoft.VCLibs.Desktop.14", "14.0.33728.0"),
            ["Microsoft Visual C++ 2015 UWP Runtime …"] = ("Microsoft.VCLibs.14", "14.0.33519.0"),
            ["Microsoft.UI.Xaml.2.8"] = ("Microsoft.UI.Xaml.2.8", "8.2501.31001.0"),
            ["WindowsAppRuntime.1.6"] = ("Microsoft.WindowsAppRuntime.1.6", "6000.519.329.0"),
            ["WindowsAppRuntime.2"] = ("Microsoft.WindowsAppRuntime.2", "2.0.0.0"),
            ["Microsoft Teams"] = ("Microsoft.Teams", "1.0.0.1"),
            ["Outlook for Windows"] = ("Microsoft.Outlook", "1.0.0.0"),
            ["Microsoft 365 Copilot"] = ("Microsoft.365Copilot", "19.2506.56051.0"),
            ["Windows Terminal"] = ("Microsoft.WindowsTerminal", "1.24.11911.0"),
        };

        GuestInstalledSoftwareScanResult filteredScan = GuestSoftwareManager.BuildInventoryScanResult(
            realisticRawRecords,
            realisticWingetMap,
            skipIconIds: new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            profileRoot: @"C:\Users\admin",
            excludedGuestPrefixes: null,
            requestedMaxIcons: 0,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.DoesNotContain(filteredScan.Entries, e => string.Equals(e.WingetId, "WinFsp.WinFsp", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(filteredScan.Entries, e => string.Equals(e.WingetId, "Microsoft.AppInstaller", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(filteredScan.Entries, e => e.WingetId?.StartsWith("Microsoft.VCLibs.", StringComparison.OrdinalIgnoreCase) == true);
        Assert.DoesNotContain(filteredScan.Entries, e => e.WingetId?.StartsWith("Microsoft.UI.Xaml.", StringComparison.OrdinalIgnoreCase) == true);
        Assert.DoesNotContain(filteredScan.Entries, e => e.WingetId?.StartsWith("Microsoft.WindowsAppRuntime.", StringComparison.OrdinalIgnoreCase) == true);
        Assert.DoesNotContain(filteredScan.Entries, e => e.WingetId?.StartsWith("Microsoft.DotNet.Native.", StringComparison.OrdinalIgnoreCase) == true);
        Assert.DoesNotContain(filteredScan.Entries, e => e.DisplayName.Contains("WebView2", StringComparison.OrdinalIgnoreCase));

        TemplateSoftwareEntry[] userEntries = filteredScan.Entries
            .Where(e => !string.Equals(e.Category, "builtin", StringComparison.OrdinalIgnoreCase))
            .ToArray();
        Assert.Equal(3, userEntries.Length);
        Assert.Contains(userEntries, e => e.DisplayName == "Google Chrome" && e.WingetId == "Google.Chrome");
        Assert.Contains(userEntries, e => e.DisplayName == "Detect It Easy" && e.Source == TemplateSoftwareSource.Manual);
        Assert.Contains(userEntries, e => e.DisplayName == "Windows Terminal" && e.WingetId == "Microsoft.WindowsTerminal");

        TemplateSoftwareEntry[] builtInEntries = filteredScan.Entries
            .Where(e => string.Equals(e.Category, "builtin", StringComparison.OrdinalIgnoreCase))
            .ToArray();
        Assert.Equal(4, builtInEntries.Length);
        Assert.Contains(builtInEntries, e => e.DisplayName == "Microsoft Edge");
        Assert.Contains(builtInEntries, e => e.WingetId == "Microsoft.Teams");
        Assert.Contains(builtInEntries, e => e.WingetId == "Microsoft.Outlook");
        Assert.Contains(builtInEntries, e => e.WingetId == "Microsoft.365Copilot");
    }

    [Fact]
    public async Task InstallerThatRestartedItselfOutsideWingetIsAwaitedAndEndedOnTimeoutOrCancel()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string setupPath = CreateSetupProgram(Path.Combine(_tempRoot, "WinGet"));
        string downloadFolder = $@"\{Path.GetFileName(_tempRoot)}\WinGet\";

        Assert.Equal(
            DetachedInstallerOutcome.NotFound,
            await DetachedInstallerMonitor.WaitForExitAsync(downloadFolder, TimeSpan.FromSeconds(30), ct));

        using (Process installer = StartSetup(setupPath, seconds: 2))
        {
            Assert.Equal(
                DetachedInstallerOutcome.Exited,
                await DetachedInstallerMonitor.WaitForExitAsync(downloadFolder, TimeSpan.FromSeconds(30), ct));
            Assert.True(installer.HasExited);
        }

        using (Process stuckInstaller = StartSetup(setupPath, seconds: 60))
        {
            Assert.Equal(
                DetachedInstallerOutcome.TimedOut,
                await DetachedInstallerMonitor.WaitForExitAsync(downloadFolder, TimeSpan.Zero, ct));
            await stuckInstaller.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(10), ct);
        }

        using Process canceledInstaller = StartSetup(setupPath, seconds: 60);
        using var userCancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => DetachedInstallerMonitor.WaitForExitAsync(downloadFolder, TimeSpan.FromSeconds(30), userCancel.Token));
        await canceledInstaller.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    [Fact]
    public async Task ResultOfAnInstallerThatRestartedItselfDependsOnWhetherTheAppIsThere()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string guestProfile = Path.Combine(_tempRoot, "guest");
        string setupPath = CreateSetupProgram(guestProfile + DetachedInstallerMonitor.WingetDownloadFolder);
        using var telemetry = new KernelTelemetryCollector(enableEtwSession: false);
        await using var guest = new GuestControlServer(
            new TcpListener(IPAddress.Loopback, 0),
            ensureUserProfileForPathOverride: static _ => new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotALocalUser),
            resolveGuestUserProfilePathOverride: () => guestProfile,
            sessionKeyStore: new GuestSessionKeyStore(enableVolatileRegistryPersistence: false),
            telemetryCollector: telemetry,
            ownsTelemetryCollector: false);
        guest.Start();
        int guestPort = Assert.NotNull(guest.LocalListenPort);
        var client = new GuestControlClient(
            NullLogger.Instance,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, guestPort, token);
                return tcp.GetStream();
            });
        Guid vmId = Guid.NewGuid();
        Assert.NotNull(await client.TryBootstrapSessionKeyAsync(vmId, ct));

        GuestSoftwareOpResult missing = await InstallAsync($"exit {WingetExitCodes.NoApplicationsFound}");
        Assert.False(missing.Succeeded);
        Assert.Equal("0x8A150006", missing.ErrorCode);

        GuestSoftwareOpResult installed = await InstallAsync("type \"%~dp0list.txt\"");
        Assert.True(installed.Succeeded, installed.DiagnosticTail);
        Assert.Equal("1.0.0", installed.InstalledVersion);

        // A query that fails says nothing about the app, so the result of WinGet stands.
        Assert.True((await InstallAsync("exit 1")).Succeeded);

        // An installer that had to be ended has failed, also when an older version is still there.
        Assert.Equal(
            IpcErrorCodes.Timeout,
            GuestSoftwareManager.GetDetachedInstallerError(DetachedInstallerOutcome.TimedOut, isAppMissing: false));

        async Task<GuestSoftwareOpResult> InstallAsync(string listCommand)
        {
            string winget = Path.Combine(_tempRoot, "winget.cmd");
            await File.WriteAllTextAsync(winget, $"@echo off\r\nif \"%1\"==\"list\" {listCommand}\r\n", ct);
            await File.WriteAllTextAsync(
                Path.Combine(_tempRoot, "list.txt"),
                "Name       Id         Version\r\n-----------------------------\r\nVendor App Vendor.App 1.0.0\r\n",
                ct);
            using Process installer = StartSetup(setupPath, seconds: 3);
            GuestSoftwareOpResult result = await client.RunWinGetPackageOpAsync(
                vmId,
                new GuestSoftwareOpRequest(
                    "Vendor.App",
                    TemplateSoftwareOperationKind.Install,
                    GuestUsername: "sandvisor",
                    GuestPassword: "unused",
                    WingetExecutablePath: winget),
                ct);
            Assert.True(installer.HasExited);
            return result;
        }
    }

    private static string CreateSetupProgram(string downloadFolder)
    {
        string packageFolder = Path.Combine(downloadFolder, "Vendor.App.1.0");
        Directory.CreateDirectory(packageFolder);
        string setupPath = Path.Combine(packageFolder, "setup.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), setupPath);
        return setupPath;
    }

    private static Process StartSetup(string setupPath, int seconds) => Process.Start(new ProcessStartInfo(setupPath)
    {
        Arguments = string.Create(CultureInfo.InvariantCulture, $"/d /c ping -n {seconds + 1} 127.0.0.1 >nul"),
        CreateNoWindow = true,
        UseShellExecute = false,
    })!;

    [Fact]
    public async Task OrchestratorSoftwareJobEnforcesHostBounceOrderingConflictsPrivacyCloneAndIconCleanup()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string dataRoot = Path.Combine(_tempRoot, "orch-data");
        Directory.CreateDirectory(dataRoot);
        string pipeName = $"Sandvisor.SwTest.{Guid.NewGuid():N}";

        var driver = new RecordingSoftwareExecutionDriver();
        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager);

        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            templateSoftwareExecutionDriver: driver);

        await orchestrator.InitializeAsync(ct);

        var currentUserSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        await using var ipcServer = new NamedPipeIpcServer(orchestrator, pipeName, allowedUserSid: currentUserSid);
        ipcServer.Start();

        using var client = new NamedPipeBackendClient(pipeName, requestAdminElevationAsync: static _ => Task.FromResult(false));

        // Seed base image + sealed template VHDX.
        configStore.EnsureDirectoryStructure();
        string baseVhdx = Path.Combine(configStore.BaseImagesDirectory, "base-sw-test.vhdx");
        vhdxManager.CreateDynamicBaseVhdx(baseVhdx, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);
        vhdxManager.SetReadOnlyLock(baseVhdx, readOnly: true);
        var baseImage = new BaseImageRecord(
            Id: "base-sw-test",
            Name: "Win11 Test Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: baseVhdx,
            VirtualSizeBytes: (long)TestVhdxVirtualSizeBytes,
            FileSizeBytes: (long)TestVhdxVirtualSizeBytes,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        await configStore.UpsertBaseImageAsync(baseImage, ct);

        string tplVhdx = Path.Combine(configStore.TemplatesDirectory, "tpl-sw-1.vhdx");
        vhdxManager.CreateDifferencingVhdx(tplVhdx, baseVhdx);
        vhdxManager.SetReadOnlyLock(tplVhdx, readOnly: true);
        var template = new SoftwareTemplateRecord(
            Id: "tpl-sw-1",
            Name: "Store Test Template",
            Description: string.Empty,
            BaseImageId: baseImage.Id,
            VhdxPath: tplVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);
        await configStore.UpsertTemplateAsync(template, ct);

        var adminCaller = new CallerIdentityInfo(ProcessId: Environment.ProcessId, Sid: currentUserSid.Value, IsElevatedAdmin: true);
        var otherStandardCaller = new CallerIdentityInfo(ProcessId: 12345, Sid: "S-1-5-21-9999-8888-7777-1005", IsElevatedAdmin: false);

        // 1. Security: invalid WinGet ID must be rejected immediately.
        IpcResponse badIdResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-bad-id",
                IpcCommandNames.StartTemplateSoftwareJob,
                StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                    TemplateId: template.Id,
                    Operations: [new TemplateSoftwareOperationRequest("Git.Git && calc.exe", "Evil")])),
            adminCaller,
            ct);
        Assert.False(badIdResp.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badIdResp.ErrorCode);

        // 2. Start a serial 3-item job:
        //    - Item 1 returns 3010 (RebootRequired) -> must trigger Host Bounce BEFORE ScanInstalledSoftware!
        //    - Item 2 fails with DownloadFailed -> must NOT abort Item 3!
        //    - Item 3 returns 0x8A15002B (AlreadyUpToDate) -> normalized to AlreadyUpToDate!
        //    - Gate inside Item 1 lets us test mid-job Conflict guards on SealTemplate & DeleteTemplate + multi-user privacy!
        driver.PauseFirstOperation = true;
        driver.ResultsByWingetId["Git.Git"] = new GuestSoftwareOpResult(
            "Git.Git", TemplateSoftwareOperationKind.Install, Succeeded: true, ExitCode: WingetExitCodes.RebootRequired, RequiresReboot: true, InstalledVersion: "2.48.1");
        driver.ResultsByWingetId["Broken.App"] = new GuestSoftwareOpResult(
            "Broken.App", TemplateSoftwareOperationKind.Install, Succeeded: false, ExitCode: WingetExitCodes.DownloadFailed, ErrorCode: "DownloadFailed", DiagnosticTail: "HTTP 503");
        driver.ResultsByWingetId["7zip.7zip"] = new GuestSoftwareOpResult(
            "7zip.7zip", TemplateSoftwareOperationKind.Upgrade, Succeeded: true, ExitCode: WingetExitCodes.UpdateNotApplicable, AlreadyUpToDate: true, InstalledVersion: "24.09");
        driver.ScanResult = new GuestInstalledSoftwareScanResult(
            Entries:
            [
                new TemplateSoftwareEntry("Git", "Git.Git", "2.48.1", "Git", "dev", TemplateSoftwareSource.Store, IconKey: "git"),
                new TemplateSoftwareEntry("Manual Custom App", null, "1.0.0", "Acme", null, TemplateSoftwareSource.Manual, IconKey: "guest-custom1", NeedsLightBackdrop: true),
            ],
            ExtractedIcons:
            [
                new TemplateSoftwareIconEntry("guest-custom1", Convert.ToBase64String(s_validPngBytes), NeedsLightBackdrop: true),
            ]);

        IpcResponse startResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-start",
                IpcCommandNames.StartTemplateSoftwareJob,
                StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                    TemplateId: template.Id,
                    Operations:
                    [
                        new TemplateSoftwareOperationRequest("Git.Git", "Git", TemplateSoftwareOperationKind.Install, "git"),
                        new TemplateSoftwareOperationRequest("Broken.App", "Broken App", TemplateSoftwareOperationKind.Install),
                        new TemplateSoftwareOperationRequest("7zip.7zip", "7-Zip", TemplateSoftwareOperationKind.Upgrade, "7zip"),
                    ],
                    AutoSeal: true)),
            adminCaller,
            ct);
        Assert.True(startResp.Success, startResp.ErrorMessage);
        Assert.NotNull(startResp.TemplateSoftwareJob);

        await driver.FirstOperationEntered.WaitAsync(TimeSpan.FromSeconds(5), ct);

        // 2a. Mid-job Conflict guards on SealTemplate, DeleteTemplate, CloneTemplate, and StartTemplateMaintenance.
        IpcResponse sealBlocked = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-seal-mid", IpcCommandNames.SealTemplate, TemplateId: template.Id),
            adminCaller,
            ct);
        Assert.False(sealBlocked.Success);
        Assert.Equal(IpcErrorCodes.Conflict, sealBlocked.ErrorCode);

        IpcResponse deleteBlocked = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-del-mid", IpcCommandNames.DeleteTemplate, TemplateId: template.Id),
            adminCaller,
            ct);
        Assert.False(deleteBlocked.Success);
        Assert.Equal(IpcErrorCodes.Conflict, deleteBlocked.ErrorCode);

        IpcResponse cloneBlocked = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-clone-mid", IpcCommandNames.CloneTemplate, TemplateId: template.Id),
            adminCaller,
            ct);
        Assert.False(cloneBlocked.Success);
        Assert.Equal(IpcErrorCodes.Conflict, cloneBlocked.ErrorCode);

        IpcResponse maintBlocked = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-maint-mid", IpcCommandNames.StartTemplateMaintenance, TemplateId: template.Id),
            adminCaller,
            ct);
        Assert.False(maintBlocked.Success);
        Assert.Equal(IpcErrorCodes.Conflict, maintBlocked.ErrorCode);

        // A launch without a template names the install that keeps the only template unlocked.
        await configStore.UpdateTemplateAsync(template.Id, static latest => latest with { IsSealedReadOnly = false }, ct);
        IpcResponse launchBlocked = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-launch-mid",
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    SandboxId: null,
                    TemplateId: null,
                    NetworkOverride: null,
                    ForceHostInstalledRun: false)),
            adminCaller,
            ct);
        Assert.False(launchBlocked.Success);
        Assert.Equal(IpcErrorCodes.Conflict, launchBlocked.ErrorCode);
        await configStore.UpdateTemplateAsync(template.Id, static latest => latest with { IsSealedReadOnly = true }, ct);

        // 2a-ii. Atomic batch validation on ModifyTemplateSoftwareJob(Append): invalid second ID must NOT partially append first ID.
        IpcResponse badBatchAppend = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-append-bad-batch",
                IpcCommandNames.ModifyTemplateSoftwareJob,
                ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                    template.Id,
                    TemplateSoftwareJobActions.Append,
                    Operations:
                    [
                        new TemplateSoftwareOperationRequest("VideoLAN.VLC", "VLC"),
                        new TemplateSoftwareOperationRequest("Bad && Id", "Bad"),
                    ])),
            adminCaller,
            ct);
        Assert.False(badBatchAppend.Success);
        Assert.Equal(IpcErrorCodes.InvalidArgument, badBatchAppend.ErrorCode);

        // 2b. Multi-user privacy: non-admin different SID sees redacted snapshot without items/logs/SID.
        IpcResponse otherUserPoll = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-poll-other", IpcCommandNames.GetTemplateSoftwareJobProgress, TemplateId: template.Id),
            otherStandardCaller,
            ct);
        Assert.True(otherUserPoll.Success);
        Assert.NotNull(otherUserPoll.TemplateSoftwareJob);
        Assert.False(otherUserPoll.TemplateSoftwareJob.CanViewDetails);
        Assert.Empty(otherUserPoll.TemplateSoftwareJob.Items);
        Assert.Null(otherUserPoll.TemplateSoftwareJob.LogTail);
        Assert.Null(otherUserPoll.TemplateSoftwareJob.InitiatorSid);

        // 2c. Live ModifyTemplateSoftwareJob: append + remove-queued.
        IpcResponse appendResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-append",
                IpcCommandNames.ModifyTemplateSoftwareJob,
                ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                    template.Id,
                    TemplateSoftwareJobActions.Append,
                    Operations: [new TemplateSoftwareOperationRequest("SumatraPDF.SumatraPDF", "SumatraPDF")])),
            adminCaller,
            ct);
        Assert.True(appendResp.Success, appendResp.ErrorMessage);
        Assert.Equal(4, appendResp.TemplateSoftwareJob!.Items.Count);

        IpcResponse removeResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-remove",
                IpcCommandNames.ModifyTemplateSoftwareJob,
                ModifyTemplateSoftwareJob: new ModifyTemplateSoftwareJobRequest(
                    template.Id,
                    TemplateSoftwareJobActions.RemoveQueued,
                    TargetWingetId: "SumatraPDF.SumatraPDF")),
            adminCaller,
            ct);
        Assert.True(removeResp.Success, removeResp.ErrorMessage);
        Assert.Equal(3, removeResp.TemplateSoftwareJob!.Items.Count);

        // Release gate and wait for completion.
        driver.ReleaseFirstOperation.TrySetResult();
        TemplateSoftwareJobState finalJob = await WaitForJobCompletionAsync(orchestrator, adminCaller, template.Id, ct);

        Assert.Equal(TemplateSoftwareJobPhase.CompletedWithErrors, finalJob.Phase);
        Assert.True(finalJob.AutoSealed); // One broken installer must not leave the whole template unusable.
        Assert.Equal(TemplateSoftwareJobItemStatus.Succeeded, finalJob.Items[0].Status);
        Assert.Equal(TemplateSoftwareJobItemStatus.Failed, finalJob.Items[1].Status);
        Assert.Equal(TemplateSoftwareJobItemStatus.AlreadyUpToDate, finalJob.Items[2].Status);

        // CRITICAL ORDERING INVARIANT:
        // 1. PrimeSession runs after EnsureSession and BEFORE EnsureWinGetReady.
        // 2. Host Bounce (3010) triggers PrimeSession again BEFORE ScanInstalledSoftware!
        int ensureIdx = driver.StepLog.IndexOf("EnsureSession");
        int firstPrimeIdx = driver.StepLog.IndexOf("PrimeSession");
        int wingetReadyIdx = driver.StepLog.IndexOf("EnsureWinGetReady");
        int bounceIdx = driver.StepLog.IndexOf("Bounce");
        int postBouncePrimeIdx = driver.StepLog.IndexOf("PrimeSession", bounceIdx + 1);
        int scanIdx = driver.StepLog.IndexOf("Scan");
        Assert.True(ensureIdx >= 0 && firstPrimeIdx > ensureIdx && wingetReadyIdx > firstPrimeIdx,
            $"Expected EnsureSession -> PrimeSession -> EnsureWinGetReady, got: {string.Join(" -> ", driver.StepLog)}");
        Assert.True(bounceIdx >= 0, "Expected Host Bounce after 3010 exit code.");
        Assert.True(postBouncePrimeIdx > bounceIdx && scanIdx > postBouncePrimeIdx,
            $"Expected Bounce -> PrimeSession -> Scan, got order: {string.Join(" -> ", driver.StepLog)}");

        // 3. Passive read-only IPC GetTemplateSoftwareIcons returns guest-extracted PNG icon (both direct and over real Named Pipe!).
        IpcResponse iconsResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-icons", IpcCommandNames.GetTemplateSoftwareIcons, TemplateId: template.Id),
            otherStandardCaller,
            ct);
        Assert.True(iconsResp.Success);
        Assert.NotNull(iconsResp.TemplateSoftwareIcons);
        Assert.Single(iconsResp.TemplateSoftwareIcons.Icons);
        Assert.Equal("guest-custom1", iconsResp.TemplateSoftwareIcons.Icons[0].IconKey);
        Assert.True(iconsResp.TemplateSoftwareIcons.Icons[0].NeedsLightBackdrop);

        IpcResponse pipeIconsResp = await client.SendAsync(
            new IpcRequest("req-icons-pipe", IpcCommandNames.GetTemplateSoftwareIcons, TemplateId: template.Id),
            ct);
        Assert.True(pipeIconsResp.Success, pipeIconsResp.ErrorMessage);
        Assert.NotNull(pipeIconsResp.TemplateSoftwareIcons);
        Assert.Single(pipeIconsResp.TemplateSoftwareIcons.Icons);
        Assert.Equal("guest-custom1", pipeIconsResp.TemplateSoftwareIcons.Icons[0].IconKey);

        // 4. Clean 1-item job with RequiresRebootForServices (legacy baseline-v3 DoSvc migration)
        // must bounce ONCE before running operations, preserve builtin in SoftwareInventory while
        // omitting builtin from legacy InstalledSoftware, and AutoSeal cleanly.
        driver.StepLog.Clear();
        driver.RequireServiceRebootOnce = true;
        driver.ScanResult = new GuestInstalledSoftwareScanResult(
            Entries:
            [
                new TemplateSoftwareEntry("Git", "Git.Git", "2.48.1", "Git", "dev", TemplateSoftwareSource.Store, "git"),
                new TemplateSoftwareEntry("7-Zip", "7zip.7zip", "24.09", "Igor Pavlov", "tools", TemplateSoftwareSource.Store, "7zip"),
                new TemplateSoftwareEntry("Custom Tool", null, "1.0.0", "Acme", null, TemplateSoftwareSource.Manual, "guest-custom1", NeedsLightBackdrop: true),
                new TemplateSoftwareEntry("Microsoft Teams", "Microsoft.Teams", "1.0.0.1", "Microsoft", "builtin", TemplateSoftwareSource.Store),
            ],
            ExtractedIcons: [new TemplateSoftwareIconEntry("guest-custom1", Convert.ToBase64String(s_validPngBytes), NeedsLightBackdrop: true)]);

        // Chat comes from the Microsoft Store and was uninstalled on the desktop. Only the in-guest scan can notice that.
        TemplateSoftwareEntry chat = new("Contoso Chat", "Contoso.Chat", Source: TemplateSoftwareSource.Store);
        _ = await configStore.UpdateTemplateAsync(
            template.Id,
            latest => latest with { SoftwareInventory = [.. latest.SoftwareInventory!, chat] },
            ct);
        await configStore.UpsertAppAsync(
            new SandboxAppEntry(
                "app-chat",
                adminCaller.Sid!,
                chat.DisplayName,
                template.Id,
                GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(chat.WingetId, chat.DisplayName),
                chat.WingetId),
            ct);
        IpcResponse cleanStart = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-start-clean",
                IpcCommandNames.StartTemplateSoftwareJob,
                StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                    TemplateId: template.Id,
                    Operations: [new TemplateSoftwareOperationRequest("7zip.7zip", "7-Zip")],
                    AutoSeal: true)),
            adminCaller,
            ct);
        Assert.True(cleanStart.Success, cleanStart.ErrorMessage);
        TemplateSoftwareJobState cleanFinal = await WaitForJobCompletionAsync(orchestrator, adminCaller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Completed, cleanFinal.Phase);
        Assert.True(cleanFinal.AutoSealed);
        Assert.Contains("FinalizeAndSeal", driver.StepLog);

        // Verify exact one-time service bounce ordering before running any package op.
        int firstReady = driver.StepLog.IndexOf("EnsureWinGetReady");
        int svcBounce = driver.StepLog.IndexOf("Bounce", firstReady + 1);
        int secondPrime = driver.StepLog.IndexOf("PrimeSession", svcBounce + 1);
        int secondReady = driver.StepLog.IndexOf("EnsureWinGetReady", secondPrime + 1);
        int firstOp = driver.StepLog.FindIndex(s => s.StartsWith("Op:", StringComparison.Ordinal));
        Assert.True(
            firstReady >= 0 && svcBounce > firstReady && secondPrime > svcBounce && secondReady > secondPrime && firstOp > secondReady,
            $"Expected EnsureWinGetReady -> Bounce -> PrimeSession -> EnsureWinGetReady -> Op, got: {string.Join(" -> ", driver.StepLog)}");

        // The user picked 7-Zip in the store, so the disk check at locking must not offer it as a new app.
        SandvisorStateDocument installedState = await configStore.GetStateAsync(ct);
        Assert.DoesNotContain(installedState.Apps!, static app => app.Id == "app-chat");
        IReadOnlyList<TemplateSoftwareEntry> installedInventory = installedState.Templates.Single(t => t.Id == template.Id).SoftwareInventory!;
        Assert.False(installedInventory.Single(static entry => entry.WingetId == "7zip.7zip").IsNewlyFound);
        Assert.Null(installedInventory.Single(static entry => entry.DisplayName == "Custom Tool").IsNewlyFound);

        // 5. CloneTemplate must copy SoftwareInventory (including builtin), legacy InstalledSoftware (excluding builtin),
        // SoftwareInventoryScannedAtUtc, AND icon cache!
        IpcResponse cloneResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-clone", IpcCommandNames.CloneTemplate, TemplateId: template.Id, Name: "Cloned Store Template"),
            adminCaller,
            ct);
        Assert.True(cloneResp.Success, cloneResp.ErrorMessage);
        Assert.NotNull(cloneResp.Template);
        Assert.NotNull(cloneResp.Template.SoftwareInventory);
        Assert.Equal(4, cloneResp.Template.SoftwareInventory.Count);
        Assert.Equal(3, cloneResp.Template.InstalledSoftware.Count);
        Assert.DoesNotContain("Microsoft Teams", cloneResp.Template.InstalledSoftware);
        Assert.NotNull(cloneResp.Template.SoftwareInventoryScannedAtUtc);

        IpcResponse clonedIconsResp = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-cloned-icons", IpcCommandNames.GetTemplateSoftwareIcons, TemplateId: cloneResp.Template.Id),
            otherStandardCaller,
            ct);
        Assert.True(clonedIconsResp.Success);
        Assert.Single(clonedIconsResp.TemplateSoftwareIcons!.Icons);

        // 6. Normal DeleteTemplate cleans up template icon cache directory.
        string clonedIconDir = Path.Combine(configStore.CacheDirectory, TemplateSoftwareIconStore.IconsRootFolderName, cloneResp.Template.Id);
        Assert.True(Directory.Exists(clonedIconDir));

        IpcResponse delCloned = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-del-clone", IpcCommandNames.DeleteTemplate, TemplateId: cloneResp.Template.Id),
            adminCaller,
            ct);
        Assert.True(delCloned.Success, delCloned.ErrorMessage);
        Assert.False(Directory.Exists(clonedIconDir));

        // 7. Outdated BaseImage cascade delete cleans up dependent template icon cache directory.
        string origIconDir = Path.Combine(configStore.CacheDirectory, TemplateSoftwareIconStore.IconsRootFolderName, template.Id);
        Assert.True(Directory.Exists(origIconDir));

        await configStore.UpsertBaseImageAsync(baseImage with { GuestEnvironmentVersion = 1 }, ct);
        IpcResponse delOutdatedBase = await orchestrator.HandleRequestAsync(
            new IpcRequest("req-del-outdated-base", IpcCommandNames.DeleteBaseImage, BaseImageId: baseImage.Id),
            adminCaller,
            ct);
        Assert.True(delOutdatedBase.Success, delOutdatedBase.ErrorMessage);
        Assert.False(Directory.Exists(origIconDir));

        // 8. Host-side inventory sanitizer bounds malicious oversized guest scan payloads (prevents state.json / 16MB IPC DoS).
        var oversizedRaw = new List<TemplateSoftwareEntry>(300);
        for (int i = 0; i < 300; i++)
        {
            oversizedRaw.Add(new TemplateSoftwareEntry(
                DisplayName: new string('X', 400),
                WingetId: i == 0 ? "Git.Git" : "Bad && Id",
                Version: new string('9', 200),
                Publisher: new string('P', 300),
                Category: new string('C', 120),
                Source: TemplateSoftwareSource.Store,
                IconKey: i == 0 ? "git" : "../../CON",
                EstimatedSizeBytes: -10));
        }

        IReadOnlyList<TemplateSoftwareEntry> bounded = TemplateSoftwareJobCoordinator.SanitizeGuestInventoryEntries(oversizedRaw);
        Assert.Equal(256, bounded.Count);
        Assert.Equal(ResourceNameValidator.MaxLength, bounded[0].DisplayName.Length);
        Assert.Equal("Git.Git", bounded[0].WingetId);
        Assert.Equal(64, bounded[0].Version!.Length);
        Assert.Equal(128, bounded[0].Publisher!.Length);
        Assert.Equal(64, bounded[0].Category!.Length);
        Assert.Equal("git", bounded[0].IconKey);
        Assert.Null(bounded[0].EstimatedSizeBytes);
        Assert.Null(bounded[1].WingetId);
        Assert.Null(bounded[1].IconKey);
    }

    [Fact]
    public async Task SoftwareJobReprimesAfter1641RebootAndFailsCleanlyOnPrimeError()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var driver = new RecordingSoftwareExecutionDriver();
        (SandboxOrchestrator createdOrchestrator, SoftwareTemplateRecord template, CallerIdentityInfo adminCaller) =
            await CreateOrchestratorWithLockedTemplateAsync("prime", driver, ct);
        await using SandboxOrchestrator orchestrator = createdOrchestrator;

        // 1. Spontaneous 1641 reboot on Item 1 must Bounce AND re-prime Session 1 before Item 2 runs.
        driver.ResultsByWingetId["Microsoft.VCRedist.2015+.x64"] = new GuestSoftwareOpResult(
            "Microsoft.VCRedist.2015+.x64",
            TemplateSoftwareOperationKind.Install,
            Succeeded: true,
            ExitCode: WingetExitCodes.RebootInitiated,
            RequiresReboot: true,
            InstalledVersion: "14.42");
        driver.ResultsByWingetId["Microsoft.WindowsTerminal"] = new GuestSoftwareOpResult(
            "Microsoft.WindowsTerminal",
            TemplateSoftwareOperationKind.Install,
            Succeeded: true,
            ExitCode: 0,
            InstalledVersion: "1.22");

        IpcResponse start1641 = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-start-1641",
                IpcCommandNames.StartTemplateSoftwareJob,
                StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                    TemplateId: template.Id,
                    Operations:
                    [
                        new TemplateSoftwareOperationRequest("Microsoft.VCRedist.2015+.x64", "VC++ Redist"),
                        new TemplateSoftwareOperationRequest("Microsoft.WindowsTerminal", "Windows Terminal"),
                    ],
                    AutoSeal: false)),
            adminCaller,
            ct);
        Assert.True(start1641.Success, start1641.ErrorMessage);

        TemplateSoftwareJobState completed1641 = await WaitForJobCompletionAsync(orchestrator, adminCaller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Completed, completed1641.Phase);

        int op1Idx = driver.StepLog.IndexOf("Op:Install:Microsoft.VCRedist.2015+.x64");
        int bounceIdx = driver.StepLog.IndexOf("Bounce", op1Idx + 1);
        int rePrimeIdx = driver.StepLog.IndexOf("PrimeSession", bounceIdx + 1);
        int op2Idx = driver.StepLog.IndexOf("Op:Install:Microsoft.WindowsTerminal", rePrimeIdx + 1);
        Assert.True(
            op1Idx > 0 && bounceIdx > op1Idx && rePrimeIdx > bounceIdx && op2Idx > rePrimeIdx,
            $"Expected Op1 -> Bounce -> PrimeSession -> Op2, got: {string.Join(" -> ", driver.StepLog)}");

        // 2. Session prime failure aborts cleanly BEFORE EnsureWinGetReady runs, surfacing localized error.
        driver.StepLog.Clear();
        driver.PrimeException = new InvalidOperationException(SandvisorLocalizer.Get("SoftwareErr.SessionPrimeFailed"));

        IpcResponse startPrimeFail = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                "req-start-prime-fail",
                IpcCommandNames.StartTemplateSoftwareJob,
                StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                    TemplateId: template.Id,
                    Operations: [new TemplateSoftwareOperationRequest("7zip.7zip", "7-Zip")],
                    AutoSeal: false)),
            adminCaller,
            ct);
        Assert.True(startPrimeFail.Success, startPrimeFail.ErrorMessage);

        TemplateSoftwareJobState failedJob = await WaitForJobCompletionAsync(orchestrator, adminCaller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Failed, failedJob.Phase);
        Assert.Equal(SandvisorLocalizer.Get("SoftwareErr.SessionPrimeFailed"), failedJob.ErrorMessage);
        Assert.DoesNotContain("EnsureWinGetReady", driver.StepLog);
    }

    [Fact]
    public async Task SoftwareJobLocksTheTemplateAfterFailureOrCancelAndClosesTheQueueFirst()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var driver = new RecordingSoftwareExecutionDriver();
        (SandboxOrchestrator orchestrator, SoftwareTemplateRecord template, CallerIdentityInfo caller) =
            await CreateOrchestratorWithLockedTemplateAsync("wrapup", driver, ct);
        await using var ownedOrchestrator = orchestrator;

        // 1. An app that failed is tried again in its old place while the queue still runs.
        int attempts = 0;
        StepGate secondInstall = driver.PauseAt("Op:Install:Second.App");
        driver.ResultFactory = id => string.Equals(id, "First.App", StringComparison.OrdinalIgnoreCase) && ++attempts == 1
            ? new GuestSoftwareOpResult(id, TemplateSoftwareOperationKind.Install, Succeeded: false, ExitCode: WingetExitCodes.DownloadFailed)
            : null;
        await StartJobAsync(autoSeal: true, "First.App", "Second.App");
        await secondInstall.Entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
        IpcResponse retry = await ModifyJobAsync(new ModifyTemplateSoftwareJobRequest(
            template.Id,
            TemplateSoftwareJobActions.Append,
            Operations: [new TemplateSoftwareOperationRequest("first.app", "First")]));
        Assert.True(retry.Success, retry.ErrorMessage);
        Assert.Equal(
            [TemplateSoftwareJobItemStatus.Queued, TemplateSoftwareJobItemStatus.Installing],
            retry.TemplateSoftwareJob!.Items.Select(static item => item.Status));
        secondInstall.Release();
        TemplateSoftwareJobState retried = await WaitForJobCompletionAsync(orchestrator, caller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Completed, retried.Phase);
        Assert.Equal(2, attempts);

        // 2. Canceling keeps what is installed, and the template is still scanned and locked.
        driver.Reset();
        secondInstall = driver.PauseAt("Op:Install:Second.App");
        await StartJobAsync(autoSeal: true, "First.App", "Second.App", "Third.App");
        await secondInstall.Entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
        IpcResponse cancel = await ModifyJobAsync(new ModifyTemplateSoftwareJobRequest(template.Id, TemplateSoftwareJobActions.CancelAll));
        Assert.True(cancel.Success, cancel.ErrorMessage);
        TemplateSoftwareJobState canceled = await WaitForJobCompletionAsync(orchestrator, caller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Canceled, canceled.Phase);
        Assert.Equal(
            [TemplateSoftwareJobItemStatus.Succeeded, TemplateSoftwareJobItemStatus.Canceled, TemplateSoftwareJobItemStatus.Canceled],
            canceled.Items.Select(static item => item.Status));
        Assert.True(canceled.AutoSealed);
        Assert.Equal(["Scan", "FinalizeAndSeal"], driver.StepLog.TakeLast(2));

        // The same goes for a cancel before the first app is installed, because the user may have installed something by hand.
        driver.Reset();
        StepGate firstInstall = driver.PauseAt("Op:Install:First.App");
        await StartJobAsync(autoSeal: true, "First.App");
        await firstInstall.Entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
        cancel = await ModifyJobAsync(new ModifyTemplateSoftwareJobRequest(template.Id, TemplateSoftwareJobActions.CancelAll));
        Assert.True(cancel.Success, cancel.ErrorMessage);
        canceled = await WaitForJobCompletionAsync(orchestrator, caller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Canceled, canceled.Phase);
        Assert.Equal(["Scan", "FinalizeAndSeal"], driver.StepLog.TakeLast(2));

        // A restart that an installer began is finished before the disk is locked, even if the user cancels during it.
        driver.Reset();
        driver.ResultFactory = static id => new GuestSoftwareOpResult(
            id,
            TemplateSoftwareOperationKind.Install,
            Succeeded: false,
            ExitCode: WingetExitCodes.RebootInitiated);
        StepGate restart = driver.PauseAt("Bounce");
        await StartJobAsync(autoSeal: true, "First.App", "Second.App");
        await restart.Entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
        driver.PauseAt("Bounce").Release();
        cancel = await ModifyJobAsync(new ModifyTemplateSoftwareJobRequest(template.Id, TemplateSoftwareJobActions.CancelAll));
        Assert.True(cancel.Success, cancel.ErrorMessage);
        canceled = await WaitForJobCompletionAsync(orchestrator, caller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Canceled, canceled.Phase);
        Assert.False(canceled.PendingReboot);
        Assert.Equal(["Bounce", "Bounce", "PrimeSession", "Scan", "FinalizeAndSeal"], driver.StepLog.TakeLast(5));

        // 3. Once scanning starts, the queue takes no more apps and a late cancel changes nothing. Auto-lock can still be turned off.
        driver.Reset();
        StepGate scan = driver.PauseAt("Scan");
        await StartJobAsync(autoSeal: true, "First.App");
        await scan.Entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
        IpcResponse lateAppend = await ModifyJobAsync(new ModifyTemplateSoftwareJobRequest(
            template.Id,
            TemplateSoftwareJobActions.Append,
            Operations: [new TemplateSoftwareOperationRequest("Late.App", "Late")]));
        Assert.False(lateAppend.Success);
        Assert.False(lateAppend.TemplateSoftwareJob!.CanAppend);
        IpcResponse lateCancel = await ModifyJobAsync(new ModifyTemplateSoftwareJobRequest(template.Id, TemplateSoftwareJobActions.CancelAll));
        Assert.True(lateCancel.Success, lateCancel.ErrorMessage);
        Assert.False(lateCancel.TemplateSoftwareJob!.CanCancel);
        IpcResponse keepUnlocked = await ModifyJobAsync(new ModifyTemplateSoftwareJobRequest(
            template.Id,
            TemplateSoftwareJobActions.SetAutoSeal,
            AutoSeal: false));
        Assert.True(keepUnlocked.Success, keepUnlocked.ErrorMessage);
        scan.Release();
        TemplateSoftwareJobState unlocked = await WaitForJobCompletionAsync(orchestrator, caller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Completed, unlocked.Phase);
        Assert.False(unlocked.AutoSealed);
        Assert.DoesNotContain("FinalizeAndSeal", driver.StepLog);

        // 4. A template that could not even be prepared is locked again, and the first error is the one that is reported.
        driver.Reset();
        driver.PrimeException = new InvalidOperationException("prime failed");
        await StartJobAsync(autoSeal: true, "First.App");
        TemplateSoftwareJobState failed = await WaitForJobCompletionAsync(orchestrator, caller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.Failed, failed.Phase);
        Assert.Equal("prime failed", failed.ErrorMessage);
        Assert.True(failed.AutoSealed);
        Assert.Equal(["Scan", "FinalizeAndSeal"], driver.StepLog.TakeLast(2));

        // 5. A lock that fails is reported as an error, never as a locked template.
        driver.Reset();
        driver.SealException = new IOException("disk is in use");
        await StartJobAsync(autoSeal: true, "First.App");
        TemplateSoftwareJobState notLocked = await WaitForJobCompletionAsync(orchestrator, caller, template.Id, ct);
        Assert.Equal(TemplateSoftwareJobPhase.CompletedWithErrors, notLocked.Phase);
        Assert.Equal(SandvisorLocalizer.Get("SoftwareErr.TemplateSealFailed"), notLocked.ErrorMessage);
        Assert.False(notLocked.AutoSealed);

        // 6. A service shutdown is not a user cancel. It must stop at once instead of scanning and locking.
        driver.Reset();
        StepGate install = driver.PauseAt("Op:Install:First.App");
        await StartJobAsync(autoSeal: true, "First.App");
        await install.Entered.WaitAsync(TimeSpan.FromSeconds(5), ct);
        await orchestrator.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal("Op:Install:First.App", driver.StepLog[^1]);

        async Task StartJobAsync(bool autoSeal, params string[] wingetIds)
        {
            IpcResponse response = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.StartTemplateSoftwareJob,
                    StartTemplateSoftwareJob: new StartTemplateSoftwareJobRequest(
                        template.Id,
                        [.. wingetIds.Select(static id => new TemplateSoftwareOperationRequest(id, id))],
                        AutoSeal: autoSeal)),
                caller,
                ct);
            Assert.True(response.Success, response.ErrorMessage);
        }

        Task<IpcResponse> ModifyJobAsync(ModifyTemplateSoftwareJobRequest request) => orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ModifyTemplateSoftwareJob, ModifyTemplateSoftwareJob: request),
            caller,
            ct);
    }

    [Fact]
    public async Task LoopbackHvSocketTunnelExplicitPerPidSidBindingEnforcesFailClosedAndTracksPeerPid()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSid = LoopbackHvSocketTunnel.GetCurrentUserSid();
        const string differentAdminSid = "S-1-5-21-111111111-222222222-333333333-1001";
        const string mismatchedExplicitSid = "S-1-5-21-999999999-888888888-777777777-1009";

        var upstreamConnectedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseUpstreamTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var tunnel = new LoopbackHvSocketTunnel(
            upstreamStreamFactory: _ =>
            {
                upstreamConnectedTcs.TrySetResult();
                return Task.FromResult<Stream>(new BlockingEchoMemoryStream(releaseUpstreamTcs.Task));
            },
            authorizedUserSid: differentAdminSid,
            allowSameUserSid: false,
            peerProcessValidator: static _ => true);
        int port = tunnel.Start();

        // 1. Before AllowProcessId, different _authorizedUserSid rejects current process even though peerProcessValidator returns true.
        await AssertConnectionRejectedAsync(port, ct);

        // 2. Explicit per-PID SID binding matching a WRONG SID must fail closed immediately (must NOT fall through to peerProcessValidator).
        Assert.True(tunnel.AllowProcessId(Environment.ProcessId, allowedUserSid: mismatchedExplicitSid));
        await AssertConnectionRejectedAsync(port, ct);
        Assert.True(tunnel.RevokeProcessId(Environment.ProcessId));

        // 3. Explicit per-PID SID binding matching the exact helper SID succeeds across multi-admin tunnel reuse.
        Assert.True(tunnel.AllowProcessId(Environment.ProcessId, allowedUserSid: currentUserSid));
        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, port, ct);
            await upstreamConnectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

            // PeerPid tracking distinguishes our helper's own connection from any concurrent Edit Desktop connection.
            Assert.True(tunnel.ActiveConnectionCount >= 1);
            Assert.False(tunnel.HasActiveConnectionOtherThanProcess(Environment.ProcessId));
            Assert.True(tunnel.HasActiveConnectionOtherThanProcess(Environment.ProcessId + 1));

            releaseUpstreamTcs.TrySetResult();
        }

        // 4. Revoking the PID immediately blocks subsequent connections again.
        Assert.True(tunnel.RevokeProcessId(Environment.ProcessId));
        await AssertConnectionRejectedAsync(port, ct);
    }

    [Fact]
    public async Task GuestSessionPrimeHelpersValidateCliPipeServerPidWtsSessionsAndDevBinaryPath()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. GuestSessionPrimeHost strict CLI & pipe-name validation (coordinator + hidden-desktop worker).
        string validPipe = $"{GuestSessionPrimeHost.PipeNamePrefix}0123456789abcdef0123456789abcdef";
        string validWorkerPipe = $"{GuestSessionPrimeHost.WorkerPipeNamePrefix}0123456789abcdef0123456789abcdef";
        Assert.True(GuestSessionPrimeHost.IsPrimeSessionCommandLine([GuestSessionPrimeHost.PrimeSessionFlag]));
        Assert.True(GuestSessionPrimeHost.IsPrimeSessionCommandLine([GuestSessionPrimeHost.PrimeSessionWorkerFlag]));
        Assert.True(GuestSessionPrimeHost.TryParseCommandLine(
            [GuestSessionPrimeHost.PrimeSessionFlag, GuestSessionPrimeHost.PipeFlag, validPipe, GuestSessionPrimeHost.ParentPidFlag, "4321"],
            out GuestSessionPrimeOptions parsed));
        Assert.Equal(validPipe, parsed.PipeName);
        Assert.Equal(4321, parsed.ParentProcessId);
        Assert.False(parsed.IsWorker);

        Assert.True(GuestSessionPrimeHost.TryParseCommandLine(
            [GuestSessionPrimeHost.PrimeSessionWorkerFlag, GuestSessionPrimeHost.PipeFlag, validWorkerPipe, GuestSessionPrimeHost.ParentPidFlag, "4321"],
            out GuestSessionPrimeOptions parsedWorker));
        Assert.Equal(validWorkerPipe, parsedWorker.PipeName);
        Assert.Equal(4321, parsedWorker.ParentProcessId);
        Assert.True(parsedWorker.IsWorker);

        // Reject mixed coordinator/worker flags and pipe prefixes.
        Assert.False(GuestSessionPrimeHost.TryParseCommandLine(
            [GuestSessionPrimeHost.PrimeSessionFlag, GuestSessionPrimeHost.PipeFlag, validWorkerPipe, GuestSessionPrimeHost.ParentPidFlag, "4321"],
            out _));
        Assert.False(GuestSessionPrimeHost.TryParseCommandLine(
            [GuestSessionPrimeHost.PrimeSessionWorkerFlag, GuestSessionPrimeHost.PipeFlag, validPipe, GuestSessionPrimeHost.ParentPidFlag, "4321"],
            out _));

        Assert.False(GuestSessionPrimeHost.TryParseCommandLine([GuestSessionPrimeHost.PrimeSessionFlag], out _));
        Assert.False(GuestSessionPrimeHost.TryParseCommandLine(
            [GuestSessionPrimeHost.PrimeSessionFlag, GuestSessionPrimeHost.PipeFlag, "Other.Pipe.Name", GuestSessionPrimeHost.ParentPidFlag, "10"],
            out _));
        Assert.False(GuestSessionPrimeHost.TryParseCommandLine(
            [GuestSessionPrimeHost.PrimeSessionFlag, GuestSessionPrimeHost.PipeFlag, $"{GuestSessionPrimeHost.PipeNamePrefix}..\\evil", GuestSessionPrimeHost.ParentPidFlag, "10"],
            out _));
        Assert.False(GuestSessionPrimeHost.TryParseCommandLine(
            [GuestSessionPrimeHost.PrimeSessionFlag, GuestSessionPrimeHost.PipeFlag, validPipe, GuestSessionPrimeHost.ParentPidFlag, "0"],
            out _));

        // 2. GuestWtsSessionHelper filtering: ignores Session 0, empty LogonUI, SYSTEM/DWM/UMFD; prefers WTSActive over WTSDisconnected and reports active state accurately.
        WtsSessionCandidate[] sessions =
        [
            new(0, IsActive: true, Username: "admin"),
            new(1, IsActive: true, Username: string.Empty),
            new(1, IsActive: true, Username: "SYSTEM"),
            new(1, IsActive: true, Username: "DWM-1"),
            new(1, IsActive: true, Username: "UMFD-1"),
            new(2, IsActive: false, Username: "admin"),
            new(3, IsActive: true, Username: "admin"),
        ];
        Assert.True(GuestWtsSessionHelper.TrySelectLoggedOnUserSession(sessions, "ADMIN", out uint selectedActive, out bool activeFlag));
        Assert.Equal(3u, selectedActive);
        Assert.True(activeFlag);

        Assert.True(GuestWtsSessionHelper.TrySelectLoggedOnUserSession(
            [new(1, IsActive: true, Username: string.Empty), new(2, IsActive: false, Username: "admin")],
            "admin",
            out uint selectedDisconnected,
            out bool disconnectedActiveFlag));
        Assert.Equal(2u, selectedDisconnected);
        Assert.False(disconnectedActiveFlag);

        Assert.False(GuestWtsSessionHelper.TrySelectLoggedOnUserSession(
            [new(0, IsActive: true, Username: "admin"), new(1, IsActive: true, Username: string.Empty), new(1, IsActive: true, Username: "DWM-1")],
            "admin",
            out _,
            out _));

        // 3. GuestSessionPrimer dev-build resolution preserves exact bin configuration subpath & fails closed on signature error.
        string fakeRepoRoot = Path.Combine(_tempRoot, "fake-repo");
        string serviceReleaseDir = Path.Combine(fakeRepoRoot, "src", "Sandvisor.Service", "bin", "Release", "net10.0-windows");
        string appReleaseDir = Path.Combine(fakeRepoRoot, "src", "Sandvisor.App", "bin", "Release", "net10.0-windows");
        string appDebugDir = Path.Combine(fakeRepoRoot, "src", "Sandvisor.App", "bin", "Debug", "net10.0-windows");
        Directory.CreateDirectory(serviceReleaseDir);
        Directory.CreateDirectory(appReleaseDir);
        Directory.CreateDirectory(appDebugDir);
        string fakeServiceExe = Path.Combine(serviceReleaseDir, "Sandvisor.Service.exe");
        string fakeAppReleaseExe = Path.Combine(appReleaseDir, "Sandvisor.App.exe");
        string fakeAppDebugExe = Path.Combine(appDebugDir, "Sandvisor.App.exe");
        File.WriteAllBytes(fakeServiceExe, []);
        File.WriteAllBytes(fakeAppReleaseExe, []);
        File.WriteAllBytes(fakeAppDebugExe, []);

        string? resolvedDev = GuestSessionPrimer.ResolveVerifiedAppExecutablePath(
            fakeServiceExe,
            serviceSignerThumbprint: null,
            selfSignatureVerificationFailed: false);
        Assert.Equal(Path.GetFullPath(fakeAppReleaseExe), resolvedDev);

        Assert.Null(GuestSessionPrimer.ResolveVerifiedAppExecutablePath(
            fakeServiceExe,
            serviceSignerThumbprint: null,
            selfSignatureVerificationFailed: true));

        // 4. PipeSecurityHelper.VerifyServerPipeIdentity enforces explicit expectedServerProcessId over a real Named Pipe.
        var currentSid = new SecurityIdentifier(ProcessTokenHelper.GetCurrentUserSid());
        string verifyPipeName = $"{GuestSessionPrimeHost.PipeNamePrefix}{Guid.NewGuid():N}";
        using NamedPipeServerStream serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
            verifyPipeName,
            allowedUserSid: currentSid,
            maxNumberOfServerInstances: 1,
            firstPipeInstance: true);
        Task acceptTask = serverPipe.WaitForConnectionAsync(ct);

        using var clientPipe = new NamedPipeClientStream(
            ".",
            verifyPipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);
        await clientPipe.ConnectAsync(5000, ct);
        await acceptTask;

        PipeSecurityHelper.VerifyServerPipeIdentity(clientPipe, verifyPipeName, expectedServerProcessId: Environment.ProcessId);
        Assert.Throws<UnauthorizedAccessException>(() =>
            PipeSecurityHelper.VerifyServerPipeIdentity(clientPipe, verifyPipeName, expectedServerProcessId: Environment.ProcessId + 1));

        PipeSecurityHelper.VerifyServerPipeOwnedByCurrentUser(
            clientPipe,
            verifyPipeName,
            expectedServerProcessId: Environment.ProcessId);
        Assert.Throws<UnauthorizedAccessException>(() =>
            PipeSecurityHelper.VerifyServerPipeOwnedByCurrentUser(
                clientPipe,
                verifyPipeName,
                expectedServerProcessId: Environment.ProcessId + 1));

        // 5. Verify GuestSessionPrimer.TryReadProcessCreationTimeTicks uses the exact same .NET UTC ticks epoch
        //    as PipeSecurityHelper.VerifyClientCaller (prevents 1601 FILETIME vs 0001 DateTime epoch mismatch).
        CallerIdentityInfo verifiedClient = PipeSecurityHelper.VerifyClientCaller(serverPipe, currentSid);
        using (var currentProc = System.Diagnostics.Process.GetCurrentProcess())
        using (var safeProcHandle = new SafeKernelHandle(currentProc.Handle, ownsHandle: false))
        {
            long primerTicks = GuestSessionPrimer.TryReadProcessCreationTimeTicks(safeProcHandle);
            Assert.True(primerTicks > 0);
            Assert.Equal(verifiedClient.ProcessCreationTimeUtcTicks, primerTicks);
        }

        // 6. Real Win32 end-to-end hidden-desktop P1 -> P2 bootstrap & kernel worker verification
        //    (CreateDesktopW + STARTUPINFO.lpDesktop + nested Job Object + NtQueryInformationProcess).
        string appExePath = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        if (File.Exists(appExePath))
        {
            string bootstrapPipeName = $"{GuestSessionPrimeHost.PipeNamePrefix}{Guid.NewGuid():N}";
            using NamedPipeServerStream bootstrapPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
                bootstrapPipeName,
                allowedUserSid: currentSid,
                maxNumberOfServerInstances: 1,
                firstPipeInstance: true);

            using var p1Job = new ProcessTreeJobTracker(killOnClose: true);
            using var unrelatedJob = new ProcessTreeJobTracker(killOnClose: true);
            string p1Args = string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"{GuestSessionPrimeHost.PrimeSessionFlag} {GuestSessionPrimeHost.PipeFlag} {bootstrapPipeName} {GuestSessionPrimeHost.ParentPidFlag} {Environment.ProcessId}");
            int p1Pid = p1Job.LaunchAndTrackProcess(
                appExePath,
                p1Args,
                workingDirectory: AppContext.BaseDirectory,
                createNoWindow: true);
            using System.Diagnostics.Process p1Proc = System.Diagnostics.Process.GetProcessById(p1Pid);
            try
            {
                using var bootstrapCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                bootstrapCts.CancelAfter(TimeSpan.FromSeconds(10));
                await bootstrapPipe.WaitForConnectionAsync(bootstrapCts.Token);

                CallerIdentityInfo p1Caller = PipeSecurityHelper.VerifyClientCaller(bootstrapPipe, currentSid);
                Assert.Equal(p1Proc.Id, p1Caller.ProcessId);

                GuestSessionPrimeBootstrap? bootstrap = await IpcFraming.ReceiveAsync(
                    bootstrapPipe,
                    SandvisorIpcJsonContext.Default.GuestSessionPrimeBootstrap,
                    bootstrapCts.Token);
                Assert.NotNull(bootstrap);
                Assert.True(string.IsNullOrWhiteSpace(bootstrap.ErrorMessage), bootstrap.ErrorMessage);
                Assert.True(bootstrap.WorkerProcessId > 0);
                Assert.NotEqual(p1Proc.Id, bootstrap.WorkerProcessId);
                Assert.True(bootstrap.WorkerCreationTimeUtcTicks > 0);

                using (var p1Handle = new SafeKernelHandle(p1Proc.Handle, ownsHandle: false))
                {
                    bool verified = GuestSessionPrimer.TryVerifyPrimeWorkerProcess(
                        workerPid: bootstrap.WorkerProcessId,
                        expectedWorkerCreationTicks: bootstrap.WorkerCreationTimeUtcTicks,
                        expectedParentPid: p1Proc.Id,
                        parentProcessHandle: p1Handle,
                        expectedUserSid: currentSid.Value,
                        expectedAppPath: appExePath,
                        requiredJobHandle: p1Job.JobHandle,
                        out SafeKernelHandle? verifiedWorkerHandle,
                        out string? verifyErr);
                    Assert.True(verified, verifyErr);
                    Assert.NotNull(verifiedWorkerHandle);
                    Assert.False(verifiedWorkerHandle.IsInvalid);
                    verifiedWorkerHandle.Dispose();

                    // Tamper checks: unrelated job, mismatched parent PID, creation ticks, SID, and image path MUST fail closed.
                    Assert.False(GuestSessionPrimer.TryVerifyPrimeWorkerProcess(
                        bootstrap.WorkerProcessId,
                        bootstrap.WorkerCreationTimeUtcTicks,
                        p1Proc.Id,
                        p1Handle,
                        currentSid.Value,
                        appExePath,
                        unrelatedJob.JobHandle,
                        out SafeKernelHandle? badJobHandle,
                        out _));
                    Assert.Null(badJobHandle);

                    Assert.False(GuestSessionPrimer.TryVerifyPrimeWorkerProcess(
                        bootstrap.WorkerProcessId,
                        bootstrap.WorkerCreationTimeUtcTicks,
                        Environment.ProcessId,
                        p1Handle,
                        currentSid.Value,
                        appExePath,
                        p1Job.JobHandle,
                        out SafeKernelHandle? badParentHandle,
                        out _));
                    Assert.Null(badParentHandle);

                    Assert.False(GuestSessionPrimer.TryVerifyPrimeWorkerProcess(
                        bootstrap.WorkerProcessId,
                        bootstrap.WorkerCreationTimeUtcTicks + 1,
                        p1Proc.Id,
                        p1Handle,
                        currentSid.Value,
                        appExePath,
                        p1Job.JobHandle,
                        out SafeKernelHandle? badTicksHandle,
                        out _));
                    Assert.Null(badTicksHandle);

                    Assert.False(GuestSessionPrimer.TryVerifyPrimeWorkerProcess(
                        bootstrap.WorkerProcessId,
                        bootstrap.WorkerCreationTimeUtcTicks,
                        p1Proc.Id,
                        p1Handle,
                        "S-1-5-18",
                        appExePath,
                        p1Job.JobHandle,
                        out SafeKernelHandle? badSidHandle,
                        out _));
                    Assert.Null(badSidHandle);

                    Assert.False(GuestSessionPrimer.TryVerifyPrimeWorkerProcess(
                        bootstrap.WorkerProcessId,
                        bootstrap.WorkerCreationTimeUtcTicks,
                        p1Proc.Id,
                        p1Handle,
                        currentSid.Value,
                        Path.Combine(_tempRoot, "Other.exe"),
                        p1Job.JobHandle,
                        out SafeKernelHandle? badPathHandle,
                        out _));
                    Assert.Null(badPathHandle);
                }

                // Send invalid port (0) so coordinator cleanly tears down suspended P2 + hidden desktop without RDP.
                await IpcFraming.SendAsync(
                    bootstrapPipe,
                    new GuestSessionPrimeRequest("test-sbx", LocalRdpTunnelPort: 0, "admin", string.Empty),
                    SandvisorIpcJsonContext.Default.GuestSessionPrimeRequest,
                    bootstrapCts.Token);

                GuestSessionPrimeResult? invalidPortResult = await IpcFraming.ReceiveAsync(
                    bootstrapPipe,
                    SandvisorIpcJsonContext.Default.GuestSessionPrimeResult,
                    bootstrapCts.Token);
                Assert.NotNull(invalidPortResult);
                Assert.False(invalidPortResult.Success);

                await p1Proc.WaitForExitAsync(bootstrapCts.Token);
                Assert.Equal(1, p1Proc.ExitCode);
            }
            finally
            {
                if (!p1Proc.HasExited)
                {
                    try
                    {
                        p1Proc.Kill(entireProcessTree: true);
                    }
                    catch (InvalidOperationException)
                    {
                    }
                }
            }
        }
    }

    private static async Task AssertConnectionRejectedAsync(int port, CancellationToken ct)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, ct);
        NetworkStream stream = client.GetStream();
        byte[] probe = new byte[16];
        try
        {
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(TimeSpan.FromSeconds(3));
            int read = await stream.ReadAsync(probe, readCts.Token);
            Assert.Equal(0, read);
        }
        catch (IOException)
        {
            // Connection reset by tunnel on unauthorized client rejection is expected.
        }
        catch (SocketException)
        {
            // Connection reset by tunnel on unauthorized client rejection is expected.
        }
    }

    private sealed class BlockingEchoMemoryStream(Task releaseTask) : Stream
    {
        private readonly Task _releaseTask = releaseTask;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => 0;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _releaseTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            return 0;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
    }

    private async Task<(SandboxOrchestrator Orchestrator, SoftwareTemplateRecord Template, CallerIdentityInfo Caller)>
        CreateOrchestratorWithLockedTemplateAsync(string name, RecordingSoftwareExecutionDriver driver, CancellationToken ct)
    {
        string dataRoot = Path.Combine(_tempRoot, $"service-data-{name}");
        Directory.CreateDirectory(dataRoot);
        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            new BaseImageBuilder(vhdxManager),
            new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager),
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            templateSoftwareExecutionDriver: driver);
        await orchestrator.InitializeAsync(ct);

        configStore.EnsureDirectoryStructure();
        string baseVhdx = Path.Combine(configStore.BaseImagesDirectory, $"base-{name}.vhdx");
        string templateVhdx = Path.Combine(configStore.TemplatesDirectory, $"tpl-{name}.vhdx");
        vhdxManager.CreateDynamicBaseVhdx(baseVhdx, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);
        vhdxManager.SetReadOnlyLock(baseVhdx, readOnly: true);
        vhdxManager.CreateDifferencingVhdx(templateVhdx, baseVhdx);
        vhdxManager.SetReadOnlyLock(templateVhdx, readOnly: true);

        var baseImage = new BaseImageRecord(
            Id: $"base-{name}",
            Name: "Win11 Test Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: baseVhdx,
            VirtualSizeBytes: (long)TestVhdxVirtualSizeBytes,
            FileSizeBytes: (long)TestVhdxVirtualSizeBytes,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        await configStore.UpsertBaseImageAsync(baseImage, ct);

        var template = new SoftwareTemplateRecord(
            Id: $"tpl-{name}",
            Name: "Test Template",
            Description: string.Empty,
            BaseImageId: baseImage.Id,
            VhdxPath: templateVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);
        await configStore.UpsertTemplateAsync(template, ct);

        var caller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: true);
        return (orchestrator, template, caller);
    }

    private static async Task<TemplateSoftwareJobState> WaitForJobCompletionAsync(
        SandboxOrchestrator orchestrator,
        CallerIdentityInfo caller,
        string templateId,
        CancellationToken ct)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            IpcResponse poll = await orchestrator.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetTemplateSoftwareJobProgress, TemplateId: templateId),
                caller,
                ct);
            if (poll.Success && poll.TemplateSoftwareJob is { IsCompleted: true } completed)
            {
                return completed;
            }

            await Task.Delay(30, ct);
        }

        throw new TimeoutException("Timed out waiting for template software job completion.");
    }

    /// <summary>
    /// Holds a job at one step, so a test can act on it at exactly that moment.
    /// </summary>
    private sealed class StepGate
    {
        private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Entered => _entered.Task;

        public void Release() => _released.TrySetResult();

        public Task PassAsync(CancellationToken cancellationToken)
        {
            _entered.TrySetResult();
            return _released.Task.WaitAsync(cancellationToken);
        }
    }

    private sealed class RecordingSoftwareExecutionDriver : ITemplateSoftwareExecutionDriver
    {
        private readonly Dictionary<string, StepGate> _gates = [];

        public List<string> StepLog { get; } = [];

        public Func<string, GuestSoftwareOpResult?>? ResultFactory { get; set; }

        public Exception? SealException { get; set; }

        public StepGate PauseAt(string step) => _gates[step] = new StepGate();

        public void Reset()
        {
            _gates.Clear();
            StepLog.Clear();
            ResultFactory = null;
            PrimeException = null;
            SealException = null;
        }

        private Task EnterStepAsync(string step, CancellationToken cancellationToken)
        {
            StepLog.Add(step);
            return _gates.TryGetValue(step, out StepGate? gate) ? gate.PassAsync(cancellationToken) : Task.CompletedTask;
        }

        public Dictionary<string, GuestSoftwareOpResult> ResultsByWingetId { get; } = new(StringComparer.OrdinalIgnoreCase);

        public GuestInstalledSoftwareScanResult? ScanResult { get; set; }

        public bool PauseFirstOperation { get; set; }

        public TaskCompletionSource FirstOperationEnteredTcs { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task FirstOperationEntered => FirstOperationEnteredTcs.Task;

        public TaskCompletionSource ReleaseFirstOperation { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        private int _opCount;

        public Exception? PrimeException { get; set; }

        public bool RequireServiceRebootOnce { get; set; }

        public Task<ActiveSandboxSession?> EnsureHeadlessMaintenanceSessionAsync(
            SoftwareTemplateRecord template,
            CallerIdentityInfo caller,
            bool temporaryAllowInternet,
            bool restartMaintenanceForNetwork,
            CancellationToken cancellationToken)
        {
            StepLog.Add("EnsureSession");
            return Task.FromResult<ActiveSandboxSession?>(null);
        }

        public async Task<ActiveSandboxSession?> BounceMaintenanceSessionAsync(
            SoftwareTemplateRecord template,
            CallerIdentityInfo caller,
            bool temporaryAllowInternet,
            CancellationToken cancellationToken)
        {
            await EnterStepAsync("Bounce", cancellationToken);
            return null;
        }

        public Task EnsureInteractiveSessionReadyAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            CallerIdentityInfo caller,
            CancellationToken cancellationToken)
        {
            StepLog.Add("PrimeSession");
            if (PrimeException is not null)
            {
                return Task.FromException(PrimeException);
            }

            return Task.CompletedTask;
        }

        public Task<GuestWinGetReadyResult> EnsureWinGetReadyAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            IReadOnlyList<string>? stagedHostBootstrapPaths,
            CallerIdentityInfo caller,
            CancellationToken cancellationToken)
        {
            StepLog.Add("EnsureWinGetReady");
            bool needsBounce = RequireServiceRebootOnce;
            if (needsBounce)
            {
                RequireServiceRebootOnce = false;
            }

            return Task.FromResult(new GuestWinGetReadyResult(
                IsReady: true,
                WingetExecutablePath: @"C:\winget.exe",
                WingetVersion: "v1.10.0",
                RequiresRebootForServices: needsBounce));
        }

        public async Task<GuestSoftwareOpResult> RunWinGetPackageOpAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            TemplateSoftwareOperationRequest operation,
            string? wingetExecutablePath,
            CancellationToken cancellationToken)
        {
            await EnterStepAsync($"Op:{operation.Kind}:{operation.WingetId}", cancellationToken);
            if (Interlocked.Increment(ref _opCount) == 1 && PauseFirstOperation)
            {
                FirstOperationEnteredTcs.TrySetResult();
                await ReleaseFirstOperation.Task.WaitAsync(cancellationToken);
            }

            if (ResultFactory?.Invoke(operation.WingetId) is { } produced)
            {
                return produced;
            }

            if (ResultsByWingetId.TryGetValue(operation.WingetId, out GuestSoftwareOpResult? configured))
            {
                return configured;
            }

            return new GuestSoftwareOpResult(operation.WingetId, operation.Kind, Succeeded: true, ExitCode: 0, InstalledVersion: "1.0.0");
        }

        public async Task<GuestInstalledSoftwareScanResult?> ScanInstalledSoftwareAsync(
            SoftwareTemplateRecord template,
            ActiveSandboxSession? session,
            string? wingetExecutablePath,
            CancellationToken cancellationToken)
        {
            await EnterStepAsync("Scan", cancellationToken);
            return ScanResult;
        }

        public Task<SoftwareTemplateRecord?> FinalizeAndSealTemplateAsync(
            SoftwareTemplateRecord template,
            CallerIdentityInfo caller,
            CancellationToken cancellationToken)
        {
            StepLog.Add("FinalizeAndSeal");
            if (SealException is not null)
            {
                return Task.FromException<SoftwareTemplateRecord?>(SealException);
            }

            return Task.FromResult<SoftwareTemplateRecord?>(template with { IsSealedReadOnly = true });
        }
    }
}
