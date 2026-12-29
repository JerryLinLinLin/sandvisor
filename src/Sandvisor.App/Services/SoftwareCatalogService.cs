using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;

namespace Sandvisor.App.Services;

/// <summary>
/// Manages curated software catalog metadata, verified local PNG icon bitmaps across a strict
/// 3-tier hierarchy (Tier 3 SHA-256 curated store icons &gt; Tier 1 current-template guest-extracted
/// icons &gt; Tier 2 cross-template learned non-curated community icons), and zero-VM-boot WinGet
/// community search / version checks via <see cref="WingetIndexReader"/>.
/// </summary>
public sealed class SoftwareCatalogService : IDisposable
{
    private const int MaxCachedBitmaps = 512;
    private const int MaxLearnedIconBytes = 32 * 1024;
    private const int MaxLearnedIconDimension = 128;
    private const long MaxLearnedIndexBytes = 512 * 1024;
    private const string LearnedIndexFileName = "index.json";
    private static readonly TimeSpan s_learnedIconTtl = TimeSpan.FromDays(60);

    private sealed record CachedStoreBitmap(Bitmap Bitmap, string Sha256);

    private sealed record CatalogIndexSnapshot(
        SoftwareCatalogManifest Manifest,
        Dictionary<string, SoftwareCatalogEntry> ByWingetId,
        Dictionary<string, SoftwareCatalogEntry> ByIconKey);

    private sealed record LearnedBitmapEntry(
        Bitmap Bitmap,
        bool NeedsLightBackdrop,
        string? Version,
        DateTimeOffset UpdatedAtUtc);

    private readonly ISandvisorBackendClient _backend;
    private readonly CatalogFeedClient _feedClient;
    private readonly WingetIndexReader _indexReader;
    private readonly bool _disableNetworkForTesting;
    private readonly Lock _disposeLock = new();
    private readonly Lock _learnedIoLock = new();
    private readonly ConcurrentDictionary<string, CachedStoreBitmap> _storeBitmaps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, CachedStoreBitmap> _templateBitmaps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, LearnedBitmapEntry> _learnedBitmaps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, LearnedCommunityIconRecord> _learnedIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Bitmap> _retiredBitmaps = [];
    private readonly ConcurrentDictionary<string, bool> _templateIconLightPlate = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset?> _loadedTemplateScanUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _inFlightTemplateFetches = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _inFlightStoreIconDownloads = new(StringComparer.OrdinalIgnoreCase);

    private CatalogIndexSnapshot _snapshot;
    private string? _manifestETag;
    private CancellationTokenSource? _storeIconBatchCts;
    private int _manifestRefreshInFlight;
    private bool _disposed;

    public SoftwareCatalogService(
        ISandvisorBackendClient backend,
        CatalogFeedClient? feedClient = null,
        WingetIndexReader? indexReader = null,
        bool disableNetworkForTesting = false)
    {
        ArgumentNullException.ThrowIfNull(backend);
        _backend = backend;
        _feedClient = feedClient ?? new CatalogFeedClient();
        _indexReader = indexReader ?? new WingetIndexReader();
        _disableNetworkForTesting = disableNetworkForTesting;
        SoftwareCatalogManifest initialManifest = _feedClient.LoadCachedOrDefaultManifest(out _manifestETag);
        _snapshot = BuildSnapshot(initialManifest);
        LoadLearnedCommunityIconsFromDisk();
    }

    public event Action? CatalogUpdated;

    public event Action? IconsUpdated;

    public SoftwareCatalogManifest CurrentManifest => Volatile.Read(ref _snapshot).Manifest;

    public async Task RefreshCatalogAsync(bool forceRefresh = false, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) || _disableNetworkForTesting)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _manifestRefreshInFlight, 1, 0) != 0)
        {
            return;
        }

        try
        {
            CatalogFetchResult result = await _feedClient
                .FetchManifestAsync(
                    previousETag: forceRefresh ? null : Volatile.Read(ref _manifestETag),
                    cancellationToken: cancellationToken,
                    bypassETag: forceRefresh)
                .ConfigureAwait(false);
            if (result.NotModified)
            {
                _ = EnsureStoreIconsLoadedAsync(CurrentManifest.Entries, priorityCategory: null, GetCurrentStoreIconBatchToken());
            }
            else if (result.Manifest.Entries.Count > 0)
            {
                Volatile.Write(ref _snapshot, BuildSnapshot(result.Manifest));
                Volatile.Write(ref _manifestETag, result.ETag);
                RaiseOnUiThread(CatalogUpdated);
                _ = EnsureStoreIconsLoadedAsync(result.Manifest.Entries, priorityCategory: null, ResetStoreIconBatchToken());
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"Catalog manifest refresh fell back to local defaults: {ex.Message}");
        }
        finally
        {
            Interlocked.Exchange(ref _manifestRefreshInFlight, 0);
        }
    }

    /// <summary>
    /// Memory-only O(1) lookup for already-decoded store icon bitmaps (zero disk I/O on UI thread).
    /// </summary>
    public Bitmap? TryGetLoadedStoreIcon(string? iconKey)
    {
        if (Volatile.Read(ref _disposed) || string.IsNullOrWhiteSpace(iconKey))
        {
            return null;
        }

        string normalized = WingetIdValidator.SanitizeIconKey(iconKey);
        if (string.IsNullOrEmpty(normalized))
        {
            return null;
        }

        SoftwareCatalogEntry? catalogEntry = FindCatalogEntryByIconKeyOrId(normalized, wingetId: null);
        if (catalogEntry is null || !CatalogFeedClient.IsValidSha256Hex(catalogEntry.IconSha256))
        {
            return null;
        }

        string expectedSha = catalogEntry.IconSha256!.Trim().ToLowerInvariant();
        if (_storeBitmaps.TryGetValue(normalized, out CachedStoreBitmap? cached)
            && string.Equals(cached.Sha256, expectedSha, StringComparison.OrdinalIgnoreCase))
        {
            return cached.Bitmap;
        }

        return null;
    }

    public Bitmap? TryGetStoreIcon(string? iconKey)
    {
        if (Volatile.Read(ref _disposed) || string.IsNullOrWhiteSpace(iconKey))
        {
            return null;
        }

        string normalized = WingetIdValidator.SanitizeIconKey(iconKey);
        if (string.IsNullOrEmpty(normalized))
        {
            return null;
        }

        SoftwareCatalogEntry? catalogEntry = FindCatalogEntryByIconKeyOrId(normalized, wingetId: null);
        if (catalogEntry is null || !CatalogFeedClient.IsValidSha256Hex(catalogEntry.IconSha256))
        {
            return null;
        }

        string expectedSha = catalogEntry.IconSha256!.Trim().ToLowerInvariant();
        if (_storeBitmaps.TryGetValue(normalized, out CachedStoreBitmap? cached)
            && string.Equals(cached.Sha256, expectedSha, StringComparison.OrdinalIgnoreCase))
        {
            return cached.Bitmap;
        }

        string? cachedPath = _feedClient.TryGetCachedIconPath(normalized, expectedSha);
        if (cachedPath is not null
            && TryDecodeFile(cachedPath, (int)CatalogFeedClient.MaxIconBytes, CatalogFeedClient.MaxStoreIconDimension, expectedSha) is Bitmap decoded)
        {
            return StoreOrReplaceStoreBitmap(normalized, decoded, expectedSha);
        }

        return null;
    }

    public Bitmap? TryGetTemplateEntryIcon(
        string templateId,
        TemplateSoftwareEntry entry,
        out bool needsLightBackdrop)
    {
        needsLightBackdrop = entry.NeedsLightBackdrop;
        if (Volatile.Read(ref _disposed))
        {
            return null;
        }

        // Strict precedence: Tier 3 (SHA-256 verified curated) > Tier 1 (current template PE icon) > Tier 2 (learned community).
        string? storeKey = ResolveStoreIconKey(entry);
        if (!string.IsNullOrWhiteSpace(storeKey))
        {
            Bitmap? storeBmp = TryGetStoreIcon(storeKey);
            if (storeBmp is not null)
            {
                SoftwareCatalogEntry? catalogEntry = FindCatalogEntryByIconKeyOrId(storeKey, entry.WingetId);
                needsLightBackdrop = catalogEntry?.NeedsLightBackdrop ?? entry.NeedsLightBackdrop;
                return storeBmp;
            }
        }

        if (!string.IsNullOrWhiteSpace(templateId) && !string.IsNullOrWhiteSpace(entry.IconKey))
        {
            string cacheKey = BuildTemplateIconCacheKey(templateId, entry.IconKey);
            if (_templateBitmaps.TryGetValue(cacheKey, out CachedStoreBitmap? guestBmp))
            {
                if (_templateIconLightPlate.TryGetValue(cacheKey, out bool extractedLight))
                {
                    needsLightBackdrop = extractedLight;
                }

                return guestBmp.Bitmap;
            }
        }

        if (!string.IsNullOrWhiteSpace(entry.WingetId)
            && FindCatalogEntry(entry.WingetId) is null)
        {
            Bitmap? learnedBmp = TryGetLearnedCommunityIcon(entry.WingetId, out bool learnedLight);
            if (learnedBmp is not null)
            {
                needsLightBackdrop = learnedLight;
                return learnedBmp;
            }
        }

        return null;
    }

    public Bitmap? TryGetLearnedCommunityIcon(string? wingetId, out bool needsLightBackdrop)
    {
        needsLightBackdrop = false;
        if (Volatile.Read(ref _disposed)
            || !WingetIdValidator.TryNormalize(wingetId, out string normalizedId)
            || FindCatalogEntry(normalizedId) is not null)
        {
            return null;
        }

        if (_learnedBitmaps.TryGetValue(normalizedId, out LearnedBitmapEntry? entry))
        {
            if (DateTimeOffset.UtcNow - entry.UpdatedAtUtc <= s_learnedIconTtl)
            {
                needsLightBackdrop = entry.NeedsLightBackdrop;
                return entry.Bitmap;
            }
        }

        return null;
    }

    public SoftwareCatalogEntry? FindCatalogEntry(string? wingetId)
    {
        if (string.IsNullOrWhiteSpace(wingetId))
        {
            return null;
        }

        return Volatile.Read(ref _snapshot).ByWingetId.TryGetValue(wingetId.Trim(), out SoftwareCatalogEntry? entry)
            ? entry
            : null;
    }

    public void EnsureTemplateIconsLoaded(SoftwareTemplateRecord template)
    {
        if (Volatile.Read(ref _disposed) || template is null)
        {
            return;
        }

        if (template.SoftwareInventory is null || template.SoftwareInventory.Count == 0)
        {
            return;
        }

        var curatedEntriesToFetch = new List<SoftwareCatalogEntry>();
        var learnableByIconKey = new Dictionary<string, (string WingetId, string? Version)>(StringComparer.OrdinalIgnoreCase);
        bool needsTemplateIconFetch = false;

        for (int i = 0; i < template.SoftwareInventory.Count; i++)
        {
            TemplateSoftwareEntry entry = template.SoftwareInventory[i];
            SoftwareCatalogEntry? catalogEntry = FindCatalogEntry(entry.WingetId);
            if (catalogEntry is not null)
            {
                if (TryGetStoreIcon(catalogEntry.IconKey) is null)
                {
                    if (CatalogFeedClient.IsValidSha256Hex(catalogEntry.IconSha256))
                    {
                        curatedEntriesToFetch.Add(catalogEntry);
                    }

                    // Fall back to guest-extracted PE icon when offline or before remote curated icons publish.
                    if (!string.IsNullOrWhiteSpace(entry.IconKey))
                    {
                        needsTemplateIconFetch = true;
                    }
                }
            }
            else if (!string.IsNullOrWhiteSpace(entry.IconKey))
            {
                needsTemplateIconFetch = true;

                // Correlate non-curated WinGet packages for Tier 2 cross-template learned-icon cache.
                if (!string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase)
                    && WingetIdValidator.TryNormalize(entry.WingetId, out string normalizedId))
                {
                    string safeKey = WingetIdValidator.SanitizeIconKey(entry.IconKey);
                    if (!string.IsNullOrEmpty(safeKey)
                        && !safeKey.StartsWith("manual-", StringComparison.OrdinalIgnoreCase)
                        && !safeKey.StartsWith("guest-", StringComparison.OrdinalIgnoreCase))
                    {
                        learnableByIconKey[safeKey] = (normalizedId, entry.Version);
                    }
                }
            }
        }

        if (curatedEntriesToFetch.Count > 0)
        {
            _ = EnsureStoreIconsLoadedAsync(curatedEntriesToFetch, priorityCategory: null, GetCurrentStoreIconBatchToken());
        }

        if (!needsTemplateIconFetch)
        {
            return;
        }

        if (_loadedTemplateScanUtc.TryGetValue(template.Id, out DateTimeOffset? loadedStamp)
            && loadedStamp == template.SoftwareInventoryScannedAtUtc)
        {
            return;
        }

        if (!_inFlightTemplateFetches.TryAdd(template.Id, 0))
        {
            return;
        }

        _ = FetchTemplateIconsAsync(template.Id, template.SoftwareInventoryScannedAtUtc, learnableByIconKey);
    }

    public void EnsureAllStoreIconsDownloaded(string? priorityCategory = null)
    {
        if (Volatile.Read(ref _disposed))
        {
            return;
        }

        _ = EnsureStoreIconsLoadedAsync(CurrentManifest.Entries, priorityCategory, GetCurrentStoreIconBatchToken());
    }

    public Task<WingetPackageDetails?> GetPackageDetailsAsync(
        string wingetId,
        string preferredLanguage,
        CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed))
        {
            return Task.FromResult<WingetPackageDetails?>(null);
        }

        return _indexReader.FetchPackageDetailsAsync(
            wingetId,
            preferredLanguage,
            allowNetwork: !_disableNetworkForTesting,
            cancellationToken);
    }

    public Task<IReadOnlyList<WingetCommunityPackage>> SearchCommunityPackagesAsync(
        string query,
        int maxResults = 24,
        CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) || _disableNetworkForTesting)
        {
            return Task.FromResult<IReadOnlyList<WingetCommunityPackage>>([]);
        }

        return _indexReader.SearchAsync(query, maxResults, cancellationToken);
    }

    public async Task<IReadOnlyDictionary<string, string>> CheckLatestVersionsAsync(
        IReadOnlyCollection<string> wingetIds,
        CancellationToken cancellationToken = default)
    {
        var results = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (Volatile.Read(ref _disposed) || wingetIds is null || wingetIds.Count == 0)
        {
            return results;
        }

        // First populate from verified gh-pages curated catalog manifest (fast).
        IReadOnlyList<SoftwareCatalogEntry> curated = CurrentManifest.Entries;
        for (int i = 0; i < curated.Count; i++)
        {
            if (!string.IsNullOrWhiteSpace(curated[i].LatestVersion))
            {
                results[curated[i].WingetId] = curated[i].LatestVersion!;
            }
        }

        // Then enrich/override with Microsoft's official WinGet source2.msix index for all packages.
        if (!_disableNetworkForTesting)
        {
            IReadOnlyDictionary<string, string> indexVersions = await _indexReader
                .LookupLatestVersionsAsync(wingetIds, forceRefresh: false, cancellationToken)
                .ConfigureAwait(false);
            foreach (KeyValuePair<string, string> kv in indexVersions)
            {
                if (!string.IsNullOrWhiteSpace(kv.Value))
                {
                    results[kv.Key] = kv.Value;
                }
            }
        }

        return results;
    }

    public async Task<IReadOnlyList<string>> PrepareVerifiedBootstrapAssetsAsync(
        CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) || _disableNetworkForTesting)
        {
            return [];
        }

        IReadOnlyList<SoftwareCatalogBootstrapAsset>? assets = CurrentManifest.WinGetBootstrapAssets;
        if (assets is null || assets.Count == 0)
        {
            return [];
        }

        var localPaths = new List<string>(assets.Count);
        for (int i = 0; i < assets.Count; i++)
        {
            try
            {
                string path = await _feedClient
                    .EnsureBootstrapAssetCachedAsync(assets[i], requireMicrosoftSignature: true, cancellationToken)
                    .ConfigureAwait(false);
                localPaths.Add(path);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Warning(
                    "SoftwareStore",
                    $"Skipped WinGet bootstrap asset '{assets[i].FileName}': {ex.Message}");
            }
        }

        return localPaths;
    }

    public void InvalidateTemplateIconStamp(string templateId)
    {
        if (!string.IsNullOrWhiteSpace(templateId))
        {
            _loadedTemplateScanUtc.TryRemove(templateId, out _);
        }
    }

    public void Dispose()
    {
        List<Bitmap> toDispose = [];
        lock (_disposeLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            CancellationTokenSource? batchCts = Interlocked.Exchange(ref _storeIconBatchCts, null);
            if (batchCts is not null)
            {
                batchCts.Cancel();
                batchCts.Dispose();
            }

            foreach (KeyValuePair<string, CachedStoreBitmap> kv in _storeBitmaps)
            {
                if (_storeBitmaps.TryRemove(kv.Key, out CachedStoreBitmap? cached))
                {
                    toDispose.Add(cached.Bitmap);
                }
            }

            foreach (KeyValuePair<string, CachedStoreBitmap> kv in _templateBitmaps)
            {
                if (_templateBitmaps.TryRemove(kv.Key, out CachedStoreBitmap? cached))
                {
                    toDispose.Add(cached.Bitmap);
                }
            }

            foreach (KeyValuePair<string, LearnedBitmapEntry> kv in _learnedBitmaps)
            {
                if (_learnedBitmaps.TryRemove(kv.Key, out LearnedBitmapEntry? learned))
                {
                    toDispose.Add(learned.Bitmap);
                }
            }

            toDispose.AddRange(_retiredBitmaps);
            _retiredBitmaps.Clear();
        }

        for (int i = 0; i < toDispose.Count; i++)
        {
            toDispose[i].Dispose();
        }

        _indexReader.Dispose();
    }

    private static CatalogIndexSnapshot BuildSnapshot(SoftwareCatalogManifest manifest)
    {
        var byWingetId = new Dictionary<string, SoftwareCatalogEntry>(manifest.Entries.Count, StringComparer.OrdinalIgnoreCase);
        var byIconKey = new Dictionary<string, SoftwareCatalogEntry>(manifest.Entries.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < manifest.Entries.Count; i++)
        {
            SoftwareCatalogEntry entry = manifest.Entries[i];
            byWingetId[entry.WingetId] = entry;
            string iconKey = WingetIdValidator.SanitizeIconKey(entry.IconKey);
            if (!string.IsNullOrEmpty(iconKey))
            {
                byIconKey[iconKey] = entry;
            }
        }

        return new CatalogIndexSnapshot(manifest, byWingetId, byIconKey);
    }

    private async Task EnsureStoreIconsLoadedAsync(
        IReadOnlyList<SoftwareCatalogEntry> entries,
        string? priorityCategory,
        CancellationToken cancellationToken)
    {
        if (entries.Count == 0 || Volatile.Read(ref _disposed))
        {
            return;
        }

        // Order entries so the active visible category loads first.
        List<SoftwareCatalogEntry> ordered = new(entries.Count);
        bool hasPriority = !string.IsNullOrWhiteSpace(priorityCategory)
            && !string.Equals(priorityCategory, CuratedSoftwareCatalogDefaults.CategoryIds.All, StringComparison.OrdinalIgnoreCase);
        if (hasPriority)
        {
            for (int i = 0; i < entries.Count; i++)
            {
                if (string.Equals(entries[i].Category, priorityCategory, StringComparison.OrdinalIgnoreCase))
                {
                    ordered.Add(entries[i]);
                }
            }

            for (int i = 0; i < entries.Count; i++)
            {
                if (!string.Equals(entries[i].Category, priorityCategory, StringComparison.OrdinalIgnoreCase))
                {
                    ordered.Add(entries[i]);
                }
            }
        }
        else
        {
            for (int i = 0; i < entries.Count; i++)
            {
                ordered.Add(entries[i]);
            }
        }

        int pendingNotifyCount = 0;
        long lastNotifyTick = Environment.TickCount64;
        var notifyLock = new Lock();

        void SignalIconDecoded()
        {
            bool shouldEmit = false;
            lock (notifyLock)
            {
                pendingNotifyCount++;
                long now = Environment.TickCount64;
                if (pendingNotifyCount >= 12 || (now - lastNotifyTick) >= 250)
                {
                    pendingNotifyCount = 0;
                    lastNotifyTick = now;
                    shouldEmit = true;
                }
            }

            if (shouldEmit && !Volatile.Read(ref _disposed))
            {
                RaiseOnUiThread(IconsUpdated);
            }
        }

        // Shared ephemeral HTTP/2 batch client (allocated lazily only if >=1 icon misses local cache).
        HttpClient? sharedBatchClient = null;
        var clientLock = new Lock();
        HttpClient GetOrCreateBatchClient()
        {
            lock (clientLock)
            {
                return sharedBatchClient ??= _feedClient.CreateBatchHttpClient();
            }
        }

        using var throttle = new SemaphoreSlim(8, 8);
        var tasks = new List<Task>(ordered.Count);

        try
        {
            for (int i = 0; i < ordered.Count; i++)
            {
                SoftwareCatalogEntry entry = ordered[i];
                string key = WingetIdValidator.SanitizeIconKey(entry.IconKey);
                if (string.IsNullOrEmpty(key)
                    || string.IsNullOrWhiteSpace(entry.IconRelativePath)
                    || !CatalogFeedClient.IsValidSha256Hex(entry.IconSha256))
                {
                    continue;
                }

                string expectedSha = entry.IconSha256!.Trim().ToLowerInvariant();
                if (_storeBitmaps.TryGetValue(key, out CachedStoreBitmap? existing)
                    && string.Equals(existing.Sha256, expectedSha, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string dedupKey = $"{key}:{expectedSha}";
                if (!_inFlightStoreIconDownloads.TryAdd(dedupKey, 0))
                {
                    continue;
                }

                tasks.Add(Task.Run(async () =>
                {
                    bool acquired = false;
                    try
                    {
                        await throttle.WaitAsync(cancellationToken).ConfigureAwait(false);
                        acquired = true;

                        if (!IsExpectedStoreIconShaCurrent(key, entry.WingetId, expectedSha))
                        {
                            return;
                        }

                        // Fast path: decode already-cached local PNG off the UI thread without touching network.
                        string? localPath = _feedClient.TryGetCachedIconPath(key, expectedSha);
                        if (localPath is null)
                        {
                            if (_disableNetworkForTesting)
                            {
                                return;
                            }

                            localPath = await _feedClient
                                .EnsureIconCachedAsync(entry, GetOrCreateBatchClient(), cancellationToken)
                                .ConfigureAwait(false);
                        }

                        if (localPath is null || !IsExpectedStoreIconShaCurrent(key, entry.WingetId, expectedSha))
                        {
                            return;
                        }

                        Bitmap? bmp = TryDecodeFile(
                            localPath,
                            (int)CatalogFeedClient.MaxIconBytes,
                            CatalogFeedClient.MaxStoreIconDimension,
                            expectedSha);
                        if (bmp is null && !_disableNetworkForTesting && IsExpectedStoreIconShaCurrent(key, entry.WingetId, expectedSha))
                        {
                            localPath = await _feedClient
                                .EnsureIconCachedAsync(entry, GetOrCreateBatchClient(), cancellationToken)
                                .ConfigureAwait(false);
                            if (localPath is not null && IsExpectedStoreIconShaCurrent(key, entry.WingetId, expectedSha))
                            {
                                bmp = TryDecodeFile(
                                    localPath,
                                    (int)CatalogFeedClient.MaxIconBytes,
                                    CatalogFeedClient.MaxStoreIconDimension,
                                    expectedSha);
                            }
                        }

                        if (bmp is not null)
                        {
                            if (!IsExpectedStoreIconShaCurrent(key, entry.WingetId, expectedSha))
                            {
                                bmp.Dispose();
                                return;
                            }

                            if (StoreOrReplaceStoreBitmap(key, bmp, expectedSha) is not null)
                            {
                                SignalIconDecoded();
                            }
                        }
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        AppDiagnostics.Debug("SoftwareStore", $"Icon load skipped for '{entry.IconKey}': {ex.Message}");
                    }
                    finally
                    {
                        _inFlightStoreIconDownloads.TryRemove(dedupKey, out _);
                        if (acquired)
                        {
                            throttle.Release();
                        }
                    }
                }, CancellationToken.None));
            }

            if (tasks.Count > 0)
            {
                await Task.WhenAll(tasks).ConfigureAwait(false);
            }
        }
        finally
        {
            lock (clientLock)
            {
                sharedBatchClient?.Dispose();
                sharedBatchClient = null;
            }
        }

        bool emitFinal;
        lock (notifyLock)
        {
            emitFinal = pendingNotifyCount > 0;
            pendingNotifyCount = 0;
        }

        if (emitFinal && !Volatile.Read(ref _disposed))
        {
            RaiseOnUiThread(IconsUpdated);
        }
    }

    private async Task FetchTemplateIconsAsync(
        string templateId,
        DateTimeOffset? scanStamp,
        Dictionary<string, (string WingetId, string? Version)> learnableByIconKey)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.GetTemplateSoftwareIcons,
                    TemplateId: templateId)).ConfigureAwait(false);

            if (!response.Success || response.TemplateSoftwareIcons is null)
            {
                return;
            }

            _loadedTemplateScanUtc[templateId] = scanStamp;
            IReadOnlyList<TemplateSoftwareIconEntry> icons = response.TemplateSoftwareIcons.Icons;
            bool anyAdded = false;
            for (int i = 0; i < icons.Count; i++)
            {
                TemplateSoftwareIconEntry icon = icons[i];
                if (string.IsNullOrWhiteSpace(icon.IconKey) || string.IsNullOrWhiteSpace(icon.PngBase64))
                {
                    continue;
                }

                string safeKey = WingetIdValidator.SanitizeIconKey(icon.IconKey);
                if (string.IsNullOrEmpty(safeKey))
                {
                    continue;
                }

                if (!PngHeaderValidator.TryValidateAndDecodeBase64(
                        icon.PngBase64,
                        out byte[] pngBytes,
                        maxBytes: MaxLearnedIconBytes,
                        maxDimension: MaxLearnedIconDimension))
                {
                    continue;
                }

                string cacheKey = BuildTemplateIconCacheKey(templateId, safeKey);
                _templateIconLightPlate[cacheKey] = icon.NeedsLightBackdrop;
                string pngSha = Convert.ToHexStringLower(SHA256.HashData(pngBytes));
                if ((!_templateBitmaps.TryGetValue(cacheKey, out CachedStoreBitmap? existingTemplateBmp)
                        || !string.Equals(existingTemplateBmp.Sha256, pngSha, StringComparison.OrdinalIgnoreCase))
                    && TryDecodeBytes(pngBytes) is Bitmap bmp)
                {
                    if (StoreOrReplaceHashedBitmap(_templateBitmaps, cacheKey, bmp, pngSha) is not null)
                    {
                        anyAdded = true;
                    }
                }

                // Learn non-curated community WinGet package icon into Tier 2 cache.
                if (learnableByIconKey.TryGetValue(safeKey, out (string WingetId, string? Version) communityPkg))
                {
                    if (TryPersistAndCacheLearnedIcon(
                            communityPkg.WingetId,
                            communityPkg.Version,
                            pngBytes,
                            icon.NeedsLightBackdrop))
                    {
                        anyAdded = true;
                    }
                }
            }

            if (anyAdded && !Volatile.Read(ref _disposed))
            {
                RaiseOnUiThread(IconsUpdated);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"GetTemplateSoftwareIcons failed for '{templateId}': {ex.Message}");
        }
        finally
        {
            _inFlightTemplateFetches.TryRemove(templateId, out _);
        }
    }

    private void LoadLearnedCommunityIconsFromDisk()
    {
        string learnedDir = _feedClient.LearnedIconsCacheDirectory;
        if (CatalogFeedClient.IsReparsePoint(_feedClient.CacheDirectory)
            || CatalogFeedClient.IsReparsePoint(learnedDir)
            || !Directory.Exists(learnedDir))
        {
            return;
        }

        string indexPath = Path.Combine(learnedDir, LearnedIndexFileName);
        if (!File.Exists(indexPath) || CatalogFeedClient.IsReparsePoint(indexPath))
        {
            return;
        }

        try
        {
            var indexInfo = new FileInfo(indexPath);
            if (!indexInfo.Exists || indexInfo.Length <= 0 || indexInfo.Length > MaxLearnedIndexBytes)
            {
                return;
            }

            byte[] jsonBytes = File.ReadAllBytes(indexPath);
            IReadOnlyList<LearnedCommunityIconRecord>? records = JsonSerializer.Deserialize(
                jsonBytes,
                SandvisorCatalogJsonContext.Default.IReadOnlyListLearnedCommunityIconRecord);
            if (records is null || records.Count == 0)
            {
                return;
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            lock (_learnedIoLock)
            {
                for (int i = 0; i < records.Count && _learnedIndex.Count < MaxCachedBitmaps; i++)
                {
                    LearnedCommunityIconRecord rec = records[i];
                    if (!WingetIdValidator.TryNormalize(rec.WingetId, out string normalizedId)
                        || FindCatalogEntry(normalizedId) is not null
                        || string.IsNullOrWhiteSpace(rec.FileName)
                        || now - rec.UpdatedAtUtc > s_learnedIconTtl)
                    {
                        continue;
                    }

                    string expectedFile = BuildLearnedIconFileName(normalizedId);
                    if (!string.Equals(rec.FileName.Trim(), expectedFile, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string iconPath = Path.Combine(learnedDir, expectedFile);
                    if (!File.Exists(iconPath) || CatalogFeedClient.IsReparsePoint(iconPath))
                    {
                        continue;
                    }

                    if (TryDecodeFile(iconPath, MaxLearnedIconBytes, MaxLearnedIconDimension) is Bitmap bmp)
                    {
                        _learnedIndex[normalizedId] = rec with { WingetId = normalizedId, FileName = expectedFile };
                        StoreOrReplaceLearnedBitmap(normalizedId, bmp, rec.NeedsLightBackdrop, rec.Version, rec.UpdatedAtUtc);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            AppDiagnostics.Debug("SoftwareStore", $"Skipped loading learned community icons: {ex.Message}");
        }
    }

    private bool TryPersistAndCacheLearnedIcon(
        string wingetId,
        string? version,
        byte[] pngBytes,
        bool needsLightBackdrop)
    {
        if (Volatile.Read(ref _disposed)
            || !WingetIdValidator.TryNormalize(wingetId, out string normalizedId)
            || FindCatalogEntry(normalizedId) is not null
            || !PngHeaderValidator.IsValidPng(pngBytes, maxBytes: MaxLearnedIconBytes, maxDimension: MaxLearnedIconDimension))
        {
            return false;
        }

        string learnedDir = _feedClient.LearnedIconsCacheDirectory;
        if (CatalogFeedClient.IsReparsePoint(_feedClient.CacheDirectory))
        {
            return false;
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        lock (_learnedIoLock)
        {
            if (_learnedIndex.TryGetValue(normalizedId, out LearnedCommunityIconRecord? existing)
                && string.Equals(existing.Version, version, StringComparison.OrdinalIgnoreCase)
                && existing.NeedsLightBackdrop == needsLightBackdrop
                && now - existing.UpdatedAtUtc < TimeSpan.FromDays(7)
                && _learnedBitmaps.ContainsKey(normalizedId))
            {
                return false;
            }

            try
            {
                Directory.CreateDirectory(learnedDir);
                if (CatalogFeedClient.IsReparsePoint(learnedDir))
                {
                    return false;
                }

                string fileName = BuildLearnedIconFileName(normalizedId);
                string finalPath = Path.Combine(learnedDir, fileName);
                if (CatalogFeedClient.IsReparsePoint(finalPath))
                {
                    return false;
                }

                string tempPath = finalPath + $".{Guid.NewGuid():N}.tmp";
                try
                {
                    File.WriteAllBytes(tempPath, pngBytes);
                    File.Move(tempPath, finalPath, overwrite: true);
                }
                finally
                {
                    TryDeleteFileBestEffort(tempPath);
                }

                _learnedIndex[normalizedId] = new LearnedCommunityIconRecord(
                    WingetId: normalizedId,
                    FileName: fileName,
                    Version: version,
                    NeedsLightBackdrop: needsLightBackdrop,
                    UpdatedAtUtc: now);

                PruneLearnedIndexUnlocked(learnedDir, now);
                PersistLearnedIndexUnlocked(learnedDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        if (TryDecodeBytes(pngBytes) is Bitmap bmp)
        {
            return StoreOrReplaceLearnedBitmap(normalizedId, bmp, needsLightBackdrop, version, now) is not null;
        }

        return false;
    }

    private void PruneLearnedIndexUnlocked(string learnedDir, DateTimeOffset now)
    {
        List<string> expired = [];
        foreach (KeyValuePair<string, LearnedCommunityIconRecord> kv in _learnedIndex)
        {
            if (now - kv.Value.UpdatedAtUtc > s_learnedIconTtl)
            {
                expired.Add(kv.Key);
            }
        }

        for (int i = 0; i < expired.Count; i++)
        {
            RemoveLearnedEntryUnlocked(learnedDir, expired[i]);
        }

        if (_learnedIndex.Count <= MaxCachedBitmaps)
        {
            return;
        }

        List<LearnedCommunityIconRecord> ordered = [.. _learnedIndex.Values];
        ordered.Sort(static (a, b) => a.UpdatedAtUtc.CompareTo(b.UpdatedAtUtc));
        int toRemove = _learnedIndex.Count - MaxCachedBitmaps;
        for (int i = 0; i < toRemove && i < ordered.Count; i++)
        {
            RemoveLearnedEntryUnlocked(learnedDir, ordered[i].WingetId);
        }
    }

    private void RemoveLearnedEntryUnlocked(string learnedDir, string wingetId)
    {
        if (_learnedIndex.Remove(wingetId, out LearnedCommunityIconRecord? removed))
        {
            TryDeleteFileBestEffort(Path.Combine(learnedDir, removed.FileName));
            if (_learnedBitmaps.TryRemove(wingetId, out LearnedBitmapEntry? oldEntry))
            {
                RetireBitmap(oldEntry.Bitmap);
            }
        }
    }

    private void PersistLearnedIndexUnlocked(string learnedDir)
    {
        string indexPath = Path.Combine(learnedDir, LearnedIndexFileName);
        if (CatalogFeedClient.IsReparsePoint(indexPath))
        {
            return;
        }

        string tempPath = indexPath + $".{Guid.NewGuid():N}.tmp";
        try
        {
            IReadOnlyList<LearnedCommunityIconRecord> snapshot = [.. _learnedIndex.Values];
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(
                snapshot,
                SandvisorCatalogJsonContext.Default.IReadOnlyListLearnedCommunityIconRecord);
            File.WriteAllBytes(tempPath, bytes);
            File.Move(tempPath, indexPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        finally
        {
            TryDeleteFileBestEffort(tempPath);
        }
    }

    private static string BuildLearnedIconFileName(string normalizedWingetId)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalizedWingetId.ToLowerInvariant()));
        return $"{Convert.ToHexStringLower(hash.AsSpan(0, 8))}.png";
    }

    private string? ResolveStoreIconKey(TemplateSoftwareEntry entry)
    {
        if (!string.IsNullOrWhiteSpace(entry.WingetId))
        {
            SoftwareCatalogEntry? byId = FindCatalogEntry(entry.WingetId);
            if (byId is not null)
            {
                return byId.IconKey;
            }
        }

        if (!string.IsNullOrWhiteSpace(entry.IconKey)
            && !entry.IconKey.StartsWith("guest-", StringComparison.OrdinalIgnoreCase)
            && !entry.IconKey.StartsWith("manual-", StringComparison.OrdinalIgnoreCase))
        {
            return entry.IconKey;
        }

        return null;
    }

    private SoftwareCatalogEntry? FindCatalogEntryByIconKeyOrId(string iconKey, string? wingetId)
    {
        CatalogIndexSnapshot snapshot = Volatile.Read(ref _snapshot);
        if (!string.IsNullOrWhiteSpace(wingetId)
            && snapshot.ByWingetId.TryGetValue(wingetId.Trim(), out SoftwareCatalogEntry? byId))
        {
            return byId;
        }

        return snapshot.ByIconKey.TryGetValue(iconKey, out SoftwareCatalogEntry? byKey)
            ? byKey
            : null;
    }

    private Bitmap? StoreOrReplaceStoreBitmap(string key, Bitmap bitmap, string sha256) =>
        StoreOrReplaceHashedBitmap(_storeBitmaps, key, bitmap, sha256);

    private Bitmap? StoreOrReplaceHashedBitmap(
        ConcurrentDictionary<string, CachedStoreBitmap> dict,
        string key,
        Bitmap bitmap,
        string sha256)
    {
        lock (_disposeLock)
        {
            if (_disposed)
            {
                bitmap.Dispose();
                return null;
            }

            if (dict.TryGetValue(key, out CachedStoreBitmap? existing))
            {
                if (string.Equals(existing.Sha256, sha256, StringComparison.OrdinalIgnoreCase))
                {
                    bitmap.Dispose();
                    return existing.Bitmap;
                }

                // Hash rotated: atomically publish new bitmap and defer old bitmap disposal until service Dispose()
                // so Avalonia's UI/render thread never hits an ObjectDisposedException mid-frame.
                dict[key] = new CachedStoreBitmap(bitmap, sha256);
                _retiredBitmaps.Add(existing.Bitmap);
                return bitmap;
            }

            if (dict.Count < MaxCachedBitmaps)
            {
                dict[key] = new CachedStoreBitmap(bitmap, sha256);
                return bitmap;
            }
        }

        bitmap.Dispose();
        return null;
    }

    private Bitmap? StoreOrReplaceLearnedBitmap(
        string normalizedWingetId,
        Bitmap bitmap,
        bool needsLightBackdrop,
        string? version,
        DateTimeOffset updatedAtUtc)
    {
        lock (_disposeLock)
        {
            if (_disposed)
            {
                bitmap.Dispose();
                return null;
            }

            if (_learnedBitmaps.TryGetValue(normalizedWingetId, out LearnedBitmapEntry? existing))
            {
                _learnedBitmaps[normalizedWingetId] = new LearnedBitmapEntry(bitmap, needsLightBackdrop, version, updatedAtUtc);
                _retiredBitmaps.Add(existing.Bitmap);
                return bitmap;
            }

            if (_learnedBitmaps.Count < MaxCachedBitmaps)
            {
                _learnedBitmaps[normalizedWingetId] = new LearnedBitmapEntry(bitmap, needsLightBackdrop, version, updatedAtUtc);
                return bitmap;
            }
        }

        bitmap.Dispose();
        return null;
    }

    private void RetireBitmap(Bitmap bitmap)
    {
        lock (_disposeLock)
        {
            if (_disposed)
            {
                bitmap.Dispose();
            }
            else
            {
                _retiredBitmaps.Add(bitmap);
            }
        }
    }

    private static string BuildTemplateIconCacheKey(string templateId, string iconKey) =>
        $"{templateId.Trim()}:{WingetIdValidator.SanitizeIconKey(iconKey)}";

    private bool IsExpectedStoreIconShaCurrent(string iconKey, string? wingetId, string expectedSha)
    {
        SoftwareCatalogEntry? current = FindCatalogEntryByIconKeyOrId(iconKey, wingetId);
        return current is not null
            && CatalogFeedClient.IsValidSha256Hex(current.IconSha256)
            && string.Equals(current.IconSha256!.Trim(), expectedSha, StringComparison.OrdinalIgnoreCase);
    }

    private CancellationToken GetCurrentStoreIconBatchToken()
    {
        lock (_disposeLock)
        {
            if (_disposed)
            {
                return new CancellationToken(canceled: true);
            }

            _storeIconBatchCts ??= new CancellationTokenSource();
            return _storeIconBatchCts.Token;
        }
    }

    private CancellationToken ResetStoreIconBatchToken()
    {
        CancellationTokenSource? oldCts;
        CancellationToken token;
        lock (_disposeLock)
        {
            if (_disposed)
            {
                return new CancellationToken(canceled: true);
            }

            oldCts = _storeIconBatchCts;
            _storeIconBatchCts = new CancellationTokenSource();
            token = _storeIconBatchCts.Token;
        }

        if (oldCts is not null)
        {
            oldCts.Cancel();
            oldCts.Dispose();
        }

        return token;
    }

    private static Bitmap? TryDecodeFile(string path, int maxBytes, int maxDimension, string? expectedSha256 = null)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length <= 0 || info.Length > maxBytes)
            {
                return null;
            }

            byte[] bytes = File.ReadAllBytes(path);
            if (!PngHeaderValidator.IsValidPng(bytes, maxBytes: maxBytes, maxDimension: maxDimension))
            {
                return null;
            }

            if (!string.IsNullOrWhiteSpace(expectedSha256))
            {
                string actualSha = Convert.ToHexStringLower(SHA256.HashData(bytes));
                if (!string.Equals(actualSha, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }
            }

            return TryDecodeBytes(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static Bitmap? TryDecodeBytes(byte[] bytes)
    {
        try
        {
            using var stream = new MemoryStream(bytes, writable: false);
            return new Bitmap(stream);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException)
        {
            return null;
        }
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

    private static void RaiseOnUiThread(Action? handler)
    {
        if (handler is null)
        {
            return;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            handler();
        }
        else
        {
            Dispatcher.UIThread.Post(handler);
        }
    }
}
