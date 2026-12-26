using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using Avalonia.Media.Imaging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Services;

/// <summary>
/// Per-user asynchronous cache of authentic host Windows File Explorer launch icons for Inspector
/// showcase specimens. Runs Shell extraction exclusively on a dedicated background STA thread so
/// the Avalonia UI thread is never blocked, and persists extracted PNGs under the current user's
/// local AppData directory so icons survive even after the original host file is moved or deleted.
/// </summary>
public sealed partial class SandboxLaunchIconCache : IDisposable
{
    public readonly record struct CachedLaunchIcon(
        Bitmap Bitmap,
        string? LaunchTargetKey,
        bool IsFallbackDesktop);

    private readonly record struct WorkerItem(
        bool IsPruneOnly,
        string SandboxId,
        string? LaunchTargetPath,
        bool IsDirectory,
        string? FallbackProcessIconBase64,
        Action<string, Bitmap>? OnReady);

    private const int MaxInMemoryEntries = 256;
    private const int MaxPendingRequests = 128;
    private const int WorkerJoinTimeoutMs = 1500;
    private const uint CoInitApartmentThreaded = 0x2u;
    private const uint CoInitDisableOle1Dde = 0x4u;
    private const int SOk = 0;
    private const int SFalse = 1;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly string? _cacheDirectory;
    private readonly Func<string?, bool, byte[]?> _extractHostIcon;
    private readonly Lock _stateLock = new();
    private readonly Dictionary<string, CachedLaunchIcon> _memoryCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Bitmap> _retiredBitmaps = [];
    private readonly HashSet<string> _inFlightKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly BlockingCollection<WorkerItem> _queue = new(MaxPendingRequests);

    private Thread? _workerThread;
    private CachedLaunchIcon? _sharedDesktopIcon;
    private HashSet<string>? _pendingPruneActiveIds;
    private bool _disposed;
    private bool _queueDisposed;

    /// <summary>
    /// Optional test-only override for the default per-user disk cache directory. Setting this to
    /// <see cref="string.Empty"/> disables default disk cache reads, writes, and pruning unless a
    /// caller explicitly passes a <c>cacheDirectory</c> argument, ensuring automated tests never
    /// mutate the host user's <c>%LOCALAPPDATA%\Sandvisor\sandbox-icons</c> directory.
    /// </summary>
    internal static string? DefaultCacheDirectoryOverride { get; set; }

    public SandboxLaunchIconCache(
        string? cacheDirectory = null,
        Func<string?, bool, byte[]?>? extractHostIcon = null)
    {
        if (!string.IsNullOrWhiteSpace(cacheDirectory))
        {
            _cacheDirectory = Path.GetFullPath(cacheDirectory);
        }
        else if (DefaultCacheDirectoryOverride is string overrideDir)
        {
            _cacheDirectory = string.IsNullOrWhiteSpace(overrideDir)
                ? null
                : Path.GetFullPath(overrideDir);
        }
        else
        {
            _cacheDirectory = GetDefaultCacheDirectory();
        }

        _extractHostIcon = extractHostIcon ?? DefaultExtractHostIcon;
    }

    private static byte[]? DefaultExtractHostIcon(string? path, bool isDir)
    {
        return HostShellIconExtractor.TryExtractIconPngOnCurrentStaThread(path, isDir);
    }

    public static string GetDefaultCacheDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "Sandvisor", "sandbox-icons");
    }

    public bool TryGetCached(
        string sandboxId,
        string? launchTargetPath,
        out Bitmap? bitmap)
    {
        bitmap = null;

        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        string normalizedTarget = NormalizeTargetKey(launchTargetPath);
        lock (_stateLock)
        {
            if (_disposed)
            {
                return false;
            }

            if (_memoryCache.TryGetValue(sandboxId, out CachedLaunchIcon cached)
                && string.Equals(cached.LaunchTargetKey ?? string.Empty, normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                bitmap = cached.Bitmap;
                return true;
            }
        }

        return false;
    }

    public void RequestIcon(
        string sandboxId,
        string? launchTargetPath,
        bool isDirectory,
        string? fallbackProcessIconBase64,
        Action<string, Bitmap> onReady)
    {
        ArgumentNullException.ThrowIfNull(onReady);
        if (string.IsNullOrWhiteSpace(sandboxId) || !ResourceIdValidator.IsValidId(sandboxId))
        {
            return;
        }

        string trimmedId = sandboxId.Trim();
        string normalizedTarget = NormalizeTargetKey(launchTargetPath);
        string requestKey = BuildInFlightKey(trimmedId, normalizedTarget, fallbackProcessIconBase64);

        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }

            if (_memoryCache.TryGetValue(trimmedId, out CachedLaunchIcon existing)
                && string.Equals(existing.LaunchTargetKey ?? string.Empty, normalizedTarget, StringComparison.OrdinalIgnoreCase)
                && (!existing.IsFallbackDesktop || string.IsNullOrWhiteSpace(fallbackProcessIconBase64)))
            {
                onReady(trimmedId, existing.Bitmap);
                return;
            }

            if (!_inFlightKeys.Add(requestKey))
            {
                return;
            }

            EnsureWorkerStartedLocked();
        }

        var item = new WorkerItem(
            IsPruneOnly: false,
            trimmedId,
            string.IsNullOrWhiteSpace(launchTargetPath) ? null : launchTargetPath.Trim(),
            isDirectory,
            fallbackProcessIconBase64,
            onReady);

        try
        {
            if (!_queue.TryAdd(item))
            {
                lock (_stateLock)
                {
                    _inFlightKeys.Remove(requestKey);
                }
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
            lock (_stateLock)
            {
                _inFlightKeys.Remove(requestKey);
            }
        }
    }

    /// <summary>
    /// Schedules stale disk-cache pruning on the background worker thread so callers (such as the
    /// Avalonia UI thread) never perform filesystem enumeration synchronously, and disk deletions
    /// are serialized with concurrent icon writes.
    /// </summary>
    public void SchedulePruneUnusedDiskEntries(IReadOnlyCollection<string> activeSandboxIds)
    {
        ArgumentNullException.ThrowIfNull(activeSandboxIds);
        if (activeSandboxIds.Count == 0 || string.IsNullOrEmpty(_cacheDirectory))
        {
            return;
        }

        var snapshot = new HashSet<string>(activeSandboxIds, StringComparer.OrdinalIgnoreCase);
        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }

            _pendingPruneActiveIds = snapshot;
            EnsureWorkerStartedLocked();
        }

        try
        {
            _ = _queue.TryAdd(new WorkerItem(
                IsPruneOnly: true,
                SandboxId: string.Empty,
                LaunchTargetPath: null,
                IsDirectory: false,
                FallbackProcessIconBase64: null,
                OnReady: null));
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
        }
    }

    public void PruneUnusedDiskEntries(IReadOnlyCollection<string> activeSandboxIds)
    {
        ArgumentNullException.ThrowIfNull(activeSandboxIds);
        if (activeSandboxIds.Count == 0)
        {
            return;
        }

        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }
        }

        PruneUnusedDiskEntriesCore(new HashSet<string>(activeSandboxIds, StringComparer.OrdinalIgnoreCase));
    }

    private void PruneUnusedDiskEntriesCore(HashSet<string> active)
    {
        if (active.Count == 0
            || string.IsNullOrEmpty(_cacheDirectory)
            || !Directory.Exists(_cacheDirectory))
        {
            return;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(_cacheDirectory))
            {
                string ext = Path.GetExtension(file);
                if (!string.Equals(ext, ".png", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(ext, ".meta", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string id = Path.GetFileNameWithoutExtension(file);
                if (!string.IsNullOrWhiteSpace(id) && !active.Contains(id))
                {
                    TryDeleteFileBestEffort(file);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    public void Dispose()
    {
        Thread? workerToJoin;
        List<Bitmap> toDispose = [];

        lock (_stateLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _pendingPruneActiveIds = null;
            _queue.CompleteAdding();
            workerToJoin = _workerThread;
            _workerThread = null;
            _inFlightKeys.Clear();
        }

        bool joined = workerToJoin is null
            || !workerToJoin.IsAlive
            || workerToJoin.Join(WorkerJoinTimeoutMs);

        bool disposeQueueNow = false;
        lock (_stateLock)
        {
            foreach (CachedLaunchIcon entry in _memoryCache.Values)
            {
                if (!entry.IsFallbackDesktop)
                {
                    toDispose.Add(entry.Bitmap);
                }
            }

            _memoryCache.Clear();
            toDispose.AddRange(_retiredBitmaps);
            _retiredBitmaps.Clear();
            if (_sharedDesktopIcon is { } desktop)
            {
                toDispose.Add(desktop.Bitmap);
                _sharedDesktopIcon = null;
            }

            if (joined && !_queueDisposed)
            {
                _queueDisposed = true;
                disposeQueueNow = true;
            }
        }

        for (int i = 0; i < toDispose.Count; i++)
        {
            toDispose[i].Dispose();
        }

        if (disposeQueueNow)
        {
            _queue.Dispose();
        }
    }

    private void EnsureWorkerStartedLocked()
    {
        if (_workerThread is not null)
        {
            return;
        }

        var thread = new Thread(WorkerLoop)
        {
            IsBackground = true,
            Name = "Sandvisor.LaunchIconWorker",
        };
        thread.SetApartmentState(ApartmentState.STA);
        _workerThread = thread;
        thread.Start();
    }

    private void WorkerLoop()
    {
        int hr = CoInitializeEx(nint.Zero, CoInitApartmentThreaded | CoInitDisableOle1Dde);
        bool shouldUninit = hr is SOk or SFalse;

        try
        {
            foreach (WorkerItem item in _queue.GetConsumingEnumerable())
            {
                if (IsDisposed())
                {
                    break;
                }

                if (!item.IsPruneOnly)
                {
                    string normalizedTarget = NormalizeTargetKey(item.LaunchTargetPath);
                    string requestKey = BuildInFlightKey(item.SandboxId, normalizedTarget, item.FallbackProcessIconBase64);

                    try
                    {
                        ProcessRequestOnWorker(item, normalizedTarget);
                    }
                    finally
                    {
                        lock (_stateLock)
                        {
                            _inFlightKeys.Remove(requestKey);
                        }
                    }
                }

                DrainPendingPruneOnWorker();
            }
        }
        catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
        {
        }
        finally
        {
            if (shouldUninit)
            {
                CoUninitialize();
            }

            bool disposeQueueOnExit = false;
            lock (_stateLock)
            {
                if (_disposed && !_queueDisposed)
                {
                    _queueDisposed = true;
                    disposeQueueOnExit = true;
                }
            }

            if (disposeQueueOnExit)
            {
                _queue.Dispose();
            }
        }
    }

    private bool IsDisposed()
    {
        lock (_stateLock)
        {
            return _disposed;
        }
    }

    private void DrainPendingPruneOnWorker()
    {
        HashSet<string>? activeIds;
        lock (_stateLock)
        {
            if (_disposed || _pendingPruneActiveIds is null)
            {
                return;
            }

            activeIds = _pendingPruneActiveIds;
            _pendingPruneActiveIds = null;
        }

        PruneUnusedDiskEntriesCore(activeIds);
    }

    private void ProcessRequestOnWorker(WorkerItem request, string normalizedTarget)
    {
        // 1. Try disk cache first (preserves original Explorer icon even if host file was deleted).
        if (!string.IsNullOrEmpty(normalizedTarget)
            && TryLoadFromDisk(request.SandboxId, normalizedTarget, out byte[] cachedPng))
        {
            CommitDecodedIcon(request, normalizedTarget, cachedPng, isFallbackDesktop: false, saveToDisk: false);
            return;
        }

        // 2. Live host Windows File Explorer extraction for the recorded launch target.
        if (!string.IsNullOrEmpty(request.LaunchTargetPath))
        {
            byte[]? hostPng = _extractHostIcon(request.LaunchTargetPath, request.IsDirectory);
            if (hostPng is { Length: > 0 })
            {
                CommitDecodedIcon(
                    request,
                    normalizedTarget,
                    hostPng,
                    isFallbackDesktop: false,
                    saveToDisk: true);
                return;
            }
        }

        // 3. Legacy / pre-upgrade sandbox fallback: primary tracked guest process icon if available.
        if (!string.IsNullOrWhiteSpace(request.FallbackProcessIconBase64)
            && PngHeaderValidator.TryValidateAndDecodeBase64(request.FallbackProcessIconBase64, out byte[] procPng))
        {
            CommitDecodedIcon(
                request,
                normalizedTarget,
                procPng,
                isFallbackDesktop: false,
                saveToDisk: false);
            return;
        }

        // 4. Desktop-only sandbox: authentic host Windows Explorer Desktop PC stock icon (shared).
        CachedLaunchIcon? desktop = GetOrCreateDesktopIconOnWorker();
        if (desktop is { } desktopIcon)
        {
            bool accepted;
            lock (_stateLock)
            {
                accepted = !_disposed;
                if (accepted)
                {
                    Bitmap? displaced = StoreMemoryEntryLocked(
                        request.SandboxId,
                        new CachedLaunchIcon(
                            desktopIcon.Bitmap,
                            normalizedTarget,
                            IsFallbackDesktop: true));
                    if (displaced is not null)
                    {
                        _retiredBitmaps.Add(displaced);
                    }
                }
            }

            if (accepted)
            {
                request.OnReady?.Invoke(request.SandboxId, desktopIcon.Bitmap);
            }
        }
    }

    private CachedLaunchIcon? GetOrCreateDesktopIconOnWorker()
    {
        lock (_stateLock)
        {
            if (_disposed)
            {
                return null;
            }

            if (_sharedDesktopIcon is not null)
            {
                return _sharedDesktopIcon;
            }
        }

        byte[]? extractedPng = _extractHostIcon(null, false);
        if (extractedPng is not { Length: > 0 })
        {
            return null;
        }

        Bitmap? decoded = TryDecodeBitmap(extractedPng);
        if (decoded is null)
        {
            return null;
        }

        lock (_stateLock)
        {
            if (_disposed)
            {
                decoded.Dispose();
                return null;
            }

            if (_sharedDesktopIcon is not null)
            {
                decoded.Dispose();
                return _sharedDesktopIcon;
            }

            _sharedDesktopIcon = new CachedLaunchIcon(
                decoded,
                LaunchTargetKey: null,
                IsFallbackDesktop: true);
            return _sharedDesktopIcon;
        }
    }

    private void CommitDecodedIcon(
        WorkerItem request,
        string normalizedTarget,
        byte[] pngBytes,
        bool isFallbackDesktop,
        bool saveToDisk)
    {
        if (IsDisposed())
        {
            return;
        }

        if (saveToDisk)
        {
            TrySaveToDisk(request.SandboxId, normalizedTarget, pngBytes);
        }

        Bitmap? decoded = TryDecodeBitmap(pngBytes);
        if (decoded is null)
        {
            return;
        }

        bool accepted;
        lock (_stateLock)
        {
            accepted = !_disposed;
            if (accepted)
            {
                Bitmap? displaced = StoreMemoryEntryLocked(
                    request.SandboxId,
                    new CachedLaunchIcon(decoded, normalizedTarget, isFallbackDesktop));
                if (displaced is not null)
                {
                    _retiredBitmaps.Add(displaced);
                }
            }
        }

        if (!accepted)
        {
            decoded.Dispose();
            return;
        }

        request.OnReady?.Invoke(request.SandboxId, decoded);
    }

    private Bitmap? StoreMemoryEntryLocked(string sandboxId, CachedLaunchIcon entry)
    {
        Bitmap? displaced = null;
        if (_memoryCache.TryGetValue(sandboxId, out CachedLaunchIcon existing))
        {
            if (!existing.IsFallbackDesktop && !ReferenceEquals(existing.Bitmap, entry.Bitmap))
            {
                displaced = existing.Bitmap;
            }
        }
        else if (_memoryCache.Count >= MaxInMemoryEntries)
        {
            // Evict one entry cleanly to bound memory.
            foreach (KeyValuePair<string, CachedLaunchIcon> pair in _memoryCache)
            {
                _memoryCache.Remove(pair.Key);
                if (!pair.Value.IsFallbackDesktop)
                {
                    displaced = pair.Value.Bitmap;
                }

                break;
            }
        }

        _memoryCache[sandboxId] = entry;
        return displaced;
    }

    private bool TryLoadFromDisk(
        string sandboxId,
        string expectedTargetKey,
        out byte[] pngBytes)
    {
        pngBytes = [];
        if (string.IsNullOrEmpty(_cacheDirectory))
        {
            return false;
        }

        try
        {
            string pngPath = Path.Combine(_cacheDirectory, $"{sandboxId}.png");
            string metaPath = Path.Combine(_cacheDirectory, $"{sandboxId}.meta");
            if (!File.Exists(pngPath) || !File.Exists(metaPath))
            {
                return false;
            }

            string storedTarget = File.ReadAllText(metaPath, s_utf8NoBom).Trim();
            if (!string.Equals(storedTarget, expectedTargetKey, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            byte[] bytes = File.ReadAllBytes(pngPath);
            if (!PngHeaderValidator.IsValidPng(bytes))
            {
                return false;
            }

            pngBytes = bytes;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private void TrySaveToDisk(
        string sandboxId,
        string normalizedTargetKey,
        byte[] pngBytes)
    {
        if (string.IsNullOrEmpty(_cacheDirectory)
            || string.IsNullOrEmpty(normalizedTargetKey)
            || !PngHeaderValidator.IsValidPng(pngBytes))
        {
            return;
        }

        string pngPath = Path.Combine(_cacheDirectory, $"{sandboxId}.png");
        string metaPath = Path.Combine(_cacheDirectory, $"{sandboxId}.meta");
        string tmpPng = $"{pngPath}.{Guid.NewGuid():N}.tmp";
        string tmpMeta = $"{metaPath}.{Guid.NewGuid():N}.tmp";

        try
        {
            Directory.CreateDirectory(_cacheDirectory);
            File.WriteAllBytes(tmpPng, pngBytes);
            File.Move(tmpPng, pngPath, overwrite: true);

            File.WriteAllText(tmpMeta, normalizedTargetKey, s_utf8NoBom);
            File.Move(tmpMeta, metaPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        finally
        {
            TryDeleteFileBestEffort(tmpPng);
            TryDeleteFileBestEffort(tmpMeta);
        }
    }

    private static Bitmap? TryDecodeBitmap(byte[] pngBytes)
    {
        try
        {
            if (!PngHeaderValidator.IsValidPng(pngBytes))
            {
                return null;
            }

            using var stream = new MemoryStream(pngBytes, writable: false);
            return new Bitmap(stream);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or InvalidOperationException)
        {
            return null;
        }
    }

    private static string NormalizeTargetKey(string? launchTargetPath)
    {
        return string.IsNullOrWhiteSpace(launchTargetPath)
            ? string.Empty
            : launchTargetPath.Trim().Trim('"');
    }

    private static string BuildInFlightKey(string sandboxId, string normalizedTarget, string? fallbackIcon)
    {
        string fallbackMarker = string.IsNullOrWhiteSpace(fallbackIcon) ? "0" : "1";
        return $"{sandboxId}|{normalizedTarget}|{fallbackMarker}";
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

    [LibraryImport("ole32.dll", EntryPoint = "CoInitializeEx")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CoInitializeEx(nint reserved, uint coInit);

    [LibraryImport("ole32.dll", EntryPoint = "CoUninitialize")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void CoUninitialize();
}
