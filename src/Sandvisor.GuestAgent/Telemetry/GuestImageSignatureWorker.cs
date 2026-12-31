using System.Buffers;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.GuestAgent.Hooks;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Single-threaded <see cref="ThreadPriority.BelowNormal"/> background worker that inspects newly started
/// tracked process executables, non-OS loaded modules, and kernel drivers for Authenticode static layout,
/// bounded SHA-256 Authentihash, deduplicated PKCS#7 certificate extraction, lightweight &lt;= 64 KiB
/// static structural/capability hints (SVE2 Tag 12), and 3-state live <c>PEB-&gt;ImageBaseAddress</c>
/// anti-TOCTOU verification (strictly for <see cref="GuestImageKind.ProcessExe"/>).
/// </summary>
internal sealed class GuestImageSignatureWorker : IDisposable
{
    public const long DefaultModuleHashBudgetBytes = 64L * 1024 * 1024;

    internal readonly record struct WorkItem(
        int ProcessId,
        ulong ProcessStartKey,
        string ImagePath,
        DateTimeOffset StartedAtUtc,
        GuestImageKind ImageKind = GuestImageKind.ProcessExe);

    private readonly record struct StaticFileCacheKey(
        string NormalizedPath,
        long FileSizeBytes,
        long LastWriteTimeUtcTicks);

    private readonly record struct CachedStaticInspection(
        PeStaticInspectionResult Inspection,
        PeStaticInspector.LightweightStaticHints StaticHints);

    private const int ChannelCapacity = 1024;
    private const int MaxCompletedQueueEntries = 2048;
    private const int MaxStaticFileCacheEntries = 1024;
    private const int MaxTransmittedCertHashes = 4096;
    private const int LiveHeaderReadBytes = 4096;
    private const int Peb64ImageBaseAddressOffset = 0x10;
    private const int Peb32ImageBaseAddressOffset = 0x08;
    private const double ProcessCreateTimeToleranceSeconds = 5.0;

    private readonly Action _onItemCompleted;
    private readonly Func<int, ulong, DateTimeOffset, PeHeaderIdentity, GuestImageHeaderMatchState> _liveHeaderChecker;
    private readonly Channel<WorkItem> _workChannel;
    private readonly Channel<WorkItem> _moduleWorkChannel;
    private readonly AutoResetEvent _workAvailable = new(initialState: false);
    private readonly Lock _queueLock = new();
    private readonly Queue<GuestProcessImageSignatureEvent> _completedQueue = new();
    private readonly HashSet<string> _transmittedCertBlobHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<StaticFileCacheKey, CachedStaticInspection> _staticFileCache = [];
    private readonly Thread _workerThread;

    private long _remainingHashBudgetBytes = PeStaticInspector.DefaultSandboxHashBudgetBytes;
    private long _remainingModuleHashBudgetBytes = DefaultModuleHashBudgetBytes;
    private int _completedCount;
    private int _sessionGeneration;
    private int _stopRequested;
    private int _disposed;

    public GuestImageSignatureWorker(
        Action onItemCompleted,
        Func<int, ulong, DateTimeOffset, PeHeaderIdentity, GuestImageHeaderMatchState>? liveHeaderChecker = null)
    {
        ArgumentNullException.ThrowIfNull(onItemCompleted);

        _onItemCompleted = onItemCompleted;
        _liveHeaderChecker = liveHeaderChecker ?? CheckLiveProcessPeHeader;
        _workChannel = Channel.CreateBounded<WorkItem>(new BoundedChannelOptions(ChannelCapacity)
        {
            FullMode = BoundedChannelFullMode.DropNewest,
            SingleReader = true,
            SingleWriter = false,
            AllowSynchronousContinuations = false,
        });
        _moduleWorkChannel = Channel.CreateBounded<WorkItem>(new BoundedChannelOptions(ChannelCapacity)
        {
            FullMode = BoundedChannelFullMode.DropNewest,
            SingleReader = true,
            SingleWriter = false,
            AllowSynchronousContinuations = false,
        });

        _workerThread = new Thread(RunWorkerLoop)
        {
            IsBackground = true,
            Priority = ThreadPriority.BelowNormal,
            Name = "SysImageSigWorker",
        };
        _workerThread.Start();
    }

    public int PendingCompletedCount => Volatile.Read(ref _completedCount);

    public long RemainingHashBudgetBytes => Interlocked.Read(ref _remainingHashBudgetBytes);

    public long RemainingModuleHashBudgetBytes => Interlocked.Read(ref _remainingModuleHashBudgetBytes);

    public bool Enqueue(int processId, ulong processStartKey, string imagePath, DateTimeOffset startedAtUtc) =>
        Enqueue(processId, processStartKey, imagePath, startedAtUtc, GuestImageKind.ProcessExe);

    public bool Enqueue(
        int processId,
        ulong processStartKey,
        string imagePath,
        DateTimeOffset startedAtUtc,
        GuestImageKind imageKind)
    {
        if (Volatile.Read(ref _disposed) != 0
            || Volatile.Read(ref _stopRequested) != 0
            || string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        if (imageKind == GuestImageKind.KernelDriver)
        {
            if (processId < 0)
            {
                return false;
            }
        }
        else if (processId <= 4)
        {
            return false;
        }

        var item = new WorkItem(processId, processStartKey, imagePath.Trim(), startedAtUtc, imageKind);
        Channel<WorkItem> targetChannel = imageKind == GuestImageKind.ProcessExe
            ? _workChannel
            : _moduleWorkChannel;
        if (!targetChannel.Writer.TryWrite(item))
        {
            return false;
        }

        SignalWorkAvailable();
        return true;
    }

    public void ResetForNewSession()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _ = Interlocked.Increment(ref _sessionGeneration);
        Interlocked.Exchange(ref _remainingHashBudgetBytes, PeStaticInspector.DefaultSandboxHashBudgetBytes);
        Interlocked.Exchange(ref _remainingModuleHashBudgetBytes, DefaultModuleHashBudgetBytes);

        // Drain any stale unstarted work items from pre-claim standby activity.
        while (_workChannel.Reader.TryRead(out _))
        {
        }

        while (_moduleWorkChannel.Reader.TryRead(out _))
        {
        }

        lock (_queueLock)
        {
            _completedQueue.Clear();
            _transmittedCertBlobHashes.Clear();
            _staticFileCache.Clear();
            Volatile.Write(ref _completedCount, 0);
        }
    }

    /// <summary>
    /// Drains completed image signature records up to <paramref name="maxCount"/> and strictly within
    /// <paramref name="maxRawCertBytes"/> raw PKCS#7 bytes per batch, deduplicating PKCS#7 blobs so
    /// each unique <c>CertBlobSha256Hex</c> is transmitted at most once per session.
    /// </summary>
    public List<GuestProcessImageSignatureEvent>? DrainCompletedBatch(int maxCount, int maxRawCertBytes)
    {
        if (Volatile.Read(ref _completedCount) <= 0 || maxCount <= 0 || maxRawCertBytes <= 0)
        {
            return null;
        }

        List<GuestProcessImageSignatureEvent>? batch = null;
        HashSet<string>? batchSentHashes = null;
        int rawCertBytesUsed = 0;

        lock (_queueLock)
        {
            while (_completedQueue.Count > 0 && (batch?.Count ?? 0) < maxCount)
            {
                GuestProcessImageSignatureEvent peeked = _completedQueue.Peek();
                byte[]? der = peeked.EmbeddedPkcs7Der;
                if (der is { Length: > TelemetryStreamProtocol.MaxImageSignatureCertBlobBytes })
                {
                    der = null;
                }

                string? certHash = peeked.CertBlobSha256Hex;
                bool alreadySentInPriorBatch = !string.IsNullOrEmpty(certHash)
                    && _transmittedCertBlobHashes.Contains(certHash);
                bool alreadyCountedInThisBatch = !string.IsNullOrEmpty(certHash)
                    && batchSentHashes is not null
                    && batchSentHashes.Contains(certHash);

                int marginalCertBytes = (der is { Length: > 0 } && !alreadySentInPriorBatch && !alreadyCountedInThisBatch)
                    ? der.Length
                    : 0;

                if (marginalCertBytes > 0 && rawCertBytesUsed + marginalCertBytes > maxRawCertBytes)
                {
                    if (batch is { Count: > 0 })
                    {
                        // Leave remaining items queued for the next telemetry stream batch.
                        break;
                    }

                    // Single cert exceeds maxRawCertBytes (defensive guard: drop oversized DER, keep metadata).
                    der = null;
                    marginalCertBytes = 0;
                }

                GuestProcessImageSignatureEvent item = _completedQueue.Dequeue();
                if (alreadySentInPriorBatch && item.EmbeddedPkcs7Der is not null)
                {
                    item = item with { EmbeddedPkcs7Der = null };
                }
                else if (der is null && item.EmbeddedPkcs7Der is not null)
                {
                    item = item with { EmbeddedPkcs7Der = null };
                }
                else if (marginalCertBytes > 0)
                {
                    rawCertBytesUsed += marginalCertBytes;
                    if (!string.IsNullOrEmpty(certHash))
                    {
                        batchSentHashes ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        _ = batchSentHashes.Add(certHash);

                        if (_transmittedCertBlobHashes.Count >= MaxTransmittedCertHashes)
                        {
                            _transmittedCertBlobHashes.Clear();
                        }

                        _ = _transmittedCertBlobHashes.Add(certHash);
                    }
                }

                batch ??= new List<GuestProcessImageSignatureEvent>(Math.Min(_completedQueue.Count + 1, maxCount));
                batch.Add(item);
            }

            Volatile.Write(ref _completedCount, _completedQueue.Count);
        }

        return batch;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Volatile.Write(ref _stopRequested, 1);
        _ = _workChannel.Writer.TryComplete();
        _ = _moduleWorkChannel.Writer.TryComplete();
        SignalWorkAvailable();

        if (_workerThread.IsAlive && _workerThread != Thread.CurrentThread)
        {
            _ = _workerThread.Join(TimeSpan.FromSeconds(2));
        }

        _workAvailable.Dispose();
    }

    private void SignalWorkAvailable()
    {
        try
        {
            _ = _workAvailable.Set();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void RunWorkerLoop()
    {
        while (Volatile.Read(ref _stopRequested) == 0 && Volatile.Read(ref _disposed) == 0)
        {
            // Strict two-tier priority: always drain main process EXE inspections ahead of
            // lower-priority LoadedModule / KernelDriver inspections.
            if (_workChannel.Reader.TryRead(out WorkItem exeItem))
            {
                SafeProcessWorkItem(exeItem);
                continue;
            }

            if (_moduleWorkChannel.Reader.TryRead(out WorkItem moduleItem))
            {
                SafeProcessWorkItem(moduleItem);
                continue;
            }

            try
            {
                _ = _workAvailable.WaitOne(250);
            }
            catch (ObjectDisposedException)
            {
                break;
            }
        }
    }

    private void SafeProcessWorkItem(WorkItem item)
    {
        try
        {
            ProcessWorkItem(item);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Isolate unexpected file/process inspection errors so the background worker never dies.
        }
    }

    private void ProcessWorkItem(WorkItem item)
    {
        int startGen = Volatile.Read(ref _sessionGeneration);
        PeStaticInspectionResult diskResult = InspectDiskFileWithSessionCache(
            item.ImagePath,
            item.ImageKind,
            out PeStaticInspector.LightweightStaticHints staticHints);
        if (!diskResult.IsPe && diskResult.Flags == PeStaticAnomalies.NotPe)
        {
            return;
        }

        // Skip live PEB->ImageBaseAddress verification for LoadedModule and KernelDriver
        // so DLL/driver headers are never compared against the host process's main EXE PEB.
        GuestImageHeaderMatchState liveState = item.ImageKind == GuestImageKind.ProcessExe
            ? (diskResult.IsPe
                ? _liveHeaderChecker(
                    item.ProcessId,
                    item.ProcessStartKey,
                    item.StartedAtUtc,
                    diskResult.HeaderIdentity)
                : GuestImageHeaderMatchState.PostExitOrPplSkipped)
            : GuestImageHeaderMatchState.NotChecked;

        if (Volatile.Read(ref _sessionGeneration) != startGen || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        var ev = new GuestProcessImageSignatureEvent(
            ProcessId: item.ProcessId,
            ProcessStartKey: item.ProcessStartKey,
            ImagePath: item.ImagePath,
            FileSizeBytes: diskResult.FileSizeBytes,
            TimeDateStamp: diskResult.HeaderIdentity.TimeDateStamp,
            SizeOfImage: diskResult.HeaderIdentity.SizeOfImage,
            CheckSum: diskResult.HeaderIdentity.CheckSum,
            LiveHeaderState: liveState,
            StaticFlags: diskResult.Flags,
            Marker: diskResult.VersionProfile.Marker,
            AuthentihashSha256Hex: diskResult.AuthentihashSha256Hex,
            CertBlobSha256Hex: diskResult.CertBlobSha256Hex,
            EmbeddedPkcs7Der: diskResult.EmbeddedPkcs7Der,
            CompanyName: diskResult.VersionProfile.CompanyName,
            ProductName: diskResult.VersionProfile.ProductName,
            OriginalFileName: diskResult.VersionProfile.OriginalFileName,
            ObservedAtUtc: DateTimeOffset.UtcNow,
            ImageKind: item.ImageKind,
            StaticStructuralAnomalies: staticHints.StructuralAnomalies,
            StaticCapabilityBits: staticHints.CapabilityBits,
            ArchitectureCode: staticHints.ArchitectureCode,
            MaxEntropyCenti: staticHints.MaxEntropyCenti,
            ImportCount: staticHints.ImportCount,
            StaticMetricsFlags: staticHints.StaticMetricsFlags);

        bool enqueued = false;
        lock (_queueLock)
        {
            if (Volatile.Read(ref _sessionGeneration) == startGen)
            {
                while (_completedQueue.Count >= MaxCompletedQueueEntries)
                {
                    _ = _completedQueue.Dequeue();
                }

                _completedQueue.Enqueue(ev);
                Volatile.Write(ref _completedCount, _completedQueue.Count);
                enqueued = true;
            }
        }

        if (enqueued)
        {
            _onItemCompleted();
        }
    }

    private unsafe PeStaticInspectionResult InspectDiskFileWithSessionCache(
        string imagePath,
        GuestImageKind imageKind,
        out PeStaticInspector.LightweightStaticHints staticHints)
    {
        staticHints = default;

        if (!TryOpenPinnedDiskFileHandle(
            imagePath,
            out SafeFileHandle? handle,
            out string normalizedCachePath,
            out long fileLength,
            out long lastWriteTicks)
            || handle is null)
        {
            return CreateReadFailedResult();
        }

        using (handle)
        {
            // Restrict the metadata-keyed static file cache strictly to admin-protected OS/Program Files
            // roots so an unprivileged guest process can never poison cached Authenticode/Tag 12 results
            // in writable directories (e.g. C:\Temp) via in-place overwrite + SetFileTime.
            bool allowStaticCache = IsProtectedStaticCachePath(normalizedCachePath);
            var cacheKey = new StaticFileCacheKey(normalizedCachePath, fileLength, lastWriteTicks);
            if (allowStaticCache)
            {
                lock (_queueLock)
                {
                    if (_staticFileCache.TryGetValue(cacheKey, out CachedStaticInspection cached))
                    {
                        staticHints = cached.StaticHints;
                        return cached.Inspection;
                    }
                }
            }

            ref long targetBudget = ref (imageKind == GuestImageKind.ProcessExe
                ? ref _remainingHashBudgetBytes
                : ref _remainingModuleHashBudgetBytes);

            long budgetSnapshot = Interlocked.Read(ref targetBudget);
            long localBudget = budgetSnapshot;
            PeStaticInspectionResult inspected = PeStaticInspector.InspectHandle(
                handle,
                ref localBudget,
                knownLength: fileLength,
                yieldEvery1MiB: true);

            long spent = Math.Max(0L, budgetSnapshot - localBudget);
            if (spent > 0)
            {
                _ = Interlocked.Add(ref targetBudget, -spent);
                if (Interlocked.Read(ref targetBudget) < 0)
                {
                    Interlocked.Exchange(ref targetBudget, 0L);
                }
            }

            if (inspected.IsPe && (inspected.Flags & PeStaticAnomalies.InspectionReadFailed) == 0)
            {
                staticHints = PeStaticInspector.ExtractLightweightStaticHints(
                    handle,
                    knownLength: fileLength,
                    existingMarker: inspected.VersionProfile.Marker);

                if (allowStaticCache)
                {
                    lock (_queueLock)
                    {
                        if (_staticFileCache.Count >= MaxStaticFileCacheEntries)
                        {
                            _staticFileCache.Clear();
                        }

                        _staticFileCache[cacheKey] = new CachedStaticInspection(inspected, staticHints);
                    }
                }
            }

            return inspected;
        }
    }

    private static readonly string s_cacheWinDirPrefix = BuildAnchoredCacheRoot(
        Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        @"C:\WINDOWS\");

    private static readonly string s_cachePf64Prefix = BuildAnchoredCacheRoot(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        @"C:\PROGRAM FILES\");

    private static readonly string s_cachePf86Prefix = BuildAnchoredCacheRoot(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        @"C:\PROGRAM FILES (X86)\");

    private static string BuildAnchoredCacheRoot(string? envDir, string fallback)
    {
        string raw = string.IsNullOrWhiteSpace(envDir) ? fallback : envDir.Trim();
        raw = raw.Replace('/', '\\').TrimEnd('\\').ToUpperInvariant();
        return raw.Length == 0 ? fallback : string.Concat(raw, @"\");
    }

    private static bool IsProtectedStaticCachePath(string normalizedUpperPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedUpperPath)
            || normalizedUpperPath.Contains(@"\..\", StringComparison.Ordinal)
            || normalizedUpperPath.EndsWith(@"\..", StringComparison.Ordinal))
        {
            return false;
        }

        // Exclude user-writable subdirectories inside %SystemRoot% (e.g. C:\Windows\Temp, Tasks, Tracing).
        if (normalizedUpperPath.StartsWith(s_cacheWinDirPrefix, StringComparison.Ordinal))
        {
            string rel = normalizedUpperPath[s_cacheWinDirPrefix.Length..];
            return rel.StartsWith(@"SYSTEM32\", StringComparison.Ordinal)
                || rel.StartsWith(@"SYSWOW64\", StringComparison.Ordinal)
                || rel.StartsWith(@"WINSXS\", StringComparison.Ordinal)
                || rel.StartsWith(@"MICROSOFT.NET\", StringComparison.Ordinal)
                || rel.StartsWith(@"ASSEMBLY\", StringComparison.Ordinal);
        }

        return normalizedUpperPath.StartsWith(s_cachePf64Prefix, StringComparison.Ordinal)
            || normalizedUpperPath.StartsWith(s_cachePf86Prefix, StringComparison.Ordinal);
    }

    private static unsafe bool TryOpenPinnedDiskFileHandle(
        string imagePath,
        out SafeFileHandle? fileHandle,
        out string normalizedCachePath,
        out long fileLength,
        out long lastWriteTicks)
    {
        fileHandle = null;
        normalizedCachePath = string.Empty;
        fileLength = 0;
        lastWriteTicks = 0;

        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        string trimmed = imagePath.Trim();
        if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\Device\NamedPipe", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string win32Path;
        if (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            // Require a local drive letter immediately after \\?\ so \\?\UNC\... and
            // \\?\GLOBALROOT\Device\NamedPipe\... can never stall SysImageSigWorker.
            if (trimmed.Length < 7
                || !char.IsAsciiLetter(trimmed[4])
                || trimmed[5] != ':'
                || trimmed[6] != '\\')
            {
                return false;
            }

            win32Path = trimmed;
            normalizedCachePath = trimmed[4..].ToUpperInvariant();
        }
        else if (trimmed.Length >= 3 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] == '\\')
        {
            win32Path = string.Concat(@"\\?\", trimmed);
            normalizedCachePath = trimmed.ToUpperInvariant();
        }
        else if (trimmed.StartsWith(@"\\", StringComparison.Ordinal))
        {
            // Never open UNC network paths from the background worker (prevents SMB hangs).
            return false;
        }
        else
        {
            return false;
        }

        const uint ShareAll = GuestSystemNative.FileShareRead
            | GuestSystemNative.FileShareWrite
            | GuestSystemNative.FileShareDelete;
        const uint SafeOpenFlags = GuestSystemNative.FileAttributeNormal
            | GuestSystemNative.FileFlagOpenReparsePoint
            | GuestSystemNative.FileFlagOpenNoRecall;

        SafeFileHandle handle = GuestSystemNative.CreateFileSafeHandleW(
            win32Path,
            GuestSystemNative.GenericRead,
            ShareAll,
            securityAttributes: null,
            GuestSystemNative.OpenExisting,
            SafeOpenFlags,
            nint.Zero);
        if (handle.IsInvalid)
        {
            handle.Dispose();
            return false;
        }

        try
        {
            if (GuestSystemNative.GetFileType(handle) != GuestSystemNative.FileTypeDisk)
            {
                handle.Dispose();
                return false;
            }

            if (!GuestSystemNative.GetFileInformationByHandle(handle, out GuestSystemNative.ByHandleFileInformation info))
            {
                handle.Dispose();
                return false;
            }

            if ((info.FileAttributes & GuestSystemNative.FileAttributeDirectory) != 0
                || (info.FileAttributes & (GuestSystemNative.FileAttributeOffline
                    | GuestSystemNative.FileAttributeRecallOnOpen
                    | GuestSystemNative.FileAttributeRecallOnDataAccess)) != 0)
            {
                handle.Dispose();
                return false;
            }

            if ((info.FileAttributes & GuestSystemNative.FileAttributeReparsePoint) != 0)
            {
                GuestSystemNative.FileAttributeTagInfo tagInfo = default;
                if (!GuestSystemNative.GetFileInformationByHandleEx(
                    handle,
                    GuestSystemNative.FileAttributeTagInfoClass,
                    &tagInfo,
                    (uint)sizeof(GuestSystemNative.FileAttributeTagInfo)))
                {
                    handle.Dispose();
                    return false;
                }

                uint tag = tagInfo.ReparseTag;
                if ((tag & GuestSystemNative.ReparseTagNameSurrogateBit) != 0)
                {
                    handle.Dispose();
                    return false;
                }

                if (tag is GuestSystemNative.IoReparseTagWof or GuestSystemNative.IoReparseTagDedup)
                {
                    // Transparently read WOF-compressed / Dedup OS images while preserving FILE_OPEN_NO_RECALL
                    // and verifying identical file identity against the pinned handle.
                    SafeFileHandle hydrated = GuestSystemNative.CreateFileSafeHandleW(
                        win32Path,
                        GuestSystemNative.GenericRead,
                        ShareAll,
                        securityAttributes: null,
                        GuestSystemNative.OpenExisting,
                        GuestSystemNative.FileAttributeNormal | GuestSystemNative.FileFlagOpenNoRecall,
                        nint.Zero);
                    if (hydrated.IsInvalid)
                    {
                        hydrated.Dispose();
                        handle.Dispose();
                        return false;
                    }

                    if (GuestSystemNative.GetFileType(hydrated) != GuestSystemNative.FileTypeDisk
                        || !GuestSystemNative.GetFileInformationByHandle(hydrated, out GuestSystemNative.ByHandleFileInformation hydratedInfo)
                        || (hydratedInfo.FileAttributes & GuestSystemNative.FileAttributeDirectory) != 0
                        || hydratedInfo.VolumeSerialNumber != info.VolumeSerialNumber
                        || hydratedInfo.FileIndexHigh != info.FileIndexHigh
                        || hydratedInfo.FileIndexLow != info.FileIndexLow)
                    {
                        hydrated.Dispose();
                        handle.Dispose();
                        return false;
                    }

                    handle.Dispose();
                    handle = hydrated;
                    info = hydratedInfo;
                }
                else
                {
                    handle.Dispose();
                    return false;
                }
            }

            fileHandle = handle;
            fileLength = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
            lastWriteTicks = info.LastWriteTime.ToInt64();
            return true;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static PeStaticInspectionResult CreateReadFailedResult() =>
        new(
            IsPe: false,
            HasEmbeddedSignature: false,
            FileSizeBytes: 0,
            BytesHashed: 0,
            HeaderIdentity: default,
            Flags: PeStaticAnomalies.InspectionReadFailed,
            AuthentihashSha256Hex: null,
            CertBlobSha256Hex: null,
            EmbeddedPkcs7Der: null,
            VersionProfile: new PeStaticVersionProfile());

    /// <summary>
    /// Performs the 3-state anti-TOCTOU live process PE header check:
    /// opens with <c>PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ</c>, verifies
    /// <c>ProcessStartKey</c> (or <c>CreateTime</c>) BEFORE reading <c>PEB-&gt;ImageBaseAddress</c>,
    /// returns <see cref="GuestImageHeaderMatchState.PostExitOrPplSkipped"/> on process exit,
    /// PID reuse, or PPL <c>ACCESS_DENIED</c>, and returns <see cref="GuestImageHeaderMatchState.ToctouMismatch"/>
    /// ONLY when both live and disk PE headers were successfully read and explicitly diverge.
    /// </summary>
    internal static unsafe GuestImageHeaderMatchState CheckLiveProcessPeHeader(
        int processId,
        ulong expectedProcessStartKey,
        DateTimeOffset expectedStartedAtUtc,
        PeHeaderIdentity diskIdentity)
    {
        if (processId <= 4 || sizeof(nint) != 8)
        {
            return GuestImageHeaderMatchState.PostExitOrPplSkipped;
        }

        using SafeKernelHandle processHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation | GuestSystemNative.ProcessVmRead,
            inheritHandle: false,
            (uint)processId);
        if (processHandle.IsInvalid)
        {
            return GuestImageHeaderMatchState.PostExitOrPplSkipped;
        }

        bool refAdded = false;
        processHandle.DangerousAddRef(ref refAdded);
        try
        {
            nint rawHandle = processHandle.DangerousGetHandle();

            // Step 1: Verify ProcessStartKey (or CreateTime fallback) BEFORE reading PEB->ImageBaseAddress.
            if (expectedProcessStartKey != 0ul)
            {
                ulong liveStartKey = ApiHookInjector.TryQueryProcessStartKey(rawHandle);
                if (liveStartKey == 0ul || liveStartKey != expectedProcessStartKey)
                {
                    return GuestImageHeaderMatchState.PostExitOrPplSkipped;
                }
            }
            else
            {
                if (!GuestSystemNative.GetProcessTimes(
                    processHandle,
                    out GuestSystemNative.NativeFileTime creationTime,
                    out _,
                    out _,
                    out _))
                {
                    return GuestImageHeaderMatchState.PostExitOrPplSkipped;
                }

                long fileTime = creationTime.ToInt64();
                if (fileTime <= 0)
                {
                    return GuestImageHeaderMatchState.PostExitOrPplSkipped;
                }

                DateTimeOffset liveCreatedUtc = DateTimeOffset.FromFileTime(fileTime).ToUniversalTime();
                if (Math.Abs((liveCreatedUtc - expectedStartedAtUtc).TotalSeconds) > ProcessCreateTimeToleranceSeconds)
                {
                    return GuestImageHeaderMatchState.PostExitOrPplSkipped;
                }
            }

            // Step 2: Resolve PEB->ImageBaseAddress (checking WoW64 PEB32 + 0x08 first so x86
            // hollowing targeting PEB32 cannot masquerade behind an untouched PEB64).
            nint imageBase64 = nint.Zero;
            HookNative.ProcessBasicInformation pbi = default;
            int pbiStatus = HookNative.NtQueryInformationProcess(
                rawHandle,
                HookNative.ProcessBasicInformationClass,
                &pbi,
                (uint)sizeof(HookNative.ProcessBasicInformation),
                out _);
            if (pbiStatus >= 0 && pbi.PebBaseAddress != nint.Zero)
            {
                nint readBase64 = nint.Zero;
                int base64Status = HookNative.NtReadVirtualMemory(
                    rawHandle,
                    pbi.PebBaseAddress + Peb64ImageBaseAddressOffset,
                    &readBase64,
                    (nuint)sizeof(nint),
                    out nuint base64BytesRead);
                if (base64Status >= 0 && base64BytesRead == (nuint)sizeof(nint))
                {
                    imageBase64 = readBase64;
                }
            }

            nint wow64Peb = nint.Zero;
            int wow64Status = HookNative.NtQueryInformationProcess(
                rawHandle,
                HookNative.ProcessWow64InformationClass,
                &wow64Peb,
                (uint)sizeof(nint),
                out _);

            nint imageBase = imageBase64;
            if (wow64Status >= 0 && wow64Peb != nint.Zero)
            {
                uint imageBase32 = 0u;
                int base32Status = HookNative.NtReadVirtualMemory(
                    rawHandle,
                    wow64Peb + Peb32ImageBaseAddressOffset,
                    &imageBase32,
                    (nuint)sizeof(uint),
                    out nuint base32BytesRead);
                if (base32Status >= 0 && base32BytesRead == (nuint)sizeof(uint) && imageBase32 != 0u)
                {
                    if (imageBase64 != nint.Zero && (ulong)imageBase32 != (ulong)imageBase64)
                    {
                        return GuestImageHeaderMatchState.ToctouMismatch;
                    }

                    imageBase = (nint)imageBase32;
                }
            }

            if (imageBase == nint.Zero)
            {
                return GuestImageHeaderMatchState.PostExitOrPplSkipped;
            }

            // Step 3: Read 4 KB PE header page from live mapped ImageBaseAddress.
            byte[] headerBuf = ArrayPool<byte>.Shared.Rent(LiveHeaderReadBytes);
            try
            {
                nuint headerBytesRead;
                int headerReadStatus;
                fixed (byte* headerPtr = headerBuf)
                {
                    headerReadStatus = HookNative.NtReadVirtualMemory(
                        rawHandle,
                        imageBase,
                        headerPtr,
                        (nuint)LiveHeaderReadBytes,
                        out headerBytesRead);
                }

                if (headerReadStatus < 0 || headerBytesRead < 0x100u)
                {
                    return GuestImageHeaderMatchState.PostExitOrPplSkipped;
                }

                int readableLen = (int)Math.Min(headerBytesRead, (nuint)LiveHeaderReadBytes);
                if (!PeStaticInspector.TryReadPeHeaderIdentity(
                    headerBuf.AsSpan(0, readableLen),
                    out PeHeaderIdentity liveIdentity))
                {
                    return GuestImageHeaderMatchState.PostExitOrPplSkipped;
                }

                bool headerMatches = liveIdentity.TimeDateStamp == diskIdentity.TimeDateStamp
                    && liveIdentity.SizeOfImage == diskIdentity.SizeOfImage
                    && liveIdentity.CheckSum == diskIdentity.CheckSum;
                return headerMatches
                    ? GuestImageHeaderMatchState.LiveHeaderMatched
                    : GuestImageHeaderMatchState.ToctouMismatch;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(headerBuf);
            }
        }
        finally
        {
            if (refAdded)
            {
                processHandle.DangerousRelease();
            }
        }
    }
}
