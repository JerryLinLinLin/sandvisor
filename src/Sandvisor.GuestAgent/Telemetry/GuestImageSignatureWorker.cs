using System.Buffers;
using System.Threading.Channels;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Hooks;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Single-threaded <see cref="ThreadPriority.BelowNormal"/> background worker that inspects newly started
/// tracked process images for Authenticode static layout, bounded SHA-256 Authentihash, deduplicated
/// PKCS#7 certificate extraction, and 3-state live <c>PEB-&gt;ImageBaseAddress</c> anti-TOCTOU verification.
/// </summary>
internal sealed class GuestImageSignatureWorker : IDisposable
{
    internal readonly record struct WorkItem(
        int ProcessId,
        ulong ProcessStartKey,
        string ImagePath,
        DateTimeOffset StartedAtUtc);

    private readonly record struct StaticFileCacheKey(
        string NormalizedPath,
        long FileSizeBytes,
        long LastWriteTimeUtcTicks);

    private const int ChannelCapacity = 1024;
    private const int MaxCompletedQueueEntries = 2048;
    private const int MaxStaticFileCacheEntries = 512;
    private const int MaxTransmittedCertHashes = 4096;
    private const int LiveHeaderReadBytes = 4096;
    private const int Peb64ImageBaseAddressOffset = 0x10;
    private const int Peb32ImageBaseAddressOffset = 0x08;
    private const double ProcessCreateTimeToleranceSeconds = 5.0;

    private readonly Action _onItemCompleted;
    private readonly Func<int, ulong, DateTimeOffset, PeHeaderIdentity, GuestImageHeaderMatchState> _liveHeaderChecker;
    private readonly Channel<WorkItem> _workChannel;
    private readonly AutoResetEvent _workAvailable = new(initialState: false);
    private readonly Lock _queueLock = new();
    private readonly Queue<GuestProcessImageSignatureEvent> _completedQueue = new();
    private readonly HashSet<string> _transmittedCertBlobHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<StaticFileCacheKey, PeStaticInspectionResult> _staticFileCache = [];
    private readonly Thread _workerThread;

    private long _remainingHashBudgetBytes = PeStaticInspector.DefaultSandboxHashBudgetBytes;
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

    public bool Enqueue(int processId, ulong processStartKey, string imagePath, DateTimeOffset startedAtUtc)
    {
        if (Volatile.Read(ref _disposed) != 0
            || Volatile.Read(ref _stopRequested) != 0
            || processId <= 4
            || string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        var item = new WorkItem(processId, processStartKey, imagePath.Trim(), startedAtUtc);
        if (!_workChannel.Writer.TryWrite(item))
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

        // Drain any stale unstarted work items from pre-claim standby activity.
        while (_workChannel.Reader.TryRead(out _))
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
            bool processedAny = false;
            while (Volatile.Read(ref _stopRequested) == 0
                && Volatile.Read(ref _disposed) == 0
                && _workChannel.Reader.TryRead(out WorkItem item))
            {
                processedAny = true;
                try
                {
                    ProcessWorkItem(item);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Isolate unexpected file/process inspection errors so the background worker never dies.
                }
            }

            if (!processedAny)
            {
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
    }

    private void ProcessWorkItem(WorkItem item)
    {
        int startGen = Volatile.Read(ref _sessionGeneration);
        PeStaticInspectionResult diskResult = InspectDiskFileWithSessionCache(item.ImagePath);
        if (!diskResult.IsPe && diskResult.Flags == PeStaticAnomalies.NotPe)
        {
            return;
        }

        GuestImageHeaderMatchState liveState = diskResult.IsPe
            ? _liveHeaderChecker(
                item.ProcessId,
                item.ProcessStartKey,
                item.StartedAtUtc,
                diskResult.HeaderIdentity)
            : GuestImageHeaderMatchState.PostExitOrPplSkipped;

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
            ObservedAtUtc: DateTimeOffset.UtcNow);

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

    private PeStaticInspectionResult InspectDiskFileWithSessionCache(string imagePath)
    {
        StaticFileCacheKey? cacheKey = TryBuildFileCacheKey(imagePath);
        if (cacheKey.HasValue)
        {
            lock (_queueLock)
            {
                if (_staticFileCache.TryGetValue(cacheKey.Value, out PeStaticInspectionResult? cached))
                {
                    return cached;
                }
            }
        }

        long budgetSnapshot = Interlocked.Read(ref _remainingHashBudgetBytes);
        long localBudget = budgetSnapshot;
        PeStaticInspectionResult inspected = PeStaticInspector.InspectFile(
            imagePath,
            ref localBudget,
            yieldEvery1MiB: true);
        long spent = Math.Max(0L, budgetSnapshot - localBudget);
        if (spent > 0)
        {
            _ = Interlocked.Add(ref _remainingHashBudgetBytes, -spent);
            if (Interlocked.Read(ref _remainingHashBudgetBytes) < 0)
            {
                Interlocked.Exchange(ref _remainingHashBudgetBytes, 0L);
            }
        }

        if (cacheKey.HasValue
            && inspected.IsPe
            && (inspected.Flags & PeStaticAnomalies.InspectionReadFailed) == 0)
        {
            lock (_queueLock)
            {
                if (_staticFileCache.Count >= MaxStaticFileCacheEntries)
                {
                    _staticFileCache.Clear();
                }

                _staticFileCache[cacheKey.Value] = inspected;
            }
        }

        return inspected;
    }

    private static StaticFileCacheKey? TryBuildFileCacheKey(string imagePath)
    {
        try
        {
            var info = new FileInfo(imagePath);
            if (!info.Exists)
            {
                return null;
            }

            return new StaticFileCacheKey(
                info.FullName.ToUpperInvariant(),
                info.Length,
                info.LastWriteTimeUtc.Ticks);
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or ArgumentException
            or NotSupportedException
            or PathTooLongException)
        {
            return null;
        }
    }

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
