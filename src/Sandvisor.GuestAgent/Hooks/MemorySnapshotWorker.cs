using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;

namespace Sandvisor.GuestAgent.Hooks;

internal sealed record CapturedMemoryArtifact(
    string ArtifactId,
    int ProcessId,
    ulong ProcessStartKey,
    string? ProcessName,
    ulong BaseAddress,
    uint Reason,
    string Sha256Hex,
    byte[] Bytes,
    DateTimeOffset TimestampUtc);

/// <summary>
/// Dedicated out-of-process memory extraction worker decoupled from <see cref="HookRingConsumer"/>.
/// Drains all 8-slot lock-free <c>SvMemorySnapshotRing</c> queues across active hooked sessions,
/// resolves <c>THREAD_SUSPEND_RESUME</c>-only remote thread PIDs, compares live PE headers against
/// on-disk backing files for Process Ghosting / Herpaderping / Hollowing detection, reads up to
/// 16 MiB via <c>VirtualQueryEx</c> + <c>NtReadVirtualMemory</c>, enforces per-process and
/// per-sandbox anti-DoS caps + SHA-256 deduplication, and streams artifacts out to the Host.
/// </summary>
internal sealed unsafe class MemorySnapshotWorker : IDisposable
{
    private enum BackingFileDiffKind
    {
        Skipped = 0,
        Match = 1,
        FileDeletedOrMissing = 2,
        DiskHeaderCorrupted = 3,
        HeaderOrEntryPointDiverged = 4,
    }

    private sealed class ProcessSnapshotBudget
    {
        public int DumpCount;
        public long TotalBytes;
    }

    private readonly record struct ClaimedSnapshotSlot(
        int SlotIndex,
        ulong ReadySeq,
        SvMemorySnapshotRequest Request);

    private readonly record struct ParsedPeInfo(
        bool IsValid,
        bool Is64Bit,
        ushort Machine,
        ushort NumberOfSections,
        uint AddressOfEntryPoint,
        ulong ImageBase,
        uint SizeOfImage,
        uint SizeOfHeaders,
        int SectionTableOffset,
        uint RelocationTableRva,
        uint RelocationTableBytes);

    private const int EntryPointCompareBytes = 32;
    private const uint MaxRelocationTableBytes = 16u * 1024 * 1024;
    private const int SweepIntervalMs = 5;
    private const int MaxConsecutiveZeroSleepSweeps = 8;
    private const int MaxSnapshotBytes = HookAbiConstants.MaxMemorySnapshotBytes; // 16 MiB
    private const int MaxAttemptsPerSession = 64;
    private const int MaxAttemptsPerSandbox = 256;
    private const int MaxCleanBackingChecksPerSandbox = 512;
    private const int MaxDumpsPerProcess = 8;
    private const long MaxBytesPerProcess = 32L * 1024 * 1024;
    private const int MaxDumpsPerSandbox = 64;
    private const long MaxBytesPerSandbox = 128L * 1024 * 1024;
    private const int MaxDedupHashes = 512;
    private const int ReadChunkBytes = 64 * 1024;
    private const int MaxProcessImagePathChars = 2048;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorInsufficientBuffer = 122;
    private const long MaxValidFileTimeTicks = 2_650_467_743_999_999_999L;
    private const uint MemPrivate = 0x00020000u;
    private const uint MemMapped = 0x00040000u;
    private const uint PageExecute = 0x10u;
    private const uint PageExecuteReadWrite = 0x40u;
    private const uint PageExecuteWriteCopy = 0x80u;

    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly Action<List<HookedProcessSession>> _copyActiveSessionsWithRef;
    private readonly Action<CapturedMemoryArtifact> _onArtifactCaptured;
    private readonly ILogger? _logger;

    private readonly AutoResetEvent _wakeEvent = new(initialState: false);
    private readonly Dictionary<int, ProcessSnapshotBudget> _budgetsByPid = [];
    // The host judges the same bytes differently when they were written into another process, so that capture
    // does not stand in for one of memory that was made executable.
    private readonly HashSet<(string Sha256Hex, bool IsRemoteWrite)> _seenArtifacts = [];

    private Thread? _workerThread;
    private int _started;
    private int _stopRequested;
    private int _wakePending;
    private int _disposed;
    private int _totalSandboxAttempts;
    private int _cleanBackingChecks;
    private int _totalSandboxDumps;
    private long _totalSandboxBytes;

    public MemorySnapshotWorker(
        KernelTelemetryCollector telemetryCollector,
        Action<List<HookedProcessSession>> copyActiveSessionsWithRef,
        Action<CapturedMemoryArtifact> onArtifactCaptured,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(telemetryCollector);
        ArgumentNullException.ThrowIfNull(copyActiveSessionsWithRef);
        ArgumentNullException.ThrowIfNull(onArtifactCaptured);

        _telemetryCollector = telemetryCollector;
        _copyActiveSessionsWithRef = copyActiveSessionsWithRef;
        _onArtifactCaptured = onArtifactCaptured;
        _logger = logger;
    }

    public void EnsureStarted()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            return;
        }

        var thread = new Thread(RunWorkerLoop)
        {
            Name = "ApiHookMemorySnapshotWorker",
            IsBackground = true,
            Priority = ThreadPriority.Normal,
        };
        _workerThread = thread;
        thread.Start();
    }

    public void SignalWake()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (Interlocked.Exchange(ref _wakePending, 1) == 0)
        {
            try
            {
                _ = _wakeEvent.Set();
            }
            catch (ObjectDisposedException)
            {
                // Worker disposed concurrently.
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Volatile.Write(ref _stopRequested, 1);
        try
        {
            _ = _wakeEvent.Set();
        }
        catch (ObjectDisposedException)
        {
        }

        Thread? thread = _workerThread;
        _workerThread = null;
        if (thread is not null && thread.IsAlive && thread != Thread.CurrentThread)
        {
            _ = thread.Join(TimeSpan.FromSeconds(3));
        }

        _wakeEvent.Dispose();
    }

    private void RunWorkerLoop()
    {
        List<HookedProcessSession> sessions = [];
        List<ClaimedSnapshotSlot> claimedBatch = new(HookAbiConstants.MemorySnapshotRingSlots);

        int consecutiveActiveSweeps = 0;

        while (Volatile.Read(ref _stopRequested) == 0 && Volatile.Read(ref _disposed) == 0)
        {
            Volatile.Write(ref _wakePending, 0);

            sessions.Clear();
            _copyActiveSessionsWithRef(sessions);

            bool didWork = false;
            for (int i = 0; i < sessions.Count; i++)
            {
                HookedProcessSession session = sessions[i];
                try
                {
                    if (!session.IsDisposed && !session.IsTampered)
                    {
                        didWork |= DrainSessionSnapshotRing(session, claimedBatch);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
                {
                    if (_logger is not null)
                    {
                        MemorySnapshotWorkerLog.SnapshotExtractionFailed(_logger, session.Pid, ex);
                    }
                }
                finally
                {
                    session.ReleaseRef();
                }
            }

            if (didWork)
            {
                consecutiveActiveSweeps++;
                if (consecutiveActiveSweeps >= MaxConsecutiveZeroSleepSweeps
                    && Volatile.Read(ref _stopRequested) == 0)
                {
                    consecutiveActiveSweeps = 0;
                    Thread.Sleep(SweepIntervalMs);
                }
            }
            else
            {
                consecutiveActiveSweeps = 0;
                if (Volatile.Read(ref _stopRequested) == 0)
                {
                    _ = _wakeEvent.WaitOne(SweepIntervalMs);
                }
            }
        }
    }

    private bool DrainSessionSnapshotRing(
        HookedProcessSession session,
        List<ClaimedSnapshotSlot> claimedBatch)
    {
        SvDataRingHeader* header = session.DataRingHeader;
        SvControlPage* control = session.ControlPage;
        if (header is null || control is null)
        {
            return false;
        }

        claimedBatch.Clear();

        for (int slotIdx = 0; slotIdx < HookAbiConstants.MemorySnapshotRingSlots; slotIdx++)
        {
            SvMemorySnapshotRequest* liveSlot = HookAbiMetadata.GetSnapshotSlot(header, slotIdx);
            if (liveSlot is null)
            {
                continue;
            }

            ulong seq1 = Volatile.Read(ref liveSlot->Seq);
            Thread.MemoryBarrier();
            if (seq1 == 0ul || (seq1 & 1ul) != 0ul)
            {
                continue;
            }

            ulong alreadyClaimed = Volatile.Read(ref control->SnapSlotClaimedSeq[slotIdx]);
            if (seq1 <= alreadyClaimed)
            {
                continue;
            }

            // Copy all 64 bytes into private stack storage before verifying seqlock stability.
            SvMemorySnapshotRequest reqCopy = *liveSlot;
            Thread.MemoryBarrier();
            ulong seq2 = Volatile.Read(ref liveSlot->Seq);
            if (seq2 != seq1)
            {
                continue;
            }

            // Immediately free the slot in ControlPage so concurrent producers never block.
            Thread.MemoryBarrier();
            Volatile.Write(ref control->SnapSlotClaimedSeq[slotIdx], seq1);
            claimedBatch.Add(new ClaimedSnapshotSlot(slotIdx, seq1, reqCopy));
        }

        if (claimedBatch.Count == 0)
        {
            return false;
        }

        if (claimedBatch.Count > 1)
        {
            claimedBatch.Sort(static (a, b) => a.Request.Reserved0.CompareTo(b.Request.Reserved0));
        }

        for (int i = 0; i < claimedBatch.Count; i++)
        {
            ClaimedSnapshotSlot item = claimedBatch[i];
            try
            {
                ProcessSnapshotRequest(session, item.Request);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
            {
                if (_logger is not null)
                {
                    MemorySnapshotWorkerLog.SnapshotExtractionFailed(_logger, session.Pid, ex);
                }
            }
            finally
            {
                Thread.MemoryBarrier();
                Volatile.Write(ref control->SnapSlotDoneSeq[item.SlotIndex], item.ReadySeq);

                uint ticket = unchecked((uint)item.Request.Reserved0);
                if (ticket != 0u)
                {
                    uint prevAck = Volatile.Read(ref control->SnapAckSeq);
                    if (unchecked((int)(ticket - prevAck)) > 0)
                    {
                        Volatile.Write(ref control->SnapAckSeq, ticket);
                    }
                }
            }
        }

        return true;
    }

    private void ProcessSnapshotRequest(HookedProcessSession session, SvMemorySnapshotRequest req)
    {
        if (_totalSandboxAttempts >= MaxAttemptsPerSandbox
            || session.SnapshotAttemptCount >= MaxAttemptsPerSession)
        {
            return;
        }

        _totalSandboxAttempts++;
        session.SnapshotAttemptCount++;

        uint targetPid = req.TargetPid;
        bool resolvedViaHandle = false;
        bool lowConfidenceCheck = (req.Flags & HookAbiConstants.SnapFlagLowConfidenceCheck) != 0u;
        bool resolveHandlePidFlag = (req.Flags & HookAbiConstants.SnapFlagResolveHandlePid) != 0u;
        ulong setPcRip = !resolveHandlePidFlag && (req.Flags & HookAbiConstants.SnapFlagAuxIsSetPc) != 0u
            ? req.AuxHandle
            : 0ul;
        ulong setPcRcx = (req.Flags & HookAbiConstants.SnapFlagBaseIsSetRcx) != 0u
            ? req.BaseAddress
            : 0ul;

        if (resolveHandlePidFlag
            && targetPid == 0u
            && req.AuxHandle != 0ul)
        {
            targetPid = ResolveRemoteThreadOwnerPid(session, req.AuxHandle);
            if (targetPid == 0u || targetPid == unchecked((uint)session.Pid))
            {
                return;
            }

            resolvedViaHandle = true;
        }

        if (targetPid == 0u)
        {
            targetPid = unchecked((uint)session.Pid);
        }

        if (targetPid <= 4u || targetPid == (uint)Environment.ProcessId)
        {
            return;
        }

        bool reuseSessionHandle = targetPid == unchecked((uint)session.Pid);
        int targetPidInt = unchecked((int)targetPid);
        bool isGhostingReason = req.Reason == (uint)SvMemoryPayloadReason.GhostingImage;
        bool isHollowResumeDiff = req.Reason == (uint)SvMemoryPayloadReason.HollowResumeDiff;
        bool isTargetTracked = reuseSessionHandle
            || resolvedViaHandle
            || _telemetryCollector.IsPidTracked(targetPidInt);
        if (!isTargetTracked && !isGhostingReason && !isHollowResumeDiff)
        {
            return;
        }

        SafeKernelHandle? openedTargetHandle = null;
        bool sessionRefAdded = false;
        nint targetProcHandle = nint.Zero;

        try
        {
            if (reuseSessionHandle)
            {
                session.ProcessHandle.DangerousAddRef(ref sessionRefAdded);
                targetProcHandle = session.ProcessHandle.DangerousGetHandle();
            }
            else
            {
                HookNative.ObjectAttributes oa = new() { Length = (uint)sizeof(HookNative.ObjectAttributes) };
                HookNative.ClientId cid = new() { UniqueProcess = unchecked((nint)(long)targetPid) };
                if (HookNative.NtOpenProcess(
                    out nint rawProc,
                    HookNative.ProcessVmRead | HookNative.ProcessQueryLimitedInformation,
                    ref oa,
                    ref cid) < 0
                    || rawProc == nint.Zero)
                {
                    return;
                }

                openedTargetHandle = new SafeKernelHandle(rawProc, ownsHandle: true);
                targetProcHandle = rawProc;
            }

            // Defer untracked-PID check for HollowResumeDiff until immediately after NtOpenProcess
            // so newly created suspended direct children (not yet reported by ETW) still qualify.
            if (!isTargetTracked
                && isHollowResumeDiff
                && !IsDirectChildOfSession(targetProcHandle, session.Pid))
            {
                return;
            }

            // When SnapFlagBaseIsSetRcx is set, req.BaseAddress carries set_pc_rcx rather than
            // the target image base, so treat baseAddress as 0 and resolve PEB->ImageBaseAddress.
            ulong baseAddress = (req.Flags & HookAbiConstants.SnapFlagBaseIsSetRcx) != 0u
                ? 0ul
                : req.BaseAddress;
            if (baseAddress == 0ul)
            {
                baseAddress = TryReadRemotePebImageBase(targetProcHandle);
                if (baseAddress == 0ul && setPcRip == 0ul && setPcRcx == 0ul)
                {
                    return;
                }
            }

            DateTimeOffset timestampUtc = ConvertFileTimeUtc(req.TimestampFileTime);
            string? targetImagePath = TryQueryProcessImageName(targetProcHandle, out int imageNameWin32Error);
            string? targetProcName = !string.IsNullOrWhiteSpace(targetImagePath)
                ? Path.GetFileName(targetImagePath)
                : null;

            BackingFileDiffKind diffKind = BackingFileDiffKind.Skipped;
            if ((req.Flags & HookAbiConstants.SnapFlagCheckBackingFile) != 0u && baseAddress != 0ul)
            {
                diffKind = InspectBackingFileAndEmitSignals(
                    session,
                    targetPidInt,
                    targetProcHandle,
                    baseAddress,
                    targetImagePath,
                    imageNameWin32Error,
                    targetProcName,
                    req.Reason,
                    timestampUtc);
            }

            bool backingDiverged = diffKind is BackingFileDiffKind.FileDeletedOrMissing
                or BackingFileDiffKind.DiskHeaderCorrupted
                or BackingFileDiffKind.HeaderOrEntryPointDiverged;

            bool setPcSuspicious = false;
            ulong dumpBaseAddress = baseAddress;
            if (setPcRip != 0ul || setPcRcx != 0ul)
            {
                setPcSuspicious = TryInspectSetContextTargets(
                    session,
                    targetPidInt,
                    targetProcHandle,
                    baseAddress,
                    targetProcName,
                    setPcRip,
                    setPcRcx,
                    alreadyEmittedDivergenceSignal: backingDiverged,
                    timestampUtc,
                    out ulong suspiciousTargetBase);
                if (setPcSuspicious && suspiciousTargetBase != 0ul)
                {
                    dumpBaseAddress = suspiciousTargetBase;
                }
            }

            if (isHollowResumeDiff && !setPcSuspicious)
            {
                if (diffKind == BackingFileDiffKind.Match)
                {
                    RefundCleanBackingCheckAttempt(session);
                    return;
                }

                // Skip dumping on Skipped (e.g., locked file) ONLY for low-confidence or
                // handle-resolved probes; never let exclusive file locks bypass high-confidence
                // hollowing dumps.
                if (diffKind == BackingFileDiffKind.Skipped && (lowConfidenceCheck || resolvedViaHandle))
                {
                    return;
                }
            }
            else if (isGhostingReason && diffKind == BackingFileDiffKind.Match)
            {
                RefundCleanBackingCheckAttempt(session);
                return;
            }

            if (dumpBaseAddress == 0ul)
            {
                return;
            }

            int remainingSandboxBytes = (int)Math.Min(MaxSnapshotBytes, MaxBytesPerSandbox - _totalSandboxBytes);
            if (_totalSandboxDumps >= MaxDumpsPerSandbox || remainingSandboxBytes <= 0)
            {
                return;
            }

            if (!_budgetsByPid.TryGetValue(targetPidInt, out ProcessSnapshotBudget? pidBudget))
            {
                pidBudget = new ProcessSnapshotBudget();
                _budgetsByPid[targetPidInt] = pidBudget;
            }

            int remainingPidBytes = (int)Math.Min(MaxSnapshotBytes, MaxBytesPerProcess - pidBudget.TotalBytes);
            if (pidBudget.DumpCount >= MaxDumpsPerProcess || remainingPidBytes <= 0)
            {
                return;
            }

            int hardCapBytes = Math.Min(remainingSandboxBytes, remainingPidBytes);
            int captureSize = DetermineCaptureSize(
                targetProcHandle,
                dumpBaseAddress,
                req.RegionSize,
                req.Reason,
                hardCapBytes);
            if (captureSize <= 0 || !HasAnyCommittedReadablePage(targetProcHandle, dumpBaseAddress, captureSize))
            {
                return;
            }

            byte[] captured = new byte[captureSize];
            int totalBytesRead = ReadVirtualMemorySpan(targetProcHandle, dumpBaseAddress, captured);
            if (totalBytesRead <= 0)
            {
                return;
            }

            string sha256Hex = Convert.ToHexStringLower(SHA256.HashData(captured));
            (string, bool) captureKey = (sha256Hex, req.Reason == (uint)SvMemoryPayloadReason.HollowedImage);
            if (_seenArtifacts.Contains(captureKey))
            {
                return;
            }

            if (_seenArtifacts.Count >= MaxDedupHashes)
            {
                _seenArtifacts.Clear();
            }

            _ = _seenArtifacts.Add(captureKey);
            pidBudget.DumpCount++;
            pidBudget.TotalBytes += captured.Length;
            _totalSandboxDumps++;
            _totalSandboxBytes += captured.Length;

            (string? collectorProcName, ulong collectorStartKey) =
                _telemetryCollector.TryGetHookProcessContext(targetPidInt);
            string? resolvedProcName = !string.IsNullOrWhiteSpace(collectorProcName)
                ? collectorProcName
                : targetProcName;
            ulong resolvedStartKey = collectorStartKey != 0ul
                ? collectorStartKey
                : (reuseSessionHandle ? session.ProcessStartKey : TryQueryProcessStartKey(targetProcHandle));

            string artifactId = Guid.NewGuid().ToString("N");
            (_, string reasonDisplay) = HookAbiMetadata.FormatMemoryPayloadReason((SvMemoryPayloadReason)req.Reason);

            string argsSummary = string.Create(
                CultureInfo.InvariantCulture,
                $"{reasonDisplay} @ 0x{dumpBaseAddress:X} (captured={captured.Length} B, readable={totalBytesRead} B, targetPid={targetPidInt})");
            string detail = string.Create(
                CultureInfo.InvariantCulture,
                $"ArtifactId={artifactId}; SHA-256={sha256Hex}; BackingCheck={diffKind}");

            _telemetryCollector.RecordApiEvent(new TelemetryApiEvent(
                Sequence: 0,
                TimestampUtc: timestampUtc,
                ApiId: req.Reason switch
                {
                    (uint)SvMemoryPayloadReason.RwToRxUnpack => (uint)SvApiId.NtProtectVirtualMemory,
                    (uint)SvMemoryPayloadReason.HollowResumeDiff => (uint)SvApiId.NtResumeThread,
                    (uint)SvMemoryPayloadReason.GhostingImage => (uint)SvApiId.NtCreateProcessEx,
                    (uint)SvMemoryPayloadReason.DotNetAssembly => (uint)SvApiId.ClrJitCompileMethod,
                    (uint)SvMemoryPayloadReason.AmsiFullScript => (uint)SvApiId.AmsiScanBuffer,
                    _ => (uint)SvApiId.NtWriteVirtualMemory,
                },
                Category: "Memory",
                ApiName: "MemoryPayloadCapture",
                ModuleName: "Sandvisor.Hook",
                ArgumentsSummary: argsSummary,
                ReturnStatus: "0x00000000",
                ProcessName: resolvedProcName,
                ProcessId: targetPidInt,
                ThreadId: unchecked((int)req.CallerTid),
                ProcessStartKey: resolvedStartKey,
                CallerTrustTier: (uint)SvCallerTrustTier.App,
                CallerModule: null,
                Flags: HookAbiConstants.EventFlagMemoryPayloadExtracted,
                Detail: detail,
                Source: TelemetrySource.UserApiHook));

            _onArtifactCaptured(new CapturedMemoryArtifact(
                ArtifactId: artifactId,
                ProcessId: targetPidInt,
                ProcessStartKey: resolvedStartKey,
                ProcessName: resolvedProcName,
                BaseAddress: dumpBaseAddress,
                Reason: req.Reason,
                Sha256Hex: sha256Hex,
                Bytes: captured,
                TimestampUtc: timestampUtc));
        }
        finally
        {
            openedTargetHandle?.Dispose();
            if (sessionRefAdded)
            {
                session.ProcessHandle.DangerousRelease();
            }
        }
    }

    private void RefundCleanBackingCheckAttempt(HookedProcessSession session)
    {
        if (_cleanBackingChecks >= MaxCleanBackingChecksPerSandbox)
        {
            return;
        }

        _cleanBackingChecks++;
        if (_totalSandboxAttempts > 0)
        {
            _totalSandboxAttempts--;
        }

        if (session.SnapshotAttemptCount > 0)
        {
            session.SnapshotAttemptCount--;
        }
    }

    private bool TryInspectSetContextTargets(
        HookedProcessSession callerSession,
        int targetPid,
        nint targetProcHandle,
        ulong mainImageBase,
        string? targetProcName,
        ulong setPcRip,
        ulong setPcRcx,
        bool alreadyEmittedDivergenceSignal,
        DateTimeOffset timestampUtc,
        out ulong suspiciousDumpBase)
    {
        suspiciousDumpBase = 0ul;
        bool ripIsInTargetNtdll = false;

        if (setPcRip != 0ul)
        {
            nuint qRip = HookNative.VirtualQueryEx(
                targetProcHandle,
                unchecked((nint)(long)setPcRip),
                out HookNative.MemoryBasicInformation ripMbi,
                (nuint)sizeof(HookNative.MemoryBasicInformation));
            if (qRip != nuint.Zero
                && ripMbi.State == HookNative.MemCommit
                && IsExecutableProtection(ripMbi.Protect))
            {
                ulong ripAllocBase = unchecked((ulong)(long)ripMbi.AllocationBase);
                bool ripIsImage = ripMbi.Type == HookNative.MemImage;
                bool ripInMainImage = ripIsImage && mainImageBase != 0ul && ripAllocBase == mainImageBase;
                if (ripIsImage && !ripInMainImage)
                {
                    ripIsInTargetNtdll = IsMappedImageNtdll(targetProcHandle, ripMbi.AllocationBase);
                }

                if (!ripIsImage || (!ripInMainImage && !ripIsInTargetNtdll))
                {
                    suspiciousDumpBase = ripAllocBase != 0ul ? ripAllocBase : mainImageBase;
                    if (!alreadyEmittedDivergenceSignal)
                    {
                        EmitCriticalIntegritySignal(
                            callerSession,
                            targetPid,
                            targetProcHandle,
                            targetProcName,
                            SvSignalCode.ProcessHollowing,
                            score: 95,
                            summary: string.Create(
                                CultureInfo.InvariantCulture,
                                $"Process Hollowing detected: remote SetThreadContext redirected RIP/EIP of PID {targetPid} to unbacked or foreign executable memory."),
                            detail: string.Create(
                                CultureInfo.InvariantCulture,
                                $"targetPid={targetPid}, setPcRip=0x{setPcRip:X}, allocBase=0x{ripAllocBase:X}, mainBase=0x{mainImageBase:X}, type=0x{ripMbi.Type:X}, protect=0x{ripMbi.Protect:X}"),
                            timestampUtc);
                    }

                    return true;
                }
            }
        }

        if (setPcRcx != 0ul && (setPcRip == 0ul || ripIsInTargetNtdll))
        {
            nuint qRcx = HookNative.VirtualQueryEx(
                targetProcHandle,
                unchecked((nint)(long)setPcRcx),
                out HookNative.MemoryBasicInformation rcxMbi,
                (nuint)sizeof(HookNative.MemoryBasicInformation));
            if (qRcx != nuint.Zero
                && rcxMbi.State == HookNative.MemCommit
                && IsExecutableProtection(rcxMbi.Protect))
            {
                ulong rcxAllocBase = unchecked((ulong)(long)rcxMbi.AllocationBase);
                bool rcxIsPrivateOrMapped = rcxMbi.Type is MemPrivate or MemMapped;
                bool rcxOutsideMainImage = rcxMbi.Type == HookNative.MemImage
                    && rcxAllocBase != 0ul
                    && rcxAllocBase != mainImageBase
                    && !IsMappedImageNtdll(targetProcHandle, rcxMbi.AllocationBase);
                if (rcxIsPrivateOrMapped || rcxOutsideMainImage)
                {
                    suspiciousDumpBase = rcxAllocBase != 0ul ? rcxAllocBase : mainImageBase;
                    if (!alreadyEmittedDivergenceSignal)
                    {
                        EmitCriticalIntegritySignal(
                            callerSession,
                            targetPid,
                            targetProcHandle,
                            targetProcName,
                            SvSignalCode.ProcessHollowing,
                            score: 95,
                            summary: string.Create(
                                CultureInfo.InvariantCulture,
                                $"Process Hollowing detected: remote SetThreadContext redirected initial RCX/EAX entry of PID {targetPid} to unbacked or foreign executable memory."),
                            detail: string.Create(
                                CultureInfo.InvariantCulture,
                                $"targetPid={targetPid}, setPcRcx=0x{setPcRcx:X}, setPcRip=0x{setPcRip:X}, allocBase=0x{rcxAllocBase:X}, mainBase=0x{mainImageBase:X}, type=0x{rcxMbi.Type:X}, protect=0x{rcxMbi.Protect:X}"),
                            timestampUtc);
                    }

                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsDirectChildOfSession(nint targetProcHandle, int sessionPid)
    {
        if (sessionPid <= 0)
        {
            return false;
        }

        HookNative.ProcessBasicInformation pbi = default;
        if (HookNative.NtQueryInformationProcess(
            targetProcHandle,
            HookNative.ProcessBasicInformationClass,
            &pbi,
            (uint)sizeof(HookNative.ProcessBasicInformation),
            out _) < 0)
        {
            return false;
        }

        return pbi.InheritedFromUniqueProcessId == unchecked((nuint)(uint)sessionPid);
    }

    private static bool IsExecutableProtection(uint protect)
    {
        if ((protect & HookNative.PageGuard) != 0u || (protect & HookNative.PageNoAccess) != 0u)
        {
            return false;
        }

        uint baseProtect = protect & 0xFFu;
        return baseProtect is PageExecute
            or HookNative.PageExecuteRead
            or PageExecuteReadWrite
            or PageExecuteWriteCopy;
    }

    private static bool IsMappedImageNtdll(nint targetProcHandle, nint address)
    {
        if (address == nint.Zero)
        {
            return false;
        }

        char[] rented = ArrayPool<char>.Shared.Rent(512);
        try
        {
            uint len;
            fixed (char* buf = rented)
            {
                len = HookNative.K32GetMappedFileNameW(targetProcHandle, address, buf, (uint)rented.Length);
            }

            if (len == 0u || len >= (uint)rented.Length)
            {
                return false;
            }

            ReadOnlySpan<char> path = rented.AsSpan(0, (int)len);
            return path.EndsWith(@"\Windows\System32\ntdll.dll", StringComparison.OrdinalIgnoreCase)
                || path.EndsWith(@"\Windows\SysWOW64\ntdll.dll", StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rented);
        }
    }

    private BackingFileDiffKind InspectBackingFileAndEmitSignals(
        HookedProcessSession callerSession,
        int targetPid,
        nint targetProcHandle,
        ulong baseAddress,
        string? imagePath,
        int imageNameWin32Error,
        string? targetProcName,
        uint reason,
        DateTimeOffset timestampUtc)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            // Only emit ProcessGhosting when the kernel explicitly reports a missing/deleted backing image,
            // never on ERROR_INSUFFICIENT_BUFFER, ERROR_ACCESS_DENIED, or other query failures.
            if (imageNameWin32Error is ErrorFileNotFound or ErrorPathNotFound)
            {
                EmitCriticalIntegritySignal(
                    callerSession,
                    targetPid,
                    targetProcHandle,
                    targetProcName,
                    SvSignalCode.ProcessGhosting,
                    score: 96,
                    summary: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Process Ghosting detected: target PID {targetPid} executing with deleted or missing backing image."),
                    detail: string.Create(
                        CultureInfo.InvariantCulture,
                        $"targetPid={targetPid}, base=0x{baseAddress:X}, win32Err={imageNameWin32Error}, imagePath=<deleted>"),
                    timestampUtc);
                return BackingFileDiffKind.FileDeletedOrMissing;
            }

            return BackingFileDiffKind.Skipped;
        }

        byte[] diskHeader = new byte[4096];
        int diskRead;
        try
        {
            using var fs = new FileStream(
                imagePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            diskRead = fs.Read(diskHeader, 0, diskHeader.Length);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            EmitCriticalIntegritySignal(
                callerSession,
                targetPid,
                targetProcHandle,
                targetProcName,
                SvSignalCode.ProcessGhosting,
                score: 96,
                summary: string.Create(
                    CultureInfo.InvariantCulture,
                    $"Process Ghosting detected: backing file vanished for PID {targetPid}."),
                detail: string.Create(
                    CultureInfo.InvariantCulture,
                    $"targetPid={targetPid}, base=0x{baseAddress:X}, imagePath={imagePath}, err={ex.GetType().Name}"),
                timestampUtc);
            return BackingFileDiffKind.FileDeletedOrMissing;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PathTooLongException)
        {
            return BackingFileDiffKind.Skipped;
        }

        byte[] liveHeader = new byte[4096];
        int liveRead = ReadVirtualMemorySingleCall(targetProcHandle, baseAddress, liveHeader);
        if (liveRead < 0x80)
        {
            return BackingFileDiffKind.Skipped;
        }

        ParsedPeInfo livePe = ParsePeHeader(liveHeader.AsSpan(0, liveRead));
        ParsedPeInfo diskPe = ParsePeHeader(diskHeader.AsSpan(0, diskRead));

        if (!diskPe.IsValid)
        {
            EmitCriticalIntegritySignal(
                callerSession,
                targetPid,
                targetProcHandle,
                targetProcName,
                SvSignalCode.ProcessHerpaderping,
                score: 94,
                summary: string.Create(
                    CultureInfo.InvariantCulture,
                    $"Process Herpaderping detected: on-disk backing file for PID {targetPid} is overwritten or non-PE."),
                detail: string.Create(
                    CultureInfo.InvariantCulture,
                    $"targetPid={targetPid}, base=0x{baseAddress:X}, imagePath={imagePath}"),
                timestampUtc);
            return BackingFileDiffKind.DiskHeaderCorrupted;
        }

        bool headersDiffer = !livePe.IsValid
            || livePe.Machine != diskPe.Machine
            || livePe.AddressOfEntryPoint != diskPe.AddressOfEntryPoint
            || livePe.SizeOfImage != diskPe.SizeOfImage
            || livePe.NumberOfSections != diskPe.NumberOfSections;

        bool entryBytesDiffer = false;
        if (!headersDiffer && livePe.AddressOfEntryPoint != 0u)
        {
            entryBytesDiffer = DoEntryPointBytesDiffer(
                targetProcHandle,
                baseAddress,
                imagePath,
                diskHeader.AsSpan(0, diskRead));
        }

        if (headersDiffer || entryBytesDiffer)
        {
            bool isHerpaderping = reason == (uint)SvMemoryPayloadReason.GhostingImage;
            SvSignalCode code = isHerpaderping
                ? SvSignalCode.ProcessHerpaderping
                : SvSignalCode.ProcessHollowing;
            string label = isHerpaderping ? "Process Herpaderping" : "Process Hollowing";

            EmitCriticalIntegritySignal(
                callerSession,
                targetPid,
                targetProcHandle,
                targetProcName,
                code,
                score: 94,
                summary: string.Create(
                    CultureInfo.InvariantCulture,
                    $"{label} detected: live memory PE image of PID {targetPid} diverges from on-disk executable."),
                detail: string.Create(
                    CultureInfo.InvariantCulture,
                    $"targetPid={targetPid}, base=0x{baseAddress:X}, liveOEP=0x{livePe.AddressOfEntryPoint:X}, diskOEP=0x{diskPe.AddressOfEntryPoint:X}, headersDiffer={headersDiffer}, epDiffer={entryBytesDiffer}, imagePath={imagePath}"),
                timestampUtc);
            return BackingFileDiffKind.HeaderOrEntryPointDiverged;
        }

        return BackingFileDiffKind.Match;
    }

    private void EmitCriticalIntegritySignal(
        HookedProcessSession callerSession,
        int targetPid,
        nint targetProcHandle,
        string? targetProcName,
        SvSignalCode signalCode,
        int score,
        string summary,
        string detail,
        DateTimeOffset timestampUtc)
    {
        (string code, string category, _) = HookAbiMetadata.ResolveSignalMetadata(signalCode);
        (string? collectorProcName, ulong collectorStartKey) =
            _telemetryCollector.TryGetHookProcessContext(targetPid);
        string? procName = !string.IsNullOrWhiteSpace(collectorProcName) ? collectorProcName : targetProcName;
        ulong startKey = collectorStartKey != 0ul
            ? collectorStartKey
            : (targetPid == callerSession.Pid
                ? callerSession.ProcessStartKey
                : TryQueryProcessStartKey(targetProcHandle));

        _telemetryCollector.RecordSecuritySignal(
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: timestampUtc,
                SignalCode: code,
                Category: category,
                Severity: TelemetrySignalSeverity.Critical,
                TrustLevel: TelemetryTrustLevel.GuestReported,
                Score: score,
                Summary: summary,
                Detail: detail,
                ProcessName: procName,
                ProcessId: targetPid,
                ProcessStartKey: startKey,
                Source: TelemetrySource.UserApiHook),
            isUrgent: true);
    }

    /// <summary>
    /// Compares the first code a process runs with its file. Windows changes addresses inside the code when the
    /// program is not loaded where the file asks for, so the same change is made to the bytes from the file first.
    /// </summary>
    internal static bool DoEntryPointBytesDiffer(
        nint targetProcHandle,
        ulong baseAddress,
        string imagePath,
        ReadOnlySpan<byte> diskHeader)
    {
        ParsedPeInfo diskPe = ParsePeHeader(diskHeader);
        if (!diskPe.IsValid
            || !TryRvaToFileOffset(diskHeader, diskPe, diskPe.AddressOfEntryPoint, out uint fileOffset, out uint bytesLeft)
            || bytesLeft == 0u)
        {
            return false;
        }

        // The entry point of a .NET program is often the very end of its section. What follows it in the file is
        // another section, which lies elsewhere in memory.
        byte[] liveEp = new byte[Math.Min(EntryPointCompareBytes, bytesLeft)];
        int liveRead = ReadVirtualMemorySingleCall(
            targetProcHandle,
            baseAddress + diskPe.AddressOfEntryPoint,
            liveEp);
        if (liveRead < Math.Min(16, liveEp.Length))
        {
            return false;
        }

        try
        {
            using var fs = new FileStream(
                imagePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            if (fileOffset + liveRead > fs.Length)
            {
                return false;
            }

            // An address can begin before the compared bytes or end after them.
            int before = (int)Math.Min(Math.Min(fileOffset, diskPe.AddressOfEntryPoint), BaseRelocations.MaxFixupBytes);
            byte[] disk = ReadFile(fs, fileOffset - before, before + liveRead + BaseRelocations.MaxFixupBytes);
            if (disk.Length < before + liveRead)
            {
                return false;
            }

            ReadOnlySpan<byte> live = liveEp.AsSpan(0, liveRead);
            Span<byte> expected = disk.AsSpan(before, liveRead);
            if (live.SequenceEqual(expected))
            {
                return false;
            }

            ulong delta = unchecked(baseAddress - diskPe.ImageBase);
            if (delta != 0ul
                && diskPe.RelocationTableBytes is > 0u and <= MaxRelocationTableBytes
                && TryRvaToFileOffset(diskHeader, diskPe, diskPe.RelocationTableRva, out uint tableOffset, out _))
            {
                BaseRelocations.Apply(
                    disk,
                    diskPe.AddressOfEntryPoint - (uint)before,
                    ReadFile(fs, tableOffset, (int)diskPe.RelocationTableBytes),
                    delta);
            }

            return !live.SequenceEqual(expected);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>Reads up to <paramref name="count"/> bytes, fewer when the file ends before.</summary>
    private static byte[] ReadFile(FileStream file, long offset, int count)
    {
        byte[] bytes = new byte[Math.Clamp(file.Length - offset, 0L, count)];
        _ = file.Seek(offset, SeekOrigin.Begin);
        int read = file.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
        return read == bytes.Length ? bytes : bytes[..read];
    }

    private static uint ResolveRemoteThreadOwnerPid(HookedProcessSession session, ulong rawThreadHandle)
    {
        if (IsPseudoHandle(rawThreadHandle))
        {
            return 0u;
        }

        bool parentRefAdded = false;
        SafeKernelHandle? dupThreadHandle = null;
        try
        {
            session.ProcessHandle.DangerousAddRef(ref parentRefAdded);
            nint parentProc = session.ProcessHandle.DangerousGetHandle();
            if (!HookNative.DuplicateHandle(
                parentProc,
                unchecked((nint)(long)rawThreadHandle),
                HookNative.CurrentProcessPseudoHandle,
                out nint rawDupThread,
                HookNative.ThreadQueryLimitedInformation,
                inheritHandle: false,
                0u)
                || rawDupThread == nint.Zero)
            {
                return 0u;
            }

            dupThreadHandle = new SafeKernelHandle(rawDupThread, ownsHandle: true);

            HookNative.ThreadBasicInformation tbi = default;
            if (HookNative.NtQueryInformationThread(
                rawDupThread,
                HookNative.ThreadBasicInformationClass,
                &tbi,
                (uint)sizeof(HookNative.ThreadBasicInformation),
                out _) >= 0
                && tbi.ClientId.UniqueProcess != nint.Zero)
            {
                return unchecked((uint)(nuint)tbi.ClientId.UniqueProcess);
            }

            return HookNative.GetProcessIdOfThread(rawDupThread);
        }
        catch (ObjectDisposedException)
        {
            return 0u;
        }
        finally
        {
            dupThreadHandle?.Dispose();
            if (parentRefAdded)
            {
                session.ProcessHandle.DangerousRelease();
            }
        }
    }

    private static ulong TryReadRemotePebImageBase(nint processHandle)
    {
        // Check WoW64 PEB32 first: PEB32->ImageBaseAddress lives at offset 0x08 (4 bytes).
        nint wow64Peb = nint.Zero;
        if (HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessWow64InformationClass,
            &wow64Peb,
            (uint)sizeof(nint),
            out _) >= 0
            && wow64Peb != nint.Zero)
        {
            uint imageBase32 = 0u;
            if (HookNative.NtReadVirtualMemory(
                processHandle,
                wow64Peb + 0x08,
                &imageBase32,
                sizeof(uint),
                out nuint bytesRead32) >= 0
                && bytesRead32 == sizeof(uint)
                && imageBase32 != 0u)
            {
                return imageBase32;
            }
        }

        // Native x64 process: PEB64->ImageBaseAddress lives at offset 0x10 (8 bytes).
        HookNative.ProcessBasicInformation pbi = default;
        if (HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessBasicInformationClass,
            &pbi,
            (uint)sizeof(HookNative.ProcessBasicInformation),
            out _) < 0
            || pbi.PebBaseAddress == nint.Zero)
        {
            return 0ul;
        }

        ulong imageBase64 = 0ul;
        if (HookNative.NtReadVirtualMemory(
            processHandle,
            pbi.PebBaseAddress + 0x10,
            &imageBase64,
            sizeof(ulong),
            out nuint bytesRead64) >= 0
            && bytesRead64 == sizeof(ulong))
        {
            return imageBase64;
        }

        return 0ul;
    }

    private static int DetermineCaptureSize(
        nint processHandle,
        ulong baseAddress,
        ulong requestedSize,
        uint reason,
        int hardCapBytes)
    {
        byte[] probe = new byte[4096];
        int probeRead = ReadVirtualMemorySingleCall(processHandle, baseAddress, probe);
        uint peSizeOfImage = 0u;
        if (probeRead >= 0x80)
        {
            ReadOnlySpan<byte> probeSpan = probe.AsSpan(0, probeRead);
            ParsedPeInfo pe = ParsePeHeader(probeSpan);
            if (pe.IsValid)
            {
                if (reason is (uint)SvMemoryPayloadReason.DotNetAssembly or (uint)SvMemoryPayloadReason.AmsiFullScript
                    && TryMeasureFlatFileDotNetSize(probeSpan, pe, out ulong flatFileSize)
                    && flatFileSize <= (ulong)MaxSnapshotBytes)
                {
                    ulong flatDesired = Math.Max(requestedSize, flatFileSize);
                    return (int)Math.Min(flatDesired, (ulong)hardCapBytes);
                }

                if (pe.SizeOfImage >= 0x200u && pe.SizeOfImage <= (uint)MaxSnapshotBytes)
                {
                    peSizeOfImage = pe.SizeOfImage;
                }
            }
        }

        ulong desired;
        if (peSizeOfImage > 0u)
        {
            desired = Math.Max(requestedSize, peSizeOfImage);
        }
        else if (requestedSize > 0ul)
        {
            desired = requestedSize;
        }
        else
        {
            desired = MeasureContiguousAllocationBytes(processHandle, baseAddress, (ulong)hardCapBytes);
        }

        if (desired == 0ul)
        {
            return 0;
        }

        return (int)Math.Min(desired, (ulong)hardCapBytes);
    }

    private static bool TryMeasureFlatFileDotNetSize(
        ReadOnlySpan<byte> headerProbe,
        ParsedPeInfo pe,
        out ulong flatFileSize)
    {
        flatFileSize = 0ul;
        if (!pe.IsValid || pe.NumberOfSections == 0)
        {
            return false;
        }

        int secTableEnd = pe.SectionTableOffset + (pe.NumberOfSections * 40);
        if (secTableEnd <= 0 || secTableEnd > headerProbe.Length)
        {
            return false;
        }

        uint firstSecVa = uint.MaxValue;
        uint firstSecRawPtr = 0u;
        ulong maxRawEnd = 0ul;
        for (int i = 0; i < pe.NumberOfSections; i++)
        {
            int secOff = pe.SectionTableOffset + (i * 40);
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(headerProbe.Slice(secOff + 12, 4));
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(headerProbe.Slice(secOff + 16, 4));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(headerProbe.Slice(secOff + 20, 4));

            if (virtualAddress > 0u && virtualAddress < firstSecVa)
            {
                firstSecVa = virtualAddress;
                firstSecRawPtr = rawPtr;
            }

            ulong rawEnd = (ulong)rawPtr + rawSize;
            if (rawEnd > maxRawEnd)
            {
                maxRawEnd = rawEnd;
            }
        }

        if (maxRawEnd == 0ul
            || firstSecVa == uint.MaxValue
            || firstSecRawPtr < (uint)secTableEnd
            || firstSecRawPtr >= firstSecVa
            || firstSecRawPtr >= (uint)headerProbe.Length)
        {
            return false;
        }

        int gapLen = (int)Math.Min(firstSecVa - firstSecRawPtr, (uint)headerProbe.Length - firstSecRawPtr);
        ReadOnlySpan<byte> gap = headerProbe.Slice((int)firstSecRawPtr, gapLen);
        bool hasNonZero = false;
        for (int i = 0; i < gap.Length; i++)
        {
            if (gap[i] != 0)
            {
                hasNonZero = true;
                break;
            }
        }

        if (!hasNonZero)
        {
            return false;
        }

        flatFileSize = maxRawEnd;
        return true;
    }

    private static ulong MeasureContiguousAllocationBytes(
        nint processHandle,
        ulong baseAddress,
        ulong maxBytes)
    {
        nuint queried = HookNative.VirtualQueryEx(
            processHandle,
            unchecked((nint)(long)baseAddress),
            out HookNative.MemoryBasicInformation firstMbi,
            (nuint)sizeof(HookNative.MemoryBasicInformation));
        if (queried == nuint.Zero || firstMbi.RegionSize == nuint.Zero)
        {
            return 0ul;
        }

        nint allocBase = firstMbi.AllocationBase;
        ulong curAddr = baseAddress;
        ulong total = 0ul;

        for (int step = 0; step < 256 && total < maxBytes; step++)
        {
            nuint q = HookNative.VirtualQueryEx(
                processHandle,
                unchecked((nint)(long)curAddr),
                out HookNative.MemoryBasicInformation mbi,
                (nuint)sizeof(HookNative.MemoryBasicInformation));
            if (q == nuint.Zero || mbi.RegionSize == nuint.Zero)
            {
                break;
            }

            if (allocBase != nint.Zero && mbi.AllocationBase != allocBase)
            {
                break;
            }

            ulong regionEnd = unchecked((ulong)(long)mbi.BaseAddress) + mbi.RegionSize;
            if (regionEnd <= curAddr)
            {
                break;
            }

            ulong slice = Math.Min(regionEnd - curAddr, maxBytes - total);
            total += slice;
            curAddr += slice;
        }

        return total;
    }

    private static bool HasAnyCommittedReadablePage(nint processHandle, ulong baseAddress, int byteLength)
    {
        if (byteLength <= 0)
        {
            return false;
        }

        ulong offset = 0ul;
        ulong totalLen = (ulong)byteLength;

        for (int step = 0; step < 512 && offset < totalLen; step++)
        {
            ulong curAddr = baseAddress + offset;
            if (curAddr < baseAddress)
            {
                return false;
            }

            nuint queried = HookNative.VirtualQueryEx(
                processHandle,
                unchecked((nint)(long)curAddr),
                out HookNative.MemoryBasicInformation mbi,
                (nuint)sizeof(HookNative.MemoryBasicInformation));
            if (queried == nuint.Zero || mbi.RegionSize == nuint.Zero)
            {
                return false;
            }

            bool isReadable = mbi.State == HookNative.MemCommit
                && mbi.Protect != 0u
                && (mbi.Protect & HookNative.PageNoAccess) == 0u
                && (mbi.Protect & HookNative.PageGuard) == 0u;
            if (isReadable)
            {
                return true;
            }

            ulong regionEnd = unchecked((ulong)(long)mbi.BaseAddress) + mbi.RegionSize;
            if (regionEnd <= curAddr)
            {
                return false;
            }

            offset += regionEnd - curAddr;
        }

        return false;
    }

    private static int ReadVirtualMemorySpan(nint processHandle, ulong baseAddress, byte[] destination)
    {
        int totalLen = destination.Length;
        int offset = 0;
        int totalReadable = 0;

        fixed (byte* dstBase = destination)
        {
            while (offset < totalLen)
            {
                ulong curAddr = baseAddress + (ulong)offset;
                nuint queried = HookNative.VirtualQueryEx(
                    processHandle,
                    unchecked((nint)(long)curAddr),
                    out HookNative.MemoryBasicInformation mbi,
                    (nuint)sizeof(HookNative.MemoryBasicInformation));
                if (queried == nuint.Zero || mbi.RegionSize == nuint.Zero)
                {
                    break;
                }

                ulong regionEnd = unchecked((ulong)(long)mbi.BaseAddress) + mbi.RegionSize;
                if (regionEnd <= curAddr)
                {
                    break;
                }

                int regionAvail = (int)Math.Min(regionEnd - curAddr, (ulong)(totalLen - offset));
                bool isReadable = mbi.State == HookNative.MemCommit
                    && mbi.Protect != 0u
                    && (mbi.Protect & HookNative.PageNoAccess) == 0u
                    && (mbi.Protect & HookNative.PageGuard) == 0u;

                if (isReadable)
                {
                    int localOff = 0;
                    while (localOff < regionAvail)
                    {
                        int chunk = Math.Min(ReadChunkBytes, regionAvail - localOff);
                        int st = HookNative.NtReadVirtualMemory(
                            processHandle,
                            unchecked((nint)(long)(curAddr + (ulong)localOff)),
                            dstBase + offset + localOff,
                            (nuint)chunk,
                            out nuint bytesRead);
                        if (st >= 0 && bytesRead > nuint.Zero)
                        {
                            totalReadable += (int)bytesRead;
                        }

                        localOff += chunk;
                    }
                }

                offset += regionAvail;
            }
        }

        return totalReadable;
    }

    private static int ReadVirtualMemorySingleCall(nint processHandle, ulong address, byte[] buffer)
    {
        fixed (byte* ptr = buffer)
        {
            int status = HookNative.NtReadVirtualMemory(
                processHandle,
                unchecked((nint)(long)address),
                ptr,
                (nuint)buffer.Length,
                out nuint bytesRead);
            return status >= 0 ? (int)Math.Min(bytesRead, (nuint)buffer.Length) : 0;
        }
    }

    private static ParsedPeInfo ParsePeHeader(ReadOnlySpan<byte> header)
    {
        if (header.Length < 0x80)
        {
            return default;
        }

        int lfanew = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(0x3C, 4));
        if (TryParsePeAtOffset(header, lfanew, out ParsedPeInfo parsed))
        {
            return parsed;
        }

        // Recover wiped DOS header / e_lfanew by scanning for PE\0\0 within first page.
        int scanLimit = Math.Min(0x1000, header.Length - 120);
        for (int cand = 0x40; cand <= scanLimit; cand += 4)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(cand, 4)) == HookNative.ImageNtSignature
                && TryParsePeAtOffset(header, cand, out parsed))
            {
                return parsed;
            }
        }

        return default;
    }

    private static bool TryParsePeAtOffset(ReadOnlySpan<byte> data, int lfanew, out ParsedPeInfo info)
    {
        info = default;
        if (lfanew < 0x40 || lfanew > 0x1000 || lfanew + 24 + 96 > data.Length)
        {
            return false;
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(lfanew, 4)) != HookNative.ImageNtSignature)
        {
            return false;
        }

        ushort machine = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(lfanew + 4, 2));
        if (machine is not (0x8664 or 0x014C or 0xAA64))
        {
            return false;
        }

        ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(lfanew + 6, 2));
        if (numSections > 96)
        {
            return false;
        }

        ushort optSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(lfanew + 20, 2));
        int optOff = lfanew + 24;
        if (optSize < 96 || optOff + optSize > data.Length)
        {
            return false;
        }

        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(optOff, 2));
        bool is64;
        if (magic == HookNative.ImageNtOptionalHdr32Magic && machine == 0x014C)
        {
            is64 = false;
        }
        else if (magic == HookNative.ImageNtOptionalHdr64Magic && machine is 0x8664 or 0xAA64 && optSize >= 112)
        {
            is64 = true;
        }
        else
        {
            return false;
        }

        uint entryRva = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 16, 4));
        ulong imageBase = is64
            ? BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(optOff + 24, 8))
            : BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 28, 4));
        uint sizeOfImage = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 56, 4));
        uint sizeOfHeaders = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 60, 4));
        int secTableOff = optOff + optSize;

        // The sixth data directory, when the file has that many.
        const uint RelocationDirectoryIndex = 5u;
        int directoriesOff = optOff + (is64 ? 112 : 96);
        int relocationOff = directoriesOff + ((int)RelocationDirectoryIndex * 8);
        bool hasRelocations = relocationOff + 8 <= secTableOff
            && BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(directoriesOff - 4, 4)) > RelocationDirectoryIndex;

        info = new ParsedPeInfo(
            IsValid: true,
            Is64Bit: is64,
            Machine: machine,
            NumberOfSections: numSections,
            AddressOfEntryPoint: entryRva,
            ImageBase: imageBase,
            SizeOfImage: sizeOfImage,
            SizeOfHeaders: sizeOfHeaders,
            SectionTableOffset: secTableOff,
            RelocationTableRva: hasRelocations ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(relocationOff, 4)) : 0u,
            RelocationTableBytes: hasRelocations ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(relocationOff + 4, 4)) : 0u);
        return true;
    }

    private static bool TryRvaToFileOffset(
        ReadOnlySpan<byte> header,
        ParsedPeInfo pe,
        uint rva,
        out uint fileOffset,
        out uint bytesLeft)
    {
        fileOffset = 0u;
        bytesLeft = 0u;
        if (rva < pe.SizeOfHeaders)
        {
            fileOffset = rva;
            bytesLeft = pe.SizeOfHeaders - rva;
            return true;
        }

        for (int i = 0; i < pe.NumberOfSections; i++)
        {
            int secOff = pe.SectionTableOffset + (i * 40);
            if (secOff + 40 > header.Length)
            {
                break;
            }

            uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(secOff + 8, 4));
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(secOff + 12, 4));
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(secOff + 16, 4));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(secOff + 20, 4));
            uint span = Math.Max(virtualSize, rawSize);
            if (rva >= virtualAddress && (rva - virtualAddress) < span && (rva - virtualAddress) < rawSize)
            {
                fileOffset = rawPtr + (rva - virtualAddress);
                bytesLeft = rawSize - (rva - virtualAddress);
                return true;
            }
        }

        return false;
    }

    private static string? TryQueryProcessImageName(nint processHandle, out int win32Error)
    {
        char[] rented = ArrayPool<char>.Shared.Rent(MaxProcessImagePathChars);
        try
        {
            uint size = MaxProcessImagePathChars;
            fixed (char* nameBuf = rented)
            {
                if (!HookNative.QueryFullProcessImageNameW(processHandle, 0u, nameBuf, ref size))
                {
                    win32Error = Marshal.GetLastPInvokeError();
                    return null;
                }
            }

            if (size == 0u)
            {
                win32Error = ErrorFileNotFound;
                return null;
            }

            if (size >= MaxProcessImagePathChars)
            {
                win32Error = ErrorInsufficientBuffer;
                return null;
            }

            win32Error = 0;
            return new string(rented, 0, (int)size);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(rented);
        }
    }

    private static ulong TryQueryProcessStartKey(nint processHandle) =>
        ApiHookInjector.TryQueryProcessStartKey(processHandle);

    private static bool IsPseudoHandle(ulong rawHandle)
    {
        return rawHandle >= unchecked((ulong)-16L)
            || (rawHandle <= uint.MaxValue && rawHandle >= 0xFFFFFFF0ul);
    }

    private static DateTimeOffset ConvertFileTimeUtc(ulong rawFileTime)
    {
        if (rawFileTime == 0ul || rawFileTime > (ulong)MaxValidFileTimeTicks)
        {
            return DateTimeOffset.UtcNow;
        }

        try
        {
            return DateTimeOffset.FromFileTime(unchecked((long)rawFileTime)).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return DateTimeOffset.UtcNow;
        }
    }
}

internal static partial class MemorySnapshotWorkerLog
{
    [LoggerMessage(
        EventId = 6501,
        Level = LogLevel.Warning,
        Message = "Memory snapshot extraction failed for session PID {Pid}.")]
    internal static partial void SnapshotExtractionFailed(ILogger logger, int pid, Exception exception);
}
