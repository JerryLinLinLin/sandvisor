using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Services;

namespace Sandvisor.GuestAgent.Hooks;

/// <summary>
/// Dedicated background zero-trust MPSC ring consumer supporting &gt;64 hooked processes via
/// <see cref="ThreadPool.RegisterWaitForSingleObject"/> wakeups + 15 ms sweep, enforcing per-PID
/// per-tick drain budgets, TOCTOU-free private frame copying, tamper isolation, B2-compliant
/// <c>ChildInjectSlot</c> grandchild handoff (APC only, never <c>ResumeThread</c>), bounded memory
/// payload artifact extraction, and a 3-crash-in-10s circuit breaker.
/// </summary>
internal sealed unsafe class HookRingConsumer : IHookEvidenceSource, IDisposable
{
    private readonly record struct ChildInjectWorkItem(
        HookedProcessSession Parent,
        uint ReqSeq,
        uint ChildPid,
        uint ChildTid,
        ulong RawChildProc,
        ulong RawChildThread);

    private const int SweepIntervalMs = 15;
    private const int FastDrainSweepIntervalMs = 2;
    private const int ChildInjectWorkerCount = 2;
    private const int ChildInjectChannelCapacity = 64;
    private const int MaxActiveHookSessions = 128;
    private const int MaxEndedSessions = 64;
    private const int DefaultMaxRecordsPerPidPerTick = 4096;
    private const int FastDrainMaxRecordsPerPidPerTick = 8192;
    private const int DefaultMaxBytesPerPidPerTick = 1024 * 1024;
    private const int FastDrainMaxBytesPerPidPerTick = 2 * 1024 * 1024;
    private const int CursorPublishIntervalRecords = 64;
    private const int CursorPublishIntervalBytes = 64 * 1024;
    private const int MaxMemoryPayloadFiles = 16;
    private const long MaxMemoryPayloadTotalBytes = 4L * 1024 * 1024;
    private const int CircuitBreakerCrashThreshold = 3;
    private const long MaxValidFileTimeTicks = 2_650_467_743_999_999_999L;

    private const uint StatusAccessViolation = 0xC0000005u;
    private const uint StatusStackBufferOverrun = 0xC0000409u;
    private const uint StatusHeapCorruption = 0xC0000374u;

    private const uint CreatorProcessRequiredAccess =
        HookNative.ProcessVmWrite | HookNative.ProcessCreateThread | HookNative.ProcessSetInformation;
    private const uint CreatorThreadRequiredAccess =
        HookNative.ThreadSuspendResume | HookNative.ThreadSetContext;
    private static readonly long s_maxSpoofedChildAgeTicks = TimeSpan.FromSeconds(5).Ticks;
    private static readonly long s_maxSpoofedChildFutureSkewTicks = TimeSpan.FromSeconds(1).Ticks;

    private static readonly TimeSpan s_circuitBreakerWindow = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan s_endedSessionKeepTime = TimeSpan.FromSeconds(10);
    private static readonly long s_fastDrainCooldownTicks = Stopwatch.Frequency * 2L;

    private readonly KernelTelemetryCollector _telemetryCollector;
    private readonly ApiHookInjector _injector;
    private readonly Func<bool> _canInjectNewProcesses;
    private readonly Action<string> _onCircuitBreakerTripped;
    private readonly Action? _onSnapshotRequestPending;
    private readonly Action<CapturedMemoryArtifact>? _onInlineMemoryArtifactCaptured;
    private readonly Func<(string? StagingDir, string? X64Name, string? X86Name)>? _getHookArtifactNames;
    private readonly Func<int, nint, nint, HookInjectionResult>? _tryInjectChildProcess;
    private readonly string? _memoryCaptureDirectory;
    private readonly ILogger? _logger;

    private readonly Lock _lifecycleLock = new();
    private readonly Lock _sessionsLock = new();
    private readonly List<HookedProcessSession> _sessions = [];

    // The kernel events of a process can come after its hook session ended. The oldest one comes first.
    private readonly List<EndedSession> _endedSessions = [];
    private readonly HookedKeyReads _keyReads = new();
    private readonly Queue<long> _recentCrashTimestamps = new();
    private readonly AutoResetEvent _wakeEvent = new(initialState: false);
    private readonly byte[] _scratchFrame = new byte[HookAbiConstants.MaxMemoryPayloadRecordBytes];
    private readonly Channel<ChildInjectWorkItem> _childInjectChannel;

    private Thread? _consumerThread;
    private Task[]? _childInjectWorkerTasks;
    private int _started;
    private int _stopRequested;
    private int _wakePending;
    private int _circuitBreakerTripped;
    private int _disposed;
    private int _memoryPayloadFileCount;
    private long _memoryPayloadTotalBytes;
    private long _memoryPayloadSequence;

    public HookRingConsumer(
        KernelTelemetryCollector telemetryCollector,
        ApiHookInjector injector,
        Func<bool> canInjectNewProcesses,
        Action<string> onCircuitBreakerTripped,
        string? memoryCaptureDirectory = null,
        ILogger? logger = null,
        Action? onSnapshotRequestPending = null,
        Action<CapturedMemoryArtifact>? onInlineMemoryArtifactCaptured = null,
        Func<(string? StagingDir, string? X64Name, string? X86Name)>? getHookArtifactNames = null,
        Func<int, nint, nint, HookInjectionResult>? tryInjectChildProcess = null)
    {
        ArgumentNullException.ThrowIfNull(telemetryCollector);
        ArgumentNullException.ThrowIfNull(injector);
        ArgumentNullException.ThrowIfNull(canInjectNewProcesses);
        ArgumentNullException.ThrowIfNull(onCircuitBreakerTripped);

        _telemetryCollector = telemetryCollector;
        _injector = injector;
        _canInjectNewProcesses = canInjectNewProcesses;
        _onCircuitBreakerTripped = onCircuitBreakerTripped;
        _onSnapshotRequestPending = onSnapshotRequestPending;
        _onInlineMemoryArtifactCaptured = onInlineMemoryArtifactCaptured;
        _getHookArtifactNames = getHookArtifactNames;
        _tryInjectChildProcess = tryInjectChildProcess;
        _memoryCaptureDirectory = string.IsNullOrWhiteSpace(memoryCaptureDirectory)
            ? null
            : Path.GetFullPath(memoryCaptureDirectory.Trim());
        _logger = logger;
        _childInjectChannel = Channel.CreateBounded<ChildInjectWorkItem>(
            new BoundedChannelOptions(ChildInjectChannelCapacity)
            {
                SingleReader = false,
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.Wait,
            });
        _telemetryCollector.SetHookEvidenceSource(this);
    }

    public int ActiveSessionCount
    {
        get
        {
            lock (_sessionsLock)
            {
                return _sessions.Count;
            }
        }
    }

    public void EnsureStarted()
    {
        if (Volatile.Read(ref _started) != 0 || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        lock (_lifecycleLock)
        {
            if (Volatile.Read(ref _started) != 0 || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            Task[] workers = new Task[ChildInjectWorkerCount];
            for (int i = 0; i < workers.Length; i++)
            {
                workers[i] = Task.Run(() => ChildInjectWorkerPump.RunAsync(
                    _childInjectChannel.Reader,
                    ProcessChildInjectWorkItem));
            }

            _childInjectWorkerTasks = workers;

            var thread = new Thread(RunConsumerLoop)
            {
                Name = "ApiHookRingConsumer",
                IsBackground = true,
                Priority = ThreadPriority.AboveNormal,
            };
            _consumerThread = thread;
            Volatile.Write(ref _started, 1);
            thread.Start();
        }
    }

    public bool CanAcceptSession(int pid)
    {
        if (Volatile.Read(ref _disposed) != 0 || pid <= 4 || pid == Environment.ProcessId)
        {
            return false;
        }

        lock (_sessionsLock)
        {
            return Volatile.Read(ref _disposed) == 0
                && _sessions.Count < MaxActiveHookSessions
                && !HasActiveSessionForPidLocked(pid);
        }
    }

    public bool HasActiveSession(int pid)
    {
        if (Volatile.Read(ref _disposed) != 0 || pid <= 4)
        {
            return false;
        }

        lock (_sessionsLock)
        {
            return HasActiveSessionForPidLocked(pid);
        }
    }

    public void CopyActiveSessionsWithRef(List<HookedProcessSession> destination)
    {
        ArgumentNullException.ThrowIfNull(destination);

        lock (_sessionsLock)
        {
            for (int i = 0; i < _sessions.Count; i++)
            {
                HookedProcessSession session = _sessions[i];
                if (!session.IsDisposed && session.TryAddRef())
                {
                    destination.Add(session);
                }
            }
        }
    }

    public void RegisterSession(HookedProcessSession session)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (!CanAcceptSession(session.Pid))
        {
            session.Dispose();
            return;
        }

        EnsureStarted();

        RegisteredWaitHandle dataWait = ThreadPool.RegisterWaitForSingleObject(
            session.DataReadyWaitHandle,
            static (state, _) => ((HookRingConsumer)state!).SignalWake(),
            this,
            Timeout.Infinite,
            executeOnlyOnce: false);

        RegisteredWaitHandle exitWait = ThreadPool.RegisterWaitForSingleObject(
            session.ProcessExitWaitHandle,
            static (state, _) => ((HookRingConsumer)state!).SignalWake(),
            this,
            Timeout.Infinite,
            executeOnlyOnce: true);

        session.AttachRegisteredWaits(dataWait, exitWait);

        bool rejected = false;
        lock (_sessionsLock)
        {
            if (Volatile.Read(ref _disposed) != 0
                || _sessions.Count >= MaxActiveHookSessions
                || HasActiveSessionForPidLocked(session.Pid))
            {
                rejected = true;
            }
            else
            {
                _sessions.Add(session);
            }
        }

        if (rejected)
        {
            // Dispose outside _sessionsLock so synchronous RegisteredWaitHandle unregistration never blocks lock holders.
            session.Dispose();
            return;
        }

        SignalWake();
        _onSnapshotRequestPending?.Invoke();
    }

    public void SetAllSessionsKillSwitch(bool active)
    {
        if (active)
        {
            // From here on these processes can use a handle to the agent unseen. That also covers a process that
            // crashes its children on purpose to trip the circuit breaker.
            List<HookedProcessSession> unwatched = [];
            CopyActiveSessionsWithRef(unwatched);
            foreach (HookedProcessSession session in unwatched)
            {
                LoseSight(session, HookEvidence.HookingTurnedOff);
                session.ReleaseRef();
            }
        }

        WriteKillSwitchToAllSessions(active);
    }

    private void WriteKillSwitchToAllSessions(bool active)
    {
        lock (_sessionsLock)
        {
            for (int i = 0; i < _sessions.Count; i++)
            {
                _sessions[i].SetKillSwitch(active);
            }
        }
    }

    public void Dispose()
    {
        Thread? thread;
        Task[]? workerTasks;
        lock (_lifecycleLock)
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            Volatile.Write(ref _stopRequested, 1);
            thread = _consumerThread;
            _consumerThread = null;
            workerTasks = _childInjectWorkerTasks;
            _childInjectWorkerTasks = null;
        }

        // Opens still waiting for a decision are judged while the sessions can still vouch for them.
        _telemetryCollector.FlushHeldAgentOpens();
        _telemetryCollector.SetHookEvidenceSource(null);
        WriteKillSwitchToAllSessions(active: true);
        SignalWake();

        if (thread is not null && thread.IsAlive && thread != Thread.CurrentThread)
        {
            _ = thread.Join(TimeSpan.FromSeconds(3));
        }

        _ = _childInjectChannel.Writer.TryComplete();

        if (workerTasks is not null && workerTasks.Length > 0)
        {
            try
            {
                _ = Task.WaitAll(workerTasks, TimeSpan.FromSeconds(3));
            }
            catch (AggregateException)
            {
            }
        }

        while (_childInjectChannel.Reader.TryRead(out ChildInjectWorkItem leftover))
        {
            AcknowledgeChildInjectMonotonic(leftover.Parent, leftover.ReqSeq);
            leftover.Parent.ReleaseRef();
        }

        List<HookedProcessSession> toDispose;
        lock (_sessionsLock)
        {
            toDispose = [.. _sessions];
            _sessions.Clear();
        }

        for (int i = 0; i < toDispose.Count; i++)
        {
            toDispose[i].Dispose();
        }

        _wakeEvent.Dispose();
    }

    private void SignalWake()
    {
        if (Interlocked.Exchange(ref _wakePending, 1) == 0)
        {
            try
            {
                _ = _wakeEvent.Set();
            }
            catch (ObjectDisposedException)
            {
                // Consumer disposed concurrently.
            }
        }
    }

    private void RunConsumerLoop()
    {
        List<HookedProcessSession> snapshot = [];
        List<HookedProcessSession> sleepSessions = [];
        List<HookedProcessSession> toRemove = [];

        while (Volatile.Read(ref _stopRequested) == 0 && Volatile.Read(ref _disposed) == 0)
        {
            Volatile.Write(ref _wakePending, 0);

            snapshot.Clear();
            CopyActiveSessionsWithRef(snapshot);

            bool moreWorkPending = false;
            bool anyFastDrain = false;
            long nowTicks = Stopwatch.GetTimestamp();
            toRemove.Clear();

            for (int i = 0; i < snapshot.Count; i++)
            {
                HookedProcessSession session = snapshot[i];
                try
                {
                    if (session.IsDisposed)
                    {
                        toRemove.Add(session);
                        continue;
                    }

                    // Wake the decoupled MemorySnapshotWorker immediately if any new 8-slot snapshot
                    // request arrived on this session BEFORE spending budget draining the MPSC ring.
                    SvDataRingHeader* snapHdr = session.DataRingHeader;
                    if (snapHdr is not null)
                    {
                        uint snapHeadSeq = Volatile.Read(ref snapHdr->SnapHeadSeq);
                        if (snapHeadSeq != session.LastSnapHeadSeqObserved)
                        {
                            session.LastSnapHeadSeqObserved = snapHeadSeq;
                            _onSnapshotRequestPending?.Invoke();
                        }
                    }

                    bool isFastDrain = session.FastDrainUntilTimestamp > nowTicks;
                    bool hitBudget = DrainSessionRing(session, isFastDrain, out bool tampered, out bool pressureDetected);
                    moreWorkPending |= hitBudget;

                    bool droppedIncreased = ReportDroppedEventsDelta(session);
                    if (pressureDetected || droppedIncreased)
                    {
                        session.FastDrainUntilTimestamp = nowTicks + s_fastDrainCooldownTicks;
                        anyFastDrain = true;
                    }
                    else if (isFastDrain)
                    {
                        anyFastDrain = true;
                    }

                    if (tampered)
                    {
                        HandleTamperedSession(session);
                        toRemove.Add(session);
                        continue;
                    }

                    ServiceChildInjectSlot(session);

                    if (IsSessionProcessExited(session, out uint exitCode))
                    {
                        // Final drain on process exit so tail events are captured.
                        _ = DrainSessionRing(session, isFastDrain: true, out bool tailTampered, out _);
                        _ = ReportDroppedEventsDelta(session);
                        if (tailTampered)
                        {
                            HandleTamperedSession(session);
                        }
                        else
                        {
                            EvaluateProcessExitForCircuitBreaker(session.Pid, exitCode);
                        }

                        toRemove.Add(session);
                    }
                }
                finally
                {
                    session.ReleaseRef();
                }
            }

            if (toRemove.Count > 0)
            {
                lock (_sessionsLock)
                {
                    for (int i = 0; i < toRemove.Count; i++)
                    {
                        _ = _sessions.Remove(toRemove[i]);
                        KeepEvidenceLocked(toRemove[i]);
                    }
                }

                for (int i = 0; i < toRemove.Count; i++)
                {
                    toRemove[i].Dispose();
                }
            }

            _keyReads.DropOld();

            if (!moreWorkPending && Volatile.Read(ref _stopRequested) == 0)
            {
                sleepSessions.Clear();
                CopyActiveSessionsWithRef(sleepSessions);
                try
                {
                    SetSessionsConsumerSleeping(sleepSessions, 1u);
                    Thread.MemoryBarrier();

                    if (!HasAnyPendingWork(sleepSessions) && Volatile.Read(ref _stopRequested) == 0)
                    {
                        _ = _wakeEvent.WaitOne(anyFastDrain ? FastDrainSweepIntervalMs : SweepIntervalMs);
                    }
                }
                finally
                {
                    SetSessionsConsumerSleeping(sleepSessions, 0u);
                    for (int i = 0; i < sleepSessions.Count; i++)
                    {
                        sleepSessions[i].ReleaseRef();
                    }

                    sleepSessions.Clear();
                }
            }
        }
    }

    private static void SetSessionsConsumerSleeping(List<HookedProcessSession> sessions, uint value)
    {
        for (int i = 0; i < sessions.Count; i++)
        {
            HookedProcessSession session = sessions[i];
            if (session.IsDisposed || session.IsTampered)
            {
                continue;
            }

            SvControlPage* ctrl = session.ControlPage;
            if (ctrl is not null)
            {
                Volatile.Write(ref ctrl->ConsumerSleeping, value);
            }
        }
    }

    private static bool HasAnyPendingWork(List<HookedProcessSession> sessions)
    {
        for (int i = 0; i < sessions.Count; i++)
        {
            HookedProcessSession session = sessions[i];
            if (session.IsDisposed || session.IsTampered)
            {
                continue;
            }

            SvDataRingHeader* header = session.DataRingHeader;
            byte* ringBase = session.RingPayloadBase;
            uint capacity = session.RingCapacity;
            if (header is null || ringBase is null || !ApiHookInjector.IsValidRingCapacity(capacity))
            {
                return true;
            }

            ulong writeReserve = Volatile.Read(ref header->WriteReserve);
            ulong cursor = session.ReadCursor;
            if (writeReserve > cursor)
            {
                ulong unread = writeReserve - cursor;
                if (unread > capacity)
                {
                    return true;
                }

                uint mask = capacity - 1u;
                uint offset = (uint)(cursor & mask);
                uint tailAvail = capacity - offset;
                if (tailAvail < (uint)sizeof(SvRingRecordHeader))
                {
                    return true;
                }

                SvRingRecordHeader* liveHeader = (SvRingRecordHeader*)(ringBase + offset);
                if (Volatile.Read(ref liveHeader->CommitPos) == cursor + 1ul)
                {
                    return true;
                }
            }

            uint childReqSeq = Volatile.Read(ref header->ChildRequestSeq);
            if (childReqSeq != 0u
                && (childReqSeq & 1u) == 0u
                && childReqSeq != session.LastChildSeqDispatched
                && unchecked((int)(childReqSeq - session.LastChildSeqDispatched)) > 0
                && Volatile.Read(ref header->ChildLock) != 0u)
            {
                return true;
            }

            if (Volatile.Read(ref header->SnapHeadSeq) != session.LastSnapHeadSeqObserved)
            {
                return true;
            }
        }

        return false;
    }

    private bool DrainSessionRing(
        HookedProcessSession session,
        bool isFastDrain,
        out bool tampered,
        out bool pressureDetected)
    {
        tampered = false;
        pressureDetected = false;
        SvDataRingHeader* header = session.DataRingHeader;
        SvControlPage* control = session.ControlPage;
        byte* ringBase = session.RingPayloadBase;
        uint capacity = session.RingCapacity;

        if (header is null
            || control is null
            || ringBase is null
            || !ApiHookInjector.IsValidRingCapacity(capacity))
        {
            tampered = true;
            return false;
        }

        // Snapshot write_reserve ONCE per tick with acquire semantics.
        ulong writeReserve = Volatile.Read(ref header->WriteReserve);
        Thread.MemoryBarrier();

        ulong cursor = session.ReadCursor;
        if (writeReserve > cursor)
        {
            ulong initialUnread = writeReserve - cursor;
            if (initialUnread <= capacity && initialUnread > (capacity >> 1))
            {
                pressureDetected = true;
            }
        }

        int maxRecords = (isFastDrain || pressureDetected)
            ? FastDrainMaxRecordsPerPidPerTick
            : DefaultMaxRecordsPerPidPerTick;
        int maxBytes = (isFastDrain || pressureDetected)
            ? FastDrainMaxBytesPerPidPerTick
            : DefaultMaxBytesPerPidPerTick;

        int recordsProcessed = 0;
        int bytesProcessed = 0;
        int recordsSincePublish = 0;
        int bytesSincePublish = 0;
        bool hitBudget = false;

        while (recordsProcessed < maxRecords && bytesProcessed < maxBytes)
        {
            if (cursor >= writeReserve)
            {
                break;
            }

            ulong unread = writeReserve - cursor;
            if (unread > capacity)
            {
                tampered = true;
                break;
            }

            uint mask = capacity - 1u;
            uint offset = (uint)(cursor & mask);
            uint tailAvail = capacity - offset;
            if (tailAvail < (uint)sizeof(SvRingRecordHeader))
            {
                tampered = true;
                break;
            }

            SvRingRecordHeader* liveHeader = (SvRingRecordHeader*)(ringBase + offset);
            ulong commitPos = Volatile.Read(ref liveHeader->CommitPos);
            Thread.MemoryBarrier();
            if (commitPos != cursor + 1ul)
            {
                // Producer has not committed this record yet (or stale lap).
                break;
            }

            // Copy record header to private stack variable (anti-TOCTOU).
            SvRingRecordHeader hdrCopy = *liveHeader;
            if (hdrCopy.TotalSize < (uint)sizeof(SvRingRecordHeader)
                || (hdrCopy.TotalSize & 7u) != 0u
                || hdrCopy.TotalSize > tailAvail
                || hdrCopy.TotalSize > (uint)HookAbiConstants.MaxMemoryPayloadRecordBytes)
            {
                tampered = true;
                break;
            }

            ulong nextCursor = cursor + hdrCopy.TotalSize;
            if (nextCursor < cursor || nextCursor > writeReserve)
            {
                tampered = true;
                break;
            }

            SvRecordKind kind = (SvRecordKind)hdrCopy.RecordKind;
            if (kind == SvRecordKind.PadWrap)
            {
                if (hdrCopy.TotalSize != tailAvail)
                {
                    tampered = true;
                    break;
                }

                cursor = nextCursor;
                recordsProcessed++;
                bytesProcessed += (int)hdrCopy.TotalSize;
                recordsSincePublish++;
                bytesSincePublish += (int)hdrCopy.TotalSize;
                if (recordsSincePublish >= CursorPublishIntervalRecords
                    || bytesSincePublish >= CursorPublishIntervalBytes)
                {
                    session.ReadCursor = cursor;
                    Thread.MemoryBarrier();
                    Volatile.Write(ref control->ReadCursor, cursor);
                    recordsSincePublish = 0;
                    bytesSincePublish = 0;
                }

                continue;
            }

            int expectedMinSize = 0;
            int expectedMaxSize = 0;
            switch (kind)
            {
                case SvRecordKind.ApiEvent:
                    expectedMinSize = sizeof(SvRingRecordHeader) + sizeof(SvApiEventRecord);
                    expectedMaxSize = HookAbiConstants.MaxRecordBytes;
                    break;
                case SvRecordKind.SecuritySignal:
                    expectedMinSize = sizeof(SvRingRecordHeader) + sizeof(SvSecuritySignalRecord);
                    expectedMaxSize = HookAbiConstants.MaxRecordBytes;
                    break;
                case SvRecordKind.MemoryPayload:
                    expectedMinSize = sizeof(SvRingRecordHeader) + sizeof(SvMemoryPayloadRecord);
                    expectedMaxSize = HookAbiConstants.MaxMemoryPayloadRecordBytes;
                    break;
                default:
                    tampered = true;
                    break;
            }

            if (tampered)
            {
                break;
            }

            if (hdrCopy.TotalSize < (uint)expectedMinSize || hdrCopy.TotalSize > (uint)expectedMaxSize)
            {
                tampered = true;
                break;
            }

            // Copy the entire frame into private managed memory BEFORE parsing (eliminates TOCTOU).
            fixed (byte* dstPtr = _scratchFrame)
            {
                Buffer.MemoryCopy(ringBase + offset, dstPtr, _scratchFrame.Length, hdrCopy.TotalSize);
            }

            Span<byte> frameSpan = _scratchFrame.AsSpan(0, (int)hdrCopy.TotalSize);
            bool validRecord = kind switch
            {
                SvRecordKind.ApiEvent => ParseAndDispatchApiEvent(session, frameSpan),
                SvRecordKind.SecuritySignal => ParseAndDispatchSecuritySignal(session, frameSpan),
                SvRecordKind.MemoryPayload => ParseAndDispatchMemoryPayload(session, frameSpan),
                _ => false,
            };

            if (!validRecord)
            {
                tampered = true;
                break;
            }

            cursor = nextCursor;
            recordsProcessed++;
            bytesProcessed += (int)hdrCopy.TotalSize;
            recordsSincePublish++;
            bytesSincePublish += (int)hdrCopy.TotalSize;
            if (recordsSincePublish >= CursorPublishIntervalRecords
                || bytesSincePublish >= CursorPublishIntervalBytes)
            {
                session.ReadCursor = cursor;
                Thread.MemoryBarrier();
                Volatile.Write(ref control->ReadCursor, cursor);
                recordsSincePublish = 0;
                bytesSincePublish = 0;
            }
        }

        if (!tampered && cursor < writeReserve && (recordsProcessed >= maxRecords || bytesProcessed >= maxBytes))
        {
            hitBudget = true;
        }

        session.ReadCursor = cursor;
        Thread.MemoryBarrier();
        Volatile.Write(ref control->ReadCursor, cursor);
        return hitBudget;
    }

    private bool ParseAndDispatchApiEvent(HookedProcessSession session, Span<byte> frame)
    {
        int headerBytes = sizeof(SvRingRecordHeader);
        int bodyBytes = sizeof(SvApiEventRecord);
        SvApiEventRecord rec = Unsafe.ReadUnaligned<SvApiEventRecord>(
            ref MemoryMarshal.GetReference(frame[headerBytes..]));

        int payloadAvail = frame.Length - headerBytes - bodyBytes;
        int payloadNeeded = rec.Arg1Len + rec.Arg2Len + rec.DetailLen;
        if (payloadNeeded > payloadAvail)
        {
            return false;
        }

        int pos = headerBytes + bodyBytes;
        if ((rec.EventFlags & HookAbiConstants.EventFlagTlvPayload) != 0)
        {
            PassedId.RoundAll(ref rec, frame.Slice(pos, rec.Arg1Len));
        }

        ReadOnlySpan<byte> arg1Span = frame.Slice(pos, rec.Arg1Len);
        pos += rec.Arg1Len;
        ReadOnlySpan<byte> arg2Span = frame.Slice(pos, rec.Arg2Len);
        pos += rec.Arg2Len;
        string? detail = DecodeBoundedUtf8(frame.Slice(pos, rec.DetailLen));

        (string apiName, string moduleName) = HookAbiMetadata.ResolveApiMetadata((SvApiId)rec.ApiId);
        string category = HookAbiMetadata.FormatCategory((SvApiCategory)rec.Category);
        string? argsSummary;
        if ((rec.EventFlags & HookAbiConstants.EventFlagTlvPayload) != 0)
        {
            SvDataRingHeader* ringHeader = session.DataRingHeader;
            ulong ringAbiHash = ringHeader is not null
                ? Volatile.Read(ref ringHeader->GeneratedAbiHash)
                : 0UL;
            if (ringAbiHash != HookMetadataGenerated.GeneratedAbiHash)
            {
                if (!session.AbiHashMismatchLogged)
                {
                    session.AbiHashMismatchLogged = true;
                    if (_logger is not null)
                    {
                        HookRingConsumerLog.AbiHashMismatch(
                            _logger,
                            session.Pid,
                            ringAbiHash,
                            HookMetadataGenerated.GeneratedAbiHash);
                    }

                    LoseSight(session, HookEvidence.RecordsUnreadable);
                }

                argsSummary = null;
            }
            else if (HookMetadataGenerated.TryFormatTlvSummary(rec.ApiId, arg1Span, out string tlvSummary))
            {
                argsSummary = tlvSummary;
            }
            else
            {
                argsSummary = null;
            }
        }
        else
        {
            string? arg1 = DecodeBoundedUtf8(arg1Span);
            string? arg2 = DecodeBoundedUtf8(arg2Span);
            argsSummary = CombineArgumentsSummary(arg1, arg2);
            if (string.Equals(apiName, "SetFileAttributesW", StringComparison.OrdinalIgnoreCase)
                && rec.AuxValue != 0UL)
            {
                string attrsToken = string.Create(CultureInfo.InvariantCulture, $"attrs=0x{unchecked((uint)rec.AuxValue):X}");
                argsSummary = string.IsNullOrWhiteSpace(argsSummary)
                    ? attrsToken
                    : string.Concat(argsSummary, ", ", attrsToken);
            }
        }

        string returnStatus = string.Create(CultureInfo.InvariantCulture, $"0x{unchecked((uint)rec.NtStatusOrRet):X8}");
        string? callerModule = FormatCallerModule(rec.CallerTrustTier, rec.CallerRva, detail);
        DateTimeOffset timestamp = ConvertFileTimeUtc(rec.TimestampFileTime);
        (string? processName, ulong processStartKey) = ResolveProcessContext(session);

        // Extract deterministic target child PID packed by sv_hooks_process.c into high 32 bits of AuxValue,
        // and server port packed by sv_hooks_network.c HookWinHttpConnect into low 16 bits of AuxValue.
        int targetProcessId = 0;
        ushort auxPort = 0;
        if (string.Equals(apiName, "NtCreateUserProcess", StringComparison.OrdinalIgnoreCase)
            || string.Equals(apiName, "CreateProcessInternalW", StringComparison.OrdinalIgnoreCase))
        {
            uint packedChildPid = unchecked((uint)(rec.AuxValue >> 32));
            if (packedChildPid > 0 && packedChildPid <= int.MaxValue)
            {
                targetProcessId = unchecked((int)packedChildPid);
            }
        }
        else if (string.Equals(apiName, "NtOpenProcess", StringComparison.OrdinalIgnoreCase)
            || string.Equals(apiName, "NtReadVirtualMemory", StringComparison.OrdinalIgnoreCase)
            || string.Equals(apiName, "MiniDumpWriteDump", StringComparison.OrdinalIgnoreCase))
        {
            if (TryExtractTargetPidFromArgs(argsSummary, out int resolvedTargetPid) && resolvedTargetPid > 4)
            {
                targetProcessId = resolvedTargetPid;
                string? targetName = _telemetryCollector.ResolveProcessName(resolvedTargetPid);
                if (string.Equals(targetName, "lsass.exe", StringComparison.OrdinalIgnoreCase))
                {
                    detail = string.IsNullOrWhiteSpace(detail)
                        ? "target=lsass.exe"
                        : string.Concat(detail, " target=lsass.exe");
                }
            }
        }
        else if (string.Equals(apiName, "WinHttpConnect", StringComparison.OrdinalIgnoreCase)
            || string.Equals(apiName, "InternetConnectW", StringComparison.OrdinalIgnoreCase)
            || string.Equals(apiName, "InternetConnectA", StringComparison.OrdinalIgnoreCase))
        {
            ulong rawPort = rec.AuxValue & 0xFFFFUL;
            if (rawPort > 0 && rawPort <= ushort.MaxValue)
            {
                auxPort = unchecked((ushort)rawPort);
            }
        }

        _telemetryCollector.RecordApiEvent(new TelemetryApiEvent(
            Sequence: 0,
            TimestampUtc: timestamp,
            ApiId: rec.ApiId,
            Category: category,
            ApiName: apiName,
            ModuleName: moduleName,
            ArgumentsSummary: argsSummary,
            ReturnStatus: returnStatus,
            ProcessName: processName,
            ProcessId: session.Pid,
            ThreadId: unchecked((int)rec.Tid),
            ProcessStartKey: processStartKey,
            CallerTrustTier: rec.CallerTrustTier,
            CallerModule: callerModule,
            Flags: rec.EventFlags,
            Detail: detail,
            Source: TelemetrySource.UserApiHook,
            TargetProcessId: targetProcessId,
            AuxPort: auxPort));

        UpdateHookEvidence(session, rec, timestamp);

        // For every caller tier: whoever made the call, the process now holds the handle.
        var caller = new AgentCaller(session.Pid, processStartKey, processName, timestamp, TelemetrySource.UserApiHook);
        if (rec.ApiId == (uint)SvApiId.NtDuplicateObject)
        {
            InspectHandleCopy(session, rec, arg1Span, caller);
        }
        else if (rec.ApiId == (uint)SvApiId.NtOpenProcess)
        {
            InspectProcessOpen(rec, caller);
        }
        else if (rec.ApiId is (uint)SvApiId.NtOpenKey or (uint)SvApiId.NtOpenKeyEx
            && rec.NtStatusOrRet is >= 0 or HookNative.StatusAccessDenied
            && _telemetryCollector.InspectHookedKeyOpen(
                caller, argsSummary, unchecked((uint)rec.AuxValue), isRefused: rec.NtStatusOrRet < 0)
            && argsSummary is not null
            && (rec.EventFlags & HookAbiConstants.EventFlagTruncated) == 0)
        {
            // The end of a name that was cut off is unknown, so such a record cannot explain any open.
            _keyReads.Add(session.Evidence, argsSummary, timestamp);
        }

        if (rec.CallerTrustTier >= (uint)SvCallerTrustTier.App
            && rec.ApiId != (uint)SvApiId.HookInitialized
            && rec.ApiId != (uint)SvApiId.HookDegraded)
        {
            InspectPostInitApiEventForReverseMonitoring(
                session,
                rec,
                apiName,
                argsSummary,
                processName,
                processStartKey,
                timestamp);
        }

        return true;
    }

    private void InspectPostInitApiEventForReverseMonitoring(
        HookedProcessSession session,
        in SvApiEventRecord rec,
        string apiName,
        string? argsSummary,
        string? processName,
        ulong processStartKey,
        DateTimeOffset timestamp)
    {
        // 1. Detect post-init probes targeting the randomized hook staging directory or DLL names.
        if (IsHookArtifactProbeApi(rec.ApiId, apiName)
            && !string.IsNullOrWhiteSpace(argsSummary)
            && _getHookArtifactNames is not null)
        {
            (string? stagingDir, string? x64Name, string? x86Name) = _getHookArtifactNames();
            if (TryMatchHookArtifactProbe(argsSummary, stagingDir, x64Name, x86Name, out string? matchedArtifact))
            {
                _telemetryCollector.RecordSecuritySignal(
                    new TelemetrySecuritySignal(
                        Sequence: 0,
                        TimestampUtc: timestamp,
                        SignalCode: "AgentPipeOrPathProbed",
                        Category: "AgentTamper",
                        Severity: TelemetrySignalSeverity.High,
                        TrustLevel: TelemetryTrustLevel.GuestReported,
                        Score: 85,
                        Summary: "Hooked process probed randomized API hook staging directory or binary.",
                        Detail: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Api={apiName}, Matched={matchedArtifact}, Args={TruncateText(argsSummary, 384)}"),
                        ProcessName: processName,
                        ProcessId: session.Pid,
                        ProcessStartKey: processStartKey,
                        Source: TelemetrySource.UserApiHook),
                    isUrgent: true);
                return;
            }
        }

        // 2. Detect TerminateProcess tamper attempts targeting GuestAgent or protected VPN tunnel PIDs.
        if (rec.ApiId != (uint)SvApiId.NtTerminateProcess
            && !string.Equals(apiName, "TerminateProcess", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        int targetPid = unchecked((int)(rec.AuxValue >> 32));
        if (targetPid <= 0 && !string.IsNullOrWhiteSpace(argsSummary))
        {
            _ = TryExtractPidFromArgsSummary(argsSummary, out targetPid);
        }

        if (targetPid <= 4 || targetPid == session.Pid || !_telemetryCollector.IsProtectedInfraPid(targetPid))
        {
            return;
        }

        var caller = new AgentCaller(
            session.Pid,
            processStartKey,
            processName,
            timestamp,
            TelemetrySource.UserApiHook);
        _telemetryCollector.ReportAgentTamper(
            caller,
            "AgentTerminateProcessAttempt",
            score: 95,
            targetPid == Environment.ProcessId
                ? "Hooked process attempted TerminateProcess against GuestAgent."
                : "Hooked process attempted TerminateProcess against protected guest infrastructure process.",
            string.Create(
                CultureInfo.InvariantCulture,
                $"Api={apiName}, TargetPid={targetPid}, ReturnStatus=0x{unchecked((uint)rec.NtStatusOrRet):X8}"));
    }

    private void InspectProcessOpen(in SvApiEventRecord rec, in AgentCaller caller)
    {
        int targetPid = unchecked((int)(rec.AuxValue >> 32));
        if (!_telemetryCollector.IsProtectedInfraPid(targetPid))
        {
            _telemetryCollector.RecordCallerProcessEnumTarget(
                caller.ProcessId, targetPid, caller.TimestampUtc.UtcTicks);
        }
        else if (targetPid != caller.ProcessId)
        {
            _telemetryCollector.InspectAgentOpen(new AgentOpenRequest(
                caller,
                targetPid,
                TargetThreadId: null,
                DesiredAccess: unchecked((uint)rec.AuxValue),
                unchecked((uint)rec.NtStatusOrRet)));
        }
    }

    private void UpdateHookEvidence(
        HookedProcessSession session,
        in SvApiEventRecord rec,
        DateTimeOffset timestamp)
    {
        switch ((SvApiId)rec.ApiId)
        {
            case SvApiId.HookInitialized when rec.NtStatusOrRet >= 0:
                session.Evidence.MarkHooked(timestamp);
                break;
            case SvApiId.HookInitialized:
            case SvApiId.HookDegraded:
            case SvApiId.DirectSyscall:
            case SvApiId.IndirectSyscall:
                LoseSight(session, HookEvidence.HooksBypassed);
                break;
            default:
                if ((rec.EventFlags & HookAbiConstants.EventFlagUnhookSuspicious) != 0)
                {
                    LoseSight(session, HookEvidence.HooksBypassed);
                }

                break;
        }
    }

    /// <summary>
    /// Looks at one duplicated handle. A tool that lists open handles copies every handle of every process without
    /// rights, just to read its name, and that is harmless. Any other copy out of the agent is not, above all one
    /// of its own process pseudo handle, which gives full control.
    /// </summary>
    private void InspectHandleCopy(
        HookedProcessSession session,
        in SvApiEventRecord rec,
        ReadOnlySpan<byte> tlv,
        in AgentCaller caller)
    {
        if ((rec.EventFlags & HookAbiConstants.EventFlagTlvPayload) == 0
            || !HandleCopyRecord.TryParse(tlv, session.IsWow64, out HandleCopyRecord copy))
        {
            LoseSight(session, HookEvidence.RecordsUnreadable);
            return;
        }

        // Described only when reported: a tool that lists handles makes hundreds of thousands of these calls.
        uint status = unchecked((uint)rec.NtStatusOrRet);
        if (copy.SourcePid != session.Pid && _telemetryCollector.IsProtectedInfraPid(copy.SourcePid))
        {
            if (copy.IsHarmless && _telemetryCollector.HasScanOpen(caller))
            {
                // The open that made this possible has a finding of its own, or will have one.
                return;
            }

            if (copy.IsHarmless && rec.NtStatusOrRet < 0)
            {
                _telemetryCollector.ReportAgentAccessObserved(
                    caller,
                    "Process was refused a copy of a handle of a protected process.",
                    copy.Describe(status));
            }
            else
            {
                _telemetryCollector.ReportAgentHandleCopy(
                    caller,
                    "Hooked process copied a handle out of a protected process.",
                    copy.Describe(status));
            }

            return;
        }

        if (copy.TargetPid != session.Pid && _telemetryCollector.IsProtectedInfraPid(copy.TargetPid))
        {
            _telemetryCollector.ReportAgentHandleCopy(
                caller,
                "Hooked process placed a handle in a protected process.",
                copy.Describe(status));
            return;
        }

        if (rec.NtStatusOrRet < 0)
        {
            return;
        }

        // The process behind a handle that got more rights, or 0 when the hook could not tell.
        int raisedPid = copy.RaisesOwnHandle ? unchecked((int)(rec.AuxValue >> 32)) : 0;
        bool raisesAgentHandle = _telemetryCollector.IsProtectedInfraPid(raisedPid);

        // Any handle of the caller may be the one it got to the agent, so these count against it while it has one.
        // Pseudo handles, unchanged copies for itself, and more rights over some other process do not.
        bool isOwnHandle = copy.SourcePid == session.Pid;
        string? reason = copy.TargetPid != session.Pid ? HookEvidence.HandleGivenAway
            : !isOwnHandle ? copy.IsHarmless ? null : HookEvidence.HandleTakenFromOtherProcess
            : raisedPid != 0 && !raisesAgentHandle ? null
            : copy.RaisesOwnHandle || copy.NamesControlRights ? HookEvidence.HandleGotNewRights
            : null;
        if (reason is null)
        {
            return;
        }

        // Whatever a handle to the agent allowed before, Windows has now checked the caller again and let it have more.
        session.Evidence.MarkHandleUse(caller.TimestampUtc, reason);
        if (raisesAgentHandle || _telemetryCollector.HasScanOpen(caller))
        {
            _telemetryCollector.ReportAgentHandleCopy(
                caller,
                raisesAgentHandle
                    ? "Hooked process added rights to a handle to a protected process."
                    : "Hooked process gave a handle away or added rights to it while it held one to a protected process.",
                copy.Describe(status));
            _telemetryCollector.WithdrawScanOpen(caller.ProcessId, caller.ProcessStartKey, reason);
        }

        if (!isOwnHandle)
        {
            _telemetryCollector.NoteHandleTaken(caller, copy.SourcePid);
        }
    }

    /// <summary>The hook no longer sees everything this process does.</summary>
    private void LoseSight(HookedProcessSession session, string reason)
    {
        session.Evidence.MarkHookGap(reason);
        _telemetryCollector.WithdrawScanOpen(session.Pid, session.ProcessStartKey, reason);
    }

    string? IHookEvidenceSource.FindGap(int processId, ulong processStartKey, DateTimeOffset openedAtUtc)
    {
        lock (_sessionsLock)
        {
            // Records lost since the last count are not in the evidence yet.
            HookedProcessSession? session = FindSessionLocked(processId, processStartKey);
            return session is not null && HasDroppedRecords(session) ? HookEvidence.RecordsDropped
                : (session?.Evidence ?? FindEndedLocked(processId, processStartKey)) is { } evidence
                    ? evidence.FindGap(openedAtUtc)
                    : HookEvidence.NotHooked;
        }
    }

    bool IHookEvidenceSource.TryConfirmKeyRead(
        int processId, ulong processStartKey, string keyPath, DateTimeOffset openedAtUtc)
    {
        HookEvidence? evidence;
        lock (_sessionsLock)
        {
            evidence = FindSessionLocked(processId, processStartKey)?.Evidence
                ?? FindEndedLocked(processId, processStartKey);
        }

        return evidence is { IsHookBroken: false } && _keyReads.TryTake(evidence, keyPath, openedAtUtc);
    }

    private HookedProcessSession? FindSessionLocked(int processId, ulong processStartKey)
    {
        foreach (HookedProcessSession session in _sessions)
        {
            if (session.Pid == processId
                && (session.ProcessStartKey == processStartKey || session.ProcessStartKey == 0ul || processStartKey == 0ul))
            {
                return session;
            }
        }

        return null;
    }

    /// <summary>Process IDs are reused, so without a start key nobody can say that this is the same process.</summary>
    private HookEvidence? FindEndedLocked(int processId, ulong processStartKey) => processStartKey == 0ul
        ? null
        : _endedSessions.FindLast(ended => ended.ProcessId == processId && ended.ProcessStartKey == processStartKey).Evidence;

    private void KeepEvidenceLocked(HookedProcessSession session)
    {
        _ = _endedSessions.RemoveAll(static ended => Stopwatch.GetElapsedTime(ended.EndedAt) > s_endedSessionKeepTime);
        if (_endedSessions.Count >= MaxEndedSessions)
        {
            _endedSessions.RemoveAt(0);
        }

        _endedSessions.Add(
            new EndedSession(session.Pid, session.ProcessStartKey, session.Evidence, Stopwatch.GetTimestamp()));
    }

    private readonly record struct EndedSession(
        int ProcessId, ulong ProcessStartKey, HookEvidence Evidence, long EndedAt);

    private static bool HasDroppedRecords(HookedProcessSession session)
    {
        if (!session.TryAddRef())
        {
            return true;
        }

        try
        {
            SvDataRingHeader* header = session.DataRingHeader;
            return header is null || Volatile.Read(ref header->DroppedEvents) != 0ul;
        }
        finally
        {
            session.ReleaseRef();
        }
    }

    private static bool IsHookArtifactProbeApi(uint apiId, string apiName)
    {
        return apiId is (uint)SvApiId.NtCreateFile
            or (uint)SvApiId.NtOpenFile
            or (uint)SvApiId.NtDeleteFile
            or (uint)SvApiId.DeleteFileW
            or (uint)SvApiId.GetModuleHandleW
            or (uint)SvApiId.LoadLibraryExW
            or (uint)SvApiId.LdrLoadDll
            || string.Equals(apiName, "LoadLibraryW", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryMatchHookArtifactProbe(
        string argsSummary,
        string? stagingDir,
        string? x64Name,
        string? x86Name,
        out string? matchedArtifact)
    {
        string normalizedArgs = argsSummary.Contains('/', StringComparison.Ordinal)
            ? argsSummary.Replace('/', '\\')
            : argsSummary;

        if (!string.IsNullOrWhiteSpace(stagingDir))
        {
            string trimmedDir = stagingDir.Trim().TrimEnd('\\');
            if (trimmedDir.Length > 0 && normalizedArgs.Contains(trimmedDir, StringComparison.OrdinalIgnoreCase))
            {
                matchedArtifact = trimmedDir;
                return true;
            }

            if (trimmedDir.Length >= 8
                && char.IsAsciiLetter(trimmedDir[0])
                && trimmedDir[1] == ':'
                && trimmedDir[2] == '\\'
                && normalizedArgs.AsSpan().Contains(trimmedDir.AsSpan(2), StringComparison.OrdinalIgnoreCase))
            {
                matchedArtifact = trimmedDir;
                return true;
            }
        }

        if (TryMatchHookModuleName(normalizedArgs, x64Name, out matchedArtifact))
        {
            return true;
        }

        if (TryMatchHookModuleName(normalizedArgs, x86Name, out matchedArtifact))
        {
            return true;
        }

        matchedArtifact = null;
        return false;
    }

    private static bool TryMatchHookModuleName(string normalizedArgs, string? moduleFileName, out string? matchedArtifact)
    {
        if (string.IsNullOrWhiteSpace(moduleFileName))
        {
            matchedArtifact = null;
            return false;
        }

        string trimmedName = moduleFileName.Trim();
        if (normalizedArgs.Contains(trimmedName, StringComparison.OrdinalIgnoreCase))
        {
            matchedArtifact = trimmedName;
            return true;
        }

        string stem = Path.GetFileNameWithoutExtension(trimmedName);
        if (stem.Length >= 6 && normalizedArgs.Contains(stem, StringComparison.OrdinalIgnoreCase))
        {
            matchedArtifact = trimmedName;
            return true;
        }

        matchedArtifact = null;
        return false;
    }

    private static bool TryExtractPidFromArgsSummary(string argsSummary, out int pid)
    {
        pid = 0;
        ReadOnlySpan<char> span = argsSummary.AsSpan();
        int idx = span.IndexOf("targetPid=", StringComparison.OrdinalIgnoreCase);
        int valueStart;
        if (idx >= 0)
        {
            valueStart = idx + 10;
        }
        else
        {
            idx = span.IndexOf("pid=", StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            valueStart = idx + 4;
        }

        int valueEnd = valueStart;
        while (valueEnd < span.Length && char.IsAsciiDigit(span[valueEnd]))
        {
            valueEnd++;
        }

        return valueEnd > valueStart
            && int.TryParse(span[valueStart..valueEnd], NumberStyles.Integer, CultureInfo.InvariantCulture, out pid)
            && pid > 0;
    }

    private static bool TryExtractTargetPidFromArgs(string? argsSummary, out int pid)
    {
        pid = 0;
        if (string.IsNullOrWhiteSpace(argsSummary))
        {
            return false;
        }

        ReadOnlySpan<char> span = argsSummary.AsSpan();
        int idx = span.IndexOf("targetPid=", StringComparison.OrdinalIgnoreCase);
        int start;
        if (idx >= 0)
        {
            start = idx + "targetPid=".Length;
        }
        else
        {
            idx = span.IndexOf("pid=", StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            start = idx + "pid=".Length;
        }

        int end = start;
        while (end < span.Length && char.IsAsciiDigit(span[end]))
        {
            end++;
        }

        return end > start
            && int.TryParse(span[start..end], NumberStyles.Integer, CultureInfo.InvariantCulture, out pid)
            && pid > 0;
    }

    private static string TruncateText(string value, int maxLength)
    {
        return value.Length <= maxLength ? value : value[..maxLength];
    }

    /// <summary>
    /// Whether MiniDumpWriteDump was called by a crash handler for its own program, or by Windows Error Reporting.
    /// </summary>
    /// <remarks>
    /// The signal names the process that the dumped handle belongs to. It has detail text when the caller claimed
    /// a different one, or when the hook could not tell. The latter is always so for a process snapshot, so a dump
    /// made from one keeps its signal. The hook asks before and after the dump. A caller that swaps the handle in
    /// between and puts the first one back is not noticed here, but it needs a handle to lsass for that, and opening
    /// one is reported by itself.
    /// </remarks>
    private bool IsCrashDump(HookedProcessSession session, in SvSecuritySignalRecord signal)
    {
        int targetPid = unchecked((int)(signal.AuxValue >> 32));
        if (signal.DetailLen != 0
            || targetPid <= 4
            || targetPid == session.Pid // The handle was for the caller itself, but it claimed another process.
            || signal.CallerTrustTier >= (uint)SvCallerTrustTier.UnbackedExec
            || session.Evidence.IsHookBroken
            || HasDroppedRecords(session)
            || _telemetryCollector.IsProtectedInfraPid(targetPid))
        {
            return false;
        }

        string? targetName = _telemetryCollector.ResolveProcessName(targetPid);
        return !string.IsNullOrEmpty(targetName)
            && !string.Equals(targetName, "lsass.exe", StringComparison.OrdinalIgnoreCase)
            && (_telemetryCollector.IsWindowsErrorReporting(session.Pid)
                || _telemetryCollector.IsSameTrackedProgram(session.Pid, targetPid));
    }

    private static bool IsHookBypassSign(SvSignalCode code) => code
        is SvSignalCode.UnhookProtectText
        or SvSignalCode.KnownDllsNtdllOpen
        or SvSignalCode.HookTamperedOrUnhooked
        or SvSignalCode.DirectSyscallDetected
        or SvSignalCode.IndirectSyscallBypass
        or SvSignalCode.CallStackSpoofedSyscall
        or SvSignalCode.InstrumentationCallbackTampered
        or SvSignalCode.Wow64HeavensGateStub;

    private bool ParseAndDispatchSecuritySignal(HookedProcessSession session, ReadOnlySpan<byte> frame)
    {
        int headerBytes = sizeof(SvRingRecordHeader);
        int bodyBytes = sizeof(SvSecuritySignalRecord);
        SvSecuritySignalRecord sig = Unsafe.ReadUnaligned<SvSecuritySignalRecord>(
            ref MemoryMarshal.GetReference(frame[headerBytes..]));

        int detailAvail = frame.Length - headerBytes - bodyBytes;
        if (sig.DetailLen > detailAvail)
        {
            return false;
        }

        string? rawDetail = DecodeBoundedUtf8(frame.Slice(headerBytes + bodyBytes, sig.DetailLen));
        if ((SvSignalCode)sig.SignalCodeId == SvSignalCode.EtwSessionTamper
            && !_telemetryCollector.IsProtectedEtwSessionName(rawDetail))
        {
            return true;
        }

        if ((SvSignalCode)sig.SignalCodeId == SvSignalCode.CredentialDump && IsCrashDump(session, sig))
        {
            // The call itself is still recorded as an ordinary API event.
            return true;
        }

        (string signalCode, string category, string defaultSummary) =
            HookAbiMetadata.ResolveSignalMetadata((SvSignalCode)sig.SignalCodeId);
        TelemetrySignalSeverity severity = HookAbiMetadata.MapSignalSeverity((SvSignalSeverity)sig.Severity);
        int score = Math.Clamp((int)sig.Score, 0, 100);
        string summary = !string.IsNullOrWhiteSpace(rawDetail) ? rawDetail : defaultSummary;
        string? fullDetail = sig.AuxValue != 0ul || sig.CallerRva != 0u
            ? string.Create(
                CultureInfo.InvariantCulture,
                $"{summary} (tid={sig.Tid}, trustTier={sig.CallerTrustTier}, rva=0x{sig.CallerRva:X}, aux=0x{sig.AuxValue:X})")
            : rawDetail;

        DateTimeOffset timestamp = ConvertFileTimeUtc(sig.TimestampFileTime);
        (string? processName, ulong processStartKey) = ResolveProcessContext(session);
        if (IsHookBypassSign((SvSignalCode)sig.SignalCodeId))
        {
            LoseSight(session, HookEvidence.HooksBypassed);
        }

        _telemetryCollector.RecordSecuritySignal(
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: timestamp,
                SignalCode: signalCode,
                Category: category,
                Severity: severity,
                TrustLevel: TelemetryTrustLevel.GuestReported,
                Score: score,
                Summary: summary,
                Detail: fullDetail,
                ProcessName: processName,
                ProcessId: session.Pid,
                ProcessStartKey: processStartKey,
                Source: TelemetrySource.UserApiHook),
            isUrgent: severity >= TelemetrySignalSeverity.High,
            (SvSignalCode)sig.SignalCodeId switch
            {
                SvSignalCode.UnhookProtectText => new HookSignalOrigin(sig.CallerTrustTier, sig.CallerRva, TargetPid: 0),
                SvSignalCode.ProcessHollowing => new HookSignalOrigin(
                    sig.CallerTrustTier, sig.CallerRva, unchecked((int)(sig.AuxValue >> 32))),
                _ => default,
            });

        return true;
    }

    private bool ParseAndDispatchMemoryPayload(HookedProcessSession session, ReadOnlySpan<byte> frame)
    {
        int headerBytes = sizeof(SvRingRecordHeader);
        int bodyBytes = sizeof(SvMemoryPayloadRecord);
        SvMemoryPayloadRecord memRec = Unsafe.ReadUnaligned<SvMemoryPayloadRecord>(
            ref MemoryMarshal.GetReference(frame[headerBytes..]));

        int payloadAvail = frame.Length - headerBytes - bodyBytes;
        if (memRec.CapturedBytes > HookAbiConstants.MaxMemoryPayloadChunkBytes
            || memRec.CapturedBytes > (uint)payloadAvail)
        {
            return false;
        }

        ReadOnlySpan<byte> payloadBytes = frame.Slice(headerBytes + bodyBytes, (int)memRec.CapturedBytes);
        (_, string reasonDisplay) =
            HookAbiMetadata.FormatMemoryPayloadReason((SvMemoryPayloadReason)memRec.Reason);
        DateTimeOffset timestamp = ConvertFileTimeUtc(memRec.TimestampFileTime);
        (string? processName, ulong processStartKey) = ResolveProcessContext(session);

        bool streamInline = _memoryCaptureDirectory is null;
        string? streamedArtifactId = null;
        string? savedPath = null;
        string? sha256Hex;

        if (streamInline)
        {
            streamedArtifactId = TryStreamInlineMemoryPayloadArtifact(
                session,
                memRec,
                processName,
                processStartKey,
                payloadBytes,
                timestamp,
                out sha256Hex);
        }
        else
        {
            savedPath = TrySaveMemoryPayloadArtifact(
                session.Pid,
                payloadBytes,
                out sha256Hex);
        }

        string argsSummary = string.Create(
            CultureInfo.InvariantCulture,
            $"{reasonDisplay} @ 0x{memRec.BaseAddress:X} (captured={memRec.CapturedBytes} B, region={memRec.RegionSize} B, targetPid={memRec.TargetPid})");
        string detail;
        if (streamedArtifactId is not null)
        {
            detail = string.Create(CultureInfo.InvariantCulture, $"ArtifactId={streamedArtifactId}; SHA-256={sha256Hex}");
        }
        else if (savedPath is not null)
        {
            detail = string.Create(CultureInfo.InvariantCulture, $"Artifact={savedPath}; SHA-256={sha256Hex}");
        }
        else
        {
            detail = streamInline
                ? "Memory capture quota reached; payload not streamed."
                : "Memory capture quota reached; payload not written to disk.";
        }

        _telemetryCollector.RecordApiEvent(new TelemetryApiEvent(
            Sequence: 0,
            TimestampUtc: timestamp,
            ApiId: memRec.Reason == (uint)SvMemoryPayloadReason.RwToRxUnpack
                ? (uint)SvApiId.NtProtectVirtualMemory
                : (uint)SvApiId.NtWriteVirtualMemory,
            Category: "Memory",
            ApiName: "MemoryPayloadCapture",
            ModuleName: "Sandvisor.Hook",
            ArgumentsSummary: argsSummary,
            ReturnStatus: "0x00000000",
            ProcessName: processName,
            ProcessId: session.Pid,
            ThreadId: unchecked((int)memRec.Tid),
            ProcessStartKey: processStartKey,
            CallerTrustTier: memRec.CallerTrustTier,
            CallerModule: FormatCallerModule(memRec.CallerTrustTier, memRec.CallerRva, detail: null),
            Flags: HookAbiConstants.EventFlagMemoryPayloadExtracted,
            Detail: detail,
            Source: TelemetrySource.UserApiHook));

        if (!string.IsNullOrWhiteSpace(savedPath))
        {
            _telemetryCollector.RecordHookCapturedFileEvent(
                action: "MemoryCapture",
                path: savedPath,
                processId: session.Pid,
                sizeBytes: payloadBytes.Length,
                sha256: sha256Hex,
                timestampUtc: timestamp);
        }

        return true;
    }

    private string? TryStreamInlineMemoryPayloadArtifact(
        HookedProcessSession session,
        in SvMemoryPayloadRecord memRec,
        string? processName,
        ulong processStartKey,
        ReadOnlySpan<byte> payloadBytes,
        DateTimeOffset timestampUtc,
        out string? sha256Hex)
    {
        sha256Hex = null;
        if (payloadBytes.IsEmpty)
        {
            return null;
        }

        if (_memoryPayloadFileCount >= MaxMemoryPayloadFiles
            || _memoryPayloadTotalBytes + payloadBytes.Length > MaxMemoryPayloadTotalBytes)
        {
            return null;
        }

        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        _ = SHA256.HashData(payloadBytes, hash);
        sha256Hex = Convert.ToHexStringLower(hash);

        string artifactId = Guid.NewGuid().ToString("N");
        byte[] payloadCopy = payloadBytes.ToArray();
        int targetPid = memRec.TargetPid != 0u ? unchecked((int)memRec.TargetPid) : session.Pid;
        string? artifactProcName = processName;
        ulong artifactStartKey = processStartKey;
        if (targetPid != session.Pid)
        {
            (string? targetProcName, ulong targetStartKey) = _telemetryCollector.TryGetHookProcessContext(targetPid);
            if (!string.IsNullOrWhiteSpace(targetProcName))
            {
                artifactProcName = targetProcName;
            }

            if (targetStartKey != 0ul)
            {
                artifactStartKey = targetStartKey;
            }
        }

        var artifact = new CapturedMemoryArtifact(
            ArtifactId: artifactId,
            ProcessId: targetPid,
            ProcessStartKey: artifactStartKey,
            ProcessName: artifactProcName,
            BaseAddress: memRec.BaseAddress,
            Reason: memRec.Reason,
            Sha256Hex: sha256Hex,
            Bytes: payloadCopy,
            TimestampUtc: timestampUtc);

        if (_onInlineMemoryArtifactCaptured is not null)
        {
            _onInlineMemoryArtifactCaptured(artifact);
        }
        else
        {
            _telemetryCollector.EnqueueMemoryArtifact(
                artifact.ArtifactId,
                artifact.ProcessId,
                artifact.ProcessStartKey,
                artifact.ProcessName,
                artifact.BaseAddress,
                artifact.Reason,
                artifact.Sha256Hex,
                artifact.Bytes,
                artifact.TimestampUtc);
        }

        _memoryPayloadFileCount++;
        _memoryPayloadTotalBytes += payloadCopy.Length;
        return artifactId;
    }

    private string? TrySaveMemoryPayloadArtifact(
        int pid,
        ReadOnlySpan<byte> payloadBytes,
        out string? sha256Hex)
    {
        sha256Hex = null;
        if (payloadBytes.IsEmpty)
        {
            return null;
        }

        if (_memoryPayloadFileCount >= MaxMemoryPayloadFiles
            || _memoryPayloadTotalBytes + payloadBytes.Length > MaxMemoryPayloadTotalBytes)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(_memoryCaptureDirectory))
        {
            return null;
        }

        try
        {
            DirectoryInfo dirInfo = Directory.CreateDirectory(_memoryCaptureDirectory);
            if ((dirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            long seq = ++_memoryPayloadSequence;
            bool isPe = payloadBytes.Length >= 2
                && payloadBytes[0] == (byte)'M'
                && payloadBytes[1] == (byte)'Z';
            string suffix = isPe ? ".pe.bin" : ".bin";
            string fileName = string.Create(
                CultureInfo.InvariantCulture,
                $"cap_{pid}_{seq}{suffix}");
            string fullPath = Path.Combine(_memoryCaptureDirectory, fileName);

            using (var fs = new FileStream(fullPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
            {
                fs.Write(payloadBytes);
            }

            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            _ = SHA256.HashData(payloadBytes, hash);
            sha256Hex = Convert.ToHexStringLower(hash);

            _memoryPayloadFileCount++;
            _memoryPayloadTotalBytes += payloadBytes.Length;
            return fullPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    private void ServiceChildInjectSlot(HookedProcessSession parent)
    {
        SvDataRingHeader* header = parent.DataRingHeader;
        SvControlPage* control = parent.ControlPage;
        if (header is null || control is null)
        {
            return;
        }

        uint reqSeq = Volatile.Read(ref header->ChildRequestSeq);
        uint lockBefore = Volatile.Read(ref header->ChildLock);
        Thread.MemoryBarrier();
        if (reqSeq == 0u
            || (reqSeq & 1u) != 0u
            || lockBefore == 0u
            || unchecked((int)(reqSeq - parent.LastChildSeqDispatched)) <= 0)
        {
            return;
        }

        // Snapshot untrusted fields once under seqlock.
        uint childPid = header->ChildPid;
        uint childTid = header->ChildTid;
        uint childIsWow64 = header->ChildIsWow64;
        ulong rawChildProc = header->ChildProcessHandle;
        ulong rawChildThread = header->ChildThreadHandle;

        // Seqlock torn-read verification: abort safely without dispatching if writer mutated
        // sequence or released ChildLock while we were snapshotting the slot.
        Thread.MemoryBarrier();
        uint reqSeqAfter = Volatile.Read(ref header->ChildRequestSeq);
        uint lockAfter = Volatile.Read(ref header->ChildLock);
        if (reqSeqAfter != reqSeq || lockAfter == 0u)
        {
            return;
        }

        _ = childIsWow64;

        // Synchronously record dispatch sequence on the consumer thread so subsequent ticks
        // and Dekker sleep checks never re-dispatch the same child handoff request.
        parent.LastChildSeqDispatched = reqSeq;

        if (!_canInjectNewProcesses()
            || childPid <= 4u
            || childPid == (uint)Environment.ProcessId
            || childPid == unchecked((uint)parent.Pid)
            || childTid == 0u
            || !CanAcceptSession(unchecked((int)childPid)))
        {
            AcknowledgeChildInjectMonotonic(parent, reqSeq);
            return;
        }

        if (!parent.TryAddRef())
        {
            AcknowledgeChildInjectMonotonic(parent, reqSeq);
            return;
        }

        var workItem = new ChildInjectWorkItem(
            parent,
            reqSeq,
            childPid,
            childTid,
            rawChildProc,
            rawChildThread);

        if (!_childInjectChannel.Writer.TryWrite(workItem))
        {
            // Channel is full or completed: fail-open ACK immediately on the consumer thread
            // so parent process creation never stalls waiting on the 1,500 ms handoff timeout.
            AcknowledgeChildInjectMonotonic(parent, reqSeq);
            parent.ReleaseRef();
        }
    }

    private void ProcessChildInjectWorkItem(ChildInjectWorkItem item)
    {
        HookedProcessSession parent = item.Parent;
        try
        {
            if (Volatile.Read(ref _stopRequested) != 0
                || Volatile.Read(ref _disposed) != 0
                || !IsChildInjectRequestStillActive(parent, item.ReqSeq))
            {
                return;
            }

            if (_canInjectNewProcesses()
                && item.ChildPid > 4u
                && item.ChildPid != (uint)Environment.ProcessId
                && item.ChildPid != unchecked((uint)parent.Pid)
                && item.ChildTid != 0u
                && CanAcceptSession(unchecked((int)item.ChildPid)))
            {
                InjectNotifiedChildProcess(
                    parent,
                    item.ReqSeq,
                    item.ChildPid,
                    item.ChildTid,
                    item.RawChildProc,
                    item.RawChildThread);
            }
        }
        catch (Exception ex) when (ex is Win32Exception
            or InvalidOperationException
            or IOException
            or UnauthorizedAccessException
            or ObjectDisposedException)
        {
            if (_logger is not null)
            {
                HookRingConsumerLog.ChildInjectWorkerFailed(_logger, parent.Pid, item.ChildPid, ex);
            }
        }
        finally
        {
            AcknowledgeChildInjectMonotonic(parent, item.ReqSeq);
            parent.ReleaseRef();
        }
    }

    private static bool IsChildInjectRequestStillActive(HookedProcessSession parent, uint reqSeq)
    {
        if (parent.IsDisposed || parent.IsTampered)
        {
            return false;
        }

        SvDataRingHeader* header = parent.DataRingHeader;
        if (header is null)
        {
            return false;
        }

        uint currentSeq = Volatile.Read(ref header->ChildRequestSeq);
        uint currentLock = Volatile.Read(ref header->ChildLock);
        return currentSeq == reqSeq && currentLock != 0u;
    }

    private static void AcknowledgeChildInjectMonotonic(HookedProcessSession parent, uint reqSeq)
    {
        SvControlPage* control = parent.ControlPage;
        if (control is null || reqSeq == 0u)
        {
            return;
        }

        Thread.MemoryBarrier();
        while (true)
        {
            uint currentAck = Volatile.Read(ref control->LastInjectAckSeq);
            if (unchecked((int)(reqSeq - currentAck)) <= 0)
            {
                break;
            }

            if (Interlocked.CompareExchange(ref control->LastInjectAckSeq, reqSeq, currentAck) == currentAck)
            {
                break;
            }
        }

        TrySetEvent(parent.InjectAckEventHandle);
    }

    private void InjectNotifiedChildProcess(
        HookedProcessSession parent,
        uint reqSeq,
        uint childPid,
        uint childTid,
        ulong rawChildProc,
        ulong rawChildThread)
    {
        if ((rawChildProc != 0ul && IsPseudoHandle(rawChildProc))
            || (rawChildThread != 0ul && IsPseudoHandle(rawChildThread)))
        {
            EmitChildSlotTamperedSignal(
                parent,
                childPid,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Rejected pseudo-handle in ChildInjectSlot (childPid={childPid}, childTid={childTid}, procHandle=0x{rawChildProc:X}, threadHandle=0x{rawChildThread:X})."));
            return;
        }

        // Re-verify before DuplicateHandle so we never duplicate a reused handle after parent timeout.
        if (!IsChildInjectRequestStillActive(parent, reqSeq))
        {
            return;
        }

        SafeKernelHandle? childProcHandle = null;
        SafeKernelHandle? childThreadHandle = null;
        bool parentHadCreatorProcRights = false;
        bool parentHadCreatorThreadRights = false;

        try
        {
            // Prefer duplicating handles directly from parent process, strictly validating handle identity
            // AND checking parent's own GrantedAccess via DUPLICATE_SAME_ACCESS before ever elevating
            // (prevents LocalSystem handle-amplification if ChildInjectSlot is tampered).
            bool parentRefAdded = false;
            try
            {
                parent.ProcessHandle.DangerousAddRef(ref parentRefAdded);
                nint parentProc = parent.ProcessHandle.DangerousGetHandle();
                nint self = HookNative.CurrentProcessPseudoHandle;

                if (rawChildProc != 0ul)
                {
                    if (HookNative.DuplicateHandle(
                            parentProc,
                            unchecked((nint)(long)rawChildProc),
                            self,
                            out nint sameProc,
                            0u,
                            inheritHandle: false,
                            HookNative.DuplicateSameAccess)
                        && sameProc != nint.Zero)
                    {
                        using (var sameProcHandle = new SafeKernelHandle(sameProc, ownsHandle: true))
                        {
                            parentHadCreatorProcRights = HasGrantedAccess(sameProc, CreatorProcessRequiredAccess);
                        }
                    }

                    if (HookNative.DuplicateHandle(
                            parentProc,
                            unchecked((nint)(long)rawChildProc),
                            self,
                            out nint dupChildProc,
                            HookNative.ProcessAllAccess,
                            inheritHandle: false,
                            0u)
                        && dupChildProc != nint.Zero)
                    {
                        childProcHandle = new SafeKernelHandle(dupChildProc, ownsHandle: true);
                    }
                }

                if (rawChildThread != 0ul)
                {
                    if (HookNative.DuplicateHandle(
                            parentProc,
                            unchecked((nint)(long)rawChildThread),
                            self,
                            out nint sameThread,
                            0u,
                            inheritHandle: false,
                            HookNative.DuplicateSameAccess)
                        && sameThread != nint.Zero)
                    {
                        using (var sameThreadHandle = new SafeKernelHandle(sameThread, ownsHandle: true))
                        {
                            parentHadCreatorThreadRights = HasGrantedAccess(sameThread, CreatorThreadRequiredAccess);
                        }
                    }

                    if (HookNative.DuplicateHandle(
                            parentProc,
                            unchecked((nint)(long)rawChildThread),
                            self,
                            out nint dupChildThread,
                            HookNative.ThreadAllAccess,
                            inheritHandle: false,
                            0u)
                        && dupChildThread != nint.Zero)
                    {
                        childThreadHandle = new SafeKernelHandle(dupChildThread, ownsHandle: true);
                    }
                }
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            finally
            {
                if (parentRefAdded)
                {
                    parent.ProcessHandle.DangerousRelease();
                }
            }

            if (childProcHandle is not null)
            {
                if (!ValidateChildProcessHandle(
                        parent,
                        childProcHandle,
                        childThreadHandle,
                        childPid,
                        childTid,
                        parentHadCreatorProcRights && parentHadCreatorThreadRights,
                        out string? mismatchReason))
                {
                    if (mismatchReason is not null)
                    {
                        EmitChildSlotTamperedSignal(parent, childPid, mismatchReason);
                    }

                    return;
                }
            }
            else
            {
                // Never open PROCESS_ALL_ACCESS on an unverified PID: query ProcessBasicInformation
                // with minimal ProcessQueryLimitedInformation first to prove direct parentage.
                // PPID-spoofed handoffs are NEVER allowed through this fallback (parent must own creator handles).
                HookNative.ObjectAttributes oa = new() { Length = (uint)sizeof(HookNative.ObjectAttributes) };
                HookNative.ClientId cid = new() { UniqueProcess = unchecked((nint)(long)childPid) };
                if (HookNative.NtOpenProcess(out nint rawQueryProc, HookNative.ProcessQueryLimitedInformation, ref oa, ref cid) < 0
                    || rawQueryProc == nint.Zero)
                {
                    return;
                }

                using (var queryProcHandle = new SafeKernelHandle(rawQueryProc, ownsHandle: true))
                {
                    if (!ValidateChildProcessHandle(
                            parent,
                            queryProcHandle,
                            childThreadHandle: null,
                            childPid,
                            childTid,
                            parentProvedCreatorHandles: false,
                            out string? mismatchReason))
                    {
                        if (mismatchReason is not null)
                        {
                            EmitChildSlotTamperedSignal(parent, childPid, mismatchReason);
                        }

                        return;
                    }
                }

                if (HookNative.NtOpenProcess(out nint rawProc, HookNative.ProcessAllAccess, ref oa, ref cid) < 0
                    || rawProc == nint.Zero)
                {
                    return;
                }

                childProcHandle = new SafeKernelHandle(rawProc, ownsHandle: true);

                // Re-verify after opening PROCESS_ALL_ACCESS to close any PID-reuse TOCTOU window.
                if (!ValidateChildProcessHandle(
                        parent,
                        childProcHandle,
                        childThreadHandle: null,
                        childPid,
                        childTid,
                        parentProvedCreatorHandles: false,
                        out string? postOpenMismatch))
                {
                    if (postOpenMismatch is not null)
                    {
                        EmitChildSlotTamperedSignal(parent, childPid, postOpenMismatch);
                    }

                    return;
                }
            }

            if (childThreadHandle is null)
            {
                HookNative.ObjectAttributes oa = new() { Length = (uint)sizeof(HookNative.ObjectAttributes) };
                HookNative.ClientId cid = new()
                {
                    UniqueProcess = unchecked((nint)(long)childPid),
                    UniqueThread = unchecked((nint)(long)childTid),
                };
                if (HookNative.NtOpenThread(out nint rawThread, HookNative.ThreadAllAccess, ref oa, ref cid) >= 0
                    && rawThread != nint.Zero)
                {
                    childThreadHandle = new SafeKernelHandle(rawThread, ownsHandle: true);
                }
            }

            if (childThreadHandle is null)
            {
                return;
            }

            if (!ValidateChildThreadHandle(childThreadHandle, childPid, childTid, out string? threadMismatch))
            {
                if (threadMismatch is not null)
                {
                    EmitChildSlotTamperedSignal(parent, childPid, threadMismatch);
                }

                return;
            }

            // Pre-set the child PID in the lock-free ETW tracked bitmap BEFORE releasing InjectAckEvent
            // so Bulk ETW captures the child's very first syscalls without waiting for Critical -> Correlator.
            _telemetryCollector.PreTrackSuspendedChildPid(unchecked((int)childPid));

            if (!CanAcceptSession(unchecked((int)childPid)))
            {
                return;
            }

            // Re-verify immediately before queueing APC: if parent already timed out and resumed
            // the child, abort cleanly instead of queueing Early-Bird APC onto a running thread.
            if (Volatile.Read(ref _stopRequested) != 0
                || Volatile.Read(ref _disposed) != 0
                || !IsChildInjectRequestStillActive(parent, reqSeq))
            {
                return;
            }

            bool procRef = false;
            bool threadRef = false;
            try
            {
                childProcHandle.DangerousAddRef(ref procRef);
                childThreadHandle.DangerousAddRef(ref threadRef);

                // CRITICAL B2 RULE: Queue APC ONLY — NEVER call ResumeThread on hook-notified children!
                // Route through GuestApiHookManager's per-PID stripe lock so Early-Bird child injection
                // and Late-Attach can never double-inject the same PID concurrently.
                if (_tryInjectChildProcess is not null)
                {
                    _ = _tryInjectChildProcess(
                        unchecked((int)childPid),
                        childProcHandle.DangerousGetHandle(),
                        childThreadHandle.DangerousGetHandle());
                }
                else
                {
                    HookInjectionResult result = _injector.TryInjectSuspendedProcess(
                        unchecked((int)childPid),
                        childProcHandle.DangerousGetHandle(),
                        childThreadHandle.DangerousGetHandle(),
                        isRootProcess: false,
                        activeSessionCount: ActiveSessionCount);
                    if (result.Status == HookInjectionStatus.Injected && result.Session is not null)
                    {
                        RegisterSession(result.Session);
                    }
                }
            }
            finally
            {
                if (threadRef)
                {
                    childThreadHandle.DangerousRelease();
                }

                if (procRef)
                {
                    childProcHandle.DangerousRelease();
                }
            }
        }
        finally
        {
            childThreadHandle?.Dispose();
            childProcHandle?.Dispose();
        }
    }

    private bool HasActiveSessionForPidLocked(int pid)
    {
        for (int i = 0; i < _sessions.Count; i++)
        {
            if (_sessions[i].Pid == pid && !_sessions[i].IsDisposed)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPseudoHandle(ulong rawHandle)
    {
        return rawHandle >= unchecked((ulong)-16L)
            || (rawHandle <= uint.MaxValue && rawHandle >= 0xFFFFFFF0ul);
    }

    private static bool HasGrantedAccess(nint handle, uint requiredMask)
    {
        HookNative.PublicObjectBasicInformation basicInfo = default;
        int status = HookNative.NtQueryObject(
            handle,
            HookNative.ObjectBasicInformationClass,
            &basicInfo,
            (uint)sizeof(HookNative.PublicObjectBasicInformation),
            out _);
        return status >= 0 && (basicInfo.GrantedAccess & requiredMask) == requiredMask;
    }

    private bool ValidateChildProcessHandle(
        HookedProcessSession parent,
        SafeKernelHandle procHandle,
        SafeKernelHandle? childThreadHandle,
        uint expectedChildPid,
        uint expectedChildTid,
        bool parentProvedCreatorHandles,
        out string? tamperReason)
    {
        tamperReason = null;
        bool refAdded = false;
        try
        {
            procHandle.DangerousAddRef(ref refAdded);
            nint rawHandle = procHandle.DangerousGetHandle();

            uint actualPid = HookNative.GetProcessId(rawHandle);
            if (actualPid != expectedChildPid)
            {
                tamperReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"ChildInjectSlot process handle PID mismatch (expected={expectedChildPid}, actual={actualPid}).");
                return false;
            }

            HookNative.ProcessBasicInformation pbi = default;
            int status = HookNative.NtQueryInformationProcess(
                rawHandle,
                HookNative.ProcessBasicInformationClass,
                &pbi,
                (uint)sizeof(HookNative.ProcessBasicInformation),
                out _);
            if (status < 0)
            {
                return false;
            }

            if (pbi.UniqueProcessId != (nuint)expectedChildPid)
            {
                tamperReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"ChildInjectSlot unique PID mismatch for PID {expectedChildPid} (uniquePid={(ulong)pbi.UniqueProcessId}).");
                return false;
            }

            if (pbi.InheritedFromUniqueProcessId == (nuint)unchecked((uint)parent.Pid))
            {
                return true;
            }

            // Elevated installers legitimately use PROC_THREAD_ATTRIBUTE_PARENT_PROCESS (e.g. pointing to
            // explorer.exe) to de-elevate newly launched desktop apps. Permit such handoffs ONLY when
            // strict anti-spoofing AND checks prove this is a brand-new, suspended, uninitialized child
            // whose creator-grade handles are held by the parent — never via NtOpenProcess fallback.
            int inheritedParentPid = unchecked((int)(ulong)pbi.InheritedFromUniqueProcessId);
            int targetChildPidInt = unchecked((int)expectedChildPid);
            if (parentProvedCreatorHandles
                && childThreadHandle is not null
                && targetChildPidInt > 4
                && targetChildPidInt != parent.Pid
                && !_telemetryCollector.IsProtectedInfraPid(targetChildPidInt)
                && inheritedParentPid > 4
                && !_telemetryCollector.IsProtectedInfraPid(inheritedParentPid)
                && IsFreshSuspendedUninitializedChild(rawHandle, childThreadHandle, expectedChildPid, expectedChildTid))
            {
                return true;
            }

            tamperReason = string.Create(
                CultureInfo.InvariantCulture,
                $"ChildInjectSlot parentage violation for PID {expectedChildPid} (uniquePid={(ulong)pbi.UniqueProcessId}, inheritedFrom={(ulong)pbi.InheritedFromUniqueProcessId}, expectedParent={parent.Pid}).");
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        finally
        {
            if (refAdded)
            {
                procHandle.DangerousRelease();
            }
        }
    }

    private static bool IsFreshSuspendedUninitializedChild(
        nint rawChildProc,
        SafeKernelHandle childThreadHandle,
        uint expectedChildPid,
        uint expectedChildTid)
    {
        if (!HookNative.GetProcessTimes(rawChildProc, out long creationFileTime, out _, out _, out _))
        {
            return false;
        }

        long nowFileTime = DateTimeOffset.UtcNow.ToFileTime();
        long ageTicks = nowFileTime - creationFileTime;
        if (ageTicks > s_maxSpoofedChildAgeTicks || ageTicks < -s_maxSpoofedChildFutureSkewTicks)
        {
            return false;
        }

        // Verify target is WoW64 or native accurately before checking PEB loader init state.
        bool isWow64 = false;
        if (HookNative.IsWow64Process2(rawChildProc, out ushort procMachine, out _))
        {
            isWow64 = procMachine != HookNative.ImageFileMachineUnknown;
        }
        else if (HookNative.IsWow64Process(rawChildProc, out bool wow64Fallback))
        {
            isWow64 = wow64Fallback;
        }

        if (!ApiHookInjector.IsTargetProcessLoaderConfirmedUninitialized(rawChildProc, isWow64))
        {
            return false;
        }

        bool threadRefAdded = false;
        try
        {
            childThreadHandle.DangerousAddRef(ref threadRefAdded);
            nint rawThread = childThreadHandle.DangerousGetHandle();
            if (HookNative.GetThreadId(rawThread) != expectedChildTid
                || HookNative.GetProcessIdOfThread(rawThread) != expectedChildPid)
            {
                return false;
            }

            uint suspendCount = 0u;
            int suspendStatus = HookNative.NtQueryInformationThread(
                rawThread,
                HookNative.ThreadSuspendCountInformationClass,
                &suspendCount,
                sizeof(uint),
                out _);
            return suspendStatus >= 0 && suspendCount > 0u;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        finally
        {
            if (threadRefAdded)
            {
                childThreadHandle.DangerousRelease();
            }
        }
    }

    private static bool ValidateChildThreadHandle(
        SafeKernelHandle threadHandle,
        uint expectedChildPid,
        uint expectedChildTid,
        out string? tamperReason)
    {
        tamperReason = null;
        bool refAdded = false;
        try
        {
            threadHandle.DangerousAddRef(ref refAdded);
            nint rawHandle = threadHandle.DangerousGetHandle();

            uint actualTid = HookNative.GetThreadId(rawHandle);
            uint actualOwnerPid = HookNative.GetProcessIdOfThread(rawHandle);
            if (actualTid != expectedChildTid || actualOwnerPid != expectedChildPid)
            {
                tamperReason = string.Create(
                    CultureInfo.InvariantCulture,
                    $"ChildInjectSlot thread handle mismatch (expected tid={expectedChildTid}/pid={expectedChildPid}, actual tid={actualTid}/pid={actualOwnerPid}).");
                return false;
            }

            return true;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        finally
        {
            if (refAdded)
            {
                threadHandle.DangerousRelease();
            }
        }
    }

    private void EmitChildSlotTamperedSignal(HookedProcessSession parent, uint childPid, string detail)
    {
        (string? processName, ulong processStartKey) = ResolveProcessContext(parent);
        _telemetryCollector.RecordSecuritySignal(
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: DateTimeOffset.UtcNow,
                SignalCode: "HookRingTampered",
                Category: "Integrity",
                Severity: TelemetrySignalSeverity.High,
                TrustLevel: TelemetryTrustLevel.GuestReported,
                Score: 90,
                Summary: "Rejected spoofed or mismatched ChildInjectSlot handoff request.",
                Detail: detail,
                ProcessName: processName,
                ProcessId: parent.Pid,
                ProcessStartKey: processStartKey,
                Source: TelemetrySource.UserApiHook),
            isUrgent: true);

        if (_logger is not null)
        {
            HookRingConsumerLog.ChildSlotTampered(_logger, parent.Pid, childPid, detail);
        }
    }

    private bool ReportDroppedEventsDelta(HookedProcessSession session)
    {
        SvDataRingHeader* header = session.DataRingHeader;
        if (header is null)
        {
            return false;
        }

        ulong currentDropped = Volatile.Read(ref header->DroppedEvents);
        if (currentDropped > session.LastReportedDroppedEvents)
        {
            ulong delta = currentDropped - session.LastReportedDroppedEvents;
            session.LastReportedDroppedEvents = currentDropped;
            _telemetryCollector.RecordHookRingDropped(delta > long.MaxValue ? long.MaxValue : (long)delta);
            LoseSight(session, HookEvidence.RecordsDropped);
            return true;
        }

        return false;
    }

    private void HandleTamperedSession(HookedProcessSession session)
    {
        session.IsTampered = true;
        session.SetKillSwitch(active: true);
        LoseSight(session, HookEvidence.RecordsUnreadable);

        (string? processName, ulong processStartKey) = ResolveProcessContext(session);
        _telemetryCollector.RecordSecuritySignal(
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: DateTimeOffset.UtcNow,
                SignalCode: "HookRingTampered",
                Category: "Integrity",
                Severity: TelemetrySignalSeverity.High,
                TrustLevel: TelemetryTrustLevel.GuestReported,
                Score: 90,
                Summary: "Isolated API hook ring buffer after detecting malformed or tampered framing.",
                Detail: string.Create(
                    CultureInfo.InvariantCulture,
                    $"PID={session.Pid} readCursor={session.ReadCursor}"),
                ProcessName: processName,
                ProcessId: session.Pid,
                ProcessStartKey: processStartKey,
                Source: TelemetrySource.UserApiHook),
            isUrgent: true);

        if (_logger is not null)
        {
            HookRingConsumerLog.RingTampered(_logger, session.Pid, session.ReadCursor);
        }
    }

    private void EvaluateProcessExitForCircuitBreaker(int pid, uint exitCode)
    {
        if (exitCode is not (StatusAccessViolation or StatusStackBufferOverrun or StatusHeapCorruption))
        {
            return;
        }

        long now = Stopwatch.GetTimestamp();
        bool tripNow = false;
        int recentCount;

        lock (_sessionsLock)
        {
            _recentCrashTimestamps.Enqueue(now);
            while (_recentCrashTimestamps.Count > 0
                && Stopwatch.GetElapsedTime(_recentCrashTimestamps.Peek(), now) > s_circuitBreakerWindow)
            {
                _ = _recentCrashTimestamps.Dequeue();
            }

            recentCount = _recentCrashTimestamps.Count;
            if (recentCount >= CircuitBreakerCrashThreshold)
            {
                tripNow = true;
            }
        }

        if (tripNow && Interlocked.Exchange(ref _circuitBreakerTripped, 1) == 0)
        {
            SetAllSessionsKillSwitch(active: true);
            string detail = string.Create(
                CultureInfo.InvariantCulture,
                $"Tripped after {recentCount} hooked process crashes within 10s (latest PID={pid}, exitCode=0x{exitCode:X8}).");
            _onCircuitBreakerTripped(detail);

            (string? processName, ulong processStartKey) = _telemetryCollector.TryGetHookProcessContext(pid);
            _telemetryCollector.RecordSecuritySignal(
                new TelemetrySecuritySignal(
                    Sequence: 0,
                    TimestampUtc: DateTimeOffset.UtcNow,
                    SignalCode: "ApiHookCircuitBreakerTripped",
                    Category: "Integrity",
                    Severity: TelemetrySignalSeverity.High,
                    TrustLevel: TelemetryTrustLevel.GuestReported,
                    Score: 95,
                    Summary: "API hooking circuit breaker tripped after repeated target crashes; kill switch activated.",
                    Detail: detail,
                    ProcessName: processName,
                    ProcessId: pid,
                    ProcessStartKey: processStartKey,
                    Source: TelemetrySource.UserApiHook),
                isUrgent: true);

            if (_logger is not null)
            {
                HookRingConsumerLog.CircuitBreakerTripped(_logger, pid, exitCode, recentCount);
            }
        }
    }

    private (string? ProcessName, ulong ProcessStartKey) ResolveProcessContext(HookedProcessSession session)
    {
        (string? procName, ulong collectorStartKey) = _telemetryCollector.TryGetHookProcessContext(
            session.Pid,
            session.ProcessStartKey);
        ulong startKey = session.ProcessStartKey != 0ul ? session.ProcessStartKey : collectorStartKey;
        if (collectorStartKey != 0ul && session.ProcessStartKey == 0ul)
        {
            session.ProcessStartKey = collectorStartKey;
        }

        string? resolvedName = !string.IsNullOrWhiteSpace(session.ImageName)
            ? session.ImageName
            : procName;
        return (resolvedName, startKey);
    }

    private static bool IsSessionProcessExited(HookedProcessSession session, out uint exitCode)
    {
        exitCode = 0u;
        bool refAdded = false;
        try
        {
            session.ProcessHandle.DangerousAddRef(ref refAdded);
            nint handle = session.ProcessHandle.DangerousGetHandle();
            if (HookNative.WaitForSingleObject(handle, 0u) != HookNative.WaitObject0)
            {
                return false;
            }

            if (!HookNative.GetExitCodeProcess(handle, out exitCode))
            {
                exitCode = 0u;
            }

            return true;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
        finally
        {
            if (refAdded)
            {
                session.ProcessHandle.DangerousRelease();
            }
        }
    }

    private static void TrySetEvent(SafeKernelHandle eventHandle)
    {
        bool refAdded = false;
        try
        {
            eventHandle.DangerousAddRef(ref refAdded);
            _ = HookNative.SetEvent(eventHandle.DangerousGetHandle());
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            if (refAdded)
            {
                eventHandle.DangerousRelease();
            }
        }
    }

    private static string? DecodeBoundedUtf8(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return null;
        }

        int nullIdx = bytes.IndexOf((byte)0);
        ReadOnlySpan<byte> trimmed = nullIdx >= 0 ? bytes[..nullIdx] : bytes;
        if (trimmed.IsEmpty)
        {
            return null;
        }

        string text = Encoding.UTF8.GetString(trimmed);
        return string.IsNullOrWhiteSpace(text) ? null : text;
    }

    private static string? CombineArgumentsSummary(string? arg1, string? arg2)
    {
        if (!string.IsNullOrEmpty(arg1) && !string.IsNullOrEmpty(arg2))
        {
            return $"{arg1}, {arg2}";
        }

        return !string.IsNullOrEmpty(arg1) ? arg1 : arg2;
    }

    private static string? FormatCallerModule(uint trustTier, uint callerRva, string? detail)
    {
        if (trustTier == (uint)SvCallerTrustTier.UnbackedExec)
        {
            return "<unbacked>";
        }

        if (LooksLikeModuleBasename(detail))
        {
            return callerRva != 0u
                ? string.Create(CultureInfo.InvariantCulture, $"{detail}+0x{callerRva:X}")
                : detail;
        }

        return callerRva != 0u
            ? string.Create(CultureInfo.InvariantCulture, $"RVA+0x{callerRva:X}")
            : null;
    }

    private static bool LooksLikeModuleBasename(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Length > 64)
        {
            return false;
        }

        int dotIndex = candidate.IndexOf('.');
        if (dotIndex <= 0 || dotIndex >= candidate.Length - 1)
        {
            return false;
        }

        for (int i = 0; i < candidate.Length; i++)
        {
            char c = candidate[i];
            if (char.IsWhiteSpace(c) || c is '=' or ':' or ',' or '/' or '\\' or '<' or '>')
            {
                return false;
            }
        }

        return true;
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

internal static partial class HookRingConsumerLog
{
    [LoggerMessage(
        EventId = 6301,
        Level = LogLevel.Warning,
        Message = "Isolated tampered API hook ring for PID {Pid} at cursor {ReadCursor}.")]
    internal static partial void RingTampered(ILogger logger, int pid, ulong readCursor);

    [LoggerMessage(
        EventId = 6302,
        Level = LogLevel.Warning,
        Message = "API hook circuit breaker tripped after {CrashCount} crashes in 10s (latest PID={Pid}, ExitCode=0x{ExitCode:X8}).")]
    internal static partial void CircuitBreakerTripped(ILogger logger, int pid, uint exitCode, int crashCount);

    [LoggerMessage(
        EventId = 6303,
        Level = LogLevel.Warning,
        Message = "Rejected tampered ChildInjectSlot handoff from parent PID {ParentPid} targeting PID {ChildPid}: {Detail}")]
    internal static partial void ChildSlotTampered(ILogger logger, int parentPid, uint childPid, string detail);

    [LoggerMessage(
        EventId = 6304,
        Level = LogLevel.Warning,
        Message = "Skipped TLV v2 decoding for PID {Pid} due to GeneratedAbiHash mismatch (ring=0x{RingAbiHash:X16}, expected=0x{ExpectedAbiHash:X16}).")]
    internal static partial void AbiHashMismatch(ILogger logger, int pid, ulong ringAbiHash, ulong expectedAbiHash);

    [LoggerMessage(
        EventId = 6305,
        Level = LogLevel.Warning,
        Message = "Async child hook injection failed for parent PID {ParentPid} child PID {ChildPid}.")]
    internal static partial void ChildInjectWorkerFailed(ILogger logger, int parentPid, uint childPid, Exception exception);
}

file static class ChildInjectWorkerPump
{
    public static async Task RunAsync<TItem>(
        ChannelReader<TItem> reader,
        Action<TItem> handleItem)
    {
        await foreach (TItem item in reader.ReadAllAsync().ConfigureAwait(false))
        {
            handleItem(item);
        }
    }
}
