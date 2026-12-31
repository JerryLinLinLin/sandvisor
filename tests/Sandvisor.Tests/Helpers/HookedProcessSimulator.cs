using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Interop;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.Services;
using Xunit;

namespace Sandvisor.Tests.Helpers;

/// <summary>
/// Plays the part of the hook DLL in one process: it writes records into a real shared ring, and a real
/// <see cref="HookRingConsumer"/> reads them on its own thread.
/// </summary>
internal sealed unsafe class HookedProcessSimulator : IDisposable
{
    public const uint SameAccess = 0x2u;
    public const uint CloseSource = 0x1u;

    private readonly SafeMappedSectionViewHandle _ringWriterView;
    private readonly SafeKernelHandle _dataReadyEvent;
    private readonly HookedProcessSession _session;
    private readonly SvDataRingHeader* _ring;
    private long _fastDrainBeforeDrop = -1L;

    public HookedProcessSimulator(
        HookRingConsumer consumer,
        int pid,
        bool isWow64 = false,
        ulong processStartKey = 0ul,
        SafeKernelHandle? process = null)
    {
        Pid = pid;
        long controlBytes = HookAbiConstants.ControlPageSizeBytes;
        long ringBytes = HookAbiConstants.DataRingHeaderSizeBytes + HookAbiConstants.MinRingCapacityBytes;
        SafeKernelHandle controlSection = CreateSection(controlBytes);
        SafeKernelHandle ringSection = CreateSection(ringBytes);
        SafeMappedSectionViewHandle controlView = MapView(controlSection, controlBytes, HookNative.PageReadWrite);
        _ringWriterView = MapView(ringSection, ringBytes, HookNative.PageReadWrite);
        _ring = (SvDataRingHeader*)_ringWriterView.DangerousGetHandle();
        HookTestPayloads.InitializeSnapshotTestSharedMemory(
            controlView.DangerousGetHandle(),
            _ringWriterView.DangerousGetHandle(),
            (uint)pid);
        _ring->GeneratedAbiHash = HookMetadataGenerated.GeneratedAbiHash;

        _dataReadyEvent = new SafeKernelHandle(HookNative.CreateEventW(nint.Zero, false, false, null), ownsHandle: true);
        _session = new HookedProcessSession(
            pid,
            isWow64,
            processStartKey,
            HookAbiConstants.MinRingCapacityBytes,
            process ?? DuplicateProcess(HookNative.CurrentProcessPseudoHandle),
            controlSection,
            ringSection,
            _dataReadyEvent,
            new SafeKernelHandle(HookNative.CreateEventW(nint.Zero, false, false, null), ownsHandle: true),
            controlView,
            MapView(ringSection, ringBytes, HookNative.PageReadOnly));
        consumer.RegisterSession(_session);
    }

    public int Pid { get; }

    public static HookRingConsumer CreateConsumer(KernelTelemetryCollector collector, string stagingDirectory) =>
        new(
            collector,
            new ApiHookInjector(
                new HookBinaryStager(stagingDirectory, localFallbackDirectory: null, NullLogger.Instance),
                NullLogger.Instance),
            canInjectNewProcesses: () => false,
            onCircuitBreakerTripped: static _ => { });

    public void Initialized(DateTimeOffset at) =>
        Api(SvApiId.HookInitialized, at, status: 0, aux: 0ul, SvCallerTrustTier.SystemUi, payload: []);

    public void OpenProcess(DateTimeOffset at, int targetPid, uint access, uint status = 0u) =>
        Api(
            SvApiId.NtOpenProcess,
            at,
            unchecked((int)status),
            ((ulong)(uint)targetPid << 32) | access,
            SvCallerTrustTier.App,
            HookTestPayloads.BuildTlv(w =>
            {
                HookTestPayloads.WriteU32(w, 0, (uint)targetPid);
                HookTestPayloads.WriteU32(w, 1, access);
            }));

    public void DuplicateHandle(
        DateTimeOffset at,
        int sourcePid,
        ulong sourceHandle,
        int targetPid,
        uint access,
        uint options,
        SvCallerTrustTier tier = SvCallerTrustTier.App,
        uint status = 0u,
        uint? repeat = null,
        bool raisesOwnHandle = false,
        int raisedPid = 0) =>
        Api(
            SvApiId.NtDuplicateObject,
            at,
            unchecked((int)status),
            ((ulong)(uint)raisedPid << 32) | access,
            tier,
            HookTestPayloads.BuildTlv(w =>
            {
                HookTestPayloads.WriteHandlePid(w, 0, 0x1A4ul, (uint)sourcePid);
                HookTestPayloads.WritePtr(w, 1, sourceHandle);
                HookTestPayloads.WriteHandlePid(w, 2, ulong.MaxValue, (uint)targetPid);
                HookTestPayloads.WriteU32(w, 3, access);
                HookTestPayloads.WriteU32(w, 4, options);
                if (repeat is { } count)
                {
                    HookTestPayloads.WriteU32(w, 5, count);
                }

                if (raisesOwnHandle)
                {
                    HookTestPayloads.WriteU32(w, 6, 1u);
                }
            }));

    /// <summary>Opens a registry key. The name can be relative to a key that is open already, or cut off.</summary>
    public void OpenKey(DateTimeOffset at, string name, uint access, uint status = 0u, bool isCutOff = false) =>
        Api(
            SvApiId.NtOpenKeyEx,
            at,
            unchecked((int)status),
            access,
            SvCallerTrustTier.App,
            Encoding.UTF8.GetBytes(name),
            isTlv: false,
            isCutOff ? HookAbiConstants.EventFlagTruncated : (ushort)0);

    /// <summary>
    /// MiniDumpWriteDump for another process: the call itself, then the signal. <paramref name="handlePid"/> is the
    /// process the handle belongs to, or 0 when the hook could not tell. The signal has a text when that does not
    /// confirm <paramref name="claimedPid"/>, the process the caller named.
    /// </summary>
    public void WriteMiniDump(
        DateTimeOffset at,
        int handlePid,
        SvCallerTrustTier tier = SvCallerTrustTier.App,
        int? claimedPid = null)
    {
        ulong aux = (ulong)(uint)handlePid << 32;
        int shownPid = handlePid != 0 ? handlePid : claimedPid ?? 0;
        Api(
            SvApiId.MiniDumpWriteDump,
            at,
            status: 1,
            aux,
            tier,
            HookTestPayloads.BuildTlv(w => HookTestPayloads.WriteU32(w, 0, (uint)shownPid)));
        bool isConfirmed = handlePid != 0 && (claimedPid is null || claimedPid == handlePid);
        Signal(
            SvSignalCode.CredentialDump, at, aux, tier, isConfirmed ? string.Empty : "Handle does not confirm the process");
    }

    public void Signal(
        SvSignalCode code,
        DateTimeOffset at,
        ulong aux = 0ul,
        SvCallerTrustTier tier = SvCallerTrustTier.SystemUi,
        string detail = "",
        uint rva = 0u)
    {
        byte[] detailBytes = Encoding.UTF8.GetBytes(detail);
        SvSecuritySignalRecord record = default;
        record.TimestampFileTime = (ulong)at.ToFileTime();
        record.SignalCodeId = (uint)code;
        record.Severity = (ushort)SvSignalSeverity.High;
        record.Score = 80;
        record.CallerTrustTier = (uint)tier;
        record.CallerRva = rva;
        record.DetailLen = (ushort)detailBytes.Length;
        record.AuxValue = aux;
        Append(
            SvRecordKind.SecuritySignal,
            MemoryMarshal.AsBytes(new ReadOnlySpan<SvSecuritySignalRecord>(in record)),
            detailBytes);
    }

    /// <summary>Announces a new child process, as the hook DLL does before it lets the child run.</summary>
    public void StartChild(int childPid)
    {
        const uint Request = 2u;
        _ring->ChildPid = (uint)childPid;
        _ring->ChildTid = 4u;
        Volatile.Write(ref _ring->ChildLock, 1u);
        Volatile.Write(ref _ring->ChildRequestSeq, Request);
        _ = HookNative.SetEvent(_dataReadyEvent.DangerousGetHandle());

        SvControlPage* control = _session.ControlPage;
        Assert.True(
            SpinWait.SpinUntil(() => Volatile.Read(ref control->LastInjectAckSeq) == Request, TimeSpan.FromSeconds(10)),
            "The ring consumer did not answer the announced child process.");
    }

    /// <summary>Counts one record as lost, as the hook DLL does when the ring is full.</summary>
    public void DropRecord()
    {
        _fastDrainBeforeDrop = _session.FastDrainUntilTimestamp;
        _ = Interlocked.Increment(ref _ring->DroppedEvents);
        _ = HookNative.SetEvent(_dataReadyEvent.DangerousGetHandle());
    }

    /// <summary>Waits until the consumer has handled every record written so far, and every lost one.</summary>
    public void WaitUntilRead()
    {
        SvControlPage* control = _session.ControlPage;
        Assert.True(
            SpinWait.SpinUntil(
                () => Volatile.Read(ref control->ReadCursor) == Volatile.Read(ref _ring->WriteReserve)
                    && _session.LastReportedDroppedEvents == Volatile.Read(ref _ring->DroppedEvents)
                    // The consumer counts a loss before it acts on it, and starts to drain faster afterwards.
                    && _session.FastDrainUntilTimestamp > _fastDrainBeforeDrop,
                TimeSpan.FromSeconds(10)),
            "The ring consumer did not read the simulated hook records.");
    }

    public void Dispose() => _ringWriterView.Dispose();

    public void Api(
        SvApiId api,
        DateTimeOffset at,
        int status,
        ulong aux,
        SvCallerTrustTier tier,
        ReadOnlySpan<byte> payload,
        bool isTlv = true,
        ushort flags = 0)
    {
        SvApiEventRecord record = default;
        record.TimestampFileTime = (ulong)at.ToFileTime();
        record.Tid = 1u;
        record.ApiId = (uint)api;
        record.Category = (ushort)SvApiCategory.Process;
        record.EventFlags = isTlv && !payload.IsEmpty ? (ushort)(flags | HookAbiConstants.EventFlagTlvPayload) : flags;
        record.NtStatusOrRet = status;
        record.CallerTrustTier = (uint)tier;
        record.Arg1Len = (ushort)payload.Length;
        record.AuxValue = aux;
        Append(SvRecordKind.ApiEvent, MemoryMarshal.AsBytes(new ReadOnlySpan<SvApiEventRecord>(in record)), payload);
    }

    private void Append(SvRecordKind kind, ReadOnlySpan<byte> body, ReadOnlySpan<byte> payload)
    {
        int headerSize = sizeof(SvRingRecordHeader);
        int size = (headerSize + body.Length + payload.Length + 7) & ~7;
        ulong position = _ring->WriteReserve;
        Assert.True(position + (ulong)size <= HookAbiConstants.MinRingCapacityBytes, "The simulated ring is full.");

        byte* destination = (byte*)_ring + HookAbiConstants.DataRingHeaderSizeBytes + position;
        body.CopyTo(new Span<byte>(destination + headerSize, body.Length));
        payload.CopyTo(new Span<byte>(destination + headerSize + body.Length, payload.Length));
        SvRingRecordHeader* header = (SvRingRecordHeader*)destination;
        header->TotalSize = (uint)size;
        header->RecordKind = (ushort)kind;
        Volatile.Write(ref header->CommitPos, position + 1ul);
        Volatile.Write(ref _ring->WriteReserve, position + (ulong)size);
        _ = HookNative.SetEvent(_dataReadyEvent.DangerousGetHandle());
    }

    private static SafeKernelHandle CreateSection(long bytes)
    {
        Assert.True(HookNative.NtCreateSection(
            out nint section,
            HookNative.SectionAllAccess,
            nint.Zero,
            ref bytes,
            HookNative.PageReadWrite,
            HookNative.SecCommit,
            nint.Zero) >= 0);
        return new SafeKernelHandle(section, ownsHandle: true);
    }

    private static SafeMappedSectionViewHandle MapView(SafeKernelHandle section, long bytes, uint protection)
    {
        nint view = nint.Zero;
        nuint size = (nuint)bytes;
        Assert.True(HookNative.NtMapViewOfSection(
            section.DangerousGetHandle(),
            HookNative.CurrentProcessPseudoHandle,
            ref view,
            nuint.Zero,
            nuint.Zero,
            nint.Zero,
            ref size,
            HookNative.ViewUnmap,
            0u,
            protection) >= 0);
        return new SafeMappedSectionViewHandle(view);
    }

    public static SafeKernelHandle DuplicateProcess(
        nint source, uint access = HookNative.ProcessQueryLimitedInformation | HookNative.Synchronize)
    {
        Assert.True(HookNative.DuplicateHandle(
            HookNative.CurrentProcessPseudoHandle,
            source,
            HookNative.CurrentProcessPseudoHandle,
            out nint process,
            access,
            inheritHandle: false,
            0u));
        return new SafeKernelHandle(process, ownsHandle: true);
    }
}
