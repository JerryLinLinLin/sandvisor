using System.Runtime.InteropServices;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Hooks;

internal static class HookAbiConstants
{
    public const uint HookAbiVersion = 2u;
    public const uint ControlPageMagic = 0x8A3F1C92u;
    public const uint DataRingMagic = 0xB4D17E29u;
    public const uint BootstrapMagic = 0xE71A54C3u;

    public const int ControlPageSizeBytes = 4096;
    public const int DataRingHeaderSizeBytes = 4096;
    public const int MinRingCapacityBytes = 65536; // 64 KiB minimum (power of 2)
    public const int MaxRingCapacityBytes = 4194304; // 4 MiB maximum (power of 2)
    public const int DefaultRingCapacityBytes = 1048576; // 1 MiB (power of 2)
    public const int ChildDefaultRingCapacityBytes = 524288; // 512 KiB default child ring
    public const int ChildSteppedDownRingCapacityBytes = 262144; // 256 KiB stepped-down child ring
    public const int MaxRecordBytes = 2048;
    public const int MaxArgBytes = 512;
    public const int TlvMaxPayloadBytes = 1024;
    public const int MaxMemoryPayloadChunkBytes = 32768;
    public const int MaxMemoryPayloadRecordBytes = 36864;
    public const int MaxMemorySnapshotsPerProcess = 4;
    public const uint DefaultMaxMemorySnapshots = 8u;
    public const int MaxMemorySnapshotBytes = 16 * 1024 * 1024; // 16 MiB
    public const int MemorySnapshotRingSlots = 8;
    public const uint MaxSyncSnapshotTimeoutMs = 150u;
    public const uint DefaultHotApiRateCapPerSec = 64u;
    public const int BootstrapMaxPathChars = 260;
    public const int ChildInjectTimeoutMs = 1500;

    public const uint SnapFlagNone = 0u;
    public const uint SnapFlagSyncWait = 1u;
    public const uint SnapFlagResolveHandlePid = 2u;
    public const uint SnapFlagCheckBackingFile = 4u;

    public const uint CategoryMaskAll = 0x7FFFFFFFu;

    public const uint ControlFlagNone = 0u;
    public const uint ControlFlagEnableUser32Hook = 0x0001u;
    public const uint ControlFlagEnableSyscallInstrumentation = 0x0002u;
    public const uint ControlFlagEdgeWakeup = 0x0004u;
    public const uint BootstrapFlagNone = 0u;
    public const uint BootstrapFlagLateAttach = 0x0001u;

    public const uint NoisePolicyNone = 0u;
    public const uint NoisePolicySuppressSystemUi = 0x0001u;
    public const uint NoisePolicyRateLimitHotApis = 0x0002u;
    public const uint NoisePolicyDedupAmsi = 0x0004u;
    public const uint NoisePolicyDefault = NoisePolicySuppressSystemUi | NoisePolicyRateLimitHotApis | NoisePolicyDedupAmsi;

    public const ushort EventFlagNone = 0x0000;
    public const ushort EventFlagAntiRdpProbe = 0x0001;
    public const ushort EventFlagRootDeviceProbe = 0x0002;
    public const ushort EventFlagUnhookSuspicious = 0x0004;
    public const ushort EventFlagChildCreatedSuspended = 0x0008;
    public const ushort EventFlagChildInjectTimedOut = 0x0010;
    public const ushort EventFlagBadPointerRecovered = 0x0020;
    public const ushort EventFlagTruncated = 0x0040;
    public const ushort EventFlagTlsSecretCaptured = 0x0080;
    public const ushort EventFlagMemoryPayloadExtracted = 0x0100;
    public const ushort EventFlagRateLimited = 0x0200;
    public const ushort EventFlagTlvPayload = 0x0400;
}

internal enum SvHookProfileTier : uint
{
    Core = 0u,
    Balanced = 1u,
    Forensic = 2u,
}

internal enum SvCallerTrustTier : uint
{
    SystemUi = 0u,
    App = 1u,
    UnbackedExec = 2u,
}

internal enum SvRecordKind : ushort
{
    PadWrap = 1,
    ApiEvent = 2,
    MemoryPayload = 3,
    SecuritySignal = 4,
}

internal enum SvMemoryPayloadReason : uint
{
    RwToRxUnpack = 1u,
    RemotePeWrite = 2u,
    HollowedImage = 3u,
    HollowResumeDiff = 4u,
    GhostingImage = 5u,
    DotNetAssembly = 6u,
    AmsiFullScript = 7u,
    EarlyCascade = 8u,
}

internal enum SvSignalSeverity : ushort
{
    Info = 1,
    Low = 2,
    Medium = 3,
    High = 4,
    Critical = 5,
}

[StructLayout(LayoutKind.Explicit, Size = HookAbiConstants.ControlPageSizeBytes)]
internal unsafe struct SvControlPage
{
    [FieldOffset(0)] public uint Magic;
    [FieldOffset(4)] public uint Version;
    [FieldOffset(8)] public uint TargetPid;
    [FieldOffset(12)] public uint Flags;
    [FieldOffset(16)] public ulong ProcessStartKey;
    [FieldOffset(24)] public ulong ReadCursor;
    [FieldOffset(32)] public uint KillSwitch;
    [FieldOffset(36)] public uint EnabledCategoriesMask;
    [FieldOffset(40)] public uint LastInjectAckSeq;
    [FieldOffset(44)] public uint Reserved0;
    [FieldOffset(48)] public uint ProfileTier;
    [FieldOffset(52)] public uint NoisePolicyFlags;
    [FieldOffset(56)] public uint HotApiRateCapPerSec;
    [FieldOffset(60)] public uint MaxMemorySnapshots;
    [FieldOffset(64)] public ulong HookGroupDisableMask;
    [FieldOffset(72)] public uint SnapAckSeq;
    [FieldOffset(76)] public uint SnapCtrlReserved;
    [FieldOffset(80)] public fixed ulong SnapSlotClaimedSeq[HookAbiConstants.MemorySnapshotRingSlots];
    [FieldOffset(144)] public fixed ulong SnapSlotDoneSeq[HookAbiConstants.MemorySnapshotRingSlots];
    [FieldOffset(208)] public uint ConsumerSleeping;
}

[StructLayout(LayoutKind.Explicit, Size = 64)]
internal struct SvMemorySnapshotRequest
{
    [FieldOffset(0)] public ulong Seq;
    [FieldOffset(8)] public ulong BaseAddress;
    [FieldOffset(16)] public ulong RegionSize;
    [FieldOffset(24)] public ulong AuxHandle;
    [FieldOffset(32)] public uint TargetPid;
    [FieldOffset(36)] public uint Reason;
    [FieldOffset(40)] public uint Flags;
    [FieldOffset(44)] public uint CallerTid;
    [FieldOffset(48)] public ulong TimestampFileTime;
    [FieldOffset(56)] public ulong Reserved0;
}

[StructLayout(LayoutKind.Explicit, Size = HookAbiConstants.DataRingHeaderSizeBytes)]
internal struct SvDataRingHeader
{
    // Cache line 0: immutable metadata.
    [FieldOffset(0)] public uint Magic;
    [FieldOffset(4)] public uint Version;
    [FieldOffset(8)] public uint RingCapacity;
    [FieldOffset(12)] public uint TargetArch;
    [FieldOffset(40)] public ulong GeneratedAbiHash;

    // Cache line 1 (offset 64): producer MPSC hot counters.
    [FieldOffset(64)] public ulong WriteReserve;
    [FieldOffset(72)] public ulong CommittedSeq;
    [FieldOffset(80)] public ulong DroppedEvents;
    [FieldOffset(88)] public uint UnhookDetectedCount;
    [FieldOffset(92)] public int InitStatus;
    [FieldOffset(96)] public uint HooksInstalledCount;
    [FieldOffset(100)] public uint Reserved1;

    // Cache line 2 (offset 128): serialized ChildInjectSlot.
    [FieldOffset(128)] public uint ChildLock;
    [FieldOffset(132)] public uint ChildRequestSeq;
    [FieldOffset(136)] public uint ChildPid;
    [FieldOffset(140)] public uint ChildTid;
    [FieldOffset(144)] public uint ChildIsWow64;
    [FieldOffset(148)] public uint ChildFlags;
    [FieldOffset(152)] public ulong ChildProcessHandle;
    [FieldOffset(160)] public ulong ChildThreadHandle;

    // Cache line 3 (offset 192): 8-slot lock-free SvMemorySnapshotRing metadata.
    [FieldOffset(192)] public uint SnapHeadSeq;
    [FieldOffset(196)] public uint SnapAckSeq;
    [FieldOffset(200)] public uint SnapDropped;
    [FieldOffset(204)] public uint SnapReserved;

    // Cache lines 4..11 (offsets 256..767): 8 lock-free 64-byte snapshot request slots.
    [FieldOffset(256)] public SvMemorySnapshotRequest SnapSlot0;
    [FieldOffset(320)] public SvMemorySnapshotRequest SnapSlot1;
    [FieldOffset(384)] public SvMemorySnapshotRequest SnapSlot2;
    [FieldOffset(448)] public SvMemorySnapshotRequest SnapSlot3;
    [FieldOffset(512)] public SvMemorySnapshotRequest SnapSlot4;
    [FieldOffset(576)] public SvMemorySnapshotRequest SnapSlot5;
    [FieldOffset(640)] public SvMemorySnapshotRequest SnapSlot6;
    [FieldOffset(704)] public SvMemorySnapshotRequest SnapSlot7;
}

[StructLayout(LayoutKind.Explicit, Size = 24)]
internal struct SvRingRecordHeader
{
    [FieldOffset(0)] public uint TotalSize;
    [FieldOffset(4)] public ushort RecordKind;
    [FieldOffset(6)] public ushort HeaderFlags;
    [FieldOffset(8)] public ulong Sequence;
    [FieldOffset(16)] public ulong CommitPos;
}

[StructLayout(LayoutKind.Explicit, Size = 48)]
internal struct SvApiEventRecord
{
    [FieldOffset(0)] public ulong TimestampFileTime;
    [FieldOffset(8)] public uint Tid;
    [FieldOffset(12)] public uint ApiId;
    [FieldOffset(16)] public ushort Category;
    [FieldOffset(18)] public ushort EventFlags;
    [FieldOffset(20)] public int NtStatusOrRet;
    [FieldOffset(24)] public uint CallerTrustTier;
    [FieldOffset(28)] public uint CallerRva;
    [FieldOffset(32)] public ushort Arg1Len;
    [FieldOffset(34)] public ushort Arg2Len;
    [FieldOffset(36)] public ushort DetailLen;
    [FieldOffset(38)] public ushort Reserved;
    [FieldOffset(40)] public ulong AuxValue;
}

[StructLayout(LayoutKind.Explicit, Size = 48)]
internal struct SvMemoryPayloadRecord
{
    [FieldOffset(0)] public ulong TimestampFileTime;
    [FieldOffset(8)] public uint Tid;
    [FieldOffset(12)] public uint Reason;
    [FieldOffset(16)] public ulong BaseAddress;
    [FieldOffset(24)] public ulong RegionSize;
    [FieldOffset(32)] public uint CapturedBytes;
    [FieldOffset(36)] public uint TargetPid;
    [FieldOffset(40)] public uint CallerTrustTier;
    [FieldOffset(44)] public uint CallerRva;
}

[StructLayout(LayoutKind.Explicit, Size = 40)]
internal struct SvSecuritySignalRecord
{
    [FieldOffset(0)] public ulong TimestampFileTime;
    [FieldOffset(8)] public uint Tid;
    [FieldOffset(12)] public uint SignalCodeId;
    [FieldOffset(16)] public ushort Severity;
    [FieldOffset(18)] public ushort Score;
    [FieldOffset(20)] public uint CallerTrustTier;
    [FieldOffset(24)] public uint CallerRva;
    [FieldOffset(28)] public ushort DetailLen;
    [FieldOffset(30)] public ushort Reserved;
    [FieldOffset(32)] public ulong AuxValue;
}

[StructLayout(LayoutKind.Explicit, Size = 640)]
internal unsafe struct SvBootstrapBlock
{
    [FieldOffset(0)] public uint Magic;
    [FieldOffset(4)] public uint Version;
    [FieldOffset(8)] public uint StructSize;
    [FieldOffset(12)] public uint InitFlags;
    [FieldOffset(16)] public ulong ControlSectionHandle;
    [FieldOffset(24)] public ulong DataSectionHandle;
    [FieldOffset(32)] public ulong DataReadyEventHandle;
    [FieldOffset(40)] public ulong InjectAckEventHandle;
    [FieldOffset(48)] public ulong FnLdrLoadDll;
    [FieldOffset(56)] public ulong FnLdrGetProcedureAddress;
    [FieldOffset(64)] public ulong OutModuleBase;
    [FieldOffset(72)] public int OutStatus;
    [FieldOffset(76)] public uint DllPathLengthBytes;
    [FieldOffset(80)] public ulong SelfStubBase;
    [FieldOffset(88)] public fixed byte ReservedPad[24];
    [FieldOffset(112)] public fixed ushort DllPathBuf[HookAbiConstants.BootstrapMaxPathChars];
    [FieldOffset(632)] public uint ReservedTail;
}

internal static unsafe class HookAbiMetadata
{
    static HookAbiMetadata()
    {
        VerifyStructLayouts();
    }

    public static void VerifyStructLayouts()
    {
        if (sizeof(SvControlPage) != HookAbiConstants.ControlPageSizeBytes)
        {
            throw new InvalidOperationException($"SvControlPage size mismatch: {sizeof(SvControlPage)}.");
        }

        if (sizeof(SvDataRingHeader) != HookAbiConstants.DataRingHeaderSizeBytes)
        {
            throw new InvalidOperationException($"SvDataRingHeader size mismatch: {sizeof(SvDataRingHeader)}.");
        }

        if (sizeof(SvMemorySnapshotRequest) != 64)
        {
            throw new InvalidOperationException($"SvMemorySnapshotRequest size mismatch: {sizeof(SvMemorySnapshotRequest)}.");
        }

        if (sizeof(SvRingRecordHeader) != 24)
        {
            throw new InvalidOperationException($"SvRingRecordHeader size mismatch: {sizeof(SvRingRecordHeader)}.");
        }

        if (sizeof(SvApiEventRecord) != 48)
        {
            throw new InvalidOperationException($"SvApiEventRecord size mismatch: {sizeof(SvApiEventRecord)}.");
        }

        if (sizeof(SvMemoryPayloadRecord) != 48)
        {
            throw new InvalidOperationException($"SvMemoryPayloadRecord size mismatch: {sizeof(SvMemoryPayloadRecord)}.");
        }

        if (sizeof(SvSecuritySignalRecord) != 40)
        {
            throw new InvalidOperationException($"SvSecuritySignalRecord size mismatch: {sizeof(SvSecuritySignalRecord)}.");
        }

        if (sizeof(SvBootstrapBlock) != 640)
        {
            throw new InvalidOperationException($"SvBootstrapBlock size mismatch: {sizeof(SvBootstrapBlock)}.");
        }

        SvControlPage ctrl = default;
        if ((byte*)&ctrl.ReadCursor - (byte*)&ctrl != 24
            || (byte*)&ctrl.KillSwitch - (byte*)&ctrl != 32
            || (byte*)&ctrl.LastInjectAckSeq - (byte*)&ctrl != 40
            || (byte*)&ctrl.ProfileTier - (byte*)&ctrl != 48
            || (byte*)&ctrl.NoisePolicyFlags - (byte*)&ctrl != 52
            || (byte*)&ctrl.HotApiRateCapPerSec - (byte*)&ctrl != 56
            || (byte*)&ctrl.MaxMemorySnapshots - (byte*)&ctrl != 60
            || (byte*)&ctrl.HookGroupDisableMask - (byte*)&ctrl != 64
            || (byte*)&ctrl.SnapAckSeq - (byte*)&ctrl != 72
            || (byte*)ctrl.SnapSlotClaimedSeq - (byte*)&ctrl != 80
            || (byte*)ctrl.SnapSlotDoneSeq - (byte*)&ctrl != 144
            || (byte*)&ctrl.ConsumerSleeping - (byte*)&ctrl != 208)
        {
            throw new InvalidOperationException("SvControlPage field offset mismatch.");
        }

        SvMemorySnapshotRequest snap = default;
        if ((byte*)&snap.BaseAddress - (byte*)&snap != 8
            || (byte*)&snap.RegionSize - (byte*)&snap != 16
            || (byte*)&snap.AuxHandle - (byte*)&snap != 24
            || (byte*)&snap.TargetPid - (byte*)&snap != 32
            || (byte*)&snap.TimestampFileTime - (byte*)&snap != 48
            || (byte*)&snap.Reserved0 - (byte*)&snap != 56)
        {
            throw new InvalidOperationException("SvMemorySnapshotRequest field offset mismatch.");
        }

        SvDataRingHeader hdr = default;
        if ((byte*)&hdr.GeneratedAbiHash - (byte*)&hdr != 40
            || (byte*)&hdr.WriteReserve - (byte*)&hdr != 64
            || (byte*)&hdr.ChildLock - (byte*)&hdr != 128
            || (byte*)&hdr.ChildProcessHandle - (byte*)&hdr != 152
            || (byte*)&hdr.SnapHeadSeq - (byte*)&hdr != 192
            || (byte*)&hdr.SnapAckSeq - (byte*)&hdr != 196
            || (byte*)&hdr.SnapDropped - (byte*)&hdr != 200
            || (byte*)&hdr.SnapSlot0 - (byte*)&hdr != 256
            || (byte*)&hdr.SnapSlot7 - (byte*)&hdr != 704)
        {
            throw new InvalidOperationException("SvDataRingHeader field offset mismatch.");
        }

        SvBootstrapBlock blk = default;
        if ((byte*)&blk.ControlSectionHandle - (byte*)&blk != 16
            || (byte*)&blk.FnLdrLoadDll - (byte*)&blk != 48
            || (byte*)&blk.OutModuleBase - (byte*)&blk != 64
            || (byte*)&blk.SelfStubBase - (byte*)&blk != 80
            || blk.ReservedPad - (byte*)&blk != 88
            || (byte*)blk.DllPathBuf - (byte*)&blk != 112)
        {
            throw new InvalidOperationException("SvBootstrapBlock field offset mismatch.");
        }
    }

    public static string FormatCategory(SvApiCategory category)
    {
        return HookMetadataGenerated.FormatCategory(category);
    }

    public static TelemetrySignalSeverity MapSignalSeverity(SvSignalSeverity severity)
    {
        return severity switch
        {
            SvSignalSeverity.Info => TelemetrySignalSeverity.Info,
            SvSignalSeverity.Low => TelemetrySignalSeverity.Low,
            SvSignalSeverity.Medium => TelemetrySignalSeverity.Medium,
            SvSignalSeverity.High => TelemetrySignalSeverity.High,
            SvSignalSeverity.Critical => TelemetrySignalSeverity.Critical,
            _ => TelemetrySignalSeverity.Info,
        };
    }

    public static (string Tag, string DisplayName) FormatMemoryPayloadReason(SvMemoryPayloadReason reason)
    {
        return reason switch
        {
            SvMemoryPayloadReason.RwToRxUnpack => ("rw2rx", "RW-to-RX Unpack"),
            SvMemoryPayloadReason.RemotePeWrite => ("remotepe", "Remote PE Write"),
            SvMemoryPayloadReason.HollowedImage => ("hollowed", "Process Hollowing Image"),
            SvMemoryPayloadReason.HollowResumeDiff => ("hollowdiff", "Hollowed Resume Image"),
            SvMemoryPayloadReason.GhostingImage => ("ghosting", "Process Ghosting Image"),
            SvMemoryPayloadReason.DotNetAssembly => ("dotnetpe", ".NET In-Memory Assembly"),
            SvMemoryPayloadReason.AmsiFullScript => ("amsi", "AMSI Full Script"),
            SvMemoryPayloadReason.EarlyCascade => ("earlycascade", "Early Cascade Payload"),
            _ => ("memcap", "Memory Payload"),
        };
    }

    public static SvMemorySnapshotRequest* GetSnapshotSlot(SvDataRingHeader* header, int index)
    {
        if (header is null || (uint)index >= HookAbiConstants.MemorySnapshotRingSlots)
        {
            return null;
        }

        return (&header->SnapSlot0) + index;
    }

    public static (string ApiName, string ModuleName) ResolveApiMetadata(SvApiId apiId)
    {
        return HookMetadataGenerated.ResolveApiMetadata((uint)apiId);
    }

    public static (string SignalCode, string Category, string DefaultSummary) ResolveSignalMetadata(
        SvSignalCode signalCode)
    {
        return HookMetadataGenerated.ResolveSignalMetadata((uint)signalCode);
    }
}
