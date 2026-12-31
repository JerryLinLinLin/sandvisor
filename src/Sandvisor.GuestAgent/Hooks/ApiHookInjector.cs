using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.GuestAgent.Services;

namespace Sandvisor.GuestAgent.Hooks;

internal enum HookInjectionStatus
{
    Injected = 0,
    Skipped = 1,
    Failed = 2,
}

internal readonly record struct HookInjectionResult(
    HookInjectionStatus Status,
    HookedProcessSession? Session,
    string? Reason);

internal sealed unsafe class HookedProcessSession : IDisposable
{
    private readonly SafeKernelHandle _processHandle;
    private readonly SafeKernelHandle _controlSectionHandle;
    private readonly SafeKernelHandle _dataSectionHandle;
    private readonly SafeKernelHandle _dataReadyEventHandle;
    private readonly SafeKernelHandle _injectAckEventHandle;
    private readonly SafeMappedSectionViewHandle _controlViewHandle;
    private readonly SafeMappedSectionViewHandle _dataViewHandle;
    private readonly HookKernelWaitHandle _dataReadyWaitHandle;
    private readonly HookKernelWaitHandle _processExitWaitHandle;

    private RegisteredWaitHandle? _registeredDataWait;
    private RegisteredWaitHandle? _registeredExitWait;
    private int _refCount = 1;
    private int _disposed;

    public HookedProcessSession(
        int pid,
        bool isWow64,
        ulong processStartKey,
        uint ringCapacity,
        SafeKernelHandle processHandle,
        SafeKernelHandle controlSectionHandle,
        SafeKernelHandle dataSectionHandle,
        SafeKernelHandle dataReadyEventHandle,
        SafeKernelHandle injectAckEventHandle,
        SafeMappedSectionViewHandle controlViewHandle,
        SafeMappedSectionViewHandle dataViewHandle,
        string? imageName = null)
    {
        Pid = pid;
        IsWow64 = isWow64;
        RingCapacity = ringCapacity;
        ImageName = string.IsNullOrWhiteSpace(imageName) ? null : imageName;
        ProcessStartKey = processStartKey;
        Evidence = new HookEvidence(isWow64, GuestTokenHelpers.MayRunAsSystem(processHandle));

        _processHandle = processHandle;
        _controlSectionHandle = controlSectionHandle;
        _dataSectionHandle = dataSectionHandle;
        _dataReadyEventHandle = dataReadyEventHandle;
        _injectAckEventHandle = injectAckEventHandle;
        _controlViewHandle = controlViewHandle;
        _dataViewHandle = dataViewHandle;

        _dataReadyWaitHandle = new HookKernelWaitHandle(_dataReadyEventHandle);
        _processExitWaitHandle = new HookKernelWaitHandle(_processHandle);
    }

    public int Pid { get; }

    public bool IsWow64 { get; }

    public ulong ProcessStartKey { get; set; }

    public string? ImageName { get; }

    public uint RingCapacity { get; }

    public ulong ReadCursor { get; set; }

    public ulong LastReportedDroppedEvents { get; set; }

    public uint LastChildSeqDispatched { get; set; }

    public uint LastSnapHeadSeqObserved { get; set; }

    public int SnapshotAttemptCount { get; set; }

    public long FastDrainUntilTimestamp { get; set; }

    public bool IsTampered { get; set; }

    public bool AbiHashMismatchLogged { get; set; }

    public HookEvidence Evidence { get; }

    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public SafeKernelHandle ProcessHandle => _processHandle;

    public SafeKernelHandle InjectAckEventHandle => _injectAckEventHandle;

    public WaitHandle DataReadyWaitHandle => _dataReadyWaitHandle;

    public WaitHandle ProcessExitWaitHandle => _processExitWaitHandle;

    public SvControlPage* ControlPage => (SvControlPage*)_controlViewHandle.DangerousGetHandle();

    public SvDataRingHeader* DataRingHeader => (SvDataRingHeader*)_dataViewHandle.DangerousGetHandle();

    public byte* RingPayloadBase =>
        ((byte*)_dataViewHandle.DangerousGetHandle()) + HookAbiConstants.DataRingHeaderSizeBytes;

    public void AttachRegisteredWaits(RegisteredWaitHandle dataWait, RegisteredWaitHandle exitWait)
    {
        _registeredDataWait = dataWait;
        _registeredExitWait = exitWait;
        if (Volatile.Read(ref _disposed) != 0)
        {
            UnregisterWaitSynchronously(Interlocked.Exchange(ref _registeredDataWait, null));
            UnregisterWaitSynchronously(Interlocked.Exchange(ref _registeredExitWait, null));
        }
    }

    public void SetKillSwitch(bool active)
    {
        if (Volatile.Read(ref _disposed) != 0 || _controlViewHandle.IsInvalid || _controlViewHandle.IsClosed)
        {
            return;
        }

        SvControlPage* ctrl = ControlPage;
        if (ctrl is not null)
        {
            Thread.MemoryBarrier();
            Volatile.Write(ref ctrl->KillSwitch, active ? 1u : 0u);
        }
    }

    public bool TryAddRef()
    {
        while (true)
        {
            int current = Volatile.Read(ref _refCount);
            if (current <= 0)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    public void ReleaseRef()
    {
        if (Interlocked.Decrement(ref _refCount) == 0)
        {
            ReleaseHandlesCore();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        // Flip KillSwitch before unmapping so any still-running target process transitions cleanly
        // to zero-overhead pass-through.
        SvControlPage* ctrl = !_controlViewHandle.IsInvalid && !_controlViewHandle.IsClosed
            ? (SvControlPage*)_controlViewHandle.DangerousGetHandle()
            : null;
        if (ctrl is not null)
        {
            Thread.MemoryBarrier();
            Volatile.Write(ref ctrl->KillSwitch, 1u);
        }

        // Synchronously unregister ThreadPool wait registrations BEFORE releasing the owner ref
        // so WaitForMultipleObjects never observes a closed handle.
        RegisteredWaitHandle? dataWait = Interlocked.Exchange(ref _registeredDataWait, null);
        UnregisterWaitSynchronously(dataWait);

        RegisteredWaitHandle? exitWait = Interlocked.Exchange(ref _registeredExitWait, null);
        UnregisterWaitSynchronously(exitWait);

        ReleaseRef();
    }

    private void ReleaseHandlesCore()
    {
        _dataReadyWaitHandle.Dispose();
        _processExitWaitHandle.Dispose();
        _dataViewHandle.Dispose();
        _controlViewHandle.Dispose();
        _injectAckEventHandle.Dispose();
        _dataReadyEventHandle.Dispose();
        _dataSectionHandle.Dispose();
        _controlSectionHandle.Dispose();
        _processHandle.Dispose();
    }

    private static void UnregisterWaitSynchronously(RegisteredWaitHandle? waitHandle)
    {
        if (waitHandle is null)
        {
            return;
        }

        using var waitDone = new ManualResetEvent(initialState: false);
        if (waitHandle.Unregister(waitDone))
        {
            _ = waitDone.WaitOne(millisecondsTimeout: 2000);
        }
    }
}

/// <summary>
/// Production Native AOT port of the verified <c>Sandvisor.Hook</c> x64 &amp; x86 WoW64 Early-Bird APC
/// injector: enforces ACG/CIG/AppContainer/PPL Fail-Open checks, maps <c>DataRing</c> strictly
/// <c>PAGE_READONLY</c> in GuestAgent, allocates <c>W^X</c> (<c>RW -&gt; RX</c>) 3-arg APC bootstrap
/// stubs registered with <c>SetProcessValidCallTargets</c>, and queues APC without calling
/// <c>ResumeThread</c>.
/// </summary>
internal sealed unsafe class ApiHookInjector
{
    private const uint DynamicCodeProhibitBit = 0x00000001u;
    private const uint BinarySignatureMicrosoftOrStoreMask = 0x00000003u;
    private const byte PsProtectedTypeMask = 0x07;
    private const int HighSessionCountStepDownThreshold = 48;

    private static readonly Lock s_wow64ExportCacheLock = new();
    private static uint s_cachedWow64LdrLoadDllRva;
    private static uint s_cachedWow64LdrGetProcRva;
    private static bool s_wow64ExportCacheResolved;

    private readonly HookBinaryStager _stager;
    private readonly ILogger? _logger;

    public ApiHookInjector(HookBinaryStager stager, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(stager);
        _stager = stager;
        _logger = logger;
        HookAbiMetadata.VerifyStructLayouts();
    }

    public HookInjectionResult TryInjectSuspendedProcess(
        int pid,
        nint processHandle,
        nint threadHandle,
        uint enabledCategoriesMask = HookAbiConstants.CategoryMaskAll,
        bool isRootProcess = true,
        int activeSessionCount = 0)
    {
        if (pid <= 4
            || pid == Environment.ProcessId
            || processHandle == nint.Zero
            || threadHandle == nint.Zero)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "InvalidOrSelfTarget");
        }

        return InjectProcessCore(
            pid,
            processHandle,
            threadHandle,
            useRemoteThread: false,
            enabledCategoriesMask,
            isRootProcess,
            activeSessionCount);
    }

    public HookInjectionResult TryAttachRunningProcess(
        int pid,
        nint processHandle,
        uint enabledCategoriesMask = HookAbiConstants.CategoryMaskAll,
        bool isRootProcess = false,
        int activeSessionCount = 0)
    {
        if (pid <= 4
            || pid == Environment.ProcessId
            || processHandle == nint.Zero)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "InvalidOrSelfTarget");
        }

        if (!HookNative.GetExitCodeProcess(processHandle, out uint exitCode)
            || exitCode != HookNative.StillActiveExitCode)
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ProcessNotAlive");
        }

        return InjectProcessCore(
            pid,
            processHandle,
            threadHandle: nint.Zero,
            useRemoteThread: true,
            enabledCategoriesMask,
            isRootProcess,
            activeSessionCount);
    }

    private HookInjectionResult InjectProcessCore(
        int pid,
        nint processHandle,
        nint threadHandle,
        bool useRemoteThread,
        uint enabledCategoriesMask,
        bool isRootProcess,
        int activeSessionCount)
    {
        if (ShouldFailOpenSkip(processHandle, out string skipReason))
        {
            if (_logger is not null)
            {
                ApiHookInjectorLog.SkippedTarget(_logger, pid, skipReason);
            }

            return new HookInjectionResult(HookInjectionStatus.Skipped, null, skipReason);
        }

        bool isWow64 = IsTargetWow64(processHandle);
        if (useRemoteThread && !IsTargetProcessLoaderInitialized(processHandle, isWow64))
        {
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "ProcessNotYetInitialized");
        }

        if (!_stager.TryGetHookDllPath(isWow64, out string dllPath))
        {
            return new HookInjectionResult(
                HookInjectionStatus.Skipped,
                null,
                isWow64 ? "HookX86DllNotStaged" : "HookX64DllNotStaged");
        }

        if (!ResolveTargetNtdllExports(processHandle, isWow64, out ulong fnLdrLoadDll, out ulong fnLdrGetProc))
        {
            if (_logger is not null)
            {
                ApiHookInjectorLog.InjectionFailed(_logger, pid, isWow64, "ResolveTargetNtdllExports failed");
            }

            return new HookInjectionResult(HookInjectionStatus.Failed, null, "ResolveTargetNtdllExportsFailed");
        }

        // 1. Allocate remote W^X bootstrap stub (RW -> write -> RX) FIRST so ACG or memory policy
        //    restrictions fail open cleanly before creating sections or handles.
        //    For 32-bit WoW64 targets, constrain allocations below 2 GiB (0x7FFF_FFFF bitmask)
        //    so 64-bit -> 32-bit pointer truncation can never fault the target.
        nuint allocZeroBits = isWow64 ? (nuint)0x7FFF_FFFFu : nuint.Zero;
        nint remoteStub = nint.Zero;
        nuint stubRegionSize = 4096;
        int ntStatus = HookNative.NtAllocateVirtualMemory(
            processHandle,
            ref remoteStub,
            allocZeroBits,
            ref stubRegionSize,
            HookNative.MemReserve | HookNative.MemCommit,
            HookNative.PageReadWrite);
        if (ntStatus < 0 || remoteStub == nint.Zero)
        {
            return ntStatus is HookNative.StatusDynamicCodeBlocked or HookNative.StatusAccessDenied
                ? new HookInjectionResult(HookInjectionStatus.Skipped, null, "DynamicCodeBlockedAlloc")
                : new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtAllocateVirtualMemory(stub)=0x{unchecked((uint)ntStatus):X8}");
        }

        if (isWow64 && unchecked((ulong)(long)remoteStub) > 0xFFFF_0000ul)
        {
            TryFreeRemoteMemory(processHandle, remoteStub);
            return new HookInjectionResult(HookInjectionStatus.Skipped, null, "Wow64AddressAbove4GiB");
        }

        Span<byte> stubCode = stackalloc byte[256];
        int stubLen = isWow64
            ? BuildBootstrapStubX86(stubCode, stackCleanupBytes: useRemoteThread ? (byte)0x04 : (byte)0x0C)
            : BuildApcBootstrapStubX64(stubCode);

        nint remoteBlock = nint.Zero;
        nint remoteCtrlSec = nint.Zero;
        nint remoteDataSec = nint.Zero;
        nint remoteReadyEvt = nint.Zero;
        nint remoteAckEvt = nint.Zero;

        SafeKernelHandle? ctrlSecHandle = null;
        SafeKernelHandle? dataSecHandle = null;
        SafeKernelHandle? readyEvtHandle = null;
        SafeKernelHandle? ackEvtHandle = null;
        SafeKernelHandle? dupProcessHandle = null;
        SafeMappedSectionViewHandle? ctrlView = null;
        SafeMappedSectionViewHandle? dataRoView = null;
        bool transferredOwnership = false;

        try
        {
            fixed (byte* stubPtr = stubCode)
            {
                ntStatus = HookNative.NtWriteVirtualMemory(
                    processHandle,
                    remoteStub,
                    stubPtr,
                    (nuint)stubLen,
                    out nuint written);
                if (ntStatus < 0 || written != (nuint)stubLen)
                {
                    return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtWriteVirtualMemory(stub)=0x{unchecked((uint)ntStatus):X8}");
                }
            }

            // W^X transition RW -> RX (blocks cleanly under ACG).
            nint protectAddr = remoteStub;
            nuint protectSize = 4096;
            ntStatus = HookNative.NtProtectVirtualMemory(
                processHandle,
                ref protectAddr,
                ref protectSize,
                HookNative.PageExecuteRead,
                out _);
            if (ntStatus < 0)
            {
                return ntStatus is HookNative.StatusDynamicCodeBlocked or HookNative.StatusAccessDenied
                    ? new HookInjectionResult(HookInjectionStatus.Skipped, null, "DynamicCodeBlockedProtect")
                    : new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtProtectVirtualMemory(stub)=0x{unchecked((uint)ntStatus):X8}");
            }

            _ = HookNative.NtFlushInstructionCache(processHandle, remoteStub, (nuint)stubLen);

            // Register stub entry out-of-process as a valid CFG call target (Fail-Open if ACG blocks).
            HookNative.CfgCallTargetInfo cfgInfo = new()
            {
                Offset = nuint.Zero,
                Flags = HookNative.CfgCallTargetValid,
            };
            if (!HookNative.SetProcessValidCallTargets(processHandle, remoteStub, 4096, 1, &cfgInfo))
            {
                int cfgErr = Marshal.GetLastPInvokeError();
                if (cfgErr == HookNative.ErrorDynamicCodeBlocked)
                {
                    return new HookInjectionResult(HookInjectionStatus.Skipped, null, "DynamicCodeBlockedCfg");
                }
            }

            // 2. Create unnamed ControlSection (4 KiB), adaptive DataSection (4 KiB + ring), and events.
            string? targetImagePath = TryQueryProcessImageName(processHandle);
            uint ringCap = SelectRingCapacityBytes(isRootProcess, targetImagePath, activeSessionCount);
            long ctrlSectionBytes = HookAbiConstants.ControlPageSizeBytes;
            long dataSectionBytes = HookAbiConstants.DataRingHeaderSizeBytes + ringCap;

            ntStatus = HookNative.NtCreateSection(
                out nint rawCtrlSec,
                HookNative.SectionAllAccess,
                nint.Zero,
                ref ctrlSectionBytes,
                HookNative.PageReadWrite,
                HookNative.SecCommit,
                nint.Zero);
            if (ntStatus < 0 || rawCtrlSec == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtCreateSection(ctrl)=0x{unchecked((uint)ntStatus):X8}");
            }

            ctrlSecHandle = new SafeKernelHandle(rawCtrlSec, ownsHandle: true);

            ntStatus = HookNative.NtCreateSection(
                out nint rawDataSec,
                HookNative.SectionAllAccess,
                nint.Zero,
                ref dataSectionBytes,
                HookNative.PageReadWrite,
                HookNative.SecCommit,
                nint.Zero);
            if (ntStatus < 0 || rawDataSec == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtCreateSection(data)=0x{unchecked((uint)ntStatus):X8}");
            }

            dataSecHandle = new SafeKernelHandle(rawDataSec, ownsHandle: true);

            nint rawReadyEvt = HookNative.CreateEventW(nint.Zero, manualReset: false, initialState: false, name: null);
            if (rawReadyEvt == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, "CreateEventW(DataReady)Failed");
            }

            readyEvtHandle = new SafeKernelHandle(rawReadyEvt, ownsHandle: true);

            nint rawAckEvt = HookNative.CreateEventW(nint.Zero, manualReset: false, initialState: false, name: null);
            if (rawAckEvt == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, "CreateEventW(InjectAck)Failed");
            }

            ackEvtHandle = new SafeKernelHandle(rawAckEvt, ownsHandle: true);

            // 3. Map ControlPage RW in GuestAgent; initialize DataRingHeader RW, then IMMEDIATELY
            //    unmap RW and re-map DataRing strictly PAGE_READONLY in GuestAgent!
            nint ctrlBase = nint.Zero;
            nuint ctrlMapSize = (nuint)ctrlSectionBytes;
            ntStatus = HookNative.NtMapViewOfSection(
                rawCtrlSec,
                HookNative.CurrentProcessPseudoHandle,
                ref ctrlBase,
                nuint.Zero,
                nuint.Zero,
                nint.Zero,
                ref ctrlMapSize,
                HookNative.ViewUnmap,
                0u,
                HookNative.PageReadWrite);
            if (ntStatus < 0 || ctrlBase == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtMapViewOfSection(ctrl)=0x{unchecked((uint)ntStatus):X8}");
            }

            ctrlView = new SafeMappedSectionViewHandle(ctrlBase);

            ulong processStartKey = TryQueryProcessStartKey(processHandle);

            SvControlPage* ctrlPtr = (SvControlPage*)ctrlBase;
            NativeMemory.Clear(ctrlPtr, (nuint)HookAbiConstants.ControlPageSizeBytes);
            ctrlPtr->Magic = HookAbiConstants.ControlPageMagic;
            ctrlPtr->Version = HookAbiConstants.HookAbiVersion;
            ctrlPtr->TargetPid = (uint)pid;
            ctrlPtr->Flags = isWow64
                ? HookAbiConstants.ControlFlagEnableUser32Hook | HookAbiConstants.ControlFlagEdgeWakeup
                : HookAbiConstants.ControlFlagEnableUser32Hook
                    | HookAbiConstants.ControlFlagEnableSyscallInstrumentation
                    | HookAbiConstants.ControlFlagEdgeWakeup;
            ctrlPtr->ProcessStartKey = processStartKey;
            ctrlPtr->ReadCursor = 0ul;
            ctrlPtr->KillSwitch = 0u;
            ctrlPtr->EnabledCategoriesMask = enabledCategoriesMask;
            ctrlPtr->LastInjectAckSeq = 0u;
            ctrlPtr->Reserved0 = 0u;
            ctrlPtr->ProfileTier = (uint)SvHookProfileTier.Balanced;
            ctrlPtr->NoisePolicyFlags = HookAbiConstants.NoisePolicyDefault;
            ctrlPtr->HotApiRateCapPerSec = HookAbiConstants.DefaultHotApiRateCapPerSec;
            ctrlPtr->MaxMemorySnapshots = HookAbiConstants.DefaultMaxMemorySnapshots;
            ctrlPtr->HookGroupDisableMask = 0ul;
            ctrlPtr->ConsumerSleeping = 0u;

            nint dataInitBase = nint.Zero;
            nuint dataInitSize = (nuint)dataSectionBytes;
            ntStatus = HookNative.NtMapViewOfSection(
                rawDataSec,
                HookNative.CurrentProcessPseudoHandle,
                ref dataInitBase,
                nuint.Zero,
                nuint.Zero,
                nint.Zero,
                ref dataInitSize,
                HookNative.ViewUnmap,
                0u,
                HookNative.PageReadWrite);
            if (ntStatus < 0 || dataInitBase == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtMapViewOfSection(dataInit)=0x{unchecked((uint)ntStatus):X8}");
            }

            try
            {
                SvDataRingHeader* dataInitHdr = (SvDataRingHeader*)dataInitBase;
                NativeMemory.Clear(dataInitHdr, (nuint)HookAbiConstants.DataRingHeaderSizeBytes);
                dataInitHdr->Magic = HookAbiConstants.DataRingMagic;
                dataInitHdr->Version = HookAbiConstants.HookAbiVersion;
                dataInitHdr->RingCapacity = ringCap;
                dataInitHdr->TargetArch = isWow64 ? 32u : 64u;
            }
            finally
            {
                _ = HookNative.NtUnmapViewOfSection(HookNative.CurrentProcessPseudoHandle, dataInitBase);
            }

            nint dataRoBase = nint.Zero;
            nuint dataRoSize = (nuint)dataSectionBytes;
            ntStatus = HookNative.NtMapViewOfSection(
                rawDataSec,
                HookNative.CurrentProcessPseudoHandle,
                ref dataRoBase,
                nuint.Zero,
                nuint.Zero,
                nint.Zero,
                ref dataRoSize,
                HookNative.ViewUnmap,
                0u,
                HookNative.PageReadOnly);
            if (ntStatus < 0 || dataRoBase == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtMapViewOfSection(dataRO)=0x{unchecked((uint)ntStatus):X8}");
            }

            dataRoView = new SafeMappedSectionViewHandle(dataRoBase);

            // 4. Duplicate minimal-access, non-inheritable handles into the target process.
            nint self = HookNative.CurrentProcessPseudoHandle;
            if (!HookNative.DuplicateHandle(self, rawCtrlSec, processHandle, out remoteCtrlSec, HookNative.SectionMapRead, inheritHandle: false, 0u)
                || !HookNative.DuplicateHandle(self, rawDataSec, processHandle, out remoteDataSec, HookNative.SectionMapRead | HookNative.SectionMapWrite, inheritHandle: false, 0u)
                || !HookNative.DuplicateHandle(self, rawReadyEvt, processHandle, out remoteReadyEvt, HookNative.EventModifyState, inheritHandle: false, 0u)
                || !HookNative.DuplicateHandle(self, rawAckEvt, processHandle, out remoteAckEvt, HookNative.Synchronize, inheritHandle: false, 0u))
            {
                int dupErr = Marshal.GetLastPInvokeError();
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"DuplicateHandle(target)={dupErr}");
            }

            // 5. Allocate and populate remote RW SvBootstrapBlock.
            nuint blockRegionSize = 4096;
            ntStatus = HookNative.NtAllocateVirtualMemory(
                processHandle,
                ref remoteBlock,
                allocZeroBits,
                ref blockRegionSize,
                HookNative.MemReserve | HookNative.MemCommit,
                HookNative.PageReadWrite);
            if (ntStatus < 0 || remoteBlock == nint.Zero)
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtAllocateVirtualMemory(block)=0x{unchecked((uint)ntStatus):X8}");
            }

            if (isWow64 && unchecked((ulong)(long)remoteBlock) > 0xFFFF_0000ul)
            {
                return new HookInjectionResult(HookInjectionStatus.Skipped, null, "Wow64AddressAbove4GiB");
            }

            SvBootstrapBlock block = default;
            block.Magic = HookAbiConstants.BootstrapMagic;
            block.Version = HookAbiConstants.HookAbiVersion;
            block.StructSize = (uint)sizeof(SvBootstrapBlock);
            block.InitFlags = useRemoteThread
                ? HookAbiConstants.BootstrapFlagLateAttach
                : HookAbiConstants.BootstrapFlagNone;
            block.ControlSectionHandle = unchecked((ulong)(long)remoteCtrlSec);
            block.DataSectionHandle = unchecked((ulong)(long)remoteDataSec);
            block.DataReadyEventHandle = unchecked((ulong)(long)remoteReadyEvt);
            block.InjectAckEventHandle = unchecked((ulong)(long)remoteAckEvt);
            block.FnLdrLoadDll = fnLdrLoadDll;
            block.FnLdrGetProcedureAddress = fnLdrGetProc;
            block.SelfStubBase = unchecked((ulong)(long)remoteStub);
            block.DllPathLengthBytes = checked((uint)(dllPath.Length * sizeof(ushort)));
            for (int i = 0; i < dllPath.Length; i++)
            {
                block.DllPathBuf[i] = dllPath[i];
            }

            block.DllPathBuf[dllPath.Length] = 0;

            ntStatus = HookNative.NtWriteVirtualMemory(
                processHandle,
                remoteBlock,
                &block,
                (nuint)sizeof(SvBootstrapBlock),
                out nuint blockWritten);
            if (ntStatus < 0 || blockWritten != (nuint)sizeof(SvBootstrapBlock))
            {
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtWriteVirtualMemory(block)=0x{unchecked((uint)ntStatus):X8}");
            }

            // Duplicate a local handle to monitor process exit, read target memory out-of-process,
            // and duplicate child/thread handles for ChildInjectSlot and MemorySnapshotWorker.
            if (!HookNative.DuplicateHandle(
                self,
                processHandle,
                self,
                out nint rawDupProc,
                HookNative.ProcessQueryLimitedInformation
                    | HookNative.ProcessVmRead
                    | HookNative.ProcessDupHandle
                    | HookNative.Synchronize,
                inheritHandle: false,
                0u))
            {
                int dupSelfErr = Marshal.GetLastPInvokeError();
                return new HookInjectionResult(HookInjectionStatus.Failed, null, $"DuplicateHandle(selfProc)={dupSelfErr}");
            }

            dupProcessHandle = new SafeKernelHandle(rawDupProc, ownsHandle: true);

            // 6. Trigger bootstrap execution via Early-Bird APC (never calls ResumeThread)
            //    or via NtCreateThreadEx for Fail-Open Late-Attach on an already-running process.
            if (useRemoteThread)
            {
                ntStatus = HookNative.NtCreateThreadEx(
                    out nint rawRemoteThread,
                    HookNative.ThreadAllAccess,
                    nint.Zero,
                    processHandle,
                    remoteStub,
                    remoteBlock,
                    createFlags: 0u,
                    zeroBits: nuint.Zero,
                    stackSize: nuint.Zero,
                    maximumStackSize: nuint.Zero,
                    attributeList: nint.Zero);
                if (ntStatus < 0 || rawRemoteThread == nint.Zero)
                {
                    return ntStatus is HookNative.StatusDynamicCodeBlocked or HookNative.StatusAccessDenied
                        ? new HookInjectionResult(HookInjectionStatus.Skipped, null, "RemoteThreadBlocked")
                        : new HookInjectionResult(HookInjectionStatus.Failed, null, $"NtCreateThreadEx=0x{unchecked((uint)ntStatus):X8}");
                }

                _ = HookNative.NtClose(rawRemoteThread);
            }
            else
            {
                ntStatus = isWow64
                    ? HookNative.RtlQueueApcWow64Thread(threadHandle, remoteStub, remoteBlock, nint.Zero, nint.Zero)
                    : HookNative.NtQueueApcThread(threadHandle, remoteStub, remoteBlock, nint.Zero, nint.Zero);
                if (ntStatus < 0)
                {
                    return new HookInjectionResult(HookInjectionStatus.Failed, null, $"QueueApc=0x{unchecked((uint)ntStatus):X8}");
                }
            }

            string? sessionImageName = !string.IsNullOrWhiteSpace(targetImagePath)
                ? Path.GetFileName(targetImagePath)
                : null;
            var session = new HookedProcessSession(
                pid,
                isWow64,
                processStartKey,
                ringCap,
                dupProcessHandle,
                ctrlSecHandle,
                dataSecHandle,
                readyEvtHandle,
                ackEvtHandle,
                ctrlView,
                dataRoView,
                sessionImageName);

            transferredOwnership = true;

            if (_logger is not null)
            {
                if (useRemoteThread)
                {
                    ApiHookInjectorLog.LateAttachedTarget(_logger, pid, isWow64 ? "x86" : "x64");
                }
                else
                {
                    ApiHookInjectorLog.InjectedTarget(_logger, pid, isWow64 ? "x86" : "x64");
                }
            }

            return new HookInjectionResult(HookInjectionStatus.Injected, session, null);
        }
        finally
        {
            if (!transferredOwnership)
            {
                TryCloseRemoteHandle(processHandle, remoteAckEvt);
                TryCloseRemoteHandle(processHandle, remoteReadyEvt);
                TryCloseRemoteHandle(processHandle, remoteDataSec);
                TryCloseRemoteHandle(processHandle, remoteCtrlSec);
                TryFreeRemoteMemory(processHandle, remoteBlock);
                TryFreeRemoteMemory(processHandle, remoteStub);

                dataRoView?.Dispose();
                ctrlView?.Dispose();
                dupProcessHandle?.Dispose();
                ackEvtHandle?.Dispose();
                readyEvtHandle?.Dispose();
                dataSecHandle?.Dispose();
                ctrlSecHandle?.Dispose();
            }
        }
    }

    internal static uint SelectRingCapacityBytes(
        bool isRootProcess,
        string? processImagePath,
        int activeSessionCount)
    {
        uint selected;
        if (isRootProcess || IsHighThroughputProcess(processImagePath))
        {
            selected = HookAbiConstants.DefaultRingCapacityBytes;
        }
        else if (activeSessionCount > HighSessionCountStepDownThreshold)
        {
            selected = HookAbiConstants.ChildSteppedDownRingCapacityBytes;
        }
        else
        {
            selected = HookAbiConstants.ChildDefaultRingCapacityBytes;
        }

        return IsValidRingCapacity(selected) ? selected : HookAbiConstants.DefaultRingCapacityBytes;
    }

    internal static bool IsValidRingCapacity(uint capacity)
    {
        return capacity >= (uint)HookAbiConstants.MinRingCapacityBytes
            && capacity <= (uint)HookAbiConstants.MaxRingCapacityBytes
            && (capacity & (capacity - 1u)) == 0u;
    }

    private static bool IsHighThroughputProcess(string? processImagePath)
    {
        if (string.IsNullOrWhiteSpace(processImagePath))
        {
            return false;
        }

        ReadOnlySpan<char> span = processImagePath.AsSpan().Trim();
        int lastSep = span.LastIndexOfAny('\\', '/');
        ReadOnlySpan<char> fileName = lastSep >= 0 ? span[(lastSep + 1)..] : span;
        if (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            fileName = fileName[..^4];
        }

        return fileName.Equals("powershell", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("pwsh", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("wscript", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("cscript", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("mshta", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("cmd", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("chrome", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("msedge", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("firefox", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("dotnet", StringComparison.OrdinalIgnoreCase);
    }

    internal static string? TryQueryProcessImageName(nint processHandle)
    {
        char* nameBuf = stackalloc char[HookAbiConstants.BootstrapMaxPathChars];
        uint size = HookAbiConstants.BootstrapMaxPathChars;
        if (!HookNative.QueryFullProcessImageNameW(processHandle, 0u, nameBuf, ref size)
            || size == 0u
            || size >= HookAbiConstants.BootstrapMaxPathChars)
        {
            return null;
        }

        return new string(nameBuf, 0, (int)size);
    }

    internal static bool ShouldFailOpenSkip(nint processHandle, out string reason)
    {
        // 1. ACG (Arbitrary Code Guard / ProhibitDynamicCode)
        uint dynamicCodePolicy = 0u;
        if (HookNative.GetProcessMitigationPolicy(
            processHandle,
            HookNative.ProcessDynamicCodePolicy,
            &dynamicCodePolicy,
            sizeof(uint))
            && (dynamicCodePolicy & DynamicCodeProhibitBit) != 0u)
        {
            reason = "ACG";
            return true;
        }

        // 2. CIG (Code Integrity Guard / MicrosoftSignedOnly or StoreSignedOnly)
        uint signaturePolicy = 0u;
        if (HookNative.GetProcessMitigationPolicy(
            processHandle,
            HookNative.ProcessSignaturePolicy,
            &signaturePolicy,
            sizeof(uint))
            && (signaturePolicy & BinarySignatureMicrosoftOrStoreMask) != 0u)
        {
            reason = "CIG";
            return true;
        }

        // 3. PPL / Protected Process (ProcessProtectionInformation)
        byte psProtection = 0;
        int protStatus = HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessProtectionInformationClass,
            &psProtection,
            sizeof(byte),
            out _);
        if (protStatus >= 0 && (psProtection & PsProtectedTypeMask) != 0)
        {
            reason = "PPL";
            return true;
        }

        // 4. AppContainer (TokenIsAppContainer)
        if (HookNative.OpenProcessToken(processHandle, HookNative.TokenQuery, out nint rawToken)
            && rawToken != nint.Zero)
        {
            using var tokenHandle = new SafeKernelHandle(rawToken, ownsHandle: true);
            uint isAppContainer = 0u;
            if (HookNative.GetTokenInformation(
                rawToken,
                HookNative.TokenIsAppContainerClass,
                &isAppContainer,
                sizeof(uint),
                out _)
                && isAppContainer != 0u)
            {
                reason = "AppContainer";
                return true;
            }
        }

        reason = string.Empty;
        return false;
    }

    internal static bool IsTargetWow64(nint processHandle)
    {
        if (HookNative.IsWow64Process2(processHandle, out ushort procMachine, out _))
        {
            return procMachine != HookNative.ImageFileMachineUnknown;
        }

        if (HookNative.IsWow64Process(processHandle, out bool wow64))
        {
            return wow64;
        }

        return false;
    }

    internal static ulong TryQueryCurrentProcessStartKey() =>
        TryQueryProcessStartKey(HookNative.CurrentProcessPseudoHandle);

    internal static ulong TryQueryProcessStartKey(nint processHandle)
    {
        HookNative.ProcessTelemetryIdInformation info = default;
        info.HeaderSize = (uint)sizeof(HookNative.ProcessTelemetryIdInformation);
        int status = HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessTelemetryIdInformationClass,
            &info,
            (uint)sizeof(HookNative.ProcessTelemetryIdInformation),
            out _);
        // ProcessTelemetryIdInformation appends variable-length image/command-line strings after the
        // 96-byte fixed header, so a 128-byte fixed buffer normally returns STATUS_BUFFER_OVERFLOW
        // (0x80000005) while still populating HeaderSize, ProcessId, and ProcessStartKey completely.
        return (status >= 0 || status == HookNative.StatusBufferOverflow) && info.HeaderSize >= 24u
            ? info.ProcessStartKey
            : 0ul;
    }

    internal static bool IsTargetProcessLoaderInitialized(nint processHandle, bool isWow64)
    {
        // Verify PEB->Ldr is non-null before spawning a late-attach remote thread so we never
        // interfere with processes created CREATE_SUSPENDED that have not yet run LdrpInitializeProcess.
        HookNative.ProcessBasicInformation pbi = default;
        int pbiStatus = HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessBasicInformationClass,
            &pbi,
            (uint)sizeof(HookNative.ProcessBasicInformation),
            out _);
        if (pbiStatus < 0 || pbi.PebBaseAddress == nint.Zero)
        {
            return false;
        }

        ulong ldr64 = 0ul;
        int read64 = HookNative.NtReadVirtualMemory(
            processHandle,
            pbi.PebBaseAddress + 0x18,
            &ldr64,
            sizeof(ulong),
            out nuint bytesRead64);
        if (read64 < 0 || bytesRead64 != sizeof(ulong) || ldr64 == 0ul)
        {
            return false;
        }

        if (!isWow64)
        {
            return true;
        }

        nint peb32 = nint.Zero;
        int wowStatus = HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessWow64InformationClass,
            &peb32,
            (uint)sizeof(nint),
            out _);
        if (wowStatus < 0 || peb32 == nint.Zero)
        {
            return false;
        }

        uint ldr32 = 0u;
        int read32 = HookNative.NtReadVirtualMemory(
            processHandle,
            peb32 + 0x0C,
            &ldr32,
            sizeof(uint),
            out nuint bytesRead32);
        return read32 >= 0 && bytesRead32 == sizeof(uint) && ldr32 != 0u;
    }

    /// <summary>
    /// Fail-closed counterpart to <see cref="IsTargetProcessLoaderInitialized"/> for Early-Bird APC
    /// handoff validation: returns <see langword="true"/> ONLY when PEB64 (and PEB32 for WoW64)
    /// are successfully read and their <c>Ldr</c> pointers are confirmed null. Any query/read error
    /// fails closed (<see langword="false"/>).
    /// </summary>
    internal static bool IsTargetProcessLoaderConfirmedUninitialized(nint processHandle, bool isWow64)
    {
        HookNative.ProcessBasicInformation pbi = default;
        int pbiStatus = HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessBasicInformationClass,
            &pbi,
            (uint)sizeof(HookNative.ProcessBasicInformation),
            out _);
        if (pbiStatus < 0 || pbi.PebBaseAddress == nint.Zero)
        {
            return false;
        }

        ulong ldr64 = 0ul;
        int read64 = HookNative.NtReadVirtualMemory(
            processHandle,
            pbi.PebBaseAddress + 0x18,
            &ldr64,
            sizeof(ulong),
            out nuint bytesRead64);
        if (read64 < 0 || bytesRead64 != sizeof(ulong) || ldr64 != 0ul)
        {
            return false;
        }

        if (!isWow64)
        {
            return true;
        }

        nint peb32 = nint.Zero;
        int wowStatus = HookNative.NtQueryInformationProcess(
            processHandle,
            HookNative.ProcessWow64InformationClass,
            &peb32,
            (uint)sizeof(nint),
            out _);
        if (wowStatus < 0 || peb32 == nint.Zero)
        {
            return false;
        }

        uint ldr32 = 0u;
        int read32 = HookNative.NtReadVirtualMemory(
            processHandle,
            peb32 + 0x0C,
            &ldr32,
            sizeof(uint),
            out nuint bytesRead32);
        return read32 >= 0 && bytesRead32 == sizeof(uint) && ldr32 == 0u;
    }

    private static bool ResolveTargetNtdllExports(
        nint processHandle,
        bool isWow64,
        out ulong ldrLoadDll,
        out ulong ldrGetProcedureAddress)
    {
        ldrLoadDll = 0ul;
        ldrGetProcedureAddress = 0ul;

        if (!isWow64)
        {
            nint ntdll = HookNative.GetModuleHandleW("ntdll.dll");
            if (ntdll == nint.Zero)
            {
                return false;
            }

            nint pLoad = HookNative.GetProcAddress(ntdll, "LdrLoadDll");
            nint pGetProc = HookNative.GetProcAddress(ntdll, "LdrGetProcedureAddress");
            if (pLoad == nint.Zero || pGetProc == nint.Zero)
            {
                return false;
            }

            ldrLoadDll = unchecked((ulong)(long)pLoad);
            ldrGetProcedureAddress = unchecked((ulong)(long)pGetProc);
            return true;
        }

        ulong wowNtdllBase = FindWow64NtdllBaseInProcess(processHandle);
        if (wowNtdllBase == 0ul)
        {
            return false;
        }

        if (!TryGetWow64NtdllExportRvas(out uint rvaLoad, out uint rvaGetProc))
        {
            return false;
        }

        ldrLoadDll = wowNtdllBase + rvaLoad;
        ldrGetProcedureAddress = wowNtdllBase + rvaGetProc;
        return true;
    }

    private static ulong FindWow64NtdllBaseInProcess(nint processHandle)
    {
        const string Suffix = @"\SysWOW64\ntdll.dll";
        char* mappedName = stackalloc char[HookAbiConstants.BootstrapMaxPathChars];
        ulong addr = 0x10000ul;

        while (addr < 0x7FFF0000ul)
        {
            nuint queried = HookNative.VirtualQueryEx(
                processHandle,
                unchecked((nint)(long)addr),
                out HookNative.MemoryBasicInformation mbi,
                (nuint)sizeof(HookNative.MemoryBasicInformation));
            if (queried == nuint.Zero)
            {
                break;
            }

            if (mbi.State == HookNative.MemCommit
                && mbi.Type == HookNative.MemImage
                && mbi.AllocationBase == mbi.BaseAddress)
            {
                uint nameLen = HookNative.K32GetMappedFileNameW(
                    processHandle,
                    mbi.AllocationBase,
                    mappedName,
                    HookAbiConstants.BootstrapMaxPathChars);
                if (nameLen >= (uint)Suffix.Length && nameLen < HookAbiConstants.BootstrapMaxPathChars)
                {
                    ReadOnlySpan<char> nameSpan = new(mappedName, (int)nameLen);
                    if (nameSpan.EndsWith(Suffix, StringComparison.OrdinalIgnoreCase))
                    {
                        return unchecked((ulong)(long)mbi.AllocationBase);
                    }
                }
            }

            ulong next = unchecked((ulong)(long)mbi.BaseAddress) + mbi.RegionSize;
            if (next <= addr)
            {
                break;
            }

            addr = next;
        }

        return 0ul;
    }

    private static bool TryGetWow64NtdllExportRvas(out uint ldrLoadDllRva, out uint ldrGetProcRva)
    {
        if (Volatile.Read(ref s_wow64ExportCacheResolved))
        {
            ldrLoadDllRva = s_cachedWow64LdrLoadDllRva;
            ldrGetProcRva = s_cachedWow64LdrGetProcRva;
            return ldrLoadDllRva != 0u && ldrGetProcRva != 0u;
        }

        lock (s_wow64ExportCacheLock)
        {
            if (s_wow64ExportCacheResolved)
            {
                ldrLoadDllRva = s_cachedWow64LdrLoadDllRva;
                ldrGetProcRva = s_cachedWow64LdrGetProcRva;
                return ldrLoadDllRva != 0u && ldrGetProcRva != 0u;
            }

            char* wowDirBuf = stackalloc char[HookAbiConstants.BootstrapMaxPathChars];
            uint dirLen = HookNative.GetSystemWow64DirectoryW(wowDirBuf, HookAbiConstants.BootstrapMaxPathChars);
            if (dirLen == 0u || dirLen >= HookAbiConstants.BootstrapMaxPathChars)
            {
                ldrLoadDllRva = 0u;
                ldrGetProcRva = 0u;
                return false;
            }

            string sysWow64Ntdll = Path.Combine(new string(wowDirBuf, 0, (int)dirLen), "ntdll.dll");
            uint rvaLoad = FindPeExportRvaFromFile(sysWow64Ntdll, "LdrLoadDll"u8);
            uint rvaGetProc = FindPeExportRvaFromFile(sysWow64Ntdll, "LdrGetProcedureAddress"u8);

            if (rvaLoad != 0u && rvaGetProc != 0u)
            {
                s_cachedWow64LdrLoadDllRva = rvaLoad;
                s_cachedWow64LdrGetProcRva = rvaGetProc;
                Volatile.Write(ref s_wow64ExportCacheResolved, true);
            }

            ldrLoadDllRva = rvaLoad;
            ldrGetProcRva = rvaGetProc;
            return rvaLoad != 0u && rvaGetProc != 0u;
        }
    }

    private static uint FindPeExportRvaFromFile(string filePath, ReadOnlySpan<byte> exportNameAscii)
    {
        nint rawFile = HookNative.CreateFileW(
            filePath,
            HookNative.GenericRead,
            HookNative.FileShareRead,
            nint.Zero,
            HookNative.OpenExisting,
            HookNative.FileAttributeNormal,
            nint.Zero);
        if (rawFile == HookNative.InvalidHandleValue || rawFile == nint.Zero)
        {
            return 0u;
        }

        nint rawMapping;
        using (var fileHandle = new SafeKernelHandle(rawFile, ownsHandle: true))
        {
            rawMapping = HookNative.CreateFileMappingW(
                rawFile,
                nint.Zero,
                HookNative.PageReadOnly | HookNative.SecImageNoExecute,
                0u,
                0u,
                name: null);
            if (rawMapping == nint.Zero)
            {
                rawMapping = HookNative.CreateFileMappingW(
                    rawFile,
                    nint.Zero,
                    HookNative.PageReadOnly | HookNative.SecImage,
                    0u,
                    0u,
                    name: null);
            }
        }

        if (rawMapping == nint.Zero)
        {
            return 0u;
        }

        nint viewBase;
        using (var mappingHandle = new SafeKernelHandle(rawMapping, ownsHandle: true))
        {
            viewBase = HookNative.MapViewOfFile(rawMapping, HookNative.FileMapRead, 0u, 0u, nuint.Zero);
        }

        if (viewBase == nint.Zero)
        {
            return 0u;
        }

        try
        {
            byte* imageBase = (byte*)viewBase;
            HookNative.ImageDosHeader* dos = (HookNative.ImageDosHeader*)imageBase;
            if (dos->Magic != HookNative.ImageDosSignature || dos->LfaNew <= 0 || dos->LfaNew > 0x10000)
            {
                return 0u;
            }

            byte* ntHeaders = imageBase + dos->LfaNew;
            uint ntSig = *(uint*)ntHeaders;
            if (ntSig != HookNative.ImageNtSignature)
            {
                return 0u;
            }

            // OptionalHeader starts at offset 24 (Signature[4] + IMAGE_FILE_HEADER[20]).
            ushort optMagic = *(ushort*)(ntHeaders + 24);
            uint exportDirRva = optMagic switch
            {
                // PE32 DataDirectory[0].VirtualAddress is at OptionalHeader + 96 (NT + 120).
                HookNative.ImageNtOptionalHdr32Magic => *(uint*)(ntHeaders + 120),
                // PE32+ DataDirectory[0].VirtualAddress is at OptionalHeader + 112 (NT + 136).
                HookNative.ImageNtOptionalHdr64Magic => *(uint*)(ntHeaders + 136),
                _ => 0u,
            };

            if (exportDirRva == 0u)
            {
                return 0u;
            }

            HookNative.ImageExportDirectory* exp = (HookNative.ImageExportDirectory*)(imageBase + exportDirRva);
            uint* names = (uint*)(imageBase + exp->AddressOfNames);
            ushort* ordinals = (ushort*)(imageBase + exp->AddressOfNameOrdinals);
            uint* functions = (uint*)(imageBase + exp->AddressOfFunctions);

            for (uint i = 0u; i < exp->NumberOfNames; i++)
            {
                byte* candidate = imageBase + names[i];
                if (AsciiEqualsNullTerminated(candidate, exportNameAscii))
                {
                    ushort ordinal = ordinals[i];
                    if (ordinal < exp->NumberOfFunctions)
                    {
                        return functions[ordinal];
                    }

                    break;
                }
            }

            return 0u;
        }
        finally
        {
            _ = HookNative.UnmapViewOfFile(viewBase);
        }
    }

    private static bool AsciiEqualsNullTerminated(byte* nullTerminated, ReadOnlySpan<byte> expected)
    {
        for (int i = 0; i < expected.Length; i++)
        {
            if (nullTerminated[i] != expected[i])
            {
                return false;
            }
        }

        return nullTerminated[expected.Length] == 0;
    }

    private static int BuildApcBootstrapStubX64(Span<byte> outCode)
    {
        int len = 0;

        static void Emit(Span<byte> dest, ref int offset, ReadOnlySpan<byte> bytes)
        {
            bytes.CopyTo(dest[offset..]);
            offset += bytes.Length;
        }

        // push rbx; sub rsp, 0x50; mov rbx, rcx (16-byte stack alignment preserved before every call)
        Emit(outCode, ref len, [0x53, 0x48, 0x83, 0xEC, 0x50, 0x48, 0x89, 0xCB]);

        // Build UNICODE_STRING at [rsp+0x20]: Length=[rbx+0x4C], MaxLen=520, Buffer=&[rbx+0x70]
        Emit(outCode, ref len,
        [
            0x8B, 0x43, 0x4C,
            0x66, 0x89, 0x44, 0x24, 0x20,
            0x66, 0xC7, 0x44, 0x24, 0x22, 0x08, 0x02,
            0x48, 0x8D, 0x43, 0x70,
            0x48, 0x89, 0x44, 0x24, 0x28,
        ]);

        // LdrLoadDll(NULL, NULL, &dll_us, &block->OutModuleBase)
        Emit(outCode, ref len,
        [
            0x31, 0xC9,
            0x31, 0xD2,
            0x4C, 0x8D, 0x44, 0x24, 0x20,
            0x4C, 0x8D, 0x4B, 0x40,
            0xFF, 0x53, 0x30,
            0x89, 0x43, 0x48,
            0x85, 0xC0,
            0x78, 0x00,
        ]);
        int js1PatchOff = len - 1;

        // LdrGetProcedureAddress(block->OutModuleBase, NULL, 1, &[rsp+0x40]) (ordinal @1)
        Emit(outCode, ref len,
        [
            0x48, 0x8B, 0x4B, 0x40,       // mov rcx, [rbx+0x40]
            0x31, 0xD2,                   // xor edx, edx
            0x41, 0xB8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1
            0x4C, 0x8D, 0x4C, 0x24, 0x40, // lea r9, [rsp+0x40]
            0xFF, 0x53, 0x38,             // call qword ptr [rbx+0x38]
            0x89, 0x43, 0x48,             // mov [rbx+0x48], eax
            0x85, 0xC0,                   // test eax, eax
            0x78, 0x00,                   // js done
        ]);
        int js2PatchOff = len - 1;

        // Call ordinal @1 init(block) strictly outside LdrpLoaderLock.
        // Do NOT write to [rbx+...] afterwards: init zeroes and frees remoteBlock before returning.
        Emit(outCode, ref len,
        [
            0x48, 0x89, 0xD9,             // mov rcx, rbx
            0xFF, 0x54, 0x24, 0x40,       // call qword ptr [rsp+0x40]
        ]);

        int doneOff = len;
        // add rsp, 0x50; pop rbx; ret
        Emit(outCode, ref len, [0x48, 0x83, 0xC4, 0x50, 0x5B, 0xC3]);

        outCode[js1PatchOff] = checked((byte)(doneOff - (js1PatchOff + 1)));
        outCode[js2PatchOff] = checked((byte)(doneOff - (js2PatchOff + 1)));
        return len;
    }

    private static int BuildBootstrapStubX86(Span<byte> outCode, byte stackCleanupBytes)
    {
        int len = 0;

        static void Emit(Span<byte> dest, ref int offset, ReadOnlySpan<byte> bytes)
        {
            bytes.CopyTo(dest[offset..]);
            offset += bytes.Length;
        }

        // push ebp; mov ebp, esp; push ebx; sub esp, 0x20; mov ebx, [ebp+0x08]
        Emit(outCode, ref len, [0x55, 0x89, 0xE5, 0x53, 0x83, 0xEC, 0x20, 0x8B, 0x5D, 0x08]);

        // Build UNICODE_STRING32 at [ebp-0x0C]
        Emit(outCode, ref len,
        [
            0x8B, 0x43, 0x4C,
            0x66, 0x89, 0x45, 0xF4,
            0x66, 0xC7, 0x45, 0xF6, 0x08, 0x02,
            0x8D, 0x43, 0x70,
            0x89, 0x45, 0xF8,
        ]);

        // LdrLoadDll(NULL, NULL, &dll_us, &mod_base_32) (__stdcall)
        Emit(outCode, ref len,
        [
            0x8D, 0x45, 0xE4,
            0x50,
            0x8D, 0x45, 0xF4,
            0x50,
            0x6A, 0x00,
            0x6A, 0x00,
            0xFF, 0x53, 0x30,
            0x89, 0x43, 0x48,
            0x85, 0xC0,
            0x78, 0x00,
        ]);
        int js1PatchOff = len - 1;

        // Zero-extend 32-bit module base into 64-bit OutModuleBase
        Emit(outCode, ref len,
        [
            0x8B, 0x45, 0xE4,
            0x89, 0x43, 0x40,
            0xC7, 0x43, 0x44, 0x00, 0x00, 0x00, 0x00,
        ]);

        // LdrGetProcedureAddress(mod_base_32, NULL, 1, &fn_init) (__stdcall, ordinal @1)
        Emit(outCode, ref len,
        [
            0x8D, 0x45, 0xE8,             // lea eax, [ebp-0x18] (&fn_init)
            0x50,                         // push eax
            0x6A, 0x01,                   // push 1 (ordinal @1)
            0x6A, 0x00,                   // push 0 (NULL ProcedureName)
            0xFF, 0x75, 0xE4,             // push dword ptr [ebp-0x1C] (mod_base_32)
            0xFF, 0x53, 0x38,             // call dword ptr [ebx+0x38]
            0x89, 0x43, 0x48,             // mov [ebx+0x48], eax
            0x85, 0xC0,                   // test eax, eax
            0x78, 0x00,                   // js done
        ]);
        int js2PatchOff = len - 1;

        // Call ordinal @1 init(block) (__stdcall).
        // Do NOT write to [ebx+...] afterwards: init zeroes and frees remoteBlock before returning.
        Emit(outCode, ref len,
        [
            0x53,                         // push ebx
            0xFF, 0x55, 0xE8,             // call dword ptr [ebp-0x18]
        ]);

        int doneOff = len;
        // lea esp, [ebp-4]; pop ebx; pop ebp; ret imm16 (0x0C for 3-arg WoW64 APC, 0x04 for 1-arg LPTHREAD_START_ROUTINE)
        Emit(outCode, ref len, [0x8D, 0x65, 0xFC, 0x5B, 0x5D, 0xC2, stackCleanupBytes, 0x00]);

        outCode[js1PatchOff] = checked((byte)(doneOff - (js1PatchOff + 1)));
        outCode[js2PatchOff] = checked((byte)(doneOff - (js2PatchOff + 1)));
        return len;
    }

    private static void TryFreeRemoteMemory(nint processHandle, nint address)
    {
        if (address == nint.Zero)
        {
            return;
        }

        nint baseAddr = address;
        nuint size = nuint.Zero;
        _ = HookNative.NtFreeVirtualMemory(processHandle, ref baseAddr, ref size, HookNative.MemRelease);
    }

    private static void TryCloseRemoteHandle(nint processHandle, nint remoteHandle)
    {
        if (remoteHandle == nint.Zero)
        {
            return;
        }

        _ = HookNative.DuplicateHandle(
            processHandle,
            remoteHandle,
            nint.Zero,
            out _,
            0u,
            inheritHandle: false,
            HookNative.DuplicateCloseSource);
    }
}

internal static partial class ApiHookInjectorLog
{
    [LoggerMessage(
        EventId = 6201,
        Level = LogLevel.Debug,
        Message = "Queued Early-Bird API hook APC for PID {Pid} ({Architecture}).")]
    internal static partial void InjectedTarget(ILogger logger, int pid, string architecture);

    [LoggerMessage(
        EventId = 6204,
        Level = LogLevel.Debug,
        Message = "Started Late-Attach API hook bootstrap thread for running PID {Pid} ({Architecture}).")]
    internal static partial void LateAttachedTarget(ILogger logger, int pid, string architecture);

    [LoggerMessage(
        EventId = 6202,
        Level = LogLevel.Debug,
        Message = "Skipped API hook injection for PID {Pid} (Fail-Open reason: {Reason}).")]
    internal static partial void SkippedTarget(ILogger logger, int pid, string reason);

    [LoggerMessage(
        EventId = 6203,
        Level = LogLevel.Warning,
        Message = "API hook injection failed for PID {Pid} (Wow64={IsWow64}): {Reason}.")]
    internal static partial void InjectionFailed(ILogger logger, int pid, bool isWow64, string reason);
}
