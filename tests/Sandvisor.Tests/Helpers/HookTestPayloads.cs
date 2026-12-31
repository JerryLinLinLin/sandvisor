using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Helpers;

internal static class HookTestPayloads
{
    public static byte[] BuildMinimalDotNetPayloadAssembly(string typeName, string markerString)
    {
        var ab = new PersistedAssemblyBuilder(
            new AssemblyName("SvInMemPayload"),
            typeof(object).Assembly);
        ModuleBuilder mb = ab.DefineDynamicModule("SvInMemPayload");
        TypeBuilder tb = mb.DefineType(
            typeName,
            TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.Class);

        MethodBuilder execMethod = tb.DefineMethod(
            "Execute",
            MethodAttributes.Public | MethodAttributes.Static,
            typeof(int),
            Type.EmptyTypes);
        execMethod.SetImplementationFlags(MethodImplAttributes.NoInlining);

        ILGenerator il = execMethod.GetILGenerator();
        il.Emit(OpCodes.Ldstr, markerString);
        il.Emit(OpCodes.Callvirt, typeof(string).GetProperty(nameof(string.Length))!.GetMethod!);
        il.Emit(OpCodes.Ldc_I4, 0x5A00);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Ret);

        _ = tb.CreateType();

        MetadataBuilder metadataBuilder = ab.GenerateMetadata(out BlobBuilder ilStream, out BlobBuilder mappedFieldData);
        var peBuilder = new ManagedPEBuilder(
            PEHeaderBuilder.CreateLibraryHeader(),
            new MetadataRootBuilder(metadataBuilder),
            ilStream,
            mappedFieldData);
        var peBlob = new BlobBuilder();
        _ = peBuilder.Serialize(peBlob);
        return peBlob.ToArray();
    }

    public static byte[] BuildDotNetProbeRunnerAssembly(string payloadTypeName, int expectedReturnValue)
    {
        var ab = new PersistedAssemblyBuilder(
            new AssemblyName("SvDotNetProbeRunner"),
            typeof(object).Assembly);
        ModuleBuilder mb = ab.DefineDynamicModule("SvDotNetProbeRunner");
        TypeBuilder tb = mb.DefineType(
            "Program",
            TypeAttributes.Public | TypeAttributes.Abstract | TypeAttributes.Sealed | TypeAttributes.Class);

        MethodBuilder virtualProtect = tb.DefinePInvokeMethod(
            "VirtualProtect",
            "kernel32.dll",
            MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard,
            typeof(bool),
            [typeof(nint), typeof(nuint), typeof(uint), typeof(uint).MakeByRefType()],
            CallingConvention.Winapi,
            CharSet.Unicode);
        virtualProtect.SetImplementationFlags(virtualProtect.MethodImplementationFlags | MethodImplAttributes.PreserveSig);

        MethodBuilder isDebuggerPresent = tb.DefinePInvokeMethod(
            "IsDebuggerPresent",
            "kernel32.dll",
            MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard,
            typeof(bool),
            Type.EmptyTypes,
            CallingConvention.Winapi,
            CharSet.Unicode);
        isDebuggerPresent.SetImplementationFlags(isDebuggerPresent.MethodImplementationFlags | MethodImplAttributes.PreserveSig);

        MethodBuilder mainMethod = tb.DefineMethod(
            "Main",
            MethodAttributes.Public | MethodAttributes.Static,
            typeof(int),
            [typeof(string[])]);

        ILGenerator il = mainMethod.GetILGenerator();
        LocalBuilder localBytes = il.DeclareLocal(typeof(byte[]));
        LocalBuilder localAsm = il.DeclareLocal(typeof(Assembly));
        LocalBuilder localType = il.DeclareLocal(typeof(Type));
        LocalBuilder localMethod = il.DeclareLocal(typeof(MethodInfo));
        LocalBuilder localResult = il.DeclareLocal(typeof(int));
        LocalBuilder localNtdll = il.DeclareLocal(typeof(nint));
        LocalBuilder localEtwAddr = il.DeclareLocal(typeof(nint));
        LocalBuilder localOldProt = il.DeclareLocal(typeof(uint));
        LocalBuilder localLoopIdx = il.DeclareLocal(typeof(int));

        // 1. byte[] raw = File.ReadAllBytes(args[0]);
        il.Emit(OpCodes.Ldarg_0);
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Ldelem_Ref);
        il.Emit(OpCodes.Call, typeof(File).GetMethod(nameof(File.ReadAllBytes), [typeof(string)])!);
        il.Emit(OpCodes.Stloc, localBytes);

        // 2. Assembly asm = Assembly.Load(raw);
        il.Emit(OpCodes.Ldloc, localBytes);
        il.Emit(OpCodes.Call, typeof(Assembly).GetMethod(nameof(Assembly.Load), [typeof(byte[])])!);
        il.Emit(OpCodes.Stloc, localAsm);

        // 3. Type t = asm.GetType(payloadTypeName, true);
        il.Emit(OpCodes.Ldloc, localAsm);
        il.Emit(OpCodes.Ldstr, payloadTypeName);
        il.Emit(OpCodes.Ldc_I4_1);
        il.Emit(OpCodes.Callvirt, typeof(Assembly).GetMethod(nameof(Assembly.GetType), [typeof(string), typeof(bool)])!);
        il.Emit(OpCodes.Stloc, localType);

        // 4. MethodInfo m = t.GetMethod("Execute");
        il.Emit(OpCodes.Ldloc, localType);
        il.Emit(OpCodes.Ldstr, "Execute");
        il.Emit(OpCodes.Callvirt, typeof(Type).GetMethod(nameof(Type.GetMethod), [typeof(string)])!);
        il.Emit(OpCodes.Stloc, localMethod);

        // 5. int res = (int)m.Invoke(null, null);
        il.Emit(OpCodes.Ldloc, localMethod);
        il.Emit(OpCodes.Ldnull);
        il.Emit(OpCodes.Ldnull);
        il.Emit(OpCodes.Callvirt, typeof(MethodBase).GetMethod(nameof(MethodBase.Invoke), [typeof(object), typeof(object[])])!);
        il.Emit(OpCodes.Unbox_Any, typeof(int));
        il.Emit(OpCodes.Stloc, localResult);

        // 6. Patch ntdll!EtwEventWriteFull with 0xC3 (ret) inside this disposable child process.
        il.Emit(OpCodes.Ldstr, "ntdll.dll");
        il.Emit(OpCodes.Call, typeof(NativeLibrary).GetMethod(nameof(NativeLibrary.Load), [typeof(string)])!);
        il.Emit(OpCodes.Stloc, localNtdll);

        il.Emit(OpCodes.Ldloc, localNtdll);
        il.Emit(OpCodes.Ldstr, "EtwEventWriteFull");
        il.Emit(OpCodes.Call, typeof(NativeLibrary).GetMethod(nameof(NativeLibrary.GetExport), [typeof(nint), typeof(string)])!);
        il.Emit(OpCodes.Stloc, localEtwAddr);

        Label skipPatchLabel = il.DefineLabel();
        il.Emit(OpCodes.Ldloc, localEtwAddr);
        il.Emit(OpCodes.Ldc_I4_8);
        il.Emit(OpCodes.Conv_U);
        il.Emit(OpCodes.Ldc_I4, 0x40); // PAGE_EXECUTE_READWRITE
        il.Emit(OpCodes.Ldloca_S, localOldProt);
        il.Emit(OpCodes.Call, virtualProtect);
        il.Emit(OpCodes.Brfalse_S, skipPatchLabel);

        il.Emit(OpCodes.Ldloc, localEtwAddr);
        il.Emit(OpCodes.Ldc_I4, 0xC3);
        il.Emit(OpCodes.Call, typeof(Marshal).GetMethod(nameof(Marshal.WriteByte), [typeof(nint), typeof(byte)])!);

        il.Emit(OpCodes.Ldloc, localEtwAddr);
        il.Emit(OpCodes.Ldc_I4_8);
        il.Emit(OpCodes.Conv_U);
        il.Emit(OpCodes.Ldloc, localOldProt);
        il.Emit(OpCodes.Ldloca_S, localOldProt);
        il.Emit(OpCodes.Call, virtualProtect);
        il.Emit(OpCodes.Pop);
        il.MarkLabel(skipPatchLabel);

        // 7. Trigger SvVerifyHookIntegrity deterministically (>= 128 hooked API events).
        Label loopStart = il.DefineLabel();
        Label loopCheck = il.DefineLabel();
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Stloc, localLoopIdx);
        il.Emit(OpCodes.Br_S, loopCheck);

        il.MarkLabel(loopStart);
        il.Emit(OpCodes.Call, isDebuggerPresent);
        il.Emit(OpCodes.Pop);
        il.Emit(OpCodes.Ldloc, localLoopIdx);
        il.Emit(OpCodes.Ldc_I4_1);
        il.Emit(OpCodes.Add);
        il.Emit(OpCodes.Stloc, localLoopIdx);

        il.MarkLabel(loopCheck);
        il.Emit(OpCodes.Ldloc, localLoopIdx);
        il.Emit(OpCodes.Ldc_I4, 136);
        il.Emit(OpCodes.Blt_S, loopStart);

        // 8. Sleep briefly to let async snapshot worker finish if triggered, then verify return value.
        il.Emit(OpCodes.Ldc_I4, 250);
        il.Emit(OpCodes.Call, typeof(Thread).GetMethod(nameof(Thread.Sleep), [typeof(int)])!);

        Label okLabel = il.DefineLabel();
        il.Emit(OpCodes.Ldloc, localResult);
        il.Emit(OpCodes.Ldc_I4, expectedReturnValue);
        il.Emit(OpCodes.Beq_S, okLabel);
        il.Emit(OpCodes.Ldc_I4_4);
        il.Emit(OpCodes.Ret);

        il.MarkLabel(okLabel);
        il.Emit(OpCodes.Ldc_I4_0);
        il.Emit(OpCodes.Ret);

        _ = tb.CreateType();

        MetadataBuilder metadataBuilder = ab.GenerateMetadata(out BlobBuilder ilStream, out BlobBuilder mappedFieldData);
        var peBuilder = new ManagedPEBuilder(
            PEHeaderBuilder.CreateExecutableHeader(),
            new MetadataRootBuilder(metadataBuilder),
            ilStream,
            mappedFieldData,
            entryPoint: MetadataTokens.MethodDefinitionHandle(mainMethod.MetadataToken));
        var peBlob = new BlobBuilder();
        _ = peBuilder.Serialize(peBlob);
        return peBlob.ToArray();
    }

    public static unsafe nint AllocateAndWriteRemoteMemory(nint processHandle, byte[] payload)
    {
        nint remoteBase = nint.Zero;
        nuint regionSize = (nuint)payload.Length;
        int allocSt = HookNative.NtAllocateVirtualMemory(
            processHandle,
            ref remoteBase,
            nuint.Zero,
            ref regionSize,
            HookNative.MemReserve | HookNative.MemCommit,
            HookNative.PageReadWrite);
        if (allocSt < 0 || remoteBase == nint.Zero)
        {
            return nint.Zero;
        }

        fixed (byte* srcPtr = payload)
        {
            int writeSt = HookNative.NtWriteVirtualMemory(
                processHandle,
                remoteBase,
                srcPtr,
                (nuint)payload.Length,
                out nuint written);
            return writeSt >= 0 && written == (nuint)payload.Length ? remoteBase : nint.Zero;
        }
    }

    public static unsafe void InitializeSnapshotTestSharedMemory(nint ctrlBase, nint dataRwBase, uint targetPid)
    {
        SvControlPage* ctrlPtr = (SvControlPage*)ctrlBase;
        NativeMemory.Clear(ctrlPtr, (nuint)HookAbiConstants.ControlPageSizeBytes);
        ctrlPtr->Magic = HookAbiConstants.ControlPageMagic;
        ctrlPtr->Version = HookAbiConstants.HookAbiVersion;
        ctrlPtr->TargetPid = targetPid;
        ctrlPtr->EnabledCategoriesMask = HookAbiConstants.CategoryMaskAll;

        SvDataRingHeader* dataRwHdr = (SvDataRingHeader*)dataRwBase;
        NativeMemory.Clear(dataRwHdr, (nuint)HookAbiConstants.DataRingHeaderSizeBytes);
        dataRwHdr->Magic = HookAbiConstants.DataRingMagic;
        dataRwHdr->Version = HookAbiConstants.HookAbiVersion;
        dataRwHdr->RingCapacity = HookAbiConstants.MinRingCapacityBytes;
        dataRwHdr->TargetArch = 64u;
    }

    public static unsafe void EnqueueTestSnapshotSlots(
        nint dataRwBase,
        ulong remotePeBase,
        ulong remotePeSize,
        uint childPid,
        ulong restrictedThreadHandle,
        uint untrackedPid,
        ulong untrackedRemoteBase)
    {
        SvDataRingHeader* dataRwHdr = (SvDataRingHeader*)dataRwBase;
        ulong nowFt = unchecked((ulong)DateTimeOffset.UtcNow.ToFileTime());

        SvMemorySnapshotRequest* slot0 = HookAbiMetadata.GetSnapshotSlot(dataRwHdr, 0);
        slot0->Seq = 1ul;
        slot0->BaseAddress = remotePeBase;
        slot0->RegionSize = remotePeSize;
        slot0->AuxHandle = 0ul;
        slot0->TargetPid = childPid;
        slot0->Reason = (uint)SvMemoryPayloadReason.DotNetAssembly;
        slot0->Flags = HookAbiConstants.SnapFlagSyncWait;
        slot0->CallerTid = 1001u;
        slot0->TimestampFileTime = nowFt;
        slot0->Reserved0 = 1ul;
        Thread.MemoryBarrier();
        Volatile.Write(ref slot0->Seq, 2ul);

        SvMemorySnapshotRequest* slot1 = HookAbiMetadata.GetSnapshotSlot(dataRwHdr, 1);
        slot1->Seq = 1ul;
        slot1->BaseAddress = 0ul;
        slot1->RegionSize = 0ul;
        slot1->AuxHandle = restrictedThreadHandle;
        slot1->TargetPid = 0u;
        slot1->Reason = (uint)SvMemoryPayloadReason.HollowResumeDiff;
        slot1->Flags = HookAbiConstants.SnapFlagResolveHandlePid
            | HookAbiConstants.SnapFlagCheckBackingFile
            | HookAbiConstants.SnapFlagSyncWait;
        slot1->CallerTid = 1002u;
        slot1->TimestampFileTime = nowFt;
        slot1->Reserved0 = 2ul;
        Thread.MemoryBarrier();
        Volatile.Write(ref slot1->Seq, 2ul);

        SvMemorySnapshotRequest* slot2 = HookAbiMetadata.GetSnapshotSlot(dataRwHdr, 2);
        slot2->Seq = 1ul;
        slot2->BaseAddress = untrackedRemoteBase;
        slot2->RegionSize = remotePeSize;
        slot2->AuxHandle = 0ul;
        slot2->TargetPid = untrackedPid;
        slot2->Reason = (uint)SvMemoryPayloadReason.RemotePeWrite;
        slot2->Flags = HookAbiConstants.SnapFlagSyncWait;
        slot2->CallerTid = 1003u;
        slot2->TimestampFileTime = nowFt;
        slot2->Reserved0 = 3ul;
        Thread.MemoryBarrier();
        Volatile.Write(ref slot2->Seq, 2ul);
        Volatile.Write(ref dataRwHdr->SnapHeadSeq, 3u);
    }

    /// <summary>Asks for one more capture in a slot that <see cref="EnqueueTestSnapshotSlots"/> left free.</summary>
    public static unsafe void EnqueueTestSnapshot(
        nint dataRwBase,
        int slotIndex,
        ulong baseAddress,
        ulong regionSize,
        uint targetPid,
        SvMemoryPayloadReason reason)
    {
        SvDataRingHeader* header = (SvDataRingHeader*)dataRwBase;
        SvMemorySnapshotRequest* slot = HookAbiMetadata.GetSnapshotSlot(header, slotIndex);
        slot->Seq = 1ul;
        slot->BaseAddress = baseAddress;
        slot->RegionSize = regionSize;
        slot->AuxHandle = 0ul;
        slot->TargetPid = targetPid;
        slot->Reason = (uint)reason;
        slot->Flags = HookAbiConstants.SnapFlagSyncWait;
        slot->CallerTid = 1004u;
        slot->TimestampFileTime = unchecked((ulong)DateTimeOffset.UtcNow.ToFileTime());
        slot->Reserved0 = (ulong)slotIndex + 1ul;
        Thread.MemoryBarrier();
        Volatile.Write(ref slot->Seq, 2ul);
        Volatile.Write(ref header->SnapHeadSeq, (uint)slotIndex + 1u);
    }

    public static unsafe uint ReadSnapshotAckSeq(nint ctrlBase) =>
        Volatile.Read(ref ((SvControlPage*)ctrlBase)->SnapAckSeq);

    public static unsafe (ulong Claimed0, ulong Done0, ulong Claimed1, ulong Done1, ulong Claimed2, ulong Done2, uint AckSeq)
        ReadSnapshotCompletionState(nint ctrlBase)
    {
        SvControlPage* ctrlPtr = (SvControlPage*)ctrlBase;
        return (
            Volatile.Read(ref ctrlPtr->SnapSlotClaimedSeq[0]),
            Volatile.Read(ref ctrlPtr->SnapSlotDoneSeq[0]),
            Volatile.Read(ref ctrlPtr->SnapSlotClaimedSeq[1]),
            Volatile.Read(ref ctrlPtr->SnapSlotDoneSeq[1]),
            Volatile.Read(ref ctrlPtr->SnapSlotClaimedSeq[2]),
            Volatile.Read(ref ctrlPtr->SnapSlotDoneSeq[2]),
            Volatile.Read(ref ctrlPtr->SnapAckSeq));
    }

    public static byte[] BuildRawUncompressedMemoryArtifactChunkPayload(
        string artifactId,
        string sha256Hex,
        int totalLength,
        int chunkOffset,
        byte[] chunkBytes,
        byte[] trailingBytes)
    {
        using var ms = new MemoryStream();
        ms.WriteByte(0); // CompressionNone

        void WriteI32(int v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(b, v);
            ms.Write(b);
        }

        void WriteU32(uint v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(b, v);
            ms.Write(b);
        }

        void WriteI64(long v)
        {
            Span<byte> b = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(b, v);
            ms.Write(b);
        }

        void WriteU64(ulong v)
        {
            Span<byte> b = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(b, v);
            ms.Write(b);
        }

        byte[] idUtf8 = Encoding.UTF8.GetBytes(artifactId);
        WriteI32(idUtf8.Length);
        ms.Write(idUtf8);
        WriteI32(1234);
        WriteU64(0ul);
        WriteU64(0x10000ul);
        WriteU32(1u);

        byte[] shaUtf8 = Encoding.UTF8.GetBytes(sha256Hex);
        WriteI32(shaUtf8.Length);
        ms.Write(shaUtf8);
        WriteI32(totalLength);
        WriteI32(chunkOffset);
        WriteI32(chunkBytes.Length);
        ms.Write(chunkBytes);
        WriteI32(-1); // null processName
        WriteI64(0L); // null timestampUtc
        if (trailingBytes.Length > 0)
        {
            ms.Write(trailingBytes);
        }

        return ms.ToArray();
    }

    public static byte[] BuildSyntheticVirtualPe(bool is64Bit, bool isDotNet, int totalImageSize, int wipeDos)
    {
        byte[] img = new byte[totalImageSize];
        const int LfaNew = 0x80;
        const int OptOff = LfaNew + 24;
        int optSize = is64Bit ? 240 : 224;
        int secTableOff = OptOff + optSize;

        if (wipeDos == 0)
        {
            img[0] = (byte)'M';
            img[1] = (byte)'Z';
            BinaryPrimitives.WriteInt32LittleEndian(img.AsSpan(0x3C, 4), LfaNew);
        }
        else if (wipeDos == 1)
        {
            // Wiped MZ only; e_lfanew intact.
            BinaryPrimitives.WriteInt32LittleEndian(img.AsSpan(0x3C, 4), LfaNew);
        }

        // PE\0\0 + FileHeader
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(LfaNew, 4), 0x00004550u);
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(LfaNew + 4, 2), is64Bit ? (ushort)0x8664 : (ushort)0x014C);
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(LfaNew + 6, 2), 2); // 2 sections
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(LfaNew + 20, 2), (ushort)optSize);

        // OptionalHeader
        BinaryPrimitives.WriteUInt16LittleEndian(img.AsSpan(OptOff, 2), is64Bit ? (ushort)0x020B : (ushort)0x010B);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 16, 4), 0x1000u); // AddressOfEntryPoint
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 32, 4), 0x1000u); // SectionAlignment
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 36, 4), 0x0200u); // FileAlignment (stale on-disk)
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 56, 4), (uint)totalImageSize); // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(OptOff + 60, 4), 0x0400u); // SizeOfHeaders

        int dataDirCountOff = is64Bit ? OptOff + 108 : OptOff + 92;
        int dataDirsOff = is64Bit ? OptOff + 112 : OptOff + 96;
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(dataDirCountOff, 4), 16u);
        if (isDotNet)
        {
            int comDirOff = dataDirsOff + (14 * 8);
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(comDirOff, 4), 0x2080u);
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(comDirOff + 4, 4), 0x48u);
        }

        // Section 0: .text (VA=0x1000, VirtualSize=0x600, stale PointerToRawData=0x400, SizeOfRawData=0x400)
        Encoding.ASCII.GetBytes(".text").CopyTo(img.AsSpan(secTableOff));
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 8, 4), 0x0600u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 12, 4), 0x1000u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 16, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 20, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(secTableOff + 36, 4), 0x6000_0020u);

        // Section 1: .rdata (VA=0x2000, VirtualSize=totalImageSize-0x2000, stale PointerToRawData=0x800, SizeOfRawData=0x400)
        int sec1Off = secTableOff + 40;
        Encoding.ASCII.GetBytes(".rdata").CopyTo(img.AsSpan(sec1Off));
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 8, 4), (uint)(totalImageSize - 0x2000));
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 12, 4), 0x2000u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 16, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 20, 4), 0x0800u);
        BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(sec1Off + 36, 4), 0x4000_0040u);

        // Populate virtual-aligned code/data at VA 0x1000 and VA 0x2000 (leaving 0x400..0xFFF zero padding).
        img[0x1000] = 0x48;
        img[0x1001] = 0x31;
        img[0x1002] = 0xC0;
        img[0x1003] = 0xC3;
        Encoding.ASCII.GetBytes("SANDVISOR_PE_RDATA_MARKER").CopyTo(img.AsSpan(0x2000));
        if (isDotNet && totalImageSize >= 0x2140)
        {
            // Valid minimal IMAGE_COR20_HEADER (cb = 0x48) at VA 0x2080 pointing to BSJB metadata root at VA 0x2100.
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(0x2080, 4), 0x48u);
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(0x2088, 4), 0x2100u);
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(0x208C, 4), 0x40u);
            BinaryPrimitives.WriteUInt32LittleEndian(img.AsSpan(0x2100, 4), 0x424A5342u); // BSJB
        }

        return img;
    }

    public static byte[] BuildSyntheticRawFileAlignedDotNetPe()
    {
        byte[] file = new byte[0x600];
        const int LfaNew = 0x80;
        const int OptOff = LfaNew + 24;
        const int OptSize = 240;
        const int SecTableOff = OptOff + OptSize;

        file[0] = (byte)'M';
        file[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x3C, 4), LfaNew);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(LfaNew, 4), 0x00004550u);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(LfaNew + 4, 2), 0x8664);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(LfaNew + 6, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(LfaNew + 20, 2), OptSize);

        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(OptOff, 2), 0x020B);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 32, 4), 0x2000u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 36, 4), 0x0200u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 56, 4), 0x4000u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 60, 4), 0x0200u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 108, 4), 16u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 112 + (14 * 8), 4), 0x2080u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(OptOff + 112 + (14 * 8) + 4, 4), 0x48u);

        Encoding.ASCII.GetBytes(".text").CopyTo(file.AsSpan(SecTableOff));
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 8, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 12, 4), 0x2000u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 16, 4), 0x0400u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(SecTableOff + 20, 4), 0x0200u);
        Encoding.ASCII.GetBytes("DOTNET_RAW_FILE_IL_BODY").CopyTo(file.AsSpan(0x0200));
        // Valid minimal IMAGE_COR20_HEADER (cb = 0x48) at raw 0x0280 (RVA 0x2080) -> BSJB at raw 0x0300 (RVA 0x2100).
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x0280, 4), 0x48u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x0288, 4), 0x2100u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x028C, 4), 0x40u);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x0300, 4), 0x424A5342u); // BSJB
        return file;
    }

    public static void AssertSectionRawOffsetsMatchVirtual(
        byte[] peBytes,
        int lfaNew,
        bool is64Bit,
        uint[] expectedVas)
    {
        int optOff = lfaNew + 24;
        int optSize = is64Bit ? 240 : 224;
        int secTableOff = optOff + optSize;
        Assert.Equal(0x1000u, BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(optOff + 36, 4)));

        for (int i = 0; i < expectedVas.Length; i++)
        {
            int secOff = secTableOff + (i * 40);
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(secOff + 16, 4));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(secOff + 20, 4));
            Assert.Equal(expectedVas[i], rawPtr);
            Assert.True(rawSize > 0u && rawPtr + rawSize <= (uint)peBytes.Length);
        }
    }

    public static byte[] BuildTlv(Action<List<byte>> build)
    {
        List<byte> buf = [];
        build(buf);
        return [.. buf];
    }

    public static void WriteU32(List<byte> w, byte slot, uint v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.U32);
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    public static void WriteU64(List<byte> w, byte slot, ulong v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.U64);
        Span<byte> tmp = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    public static void WriteI64(List<byte> w, byte slot, long v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.I64);
        Span<byte> tmp = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    public static void WritePtr(List<byte> w, byte slot, ulong v)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Ptr);
        Span<byte> tmp = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(tmp, v);
        w.AddRange(tmp);
    }

    public static void WriteNtStatus(List<byte> w, byte slot, int status)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.NtStatus);
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(tmp, status);
        w.AddRange(tmp);
    }

    public static void WriteUtf8(List<byte> w, byte slot, string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Utf8);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(len, (ushort)bytes.Length);
        w.AddRange(len);
        w.AddRange(bytes);
    }

    public static void WriteUtf16Le(List<byte> w, byte slot, string text)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(text);
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Utf16Le);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(len, (ushort)bytes.Length);
        w.AddRange(len);
        w.AddRange(bytes);
    }

    public static void WriteBytesPreview(List<byte> w, byte slot, ReadOnlySpan<byte> sample, uint totalLen)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.BytesPreview);
        Span<byte> hdr = stackalloc byte[6];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[..4], totalLen);
        BinaryPrimitives.WriteUInt16LittleEndian(hdr.Slice(4, 2), (ushort)sample.Length);
        w.AddRange(hdr);
        w.AddRange(sample);
    }

    public static void WriteSockAddr(List<byte> w, byte slot, ReadOnlySpan<byte> sa)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.SockAddr);
        Span<byte> len = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(len, (ushort)sa.Length);
        w.AddRange(len);
        w.AddRange(sa);
    }

    public static void WriteGuid(List<byte> w, byte slot, Guid guid)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.Guid);
        Span<byte> bytes = stackalloc byte[16];
        Assert.True(guid.TryWriteBytes(bytes));
        w.AddRange(bytes);
    }

    public static void WriteHandlePid(List<byte> w, byte slot, ulong handle, uint pid)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.HandlePid);
        Span<byte> buf = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64LittleEndian(buf[..8], handle);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.Slice(8, 4), pid);
        w.AddRange(buf);
    }

    public static void WriteTlsSecret(List<byte> w, byte slot, byte labelId, ReadOnlySpan<byte> cr, ReadOnlySpan<byte> secret)
    {
        w.Add(slot);
        w.Add((byte)SvTlvWireType.TlsSecret);
        w.Add(labelId);
        w.Add((byte)secret.Length);
        w.AddRange(cr);
        w.AddRange(secret);
    }

    // ---------- Minimal Binary REGF + HvLE .LOG1 Builders for OfflineRegistryHiveDiffer ----------

    public static byte[] BuildMinimalRunHive(
        uint primarySeq,
        uint secondarySeq,
        params (string Name, string Value)[] runEntries)
    {
        byte[] hive = new byte[8192]; // 4096-byte base block + 4096-byte hbin

        // 1. regf base block
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x00, 4), 0x66676572u); // "regf"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x04, 4), primarySeq);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x08, 4), secondarySeq);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x28, 4), 4096u); // HiveBinsDataSize

        // 2. hbin header at file offset 0x1000
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1000, 4), 0x6E696268u); // "hbin"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1004, 4), 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1008, 4), 4096u);

        int cursor = 0x20; // relative to hbin start (0x1000)

        uint AllocCell(ReadOnlySpan<byte> body)
        {
            int rawSize = 4 + body.Length;
            int alignedSize = (rawSize + 7) & ~7;
            uint cellOffset = (uint)cursor;
            int fileOff = 0x1000 + cursor;
            BinaryPrimitives.WriteInt32LittleEndian(hive.AsSpan(fileOff, 4), -alignedSize);
            body.CopyTo(hive.AsSpan(fileOff + 4, body.Length));
            cursor += alignedSize;
            return cellOffset;
        }

        uint AllocLfSingle(uint childNkOffset, string childName)
        {
            byte[] lf = new byte[12];
            BinaryPrimitives.WriteUInt16LittleEndian(lf.AsSpan(0, 2), 0x666C); // "lf"
            BinaryPrimitives.WriteUInt16LittleEndian(lf.AsSpan(2, 2), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(lf.AsSpan(4, 4), childNkOffset);
            for (int i = 0; i < Math.Min(4, childName.Length); i++)
            {
                lf[8 + i] = (byte)childName[i];
            }

            return AllocCell(lf);
        }

        uint AllocNk(string name, uint subkeyCount, uint subkeyListOff, uint valueCount, uint valueListOff)
        {
            byte[] nameBytes = Encoding.Latin1.GetBytes(name);
            byte[] nk = new byte[0x4C + nameBytes.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x00, 2), 0x6B6E); // "nk"
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x02, 2), 0x0020); // NkFlagCompressedName
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x14, 4), subkeyCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x1C, 4), subkeyListOff);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x24, 4), valueCount);
            BinaryPrimitives.WriteUInt32LittleEndian(nk.AsSpan(0x28, 4), valueListOff);
            BinaryPrimitives.WriteUInt16LittleEndian(nk.AsSpan(0x48, 2), (ushort)nameBytes.Length);
            nameBytes.CopyTo(nk.AsSpan(0x4C));
            return AllocCell(nk);
        }

        // Allocate Root nk FIRST at fixed offset 0x20 (matching real Windows REGF layout so
        // dirty .LOG1 hbin page replay keeps base-block RootCellOffset == 0x20 invariant!).
        uint rootNk = AllocNk("Root", 1u, 0xFFFF_FFFFu, 0u, 0xFFFF_FFFFu);
        Assert.Equal(0x20u, rootNk);

        // Build vk + data cells for Run key
        uint[] vkOffsets = new uint[runEntries.Length];
        for (int i = 0; i < runEntries.Length; i++)
        {
            byte[] dataBytes = Encoding.Unicode.GetBytes(runEntries[i].Value + "\0");
            uint dataCellOff = AllocCell(dataBytes);
            byte[] valNameBytes = Encoding.Latin1.GetBytes(runEntries[i].Name);
            byte[] vk = new byte[0x14 + valNameBytes.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x00, 2), 0x6B76); // "vk"
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x02, 2), (ushort)valNameBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x04, 4), (uint)dataBytes.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x08, 4), dataCellOff);
            BinaryPrimitives.WriteUInt32LittleEndian(vk.AsSpan(0x0C, 4), 1u); // REG_SZ
            BinaryPrimitives.WriteUInt16LittleEndian(vk.AsSpan(0x10, 2), 0x0001); // VkFlagCompressedName
            valNameBytes.CopyTo(vk.AsSpan(0x14));
            vkOffsets[i] = AllocCell(vk);
        }

        byte[] valListBody = new byte[vkOffsets.Length * 4];
        for (int i = 0; i < vkOffsets.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(valListBody.AsSpan(i * 4, 4), vkOffsets[i]);
        }

        uint valListOff = AllocCell(valListBody);

        // Build key chain bottom-up: Software -> Microsoft -> Windows -> CurrentVersion -> Run
        uint runNk = AllocNk("Run", 0u, 0xFFFF_FFFFu, (uint)vkOffsets.Length, valListOff);
        uint cvNk = AllocNk("CurrentVersion", 1u, AllocLfSingle(runNk, "Run"), 0u, 0xFFFF_FFFFu);
        uint winNk = AllocNk("Windows", 1u, AllocLfSingle(cvNk, "CurrentVersion"), 0u, 0xFFFF_FFFFu);
        uint msNk = AllocNk("Microsoft", 1u, AllocLfSingle(winNk, "Windows"), 0u, 0xFFFF_FFFFu);
        uint swNk = AllocNk("Software", 1u, AllocLfSingle(msNk, "Microsoft"), 0u, 0xFFFF_FFFFu);
        uint rootSubkeyList = AllocLfSingle(swNk, "Software");

        // Patch rootNk's subkeyListOffset at cell body + 0x1C (file offset 0x1000 + rootNk + 4 + 0x1C)
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1000 + (int)rootNk + 4 + 0x1C, 4), rootSubkeyList);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x24, 4), rootNk);
        return hive;
    }

    public static byte[] BuildValidHvleLog1(
        uint sequenceNumber,
        uint hiveBinsDataSize,
        uint dirtyPageOffset,
        ReadOnlySpan<byte> dirtyPageBytes)
    {
        // Log base block (512 bytes) + 512-byte-aligned HvLE entry (40 header + 8 ref + 4096 data -> rounded up to 4608).
        const int LogBaseBlock = 512;
        const int HvleHeader = 40;
        int rawEntrySize = HvleHeader + 8 + dirtyPageBytes.Length;
        int entrySize = (rawEntrySize + 511) & ~511;

        byte[] log = new byte[LogBaseBlock + entrySize];
        BinaryPrimitives.WriteUInt32LittleEndian(log.AsSpan(0x00, 4), 0x66676572u); // "regf"

        Span<byte> entry = log.AsSpan(LogBaseBlock, entrySize);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x00, 4), 0x454C7648u); // "HvLE"
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x04, 4), (uint)entrySize);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x08, 4), 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x0C, 4), sequenceNumber);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x10, 4), hiveBinsDataSize);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x14, 4), 1u); // dirtyPagesCount

        // Dirty page reference at 0x28 + page bytes at 0x30
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x28, 4), dirtyPageOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(entry.Slice(0x2C, 4), (uint)dirtyPageBytes.Length);
        dirtyPageBytes.CopyTo(entry.Slice(0x30, dirtyPageBytes.Length));

        // Compute valid Marvin32 Hash1 over payload [0x28..] and Hash2 over header [0x00..0x20]
        ulong hash1 = OfflineRegistryHiveDiffer.ComputeHvleMarvin32(entry[HvleHeader..]);
        BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(0x18, 8), hash1);

        ulong hash2 = OfflineRegistryHiveDiffer.ComputeHvleMarvin32(entry[..0x20]);
        BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(0x20, 8), hash2);

        return log;
    }

    public static byte[] BuildCyclicSubkeyHive(bool useRiCycle)
    {
        byte[] hive = new byte[8192];
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x00, 4), 0x66676572u); // "regf"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x04, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x08, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x24, 4), 0x20u); // root at 0x20
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x28, 4), 4096u);
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1000, 4), 0x6E696268u); // "hbin"
        BinaryPrimitives.WriteUInt32LittleEndian(hive.AsSpan(0x1008, 4), 4096u);

        // Root nk at 0x20 (size 0x60) pointing to subkey list at 0x80
        Span<byte> rootCell = hive.AsSpan(0x1020, 0x60);
        BinaryPrimitives.WriteInt32LittleEndian(rootCell[..4], -0x60);
        Span<byte> nk = rootCell[4..];
        BinaryPrimitives.WriteUInt16LittleEndian(nk.Slice(0x00, 2), 0x6B6E); // "nk"
        BinaryPrimitives.WriteUInt16LittleEndian(nk.Slice(0x02, 2), 0x0020);
        BinaryPrimitives.WriteUInt32LittleEndian(nk.Slice(0x14, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(nk.Slice(0x1C, 4), 0x80u);
        BinaryPrimitives.WriteUInt32LittleEndian(nk.Slice(0x28, 4), 0xFFFF_FFFFu);
        BinaryPrimitives.WriteUInt16LittleEndian(nk.Slice(0x48, 2), 8);
        Encoding.Latin1.GetBytes("Software").CopyTo(nk.Slice(0x4C));

        // Subkey list at 0x80 (size 0x18) referencing either root nk (0x20) or itself (0x80)
        Span<byte> listCell = hive.AsSpan(0x1080, 0x18);
        BinaryPrimitives.WriteInt32LittleEndian(listCell[..4], -0x18);
        Span<byte> listBody = listCell[4..];
        BinaryPrimitives.WriteUInt16LittleEndian(listBody.Slice(0, 2), useRiCycle ? (ushort)0x6972u : (ushort)0x666Cu); // "ri" or "lf"
        BinaryPrimitives.WriteUInt16LittleEndian(listBody.Slice(2, 2), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(listBody.Slice(4, 4), useRiCycle ? 0x80u : 0x20u);

        return hive;
    }
}
