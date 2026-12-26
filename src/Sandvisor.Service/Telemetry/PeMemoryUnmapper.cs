using System.Buffers.Binary;

namespace Sandvisor.Service.Orchestration;

internal sealed record PeUnmapResult(
    byte[] Bytes,
    bool IsPe,
    bool Is64Bit,
    bool IsDotNet,
    bool WasUnmapped,
    int SectionCount);

/// <summary>
/// Pure-C# .NET 10 Native AOT PE32/PE32+ memory-dump unmapper.
/// Recovers wiped <c>MZ</c> / <c>e_lfanew</c> headers, preserves already file-aligned buffers
/// (e.g. <c>Assembly.Load(byte[])</c>), and re-aligns virtually-mapped memory dumps so section
/// raw offsets match virtual offsets for clean inspection in IDA, Ghidra, Rizin, and <c>dumpbin</c>.
/// </summary>
internal static class PeMemoryUnmapper
{
    private const ushort ImageDosSignature = 0x5A4D;
    private const uint ImageNtSignature = 0x00004550u;
    private const ushort MachineI386 = 0x014C;
    private const ushort MachineAmd64 = 0x8664;
    private const ushort MachineArm64 = 0xAA64;
    private const ushort Pe32Magic = 0x010B;
    private const ushort Pe32PlusMagic = 0x020B;
    private const int ComDescriptorDirectoryIndex = 14;
    private const int MaxReasonableSections = 96;
    private const int SectionHeaderSize = 40;
    private const int MaxLfaNew = 0x1000;

    private readonly record struct NtHeaderLayout(
        int LfaNew,
        bool Is64Bit,
        bool IsDotNet,
        ushort SectionCount,
        ushort OptionalHeaderSize,
        int OptionalHeaderOffset,
        int SectionTableOffset,
        uint SectionAlignment,
        uint FileAlignment,
        uint SizeOfImage,
        uint SizeOfHeaders);

    public static PeUnmapResult TryUnmap(ReadOnlySpan<byte> rawDump)
    {
        if (rawDump.Length < 0x80)
        {
            return new PeUnmapResult(
                Bytes: rawDump.ToArray(),
                IsPe: false,
                Is64Bit: false,
                IsDotNet: false,
                WasUnmapped: false,
                SectionCount: 0);
        }

        bool hadDosMagic = BinaryPrimitives.ReadUInt16LittleEndian(rawDump[..2]) == ImageDosSignature;
        int rawLfaNew = BinaryPrimitives.ReadInt32LittleEndian(rawDump.Slice(0x3C, 4));
        bool recoveredHeader = false;

        if (!TryValidateNtHeaders(rawDump, rawLfaNew, out NtHeaderLayout layout))
        {
            if (!TryScanForNtHeaders(rawDump, out layout))
            {
                return new PeUnmapResult(
                    Bytes: rawDump.ToArray(),
                    IsPe: false,
                    Is64Bit: false,
                    IsDotNet: false,
                    WasUnmapped: false,
                    SectionCount: 0);
            }

            recoveredHeader = true;
        }
        else if (!hadDosMagic)
        {
            recoveredHeader = true;
        }

        byte[] output = rawDump.ToArray();
        bool modified = false;

        if (recoveredHeader)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(0, 2), ImageDosSignature);
            BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(0x3C, 4), layout.LfaNew);
            modified = true;
        }

        if (layout.SectionCount == 0)
        {
            return new PeUnmapResult(
                Bytes: output,
                IsPe: true,
                Is64Bit: layout.Is64Bit,
                IsDotNet: layout.IsDotNet,
                WasUnmapped: modified,
                SectionCount: 0);
        }

        if (!ShouldUnmapVirtualSections(output, layout))
        {
            return new PeUnmapResult(
                Bytes: output,
                IsPe: true,
                Is64Bit: layout.Is64Bit,
                IsDotNet: layout.IsDotNet,
                WasUnmapped: modified,
                SectionCount: layout.SectionCount);
        }

        uint effectiveSectionAlign = NormalizeAlignment(layout.SectionAlignment, fallback: 0x1000u);
        uint effectiveFileAlign = Math.Clamp(effectiveSectionAlign, 0x200u, 0x10000u);
        if (!IsPowerOfTwo(effectiveFileAlign))
        {
            effectiveFileAlign = 0x1000u;
        }

        // Gather section virtual addresses sorted so each section's raw size never overlaps the next section.
        Span<uint> sortedVas = stackalloc uint[layout.SectionCount];
        uint minSectionVa = uint.MaxValue;
        for (int i = 0; i < layout.SectionCount; i++)
        {
            int secOff = layout.SectionTableOffset + (i * SectionHeaderSize);
            uint va = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(secOff + 12, 4));
            sortedVas[i] = va;
            if (va > 0u && va < minSectionVa)
            {
                minSectionVa = va;
            }
        }

        sortedVas.Sort();

        uint maxVirtualEnd = 0u;
        uint outputLenU32 = (uint)output.Length;

        for (int i = 0; i < layout.SectionCount; i++)
        {
            int secOff = layout.SectionTableOffset + (i * SectionHeaderSize);
            uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(secOff + 8, 4));
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(secOff + 12, 4));
            uint oldRawSize = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(secOff + 16, 4));
            uint oldRawPtr = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(secOff + 20, 4));

            uint newRawPtr;
            uint newRawSize;

            if (virtualAddress == 0u || virtualAddress >= outputLenU32)
            {
                newRawPtr = 0u;
                newRawSize = 0u;
            }
            else
            {
                newRawPtr = virtualAddress;
                uint availFromVa = outputLenU32 - virtualAddress;
                uint nextVaBound = FindNextSectionVa(sortedVas, virtualAddress, outputLenU32) - virtualAddress;
                uint maxAllowedSize = Math.Min(availFromVa, nextVaBound);

                uint desiredSize = Math.Max(virtualSize, oldRawSize);
                if (desiredSize == 0u)
                {
                    desiredSize = maxAllowedSize;
                }

                uint aligned = AlignUpU32(desiredSize, effectiveFileAlign);
                if (aligned == 0u || aligned > maxAllowedSize)
                {
                    aligned = maxAllowedSize;
                }

                newRawSize = aligned;
                ulong secEnd = (ulong)virtualAddress + Math.Max(virtualSize, newRawSize);
                if (secEnd > maxVirtualEnd && secEnd <= uint.MaxValue)
                {
                    maxVirtualEnd = (uint)secEnd;
                }
            }

            if (newRawSize != oldRawSize)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(secOff + 16, 4), newRawSize);
                modified = true;
            }

            if (newRawPtr != oldRawPtr)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(secOff + 20, 4), newRawPtr);
                modified = true;
            }
        }

        // Update FileAlignment in OptionalHeader so PointerToRawData == VirtualAddress stays spec-valid.
        if (layout.FileAlignment != effectiveFileAlign)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                output.AsSpan(layout.OptionalHeaderOffset + 36, 4),
                effectiveFileAlign);
            modified = true;
        }

        // Clamp SizeOfHeaders inside [sectionTableEnd, firstSectionVa] and round up to effectiveFileAlign.
        uint secTableEnd = (uint)(layout.SectionTableOffset + (layout.SectionCount * SectionHeaderSize));
        uint maxHeadersBound = minSectionVa < outputLenU32 ? minSectionVa : outputLenU32;
        uint desiredHeaders = layout.SizeOfHeaders;
        bool misalignedHeaders = (desiredHeaders % effectiveFileAlign) != 0u;
        if (desiredHeaders < secTableEnd || desiredHeaders > maxHeadersBound || misalignedHeaders)
        {
            uint baseHeaders = desiredHeaders >= secTableEnd && desiredHeaders <= maxHeadersBound
                ? desiredHeaders
                : secTableEnd;
            desiredHeaders = Math.Min(AlignUpU32(baseHeaders, effectiveFileAlign), maxHeadersBound);
            if (desiredHeaders < secTableEnd)
            {
                desiredHeaders = secTableEnd;
            }

            if (desiredHeaders != layout.SizeOfHeaders)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(
                    output.AsSpan(layout.OptionalHeaderOffset + 60, 4),
                    desiredHeaders);
                modified = true;
            }
        }

        // Clamp SizeOfImage to aligned virtual image extent covered by buffer.
        uint maxAlignedBuf = AlignUpU32(outputLenU32, effectiveSectionAlign);
        uint computedImageSize = AlignUpU32(Math.Max(maxVirtualEnd, desiredHeaders), effectiveSectionAlign);
        if (computedImageSize > 0u
            && (layout.SizeOfImage == 0u || layout.SizeOfImage > maxAlignedBuf || layout.SizeOfImage < computedImageSize))
        {
            uint clampedImageSize = Math.Min(computedImageSize, maxAlignedBuf);
            if (clampedImageSize != layout.SizeOfImage && clampedImageSize > 0u)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(
                    output.AsSpan(layout.OptionalHeaderOffset + 56, 4),
                    clampedImageSize);
                modified = true;
            }
        }

        return new PeUnmapResult(
            Bytes: output,
            IsPe: true,
            Is64Bit: layout.Is64Bit,
            IsDotNet: layout.IsDotNet,
            WasUnmapped: modified,
            SectionCount: layout.SectionCount);
    }

    private static bool ShouldUnmapVirtualSections(ReadOnlySpan<byte> data, NtHeaderLayout layout)
    {
        uint firstSecVa = uint.MaxValue;
        uint firstSecRawPtr = 0u;
        ulong maxRawEnd = 0ul;
        bool anyMismatch = false;
        bool anyValidVaInBuffer = false;

        for (int i = 0; i < layout.SectionCount; i++)
        {
            int secOff = layout.SectionTableOffset + (i * SectionHeaderSize);
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(secOff + 12, 4));
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(secOff + 16, 4));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(secOff + 20, 4));

            if (virtualAddress > 0u && virtualAddress < firstSecVa)
            {
                firstSecVa = virtualAddress;
                firstSecRawPtr = rawPtr;
            }

            if (rawPtr != virtualAddress)
            {
                anyMismatch = true;
            }

            if (virtualAddress > 0u && virtualAddress < (uint)data.Length)
            {
                anyValidVaInBuffer = true;
            }

            ulong rawEnd = (ulong)rawPtr + rawSize;
            if (rawEnd > maxRawEnd)
            {
                maxRawEnd = rawEnd;
            }
        }

        if (!anyValidVaInBuffer || firstSecVa == uint.MaxValue || firstSecVa >= (uint)data.Length)
        {
            return false;
        }

        if (!anyMismatch)
        {
            // Already aligned PointerToRawData == VirtualAddress; still clamp out-of-bounds sizes if needed.
            return maxRawEnd > (ulong)data.Length || layout.SizeOfImage > AlignUpU32((uint)data.Length, 0x1000u);
        }

        // If the buffer matches an on-disk file layout (including signed .NET / overlay PEs where
        // data.Length >= maxVaEnd) with section data starting at firstSecRawPtr in [secTableEnd, firstSecVa)
        // and containing non-zero section bytes before firstSecVa, preserve it intact.
        uint secTableEnd = (uint)(layout.SectionTableOffset + (layout.SectionCount * SectionHeaderSize));
        if (maxRawEnd > 0ul
            && (ulong)data.Length >= maxRawEnd
            && firstSecRawPtr >= secTableEnd
            && firstSecRawPtr < firstSecVa
            && HasNonZeroBytes(data, (int)firstSecRawPtr, (int)Math.Min(firstSecVa - firstSecRawPtr, 4096u)))
        {
            return false;
        }

        return true;
    }

    private static bool HasNonZeroBytes(ReadOnlySpan<byte> data, int offset, int length)
    {
        if (offset < 0 || length <= 0 || offset >= data.Length)
        {
            return false;
        }

        int count = Math.Min(length, data.Length - offset);
        ReadOnlySpan<byte> slice = data.Slice(offset, count);
        for (int i = 0; i < slice.Length; i++)
        {
            if (slice[i] != 0)
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryScanForNtHeaders(ReadOnlySpan<byte> data, out NtHeaderLayout layout)
    {
        layout = default;
        int maxOff = Math.Min(MaxLfaNew, data.Length - 120);
        for (int cand = 0x40; cand <= maxOff; cand += 4)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(cand, 4)) == ImageNtSignature
                && TryValidateNtHeaders(data, cand, out layout))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryValidateNtHeaders(ReadOnlySpan<byte> data, int lfanew, out NtHeaderLayout layout)
    {
        layout = default;
        if (lfanew < 0x40 || lfanew > MaxLfaNew || lfanew + 24 + 96 > data.Length)
        {
            return false;
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(lfanew, 4)) != ImageNtSignature)
        {
            return false;
        }

        ushort machine = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(lfanew + 4, 2));
        if (machine is not (MachineI386 or MachineAmd64 or MachineArm64))
        {
            return false;
        }

        ushort sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(lfanew + 6, 2));
        if (sectionCount > MaxReasonableSections)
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
        int dataDirCountOff;
        int dataDirsOff;
        if (magic == Pe32Magic && machine == MachineI386)
        {
            is64 = false;
            dataDirCountOff = optOff + 92;
            dataDirsOff = optOff + 96;
        }
        else if (magic == Pe32PlusMagic && machine is MachineAmd64 or MachineArm64 && optSize >= 112)
        {
            is64 = true;
            dataDirCountOff = optOff + 108;
            dataDirsOff = optOff + 112;
        }
        else
        {
            return false;
        }

        int secTableOff = optOff + optSize;
        if (secTableOff + (sectionCount * SectionHeaderSize) > data.Length)
        {
            return false;
        }

        uint sectionAlignment = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 32, 4));
        uint fileAlignment = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 36, 4));
        uint sizeOfImage = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 56, 4));
        uint sizeOfHeaders = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(optOff + 60, 4));

        bool isDotNet = false;
        if (dataDirCountOff + 4 <= optOff + optSize)
        {
            uint numDirs = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(dataDirCountOff, 4));
            int comDirOff = dataDirsOff + (ComDescriptorDirectoryIndex * 8);
            if (numDirs > ComDescriptorDirectoryIndex && comDirOff + 8 <= optOff + optSize)
            {
                uint comRva = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(comDirOff, 4));
                uint comSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(comDirOff + 4, 4));
                isDotNet = comRva != 0u && comSize != 0u;
            }
        }

        layout = new NtHeaderLayout(
            LfaNew: lfanew,
            Is64Bit: is64,
            IsDotNet: isDotNet,
            SectionCount: sectionCount,
            OptionalHeaderSize: optSize,
            OptionalHeaderOffset: optOff,
            SectionTableOffset: secTableOff,
            SectionAlignment: sectionAlignment,
            FileAlignment: fileAlignment,
            SizeOfImage: sizeOfImage,
            SizeOfHeaders: sizeOfHeaders);
        return true;
    }

    private static uint FindNextSectionVa(ReadOnlySpan<uint> sortedVas, uint currentVa, uint defaultBound)
    {
        for (int i = 0; i < sortedVas.Length; i++)
        {
            if (sortedVas[i] > currentVa)
            {
                return Math.Min(sortedVas[i], defaultBound);
            }
        }

        return defaultBound;
    }

    private static uint NormalizeAlignment(uint value, uint fallback)
    {
        return value >= 0x200u && value <= 0x100000u && IsPowerOfTwo(value)
            ? value
            : fallback;
    }

    private static bool IsPowerOfTwo(uint value) => value != 0u && (value & (value - 1u)) == 0u;

    private static uint AlignUpU32(uint value, uint alignment)
    {
        if (alignment <= 1u || !IsPowerOfTwo(alignment))
        {
            return value;
        }

        ulong aligned = ((ulong)value + (alignment - 1ul)) & ~(ulong)(alignment - 1u);
        return aligned > uint.MaxValue ? uint.MaxValue : (uint)aligned;
    }
}
