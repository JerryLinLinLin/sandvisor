using System.Buffers.Binary;
using System.Numerics;
using System.Text;

namespace Sandvisor.Service.Orchestration;

internal sealed record PeUnmapResult(
    byte[] Bytes,
    bool IsPe,
    bool Is64Bit,
    bool IsDotNet,
    bool WasUnmapped,
    int SectionCount,
    string? DotNetAssemblyName = null,
    string? DotNetModuleName = null,
    string? DotNetRuntimeVersion = null);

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
    private const uint MetadataRootSignature = 0x424A5342u;
    private const int Cor20HeaderMinSize = 0x48;
    private const int MaxMetadataStringLength = 128;
    private const int MaxReasonableSections = 96;
    private const int SectionHeaderSize = 40;
    private const int MaxLfaNew = 0x1000;

    private readonly record struct NtHeaderLayout(
        int LfaNew,
        bool Is64Bit,
        bool IsDotNet,
        uint ComDirectoryRva,
        uint ComDirectorySize,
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
                IsDotNet: false,
                WasUnmapped: modified,
                SectionCount: 0);
        }

        if (!ShouldUnmapVirtualSections(output, layout))
        {
            TryExtractDotNetMetadata(
                output,
                layout,
                out bool flatVerifiedDotNet,
                out string? flatAssemblyName,
                out string? flatModuleName,
                out string? flatRuntimeVersion);
            return new PeUnmapResult(
                Bytes: output,
                IsPe: true,
                Is64Bit: layout.Is64Bit,
                IsDotNet: flatVerifiedDotNet,
                WasUnmapped: modified,
                SectionCount: layout.SectionCount,
                DotNetAssemblyName: flatAssemblyName,
                DotNetModuleName: flatModuleName,
                DotNetRuntimeVersion: flatRuntimeVersion);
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

        TryExtractDotNetMetadata(
            output,
            layout,
            out bool verifiedDotNet,
            out string? assemblyName,
            out string? moduleName,
            out string? runtimeVersion);

        return new PeUnmapResult(
            Bytes: output,
            IsPe: true,
            Is64Bit: layout.Is64Bit,
            IsDotNet: verifiedDotNet,
            WasUnmapped: modified,
            SectionCount: layout.SectionCount,
            DotNetAssemblyName: assemblyName,
            DotNetModuleName: moduleName,
            DotNetRuntimeVersion: runtimeVersion);
    }

    private static void TryExtractDotNetMetadata(
        byte[] peBytes,
        NtHeaderLayout layout,
        out bool verifiedDotNetMetadata,
        out string? assemblyName,
        out string? moduleName,
        out string? runtimeVersion)
    {
        verifiedDotNetMetadata = false;
        assemblyName = null;
        moduleName = null;
        runtimeVersion = null;

        if (!layout.IsDotNet || layout.ComDirectoryRva == 0u || layout.ComDirectorySize < Cor20HeaderMinSize)
        {
            return;
        }

        if (!TryRvaToFileOffset(peBytes, layout, layout.ComDirectoryRva, out int corHeaderOffset)
            || corHeaderOffset < 0
            || corHeaderOffset + Cor20HeaderMinSize > peBytes.Length)
        {
            return;
        }

        uint corHeaderCb = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(corHeaderOffset, 4));
        if (corHeaderCb < Cor20HeaderMinSize)
        {
            return;
        }

        uint metadataRva = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(corHeaderOffset + 8, 4));
        uint metadataSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.AsSpan(corHeaderOffset + 12, 4));
        if (metadataRva == 0u || metadataSize < 16u)
        {
            return;
        }

        if (!TryRvaToFileOffset(peBytes, layout, metadataRva, out int metadataOffset)
            || metadataOffset < 0
            || metadataOffset + 16 > peBytes.Length)
        {
            return;
        }

        int availableLength = Math.Min(
            (int)Math.Min(metadataSize, (uint)int.MaxValue),
            peBytes.Length - metadataOffset);
        if (availableLength < 20)
        {
            return;
        }

        ReadOnlySpan<byte> meta = peBytes.AsSpan(metadataOffset, availableLength);
        if (BinaryPrimitives.ReadUInt32LittleEndian(meta[..4]) != MetadataRootSignature)
        {
            return;
        }

        // Verified valid IMAGE_COR20_HEADER (cb >= 0x48) resolving to BSJB (0x424A5342) metadata root.
        verifiedDotNetMetadata = true;

        uint versionLen = BinaryPrimitives.ReadUInt32LittleEndian(meta.Slice(12, 4));
        if (versionLen > 256u || 16 + (int)versionLen + 4 > meta.Length)
        {
            return;
        }

        if (versionLen > 0u)
        {
            runtimeVersion = DecodeBoundedUtf8MetadataString(meta.Slice(16, (int)versionLen));
        }

        int pos = 16 + (int)versionLen;
        if ((pos & 3) != 0)
        {
            pos = (pos + 3) & ~3;
        }

        if (pos + 4 > meta.Length)
        {
            return;
        }

        ushort streamCount = BinaryPrimitives.ReadUInt16LittleEndian(meta.Slice(pos + 2, 2));
        pos += 4;
        if (streamCount == 0 || streamCount > 64)
        {
            return;
        }

        ReadOnlySpan<byte> tablesStream = default;
        ReadOnlySpan<byte> stringsStream = default;
        for (int i = 0; i < streamCount; i++)
        {
            if (pos + 8 >= meta.Length)
            {
                return;
            }

            uint streamOffset = BinaryPrimitives.ReadUInt32LittleEndian(meta.Slice(pos, 4));
            uint streamSize = BinaryPrimitives.ReadUInt32LittleEndian(meta.Slice(pos + 4, 4));
            pos += 8;

            int nameStart = pos;
            int nameMax = Math.Min(meta.Length, nameStart + 32);
            int nameEnd = nameStart;
            while (nameEnd < nameMax && meta[nameEnd] != 0)
            {
                nameEnd++;
            }

            if (nameEnd >= meta.Length || meta[nameEnd] != 0)
            {
                return;
            }

            ReadOnlySpan<byte> nameBytes = meta[nameStart..nameEnd];
            int namePaddedLen = ((nameEnd - nameStart + 1) + 3) & ~3;
            if (nameStart + namePaddedLen > meta.Length)
            {
                return;
            }

            pos = nameStart + namePaddedLen;

            ulong streamEnd = (ulong)streamOffset + streamSize;
            if (streamSize == 0u || streamEnd > (ulong)meta.Length)
            {
                continue;
            }

            if (tablesStream.IsEmpty
                && (nameBytes.SequenceEqual("#~"u8) || nameBytes.SequenceEqual("#-"u8)))
            {
                tablesStream = meta.Slice((int)streamOffset, (int)streamSize);
            }
            else if (stringsStream.IsEmpty && nameBytes.SequenceEqual("#Strings"u8))
            {
                stringsStream = meta.Slice((int)streamOffset, (int)streamSize);
            }
        }

        if (tablesStream.Length < 24 || stringsStream.IsEmpty)
        {
            return;
        }

        byte heapSizes = tablesStream[6];
        int strIdxSize = (heapSizes & 0x01) != 0 ? 4 : 2;
        int guidIdxSize = (heapSizes & 0x02) != 0 ? 4 : 2;
        int blobIdxSize = (heapSizes & 0x04) != 0 ? 4 : 2;
        ulong validMask = BinaryPrimitives.ReadUInt64LittleEndian(tablesStream.Slice(8, 8));

        int presentTables = BitOperations.PopCount(validMask);
        int extraDataBytes = (heapSizes & 0x40) != 0 ? 4 : 0;
        int dataOffset = 24 + (presentTables * 4) + extraDataBytes;
        if (dataOffset > tablesStream.Length)
        {
            return;
        }

        Span<uint> rowCounts = stackalloc uint[64];
        int rowCursor = 24;
        for (int t = 0; t < 64; t++)
        {
            if ((validMask & (1UL << t)) == 0UL)
            {
                continue;
            }

            uint count = BinaryPrimitives.ReadUInt32LittleEndian(tablesStream.Slice(rowCursor, 4));
            rowCursor += 4;
            if (count > 0x0100_0000u)
            {
                return;
            }

            rowCounts[t] = count;
        }

        // Table 0x00 (Module): Generation (2B) + Name (strIdxSize) + Mvid + EncId + EncBaseId.
        if (rowCounts[0] > 0u && dataOffset + 2 + strIdxSize <= tablesStream.Length)
        {
            uint modNameIdx = ReadMetadataIndex(tablesStream, dataOffset + 2, strIdxSize);
            moduleName = ReadStringHeapEntry(stringsStream, modNameIdx);
        }

        // Advance past tables 0x00..0x1F to reach Table 0x20 (Assembly).
        if (rowCounts[0x20] == 0u)
        {
            return;
        }

        long tableOffset = dataOffset;
        for (int t = 0; t < 0x20; t++)
        {
            uint rows = rowCounts[t];
            if (rows == 0u)
            {
                continue;
            }

            int rowSize = ComputeEcma335TableRowSize(t, rowCounts, strIdxSize, guidIdxSize, blobIdxSize);
            if (rowSize <= 0)
            {
                return;
            }

            tableOffset += (long)rows * rowSize;
            if (tableOffset > tablesStream.Length)
            {
                return;
            }
        }

        // Table 0x20 (Assembly): HashAlgId(4)+Ver(8)+Flags(4)+PublicKey(blobIdxSize)+Name(strIdxSize).
        int asmNameOff = (int)tableOffset + 16 + blobIdxSize;
        if (asmNameOff + strIdxSize <= tablesStream.Length)
        {
            uint asmNameIdx = ReadMetadataIndex(tablesStream, asmNameOff, strIdxSize);
            assemblyName = ReadStringHeapEntry(stringsStream, asmNameIdx);
        }
    }

    private static uint ReadMetadataIndex(ReadOnlySpan<byte> data, int offset, int width)
    {
        return width == 4
            ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4))
            : BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
    }

    private static string? ReadStringHeapEntry(ReadOnlySpan<byte> stringsHeap, uint index)
    {
        if (index == 0u || index >= (uint)stringsHeap.Length)
        {
            return null;
        }

        int start = (int)index;
        int limit = Math.Min(stringsHeap.Length, start + (MaxMetadataStringLength * 3));
        int end = start;
        while (end < limit && stringsHeap[end] != 0)
        {
            end++;
        }

        if (end <= start)
        {
            return null;
        }

        return DecodeBoundedUtf8MetadataString(stringsHeap[start..end]);
    }

    private static string? DecodeBoundedUtf8MetadataString(ReadOnlySpan<byte> bytes)
    {
        int nulIdx = bytes.IndexOf((byte)0);
        ReadOnlySpan<byte> slice = nulIdx >= 0 ? bytes[..nulIdx] : bytes;
        if (slice.IsEmpty)
        {
            return null;
        }

        int cappedBytes = Math.Min(slice.Length, MaxMetadataStringLength * 3);
        string decoded = Encoding.UTF8.GetString(slice[..cappedBytes]).Trim();
        if (decoded.Length == 0)
        {
            return null;
        }

        return decoded.Length > MaxMetadataStringLength
            ? decoded[..MaxMetadataStringLength]
            : decoded;
    }

    private static int ComputeEcma335TableRowSize(
        int tableId,
        ReadOnlySpan<uint> rows,
        int strSz,
        int guidSz,
        int blobSz)
    {
        static int Simple(ReadOnlySpan<uint> r, int id) => r[id] < 65536u ? 2 : 4;
        static int Coded(uint maxRows, int tagBits) => maxRows < (1u << (16 - tagBits)) ? 2 : 4;

        int typeDefOrRef = Coded(Math.Max(rows[0x02], Math.Max(rows[0x01], rows[0x1B])), 2);
        int hasConstant = Coded(Math.Max(rows[0x04], Math.Max(rows[0x08], rows[0x17])), 2);
        int hasFieldMarshal = Coded(Math.Max(rows[0x04], rows[0x08]), 1);
        int hasDeclSecurity = Coded(Math.Max(rows[0x02], Math.Max(rows[0x06], rows[0x20])), 2);
        int memberRefParent = Coded(
            Math.Max(rows[0x02], Math.Max(rows[0x01], Math.Max(rows[0x1A], Math.Max(rows[0x06], rows[0x1B])))), 3);
        int hasSemantics = Coded(Math.Max(rows[0x14], rows[0x17]), 1);
        int methodDefOrRef = Coded(Math.Max(rows[0x06], rows[0x0A]), 1);
        int memberForwarded = Coded(Math.Max(rows[0x04], rows[0x06]), 1);
        int customAttrType = Coded(Math.Max(rows[0x06], rows[0x0A]), 3);
        int resolutionScope = Coded(
            Math.Max(rows[0x00], Math.Max(rows[0x1A], Math.Max(rows[0x23], rows[0x01]))), 2);

        uint maxHasCustomAttr = 0u;
        ReadOnlySpan<int> customAttrTargets =
        [
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
            0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ];
        for (int i = 0; i < customAttrTargets.Length; i++)
        {
            if (rows[customAttrTargets[i]] > maxHasCustomAttr)
            {
                maxHasCustomAttr = rows[customAttrTargets[i]];
            }
        }

        int hasCustomAttr = Coded(maxHasCustomAttr, 5);

        return tableId switch
        {
            0x00 => 2 + strSz + (guidSz * 3),                                   // Module
            0x01 => resolutionScope + (strSz * 2),                              // TypeRef
            0x02 => 4 + (strSz * 2) + typeDefOrRef + Simple(rows, 0x04) + Simple(rows, 0x06), // TypeDef
            0x03 => Simple(rows, 0x04),                                         // FieldPtr
            0x04 => 2 + strSz + blobSz,                                         // Field
            0x05 => Simple(rows, 0x06),                                         // MethodPtr
            0x06 => 8 + strSz + blobSz + Simple(rows, 0x08),                    // MethodDef
            0x07 => Simple(rows, 0x08),                                         // ParamPtr
            0x08 => 4 + strSz,                                                  // Param
            0x09 => Simple(rows, 0x02) + typeDefOrRef,                          // InterfaceImpl
            0x0A => memberRefParent + strSz + blobSz,                           // MemberRef
            0x0B => 2 + hasConstant + blobSz,                                   // Constant
            0x0C => hasCustomAttr + customAttrType + blobSz,                    // CustomAttribute
            0x0D => hasFieldMarshal + blobSz,                                   // FieldMarshal
            0x0E => 2 + hasDeclSecurity + blobSz,                               // DeclSecurity
            0x0F => 6 + Simple(rows, 0x02),                                     // ClassLayout
            0x10 => 4 + Simple(rows, 0x04),                                     // FieldLayout
            0x11 => blobSz,                                                     // StandAloneSig
            0x12 => Simple(rows, 0x02) + Simple(rows, 0x14),                    // EventMap
            0x13 => Simple(rows, 0x14),                                         // EventPtr
            0x14 => 2 + strSz + typeDefOrRef,                                   // Event
            0x15 => Simple(rows, 0x02) + Simple(rows, 0x17),                    // PropertyMap
            0x16 => Simple(rows, 0x17),                                         // PropertyPtr
            0x17 => 2 + strSz + blobSz,                                         // Property
            0x18 => 2 + Simple(rows, 0x06) + hasSemantics,                      // MethodSemantics
            0x19 => Simple(rows, 0x02) + (methodDefOrRef * 2),                  // MethodImpl
            0x1A => strSz,                                                      // ModuleRef
            0x1B => blobSz,                                                     // TypeSpec
            0x1C => 2 + memberForwarded + strSz + Simple(rows, 0x1A),           // ImplMap
            0x1D => 4 + Simple(rows, 0x04),                                     // FieldRVA
            0x1E => 8,                                                          // ENCLog
            0x1F => 4,                                                          // ENCMap
            _ => -1,
        };
    }

    private static bool TryRvaToFileOffset(
        ReadOnlySpan<byte> peBytes,
        NtHeaderLayout layout,
        uint rva,
        out int fileOffset)
    {
        fileOffset = 0;
        uint sizeOfHeaders = BinaryPrimitives.ReadUInt32LittleEndian(
            peBytes.Slice(layout.OptionalHeaderOffset + 60, 4));
        if (rva < sizeOfHeaders && rva < (uint)peBytes.Length)
        {
            fileOffset = (int)rva;
            return true;
        }

        for (int i = 0; i < layout.SectionCount; i++)
        {
            int secOff = layout.SectionTableOffset + (i * SectionHeaderSize);
            if (secOff + SectionHeaderSize > peBytes.Length)
            {
                break;
            }

            uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(secOff + 8, 4));
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(secOff + 12, 4));
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(secOff + 16, 4));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(secOff + 20, 4));
            uint span = Math.Max(virtualSize, rawSize);
            if (rva >= virtualAddress)
            {
                uint delta = rva - virtualAddress;
                if (delta < span && delta < rawSize)
                {
                    ulong offset = (ulong)rawPtr + delta;
                    if (offset < (ulong)peBytes.Length)
                    {
                        fileOffset = (int)offset;
                        return true;
                    }
                }
            }
        }

        return false;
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
        uint comRva = 0u;
        uint comSize = 0u;
        if (dataDirCountOff + 4 <= optOff + optSize)
        {
            uint numDirs = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(dataDirCountOff, 4));
            int comDirOff = dataDirsOff + (ComDescriptorDirectoryIndex * 8);
            if (numDirs > ComDescriptorDirectoryIndex && comDirOff + 8 <= optOff + optSize)
            {
                comRva = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(comDirOff, 4));
                comSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(comDirOff + 4, 4));
                isDotNet = comRva != 0u && comSize != 0u;
            }
        }

        layout = new NtHeaderLayout(
            LfaNew: lfanew,
            Is64Bit: is64,
            IsDotNet: isDotNet,
            ComDirectoryRva: comRva,
            ComDirectorySize: comSize,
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
