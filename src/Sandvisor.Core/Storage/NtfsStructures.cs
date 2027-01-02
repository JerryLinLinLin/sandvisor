using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Sandvisor.Core.Storage;

/// <summary>A run of clusters: where a part of a file is stored on the volume.</summary>
internal readonly record struct NtfsExtent(long FileOffset, long VolumeOffset, long Length);

/// <summary>Where the main data stream of a file is stored.</summary>
/// <param name="FileAttributes">Attributes of the file, including reparse points that Windows hides.</param>
/// <param name="IsTransformed">The stored bytes differ from the content (compressed, sparse or encrypted).</param>
/// <param name="IsResident">The data is inside the file's record in the master file table.</param>
/// <param name="Length">Size of the file.</param>
/// <param name="ValidLength">Bytes that were written. Everything after them reads as zeros.</param>
/// <param name="Extents">Runs that cover the valid length without gaps, in file order.</param>
internal sealed record NtfsDataLocation(
    FileAttributes FileAttributes,
    bool IsTransformed,
    bool IsResident,
    long Length,
    long ValidLength,
    IReadOnlyList<NtfsExtent> Extents);

/// <summary>Reads <c>FILE_ID_BOTH_DIR_INFORMATION</c> lists.</summary>
internal static class NtfsDirectoryListing
{
    private const int EntryHeaderBytes = 104;
    private const int MaxShortNameBytes = 24;

    /// <summary>Finds a file by its long name or its 8.3 name.</summary>
    /// <exception cref="IOException">Several files differ only in the case of this name.</exception>
    public static bool TryFindFile(ReadOnlySpan<byte> buffer, ReadOnlySpan<char> fileName, out ulong fileId)
    {
        fileId = 0;
        bool isFound = false;
        bool isAmbiguous = false;
        while (true)
        {
            NtfsFileLayout.Require(buffer.Length >= EntryHeaderBytes);
            int nextOffset = BinaryPrimitives.ReadInt32LittleEndian(buffer);
            var attributes = (FileAttributes)BinaryPrimitives.ReadUInt32LittleEndian(buffer[56..]);
            int nameBytes = BinaryPrimitives.ReadInt32LittleEndian(buffer[60..]);
            int shortNameBytes = buffer[68];
            NtfsFileLayout.Require(nameBytes >= 0
                && nameBytes <= buffer.Length - EntryHeaderBytes
                && shortNameBytes <= MaxShortNameBytes);
            if ((attributes & FileAttributes.Directory) == 0)
            {
                ReadOnlySpan<char> name = MemoryMarshal.Cast<byte, char>(buffer.Slice(EntryHeaderBytes, nameBytes));
                ReadOnlySpan<char> shortName = MemoryMarshal.Cast<byte, char>(buffer.Slice(70, shortNameBytes));
                ulong entryId = BinaryPrimitives.ReadUInt64LittleEndian(buffer[96..]);
                if (name.SequenceEqual(fileName))
                {
                    fileId = entryId;
                    return true;
                }

                if (name.Equals(fileName, StringComparison.OrdinalIgnoreCase)
                    || shortName.Equals(fileName, StringComparison.OrdinalIgnoreCase))
                {
                    isAmbiguous |= isFound;
                    isFound = true;
                    fileId = entryId;
                }
            }

            if (nextOffset == 0)
            {
                // Directories can be case-sensitive, so a name that differs only in case has to be unique.
                return !isAmbiguous
                    ? isFound
                    : throw new IOException("Several files differ only in the case of this name.");
            }

            NtfsFileLayout.Require(nextOffset >= EntryHeaderBytes && nextOffset < buffer.Length);
            buffer = buffer[nextOffset..];
        }
    }
}

/// <summary>Reads the answer of <c>FSCTL_QUERY_FILE_LAYOUT</c> for one file.</summary>
internal static class NtfsFileLayout
{
    private const int OutputHeaderBytes = 16;
    private const int FileEntryBytes = 40;
    private const int StreamEntryBytes = 48;
    private const int ExtentHeaderBytes = 24;
    private const int ExtentBytes = 16;
    private const int StreamInformationBytes = 24;

    private const uint DataAttributeType = 0x80;
    private const uint ResidentStreamFlag = 0x4;
    private const uint AllExtentsFlag = 0x2;

    public static NtfsDataLocation Parse(ReadOnlySpan<byte> output, ulong fileId, int bytesPerCluster)
    {
        Require(output.Length >= OutputHeaderBytes && BinaryPrimitives.ReadUInt32LittleEndian(output) == 1);
        ReadOnlySpan<byte> file = Slice(output, BinaryPrimitives.ReadUInt32LittleEndian(output[4..]), FileEntryBytes);
        Require(BinaryPrimitives.ReadUInt64LittleEndian(file[16..]) == fileId);
        var attributes = (FileAttributes)BinaryPrimitives.ReadUInt32LittleEndian(file[12..]);

        uint streamOffset = BinaryPrimitives.ReadUInt32LittleEndian(file[28..]);
        Require(streamOffset != 0);
        ReadOnlySpan<byte> stream = Slice(file, streamOffset, StreamEntryBytes);
        while (BinaryPrimitives.ReadUInt32LittleEndian(stream[36..]) != DataAttributeType
            || BinaryPrimitives.ReadUInt32LittleEndian(stream[44..]) != 0)
        {
            uint nextOffset = BinaryPrimitives.ReadUInt32LittleEndian(stream[4..]);
            Require(nextOffset >= StreamEntryBytes);
            stream = Slice(stream, nextOffset, StreamEntryBytes);
        }

        return ParseDataStream(stream, attributes, bytesPerCluster);
    }

    /// <summary>The data comes from a disk that malware could write to, so every value is checked.</summary>
    internal static void Require(bool isValid)
    {
        if (!isValid)
        {
            throw new IOException("The guest disk contains invalid NTFS data.");
        }
    }

    private static NtfsDataLocation ParseDataStream(
        ReadOnlySpan<byte> stream,
        FileAttributes attributes,
        int bytesPerCluster)
    {
        bool isTransformed = BinaryPrimitives.ReadUInt32LittleEndian(stream[40..]) != 0;
        bool isResident = (BinaryPrimitives.ReadUInt32LittleEndian(stream[8..]) & ResidentStreamFlag) != 0;
        long length = BinaryPrimitives.ReadInt64LittleEndian(stream[24..]);
        Require(length >= 0);
        if (isTransformed || isResident)
        {
            return new NtfsDataLocation(attributes, isTransformed, isResident, length, length, []);
        }

        uint informationOffset = BinaryPrimitives.ReadUInt32LittleEndian(stream[32..]);
        Require(informationOffset != 0);
        long validLength = BinaryPrimitives.ReadInt64LittleEndian(Slice(stream, informationOffset, StreamInformationBytes)[16..]);
        Require(validLength >= 0);
        validLength = Math.Min(validLength, length);

        List<NtfsExtent> extents = [];
        uint extentOffset = BinaryPrimitives.ReadUInt32LittleEndian(stream[12..]);
        long coveredLength = extentOffset == 0
            ? 0
            : ParseExtents(Slice(stream, extentOffset, ExtentHeaderBytes), validLength, bytesPerCluster, extents);
        Require(coveredLength >= validLength);
        return new NtfsDataLocation(attributes, isTransformed, isResident, length, validLength, extents);
    }

    private static long ParseExtents(
        ReadOnlySpan<byte> list,
        long validLength,
        int bytesPerCluster,
        List<NtfsExtent> extents)
    {
        Require((BinaryPrimitives.ReadUInt32LittleEndian(list) & AllExtentsFlag) != 0);
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(list[8..]);
        Require(count <= (uint)((list.Length - ExtentHeaderBytes) / ExtentBytes));
        long maxCluster = long.MaxValue / bytesPerCluster;
        long cluster = BinaryPrimitives.ReadInt64LittleEndian(list[16..]);
        Require(cluster == 0);

        for (int i = 0; i < count && cluster * bytesPerCluster < validLength; i++)
        {
            ReadOnlySpan<byte> extent = list.Slice(ExtentHeaderBytes + (i * ExtentBytes), ExtentBytes);
            long nextCluster = BinaryPrimitives.ReadInt64LittleEndian(extent);
            long volumeCluster = BinaryPrimitives.ReadInt64LittleEndian(extent[8..]);
            Require(nextCluster > cluster && nextCluster <= maxCluster);
            Require(volumeCluster >= 0 && volumeCluster <= maxCluster - (nextCluster - cluster));
            extents.Add(new NtfsExtent(
                cluster * bytesPerCluster,
                volumeCluster * bytesPerCluster,
                (nextCluster - cluster) * bytesPerCluster));
            cluster = nextCluster;
        }

        return cluster * bytesPerCluster;
    }

    /// <summary>Entries point to each other relative to their own start.</summary>
    private static ReadOnlySpan<byte> Slice(ReadOnlySpan<byte> source, uint offset, int minBytes)
    {
        Require(offset <= (uint)source.Length && source.Length - (int)offset >= minBytes);
        return source[(int)offset..];
    }
}

/// <summary>Reads a record of the master file table, where NTFS keeps the content of very small files.</summary>
internal static class NtfsFileRecord
{
    internal const int MinRecordBytes = 512;
    internal const int MaxRecordBytes = 64 * 1024;

    private const int RecordHeaderBytes = 48;
    private const int ResidentAttributeHeaderBytes = 24;
    private const int ProtectedBlockBytes = 512;
    private const uint DataAttributeType = 0x80;
    private const uint EndOfAttributes = 0xFFFFFFFF;

    /// <summary>
    /// Copies the content of the unnamed data stream. Returns <see langword="false"/> when this record does not
    /// hold it.
    /// </summary>
    public static bool TryGetResidentData(Span<byte> record, ulong fileId, out byte[] content)
    {
        NtfsFileLayout.Require(record.Length >= RecordHeaderBytes && record[..4].SequenceEqual("FILE"u8));
        NtfsFileLayout.Require(BinaryPrimitives.ReadUInt16LittleEndian(record[16..]) == (ushort)(fileId >> 48));
        RestoreBlockEnds(record);

        uint usedBytes = BinaryPrimitives.ReadUInt32LittleEndian(record[24..]);
        NtfsFileLayout.Require(usedBytes <= (uint)record.Length);
        ReadOnlySpan<byte> used = record[..(int)usedBytes];
        int offset = BinaryPrimitives.ReadUInt16LittleEndian(record[20..]);
        while (true)
        {
            NtfsFileLayout.Require(offset <= used.Length - sizeof(uint));
            ReadOnlySpan<byte> attribute = used[offset..];
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(attribute);
            if (type == EndOfAttributes)
            {
                content = [];
                return false;
            }

            NtfsFileLayout.Require(attribute.Length >= ResidentAttributeHeaderBytes);
            uint attributeBytes = BinaryPrimitives.ReadUInt32LittleEndian(attribute[4..]);
            NtfsFileLayout.Require(attributeBytes >= ResidentAttributeHeaderBytes && attributeBytes <= (uint)attribute.Length);
            bool isNonResident = attribute[8] != 0;
            bool hasName = attribute[9] != 0;
            if (type == DataAttributeType && !hasName)
            {
                uint valueBytes = BinaryPrimitives.ReadUInt32LittleEndian(attribute[16..]);
                ushort valueOffset = BinaryPrimitives.ReadUInt16LittleEndian(attribute[20..]);
                NtfsFileLayout.Require(!isNonResident
                    && valueOffset <= attributeBytes
                    && valueBytes <= attributeBytes - valueOffset);
                content = attribute.Slice(valueOffset, (int)valueBytes).ToArray();
                return true;
            }

            offset += (int)attributeBytes;
        }
    }

    /// <summary>
    /// On disk, the last two bytes of each 512-byte block hold a check number and the real bytes are kept in the
    /// header. Windows normally returns the record with the real bytes in place; this also handles the disk form.
    /// </summary>
    private static void RestoreBlockEnds(Span<byte> record)
    {
        int arrayOffset = BinaryPrimitives.ReadUInt16LittleEndian(record[4..]);
        int blockCount = BinaryPrimitives.ReadUInt16LittleEndian(record[6..]) - 1;
        NtfsFileLayout.Require(blockCount == record.Length / ProtectedBlockBytes
            && arrayOffset + ((blockCount + 1) * sizeof(ushort)) <= ProtectedBlockBytes - sizeof(ushort));
        ReadOnlySpan<byte> checkNumber = record.Slice(arrayOffset, sizeof(ushort));
        for (int i = 1; i <= blockCount; i++)
        {
            if (!record.Slice((i * ProtectedBlockBytes) - sizeof(ushort), sizeof(ushort)).SequenceEqual(checkNumber))
            {
                return;
            }
        }

        for (int i = 1; i <= blockCount; i++)
        {
            record.Slice(arrayOffset + (i * sizeof(ushort)), sizeof(ushort))
                .CopyTo(record[((i * ProtectedBlockBytes) - sizeof(ushort))..]);
        }
    }
}
