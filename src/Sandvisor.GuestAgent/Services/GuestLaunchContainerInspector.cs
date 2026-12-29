using System.Buffers.Binary;
using System.Text;
using Sandvisor.Core.Detection;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Only examines the existing transfer buffer inside the VM. Never opens a member,
/// inflates content, resolves a path, parses XML/PDF objects, or recurses.
/// </summary>
internal static class GuestLaunchContainerInspector
{
    private const int EndRecordBytes = 22;
    private const int CentralHeaderBytes = 46;
    private const int LocalHeaderBytes = 30;
    private const int MaxDirectoryBytes = 128 * 1024;
    private const int MaxNameBytes = 512;
    private const long MaxDeclaredBytes = 128L * 1024 * 1024;

    internal static LaunchContainerEvidence Inspect(ReadOnlySpan<byte> data)
    {
        if (data.Length > LaunchContainerEvidence.MaxInputBytes)
        {
            return new(LaunchContainerKind.Unknown, LaunchContainerStatus.LimitExceeded);
        }

        if (data.StartsWith("%PDF"u8))
        {
            return new(LaunchContainerKind.Pdf, InspectPdfMarkers(data));
        }

        if (data.StartsWith("PK"u8))
        {
            return InspectZip(data);
        }

        return new(LaunchContainerKind.Unknown,
            data.IsEmpty ? LaunchContainerStatus.MissingMetadata : LaunchContainerStatus.Unsupported);
    }

    private static LaunchContainerStatus InspectPdfMarkers(ReadOnlySpan<byte> data)
    {
        if (data.Length < 9 || !data.StartsWith("%PDF-"u8) || data[6] != '.'
            || data[5] is < (byte)'0' or > (byte)'9' || data[7] is < (byte)'0' or > (byte)'9'
            || data[8] is not (10 or 13))
        {
            return LaunchContainerStatus.Malformed;
        }

        // Bound the trailer search. Do not follow the declared cross-reference pointer.
        int start = Math.Max(0, data.Length - 1024);
        ReadOnlySpan<byte> trailer = data[start..];
        int end = trailer.LastIndexOf("%%EOF"u8);
        int marker = end < 0 ? -1 : trailer[..end].LastIndexOf("startxref"u8);
        if (marker < 0)
        {
            return LaunchContainerStatus.MissingMetadata;
        }

        ReadOnlySpan<byte> pointer = trailer[(marker + "startxref"u8.Length)..end];
        int offset = 0;
        bool hasDigit = false;
        bool terminated = false;
        foreach (byte value in pointer)
        {
            if (value is 9 or 10 or 13 or 32)
            {
                terminated |= hasDigit;
                continue;
            }

            if (terminated || value is < (byte)'0' or > (byte)'9')
            {
                return LaunchContainerStatus.Malformed;
            }

            hasDigit = true;
            offset = (offset * 10) + value - '0';
            if (offset >= start + marker)
            {
                return LaunchContainerStatus.Malformed;
            }
        }

        return offset >= 9 ? LaunchContainerStatus.MetadataOnly : LaunchContainerStatus.Malformed;
    }

    private static LaunchContainerEvidence InspectZip(ReadOnlySpan<byte> data)
    {
        // A normal EOCD can be followed by at most a 16-bit comment length.
        int start = Math.Max(0, data.Length - EndRecordBytes - ushort.MaxValue);
        int end = data[start..].LastIndexOf("PK\x05\x06"u8);
        if (end < 0)
        {
            return ZipFailure(LaunchContainerStatus.MissingMetadata);
        }

        end += start;
        ReadOnlySpan<byte> record = data[end..];
        if (record.Length < EndRecordBytes || record.Length != EndRecordBytes + UInt16At(record, 20))
        {
            return ZipFailure(LaunchContainerStatus.Malformed);
        }

        int count = UInt16At(record, 10);
        uint size = UInt32At(record, 12);
        uint directory = UInt32At(record, 16);
        if (UInt32At(record, 4) != 0 || UInt16At(record, 8) != count || count == ushort.MaxValue
            || size == uint.MaxValue || directory == uint.MaxValue)
        {
            return ZipFailure(LaunchContainerStatus.Unsupported);
        }

        if (count > LaunchContainerEvidence.MaxEntries || size > MaxDirectoryBytes)
        {
            return ZipFailure(LaunchContainerStatus.LimitExceeded);
        }

        if ((long)directory + size != end || (count == 0 && end != 0))
        {
            return ZipFailure(LaunchContainerStatus.Malformed);
        }

        ReadOnlySpan<byte> entries = data[(int)directory..end];
        ReadOnlySpan<byte> body = data[..(int)directory];
        long declaredBytes = 0;
        int previousEnd = 0;
        bool contentTypes = false;
        bool officePart = false;
        bool nested = false;
        bool macro = false;
        bool encrypted = false;
        for (int i = 0; i < count; i++)
        {
            if (entries.Length < CentralHeaderBytes || !entries.StartsWith("PK\x01\x02"u8))
            {
                return ZipFailure(LaunchContainerStatus.Malformed);
            }

            int flags = UInt16At(entries, 8);
            int nameBytes = UInt16At(entries, 28);
            int entryBytes = CentralHeaderBytes + nameBytes + UInt16At(entries, 30) + UInt16At(entries, 32);
            uint localOffset = UInt32At(entries, 42);
            uint compressedBytes = UInt32At(entries, 20);
            uint uncompressedBytes = UInt32At(entries, 24);
            if (UInt16At(entries, 34) != 0 || (flags & 0x2000) != 0 || localOffset == uint.MaxValue
                || compressedBytes == uint.MaxValue || uncompressedBytes == uint.MaxValue)
            {
                return ZipFailure(LaunchContainerStatus.Unsupported);
            }

            declaredBytes += uncompressedBytes;
            if (nameBytes > MaxNameBytes || declaredBytes > MaxDeclaredBytes)
            {
                return ZipFailure(LaunchContainerStatus.LimitExceeded);
            }

            if (nameBytes == 0 || entryBytes > entries.Length || localOffset > body.Length - LocalHeaderBytes)
            {
                return ZipFailure(LaunchContainerStatus.Malformed);
            }

            // Reject overlapping or out-of-order member ranges rather than sorting untrusted records.
            if (localOffset < previousEnd)
            {
                return ZipFailure(LaunchContainerStatus.Unsupported);
            }

            ReadOnlySpan<byte> name = entries.Slice(CentralHeaderBytes, nameBytes);
            ReadOnlySpan<byte> local = body[(int)localOffset..];
            long memberBytes = LocalHeaderBytes + nameBytes + UInt16At(local, 28) + (long)compressedBytes;
            if (memberBytes > local.Length || !local.StartsWith("PK\x03\x04"u8)
                || UInt16At(local, 26) != nameBytes || UInt16At(local, 6) != flags
                || UInt16At(local, 8) != UInt16At(entries, 10) || name.Contains((byte)0)
                || !local.Slice(LocalHeaderBytes, nameBytes).SequenceEqual(name)
                || ((flags & 8) == 0 && !local.Slice(14, 12).SequenceEqual(entries.Slice(16, 12))))
            {
                return ZipFailure(LaunchContainerStatus.Malformed);
            }

            previousEnd = (int)(localOffset + memberBytes);
            contentTypes |= Ascii.EqualsIgnoreCase(name, "[Content_Types].xml"u8);
            officePart |= Ascii.EqualsIgnoreCase(name, "word/document.xml"u8)
                || Ascii.EqualsIgnoreCase(name, "xl/workbook.xml"u8)
                || Ascii.EqualsIgnoreCase(name, "ppt/presentation.xml"u8);
            macro |= Ascii.EqualsIgnoreCase(name, "word/vbaProject.bin"u8)
                || Ascii.EqualsIgnoreCase(name, "xl/vbaProject.bin"u8)
                || Ascii.EqualsIgnoreCase(name, "ppt/vbaProject.bin"u8);
            encrypted |= (flags & 0x41) != 0;
            nested |= HasArchiveSuffix(name);
            entries = entries[entryBytes..];
        }

        if (!entries.IsEmpty)
        {
            return ZipFailure(LaunchContainerStatus.Malformed);
        }

        return new(contentTypes && officePart ? LaunchContainerKind.OfficeOpenXml : LaunchContainerKind.Zip,
            LaunchContainerStatus.MetadataOnly, count, nested, macro, encrypted);
    }

    private static bool HasArchiveSuffix(ReadOnlySpan<byte> name)
    {
        ReadOnlySpan<byte> suffix = name[(name.LastIndexOf((byte)'.') + 1)..];
        return suffix.Length < name.Length && (Ascii.EqualsIgnoreCase(suffix, "zip"u8)
            || Ascii.EqualsIgnoreCase(suffix, "7z"u8) || Ascii.EqualsIgnoreCase(suffix, "rar"u8)
            || Ascii.EqualsIgnoreCase(suffix, "cab"u8) || Ascii.EqualsIgnoreCase(suffix, "tar"u8)
            || Ascii.EqualsIgnoreCase(suffix, "gz"u8));
    }

    private static LaunchContainerEvidence ZipFailure(LaunchContainerStatus status) =>
        new(LaunchContainerKind.Zip, status);

    private static ushort UInt16At(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data[offset..]);

    private static uint UInt32At(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);
}
