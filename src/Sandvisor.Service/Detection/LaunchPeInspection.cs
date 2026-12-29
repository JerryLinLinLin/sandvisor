using System.Buffers.Binary;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

/// <summary>Read only the optional header and section table. Never follow an RVA or load the image.</summary>
internal static class LaunchPeInspection
{
    private const int MaxOptionalBytes = 512;
    private const int MaxSections = 96;
    private const int SectionBytes = 40;
    private const int ClrDirectory = 14;
    private const uint Execute = 0x20000000;
    private const uint Write = 0x80000000;

    internal static LaunchStaticEvidence Inspect(SafeFileHandle file, long length, uint peOffset,
        ReadOnlySpan<byte> coff, LaunchSuffixHint suffix)
    {
        var unsupported = new LaunchStaticEvidence(suffix, LaunchHeaderKind.Pe, LaunchInspectionStatus.Unsupported);
        int count = BinaryPrimitives.ReadUInt16LittleEndian(coff[6..]);
        int optionalBytes = BinaryPrimitives.ReadUInt16LittleEndian(coff[20..]);
        bool dll = (BinaryPrimitives.ReadUInt16LittleEndian(coff[22..]) & 0x2000) != 0;
        if (count > MaxSections || optionalBytes > MaxOptionalBytes)
        {
            return unsupported with { Status = LaunchInspectionStatus.LimitExceeded };
        }

        long offset = (long)peOffset + coff.Length;
        int bytes = optionalBytes + count * SectionBytes;
        if (count == 0 || optionalBytes < 2 || bytes > length - offset)
        {
            return unsupported with { Status = LaunchInspectionStatus.Incomplete };
        }

        // At most 4,352 bytes. Do not report partial counts after a short read or inconsistent declaration.
        Span<byte> table = stackalloc byte[bytes];
        if (RandomAccess.Read(file, table, offset) != bytes)
        {
            return unsupported with { Status = LaunchInspectionStatus.Unavailable };
        }

        ReadOnlySpan<byte> optional = table[..optionalBytes];
        int directories = BinaryPrimitives.ReadUInt16LittleEndian(optional) switch
        {
            0x10b => 96,  // PE32
            0x20b => 112, // PE32+
            _ => 0,
        };
        if (directories == 0 || directories > optionalBytes)
        {
            return unsupported;
        }

        uint entry = UInt32At(optional, 16);
        uint imageSize = UInt32At(optional, 56);
        uint headers = UInt32At(optional, 60);
        uint directoryCount = UInt32At(optional, directories - 4);
        if (headers < offset + bytes || headers > length || headers > imageSize
            || entry >= imageSize || directoryCount > (optionalBytes - directories) / 8)
        {
            return unsupported;
        }

        bool clr = false;
        if (directoryCount > ClrDirectory)
        {
            int directory = directories + ClrDirectory * 8;
            uint address = UInt32At(optional, directory);
            uint size = UInt32At(optional, directory + 4);
            if ((address == 0) != (size == 0) || (long)address + size > imageSize)
            {
                return unsupported;
            }

            clr = address != 0;
        }

        int executable = 0;
        int writableExecutable = 0;
        bool? entryExecutable = entry == 0 ? null : false;
        long virtualEnd = headers;
        for (int i = 0; i < count; i++)
        {
            ReadOnlySpan<byte> section = table.Slice(optionalBytes + i * SectionBytes, SectionBytes);
            uint virtualSize = UInt32At(section, 8);
            uint address = UInt32At(section, 12);
            uint rawSize = UInt32At(section, 16);
            uint rawOffset = UInt32At(section, 20);
            uint flags = UInt32At(section, 36);
            if (address < virtualEnd || (rawSize != 0 && (rawOffset < headers || (long)rawOffset + rawSize > length)))
            {
                return unsupported;
            }

            virtualEnd = (long)address + Math.Max(virtualSize, rawSize);
            if (virtualEnd > imageSize)
            {
                return unsupported;
            }

            if ((flags & Execute) != 0)
            {
                executable++;
                if ((flags & Write) != 0)
                {
                    writableExecutable++;
                }

                if (entry >= address && entry < virtualEnd)
                {
                    entryExecutable = true;
                }
            }
        }

        return new(suffix, LaunchHeaderKind.Pe, LaunchInspectionStatus.SectionTable,
            Pe: new(count, executable, writableExecutable, dll, clr, entryExecutable));
    }

    private static uint UInt32At(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);
}
