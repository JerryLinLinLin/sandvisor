using System.Buffers.Binary;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Pure-managed, thread-safe, Native AOT-compatible PE32/PE32+ Authenticode signature stripper.
/// Strips the appended <c>WIN_CERTIFICATE</c> table in memory, zeroes <c>DataDirectory[4]</c>,
/// and recomputes the standard PE header checksum without writing any unsigned temporary file to the host disk.
/// </summary>
public static class PeAuthenticodeStripper
{
    private const ushort DosSignatureMz = 0x5A4D;
    private const uint PeSignature = 0x00004550;
    private const ushort OptionalHeaderMagicPe32 = 0x010B;
    private const ushort OptionalHeaderMagicPe32Plus = 0x020B;

    private const int MinDosHeaderBytes = 0x40;
    private const int DosPeHeaderPointerOffset = 0x3C;
    private const int CoffHeaderSize = 20;
    private const int SectionHeaderSize = 40;
    private const int CheckSumOffsetInOptionalHeader = 64;
    private const int SizeOfHeadersOffsetInOptionalHeader = 60;
    private const int Pe32NumberOfRvaAndSizesOffset = 92;
    private const int Pe32DataDirectoryOffset = 96;
    private const int Pe32PlusNumberOfRvaAndSizesOffset = 108;
    private const int Pe32PlusDataDirectoryOffset = 112;
    private const int SecurityDirectoryIndex = 4;
    private const int DataDirectoryEntrySize = 8;

    public static byte[] StripToBytes(ReadOnlySpan<byte> peBytes)
    {
        PeSecurityLayout layout = ParseAndValidateLayout(peBytes);
        if (layout.CertificateOffset == 0 && layout.CertificateSize == 0)
        {
            return peBytes.ToArray();
        }

        int strippedLength = checked((int)layout.CertificateOffset);
        byte[] stripped = new byte[strippedLength];
        peBytes[..strippedLength].CopyTo(stripped);

        // Zero IMAGE_DIRECTORY_ENTRY_SECURITY (VirtualAddress/file-offset + Size = 8 bytes).
        stripped.AsSpan(layout.SecurityDirectoryEntryOffset, DataDirectoryEntrySize).Clear();

        // Zero OptionalHeader.CheckSum before recomputing the standard 16-bit folded PE checksum.
        stripped.AsSpan(layout.CheckSumFieldOffset, sizeof(uint)).Clear();
        uint newCheckSum = ComputePeCheckSum(stripped, layout.CheckSumFieldOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(stripped.AsSpan(layout.CheckSumFieldOffset, sizeof(uint)), newCheckSum);

        return stripped;
    }

    public static byte[] StripToBytes(string sourcePePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePePath);

        byte[] rawBytes = ReadAllBytesShared(sourcePePath);
        return StripToBytes(rawBytes);
    }

    public static MemoryStream StripToStream(ReadOnlySpan<byte> peBytes)
    {
        byte[] stripped = StripToBytes(peBytes);
        return new MemoryStream(stripped, writable: false);
    }

    public static MemoryStream StripToStream(string sourcePePath)
    {
        byte[] stripped = StripToBytes(sourcePePath);
        return new MemoryStream(stripped, writable: false);
    }

    public static async Task CopyStrippedToFileAsync(
        string sourcePePath,
        string destinationPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        byte[] rawBytes = await ReadAllBytesSharedAsync(sourcePePath, cancellationToken).ConfigureAwait(false);
        byte[] strippedBytes = StripToBytes(rawBytes);

        string? parentDir = Path.GetDirectoryName(Path.GetFullPath(destinationPath));
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        await using var output = new FileStream(
            destinationPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 81920,
            FileOptions.Asynchronous);
        await output.WriteAsync(strippedBytes, cancellationToken).ConfigureAwait(false);
        await output.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    internal static uint ComputePeCheckSum(ReadOnlySpan<byte> imageBytes, int checkSumFieldOffset)
    {
        ulong sum = 0;
        int length = imageBytes.Length;
        int index = 0;

        while (index + 1 < length)
        {
            if (index == checkSumFieldOffset || index == checkSumFieldOffset + 2)
            {
                index += 2;
                continue;
            }

            ushort word = BinaryPrimitives.ReadUInt16LittleEndian(imageBytes.Slice(index, 2));
            sum += word;
            sum = (sum & 0xFFFFUL) + (sum >> 16);
            index += 2;
        }

        if (index < length)
        {
            sum += imageBytes[index];
            sum = (sum & 0xFFFFUL) + (sum >> 16);
        }

        sum = (sum & 0xFFFFUL) + (sum >> 16);
        return unchecked((uint)sum + (uint)length);
    }

    private readonly record struct PeSecurityLayout(
        int CheckSumFieldOffset,
        int SecurityDirectoryEntryOffset,
        uint CertificateOffset,
        uint CertificateSize);

    private static PeSecurityLayout ParseAndValidateLayout(ReadOnlySpan<byte> peBytes)
    {
        if (peBytes.Length < MinDosHeaderBytes)
        {
            throw new InvalidDataException("PE image is smaller than the minimum DOS header size.");
        }

        ushort dosMagic = BinaryPrimitives.ReadUInt16LittleEndian(peBytes);
        if (dosMagic != DosSignatureMz)
        {
            throw new InvalidDataException("Input is not a valid PE image (missing MZ signature).");
        }

        uint peHeaderOffsetRaw = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(DosPeHeaderPointerOffset, 4));
        long peHeaderOffsetLong = peHeaderOffsetRaw;
        if (peHeaderOffsetLong < MinDosHeaderBytes || peHeaderOffsetLong + 4L + CoffHeaderSize > peBytes.Length)
        {
            throw new InvalidDataException("PE header offset (e_lfanew) is out of range.");
        }

        int peHeaderOffset = (int)peHeaderOffsetLong;
        uint peSig = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(peHeaderOffset, 4));
        if (peSig != PeSignature)
        {
            throw new InvalidDataException("Input is not a valid PE image (missing PE\\0\\0 signature).");
        }

        int coffHeaderOffset = peHeaderOffset + 4;
        ushort numberOfSections = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.Slice(coffHeaderOffset + 2, 2));
        ushort sizeOfOptionalHeader = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.Slice(coffHeaderOffset + 16, 2));

        int optionalHeaderOffset = coffHeaderOffset + CoffHeaderSize;
        if ((long)optionalHeaderOffset + sizeOfOptionalHeader > peBytes.Length || sizeOfOptionalHeader < 2)
        {
            throw new InvalidDataException("PE Optional Header exceeds image bounds.");
        }

        ushort optionalMagic = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.Slice(optionalHeaderOffset, 2));
        int numRvaAndSizesRelOffset;
        int dataDirectoryRelOffset;
        if (optionalMagic == OptionalHeaderMagicPe32)
        {
            numRvaAndSizesRelOffset = Pe32NumberOfRvaAndSizesOffset;
            dataDirectoryRelOffset = Pe32DataDirectoryOffset;
        }
        else if (optionalMagic == OptionalHeaderMagicPe32Plus)
        {
            numRvaAndSizesRelOffset = Pe32PlusNumberOfRvaAndSizesOffset;
            dataDirectoryRelOffset = Pe32PlusDataDirectoryOffset;
        }
        else
        {
            throw new InvalidDataException($"Unsupported PE Optional Header magic 0x{optionalMagic:X4}.");
        }

        int minRequiredOptHeader = dataDirectoryRelOffset + (SecurityDirectoryIndex + 1) * DataDirectoryEntrySize;
        if (sizeOfOptionalHeader < minRequiredOptHeader)
        {
            throw new InvalidDataException("PE Optional Header is too small to contain DataDirectory[4].");
        }

        uint numberOfRvaAndSizes = BinaryPrimitives.ReadUInt32LittleEndian(
            peBytes.Slice(optionalHeaderOffset + numRvaAndSizesRelOffset, 4));
        if (numberOfRvaAndSizes <= SecurityDirectoryIndex)
        {
            throw new InvalidDataException("PE Optional Header does not expose IMAGE_DIRECTORY_ENTRY_SECURITY.");
        }

        int checkSumFieldOffset = optionalHeaderOffset + CheckSumOffsetInOptionalHeader;
        int securityDirEntryOffset = optionalHeaderOffset
            + dataDirectoryRelOffset
            + (SecurityDirectoryIndex * DataDirectoryEntrySize);

        uint certOffset = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(securityDirEntryOffset, 4));
        uint certSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(securityDirEntryOffset + 4, 4));

        if (certOffset == 0 && certSize == 0)
        {
            return new PeSecurityLayout(checkSumFieldOffset, securityDirEntryOffset, 0, 0);
        }

        if (certOffset == 0 || certSize == 0)
        {
            throw new InvalidDataException("PE IMAGE_DIRECTORY_ENTRY_SECURITY has a malformed offset or size.");
        }

        long sectionTableOffset = (long)optionalHeaderOffset + sizeOfOptionalHeader;
        long endOfSectionTable = sectionTableOffset + ((long)numberOfSections * SectionHeaderSize);
        if (endOfSectionTable > peBytes.Length)
        {
            throw new InvalidDataException("PE section table exceeds image bounds.");
        }

        uint sizeOfHeaders = BinaryPrimitives.ReadUInt32LittleEndian(
            peBytes.Slice(optionalHeaderOffset + SizeOfHeadersOffsetInOptionalHeader, 4));
        long endOfLastSection = Math.Max(endOfSectionTable, sizeOfHeaders);

        for (int i = 0; i < numberOfSections; i++)
        {
            int secOffset = (int)(sectionTableOffset + ((long)i * SectionHeaderSize));
            uint sizeOfRawData = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(secOffset + 16, 4));
            uint pointerToRawData = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(secOffset + 20, 4));
            if (sizeOfRawData > 0)
            {
                long sectionEnd = (long)pointerToRawData + sizeOfRawData;
                if (sectionEnd > endOfLastSection)
                {
                    endOfLastSection = sectionEnd;
                }
            }
        }

        if (certOffset < endOfLastSection)
        {
            throw new InvalidDataException(
                $"PE certificate table offset (0x{certOffset:X}) overlaps section data ending at 0x{endOfLastSection:X}.");
        }

        if ((long)certOffset + certSize != peBytes.Length)
        {
            throw new InvalidDataException(
                $"PE certificate table (offset={certOffset}, size={certSize}) does not terminate at image EOF ({peBytes.Length}).");
        }

        return new PeSecurityLayout(checkSumFieldOffset, securityDirEntryOffset, certOffset, certSize);
    }

    private static byte[] ReadAllBytesShared(string filePath)
    {
        using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        long length = stream.Length;
        if (length > int.MaxValue)
        {
            throw new InvalidDataException("PE image exceeds supported in-memory size.");
        }

        byte[] buffer = new byte[(int)length];
        stream.ReadExactly(buffer);
        return buffer;
    }

    private static async Task<byte[]> ReadAllBytesSharedAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 81920,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        long length = stream.Length;
        if (length > int.MaxValue)
        {
            throw new InvalidDataException("PE image exceeds supported in-memory size.");
        }

        byte[] buffer = new byte[(int)length];
        await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer;
    }
}
