using System.Buffers.Binary;
using System.Text;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Pure-managed, thread-safe, Native AOT-compatible PE32/PE32+ Authenticode signature stripper.
/// Strips the appended <c>WIN_CERTIFICATE</c> table in memory, zeroes <c>DataDirectory[4]</c>,
/// optionally patches <c>IMAGE_EXPORT_DIRECTORY.Name</c> in place, and recomputes the standard PE
/// header checksum without writing any unsigned temporary file to the host disk.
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
    private const int ExportDirectorySize = 40;
    private const int ExportDirectoryNameRvaOffset = 12;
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
        return StripAndPatchExportNameToBytes(peBytes, replacementExportName: null);
    }

    public static byte[] StripAndPatchExportNameToBytes(
        ReadOnlySpan<byte> peBytes,
        string? replacementExportName)
    {
        PeSecurityLayout layout = ParseAndValidateLayout(peBytes);
        bool hasSignature = layout.CertificateOffset != 0 || layout.CertificateSize != 0;

        byte[] stripped;
        if (hasSignature)
        {
            int strippedLength = checked((int)layout.CertificateOffset);
            stripped = new byte[strippedLength];
            peBytes[..strippedLength].CopyTo(stripped);

            // Zero IMAGE_DIRECTORY_ENTRY_SECURITY (VirtualAddress/file-offset + Size = 8 bytes).
            stripped.AsSpan(layout.SecurityDirectoryEntryOffset, DataDirectoryEntrySize).Clear();
        }
        else
        {
            stripped = peBytes.ToArray();
        }

        bool patchedExportName = false;
        if (!string.IsNullOrWhiteSpace(replacementExportName))
        {
            PatchExportDirectoryNameInPlace(stripped, layout, replacementExportName);
            patchedExportName = true;
        }

        if (hasSignature || patchedExportName)
        {
            // Zero OptionalHeader.CheckSum before recomputing the standard 16-bit folded PE checksum.
            stripped.AsSpan(layout.CheckSumFieldOffset, sizeof(uint)).Clear();
            uint newCheckSum = ComputePeCheckSum(stripped, layout.CheckSumFieldOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(
                stripped.AsSpan(layout.CheckSumFieldOffset, sizeof(uint)),
                newCheckSum);
        }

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
        int ExportDirectoryEntryOffset,
        int SecurityDirectoryEntryOffset,
        int SectionTableOffset,
        ushort NumberOfSections,
        uint CertificateOffset,
        uint CertificateSize);

    private static void PatchExportDirectoryNameInPlace(
        byte[] image,
        PeSecurityLayout layout,
        string replacementExportName)
    {
        if (!IsValidReplacementExportName(replacementExportName))
        {
            throw new ArgumentException(
                $"Replacement export name '{replacementExportName}' must be a single-segment ASCII DLL filename ending with '.dll'.",
                nameof(replacementExportName));
        }

        uint exportRva = BinaryPrimitives.ReadUInt32LittleEndian(
            image.AsSpan(layout.ExportDirectoryEntryOffset, 4));
        uint exportSize = BinaryPrimitives.ReadUInt32LittleEndian(
            image.AsSpan(layout.ExportDirectoryEntryOffset + 4, 4));
        if (exportRva == 0 || exportSize < ExportDirectorySize)
        {
            throw new InvalidDataException(
                "PE image does not expose a valid IMAGE_DIRECTORY_ENTRY_EXPORT table.");
        }

        if (!TryRvaToFileOffset(
                image,
                layout.SectionTableOffset,
                layout.NumberOfSections,
                exportRva,
                ExportDirectorySize,
                out int exportDirOffset,
                out _))
        {
            throw new InvalidDataException(
                $"PE export directory RVA (0x{exportRva:X}) could not be mapped to a valid section.");
        }

        uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(
            image.AsSpan(exportDirOffset + ExportDirectoryNameRvaOffset, 4));
        if (nameRva == 0)
        {
            throw new InvalidDataException("PE export directory Name RVA is zero.");
        }

        if (!TryRvaToFileOffset(
                image,
                layout.SectionTableOffset,
                layout.NumberOfSections,
                nameRva,
                minLength: 1,
                out int nameOffset,
                out int nameSectionEnd))
        {
            throw new InvalidDataException(
                $"PE export directory Name RVA (0x{nameRva:X}) could not be mapped to a valid section.");
        }

        ReadOnlySpan<byte> nameSlice = image.AsSpan(nameOffset, nameSectionEnd - nameOffset);
        int existingLen = nameSlice.IndexOf((byte)0);
        if (existingLen < 0)
        {
            throw new InvalidDataException(
                "PE export directory Name string is not NUL-terminated within its section.");
        }

        byte[] replacementBytes = Encoding.ASCII.GetBytes(replacementExportName);
        if (replacementBytes.Length > existingLen)
        {
            throw new ArgumentException(
                $"Replacement export name '{replacementExportName}' ({replacementBytes.Length} bytes) exceeds existing export name length ({existingLen} bytes).",
                nameof(replacementExportName));
        }

        replacementBytes.CopyTo(image.AsSpan(nameOffset, replacementBytes.Length));
        if (replacementBytes.Length < existingLen)
        {
            image.AsSpan(nameOffset + replacementBytes.Length, existingLen - replacementBytes.Length).Clear();
        }
    }

    private static bool IsValidReplacementExportName(string value)
    {
        if (value.Length <= 4
            || value[0] == '.'
            || value.Contains("..", StringComparison.Ordinal)
            || !value.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryRvaToFileOffset(
        ReadOnlySpan<byte> image,
        int sectionTableOffset,
        ushort numberOfSections,
        uint rva,
        int minLength,
        out int fileOffset,
        out int sectionRawEnd)
    {
        long endOfSectionTable = (long)sectionTableOffset + ((long)numberOfSections * SectionHeaderSize);
        if (endOfSectionTable > image.Length)
        {
            throw new InvalidDataException("PE section table exceeds image bounds.");
        }

        for (int i = 0; i < numberOfSections; i++)
        {
            int secOffset = sectionTableOffset + (i * SectionHeaderSize);
            uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(image.Slice(secOffset + 8, 4));
            uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(image.Slice(secOffset + 12, 4));
            uint sizeOfRawData = BinaryPrimitives.ReadUInt32LittleEndian(image.Slice(secOffset + 16, 4));
            uint pointerToRawData = BinaryPrimitives.ReadUInt32LittleEndian(image.Slice(secOffset + 20, 4));

            if (pointerToRawData == 0 || sizeOfRawData == 0 || rva < virtualAddress)
            {
                continue;
            }

            long mappedSectionSize = virtualSize > 0
                ? Math.Min((long)sizeOfRawData, (long)virtualSize)
                : sizeOfRawData;
            long delta = (long)rva - virtualAddress;
            if (delta >= mappedSectionSize)
            {
                continue;
            }

            long rawStart = pointerToRawData;
            long rawEnd = rawStart + sizeOfRawData;
            if (rawEnd > image.Length)
            {
                throw new InvalidDataException("PE section raw data exceeds image bounds.");
            }

            long mappedEnd = rawStart + mappedSectionSize;
            long mappedOffset = rawStart + delta;
            if (mappedOffset + minLength > mappedEnd)
            {
                throw new InvalidDataException(
                    $"PE RVA (0x{rva:X}) span ({minLength} bytes) exceeds section raw data bounds.");
            }

            fileOffset = checked((int)mappedOffset);
            sectionRawEnd = checked((int)mappedEnd);
            return true;
        }

        fileOffset = 0;
        sectionRawEnd = 0;
        return false;
    }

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
        int exportDirEntryOffset = optionalHeaderOffset + dataDirectoryRelOffset;
        int securityDirEntryOffset = exportDirEntryOffset
            + (SecurityDirectoryIndex * DataDirectoryEntrySize);
        int sectionTableOffset = optionalHeaderOffset + sizeOfOptionalHeader;

        uint certOffset = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(securityDirEntryOffset, 4));
        uint certSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(securityDirEntryOffset + 4, 4));

        if (certOffset == 0 && certSize == 0)
        {
            return new PeSecurityLayout(
                checkSumFieldOffset,
                exportDirEntryOffset,
                securityDirEntryOffset,
                sectionTableOffset,
                numberOfSections,
                0,
                0);
        }

        if (certOffset == 0 || certSize == 0)
        {
            throw new InvalidDataException("PE IMAGE_DIRECTORY_ENTRY_SECURITY has a malformed offset or size.");
        }

        long endOfSectionTable = (long)sectionTableOffset + ((long)numberOfSections * SectionHeaderSize);
        if (endOfSectionTable > peBytes.Length)
        {
            throw new InvalidDataException("PE section table exceeds image bounds.");
        }

        uint sizeOfHeaders = BinaryPrimitives.ReadUInt32LittleEndian(
            peBytes.Slice(optionalHeaderOffset + SizeOfHeadersOffsetInOptionalHeader, 4));
        long endOfLastSection = Math.Max(endOfSectionTable, sizeOfHeaders);

        for (int i = 0; i < numberOfSections; i++)
        {
            int secOffset = sectionTableOffset + (i * SectionHeaderSize);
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

        return new PeSecurityLayout(
            checkSumFieldOffset,
            exportDirEntryOffset,
            securityDirEntryOffset,
            sectionTableOffset,
            numberOfSections,
            certOffset,
            certSize);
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
