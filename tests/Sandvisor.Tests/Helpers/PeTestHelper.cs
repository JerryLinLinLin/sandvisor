using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.StaticAnalysis;

namespace Sandvisor.Tests.Helpers;

internal static partial class PeTestHelper
{
    private const int PeHeaderOffset = 0x80;
    private const int CoffHeaderOffset = PeHeaderOffset + 4;
    private const int OptionalHeaderOffset = CoffHeaderOffset + 20;
    private const ushort Pe32PlusOptionalHeaderSize = 240;
    private const int SectionTableOffset = OptionalHeaderOffset + Pe32PlusOptionalHeaderSize;
    private const int SectionRawDataOffset = 0x200;
    private const int SectionRawDataSize = 0x200;

    public static PeStaticInspectionResult InspectFile(string path)
    {
        using FileStream stream = File.OpenRead(path);
        return PeStaticInspector.InspectStream(stream);
    }

    public static StaticCapabilityProfile AnalyzeFile(
        this StaticIntentAnalyzer analyzer,
        string path,
        string guestPath,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2 = false)
    {
        using FileStream stream = File.OpenRead(path);
        return analyzer.AnalyzeStream(stream, guestPath, sourceKind, allowTier2);
    }

    /// <summary>
    /// Builds a valid minimal unsigned PE32+ executable with 1 <c>.text</c> section containing
    /// <paramref name="payloadMarker"/> and zeroed <c>DataDirectory[4]</c>.
    /// </summary>
    public static byte[] BuildMinimalUnsignedPeBytes(string payloadMarker)
    {
        byte[] image = new byte[SectionRawDataOffset + SectionRawDataSize];

        // DOS header ("MZ" + e_lfanew = 0x80).
        image[0] = (byte)'M';
        image[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x3C, 4), PeHeaderOffset);

        // PE\0\0 signature.
        image[PeHeaderOffset] = (byte)'P';
        image[PeHeaderOffset + 1] = (byte)'E';

        // COFF header: Machine=AMD64 (0x8664), NumberOfSections=1, SizeOfOptionalHeader=240.
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(CoffHeaderOffset + 0, 2), 0x8664);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(CoffHeaderOffset + 2, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(CoffHeaderOffset + 16, 2), Pe32PlusOptionalHeaderSize);

        // Optional header (PE32+): Magic=0x020B, SectionAlignment=0x1000, FileAlignment=0x200,
        // SizeOfImage=0x2000, SizeOfHeaders=0x200, NumberOfRvaAndSizes=16.
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(OptionalHeaderOffset + 0, 2), 0x020B);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(OptionalHeaderOffset + 32, 4), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(OptionalHeaderOffset + 36, 4), 0x200);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(OptionalHeaderOffset + 56, 4), 0x2000);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(OptionalHeaderOffset + 60, 4), SectionRawDataOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(OptionalHeaderOffset + 108, 4), 16);

        // Section 0 (".text"): VirtualSize=0x200, VirtualAddress=0x1000, SizeOfRawData=0x200, PointerToRawData=0x200.
        ".text"u8.CopyTo(image.AsSpan(SectionTableOffset, 5));
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(SectionTableOffset + 8, 4), SectionRawDataSize);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(SectionTableOffset + 12, 4), 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(SectionTableOffset + 16, 4), SectionRawDataSize);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(SectionTableOffset + 20, 4), SectionRawDataOffset);

        byte[] markerBytes = Encoding.UTF8.GetBytes(payloadMarker);
        markerBytes.AsSpan(0, Math.Min(markerBytes.Length, SectionRawDataSize))
            .CopyTo(image.AsSpan(SectionRawDataOffset));

        return image;
    }

    public static string ResolveEmbeddedSignedWindowsPePath()
    {
        var candidates = new List<string>(6);

        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            candidates.Add(Path.Combine(programFiles, "dotnet", "dotnet.exe"));
        }

        string systemDir = Environment.SystemDirectory;
        candidates.Add(Path.Combine(systemDir, "consent.exe"));
        candidates.Add(Path.Combine(systemDir, "wintrust.dll"));
        candidates.Add(Path.Combine(systemDir, "kernel32.dll"));
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"));

        for (int i = 0; i < candidates.Count; i++)
        {
            string candidate = candidates[i];
            if (!File.Exists(candidate))
            {
                continue;
            }

            (uint certOffset, uint certSize) = ReadSecurityDirectory(File.ReadAllBytes(candidate));
            if (certOffset > 0 && certSize > 0 && !string.IsNullOrEmpty(AuthenticodeVerifier.TryGetSignerThumbprint(candidate)))
            {
                return candidate;
            }
        }

        throw new InvalidOperationException("No embedded Authenticode-signed Windows PE binary was found on this machine.");
    }

    public static (uint CertificateOffset, uint CertificateSize) ReadSecurityDirectory(ReadOnlySpan<byte> peBytes)
    {
        int peOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(0x3C, 4));
        int optionalOffset = peOffset + 4 + 20;
        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(peBytes.Slice(optionalOffset, 2));
        int dataDirOffset = optionalOffset + (magic == 0x020B ? 112 : 96);
        int securityDirOffset = dataDirOffset + (4 * 8);

        uint certOffset = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(securityDirOffset, 4));
        uint certSize = BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(securityDirOffset + 4, 4));
        return (certOffset, certSize);
    }

    public static uint ReadOptionalHeaderCheckSum(ReadOnlySpan<byte> peBytes)
    {
        int peOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(0x3C, 4));
        int optionalOffset = peOffset + 4 + 20;
        return BinaryPrimitives.ReadUInt32LittleEndian(peBytes.Slice(optionalOffset + 64, 4));
    }

    public static unsafe uint ComputeWindowsImageHlpCheckSum(byte[] peBytes)
    {
        fixed (byte* ptr = peBytes)
        {
            nint ntHeaders = CheckSumMappedFile(ptr, (uint)peBytes.Length, out _, out uint checkSum);
            if (ntHeaders == nint.Zero)
            {
                throw new InvalidOperationException("imagehlp!CheckSumMappedFile returned NULL.");
            }

            return checkSum;
        }
    }

    [LibraryImport("imagehlp.dll", EntryPoint = "CheckSumMappedFile")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial nint CheckSumMappedFile(
        byte* baseAddress,
        uint fileLength,
        out uint headerSum,
        out uint checkSum);
}
