using System.Buffers;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Models;
using Sandvisor.Core.StaticAnalysis;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Pure-managed, zero-dependency, Native AOT-compatible bounded static PE inspector and Authenticode
/// SHA-256 Authentihash / PKCS#7 extractor.
/// <para>
/// Enforces a 4 KB Step 0 fast path for unsigned PEs (zero bytes hashed), strict CVE-2013-3900 / SigFlip
/// certificate padding inspection with a strict Google Omaha TLV validator, trailing overlay detection,
/// bounded 64 MiB per-file / 256 MiB per-sandbox hashing budgets (512 MiB / 1 GiB for large main programs
/// inspected by the guest worker), and bounded version/marker profiling.
/// </para>
/// </summary>
public static class PeStaticInspector
{
    public const long MaxFileHashBytes = 64L * 1024 * 1024;
    public const long DefaultSandboxHashBudgetBytes = 256L * 1024 * 1024;

    /// <summary>
    /// Per-file digest cap for the main executable of a tracked process. Desktop applications that bundle
    /// their runtime routinely exceed <see cref="MaxFileHashBytes"/>, which stays the cap for everything else.
    /// </summary>
    public const long MaxMainProgramHashBytes = 512L * 1024 * 1024;

    /// <summary>
    /// Per-session budget reserved for main executables larger than <see cref="MaxFileHashBytes"/>,
    /// accounted apart from <see cref="DefaultSandboxHashBudgetBytes"/>.
    /// </summary>
    public const long DefaultLargeProgramHashBudgetBytes = 1024L * 1024 * 1024;

    public const int MaxEmbeddedCertBlobBytes = 256 * 1024;
    public const int FastPathHeaderReadBytes = 4096;
    public const int MaxLightweightHintReadBytes = 64 * 1024;
    public const int YieldIntervalBytes = 1024 * 1024;

    /// <summary>
    /// Bounded (&lt;= 64 KiB) static PE structural anomaly, capability bitmasks, and scalar metrics
    /// suitable for lightweight in-guest SVE2 Tag 12 / Tag 13 extraction.
    /// </summary>
    public readonly record struct LightweightStaticHints(
        StaticStructuralAnomalies StructuralAnomalies,
        StaticCapabilityBits CapabilityBits,
        byte ArchitectureCode = 0,
        ushort MaxEntropyCenti = 0,
        ushort ImportCount = 0,
        byte StaticMetricsFlags = 0);

    [Flags]
    private enum PeImportComboFlags : uint
    {
        None = 0,
        RemoteAlloc = 1u << 0,
        RemoteWrite = 1u << 1,
        RemoteThread = 1u << 2,
        UnmapSection = 1u << 3,
        ThreadContext = 1u << 4,
        ApcQueue = 1u << 5,
        MapSection = 1u << 6,
        OpenProcess = 1u << 7,
    }

    private readonly record struct LightSectionInfo(
        uint VirtualAddress,
        uint VirtualSize,
        uint RawPointer,
        uint RawSize,
        uint Characteristics);

    private const ushort DosSignatureMz = 0x5A4D;
    private const uint PeSignature = 0x00004550;
    private const ushort OptionalHeaderMagicPe32 = 0x010B;
    private const ushort OptionalHeaderMagicPe32Plus = 0x020B;
    private const ushort WinCertRevision10 = 0x0100;
    private const ushort WinCertRevision20 = 0x0200;
    private const ushort WinCertTypePkcsSignedData = 0x0002;
    private const int MinDosHeaderBytes = 0x40;
    private const int CheckSumOffsetInOptionalHeader = 64;
    private const int Pe32SecurityDirOffsetInOptionalHeader = 96 + (4 * 8);
    private const int Pe32PlusSecurityDirOffsetInOptionalHeader = 112 + (4 * 8);
    private const int HashChunkBytes = 64 * 1024;
    private const int MaxOmahaTagLength = 1024;
    private const int MaxOmahaAlignmentPadding = 7;
    private const int MaxVersionResourceBytes = 64 * 1024;
    private const int MaxMarkerScanBytes = 64 * 1024;
    private const int MaxVersionFieldChars = 128;
    private const int MaxResourceDirectoryEntries = 128;
    private const uint ResourceTypeVersion = 16u;

    private static ReadOnlySpan<byte> OmahaMagic => "Gact2.0Omaha"u8;
    private static ReadOnlySpan<byte> NsisOverlayMagic => "NullsoftInst"u8;
    private static ReadOnlySpan<byte> InnoSetupMagic1 => "Inno Setup Setup Data"u8;
    private static ReadOnlySpan<byte> InnoSetupMagic2 => "rDlPtS"u8;
    private static ReadOnlySpan<byte> GoBuildInfoMagic => "\xFF Go buildinf:"u8;

    private readonly record struct SectionRange(long RawStart, long RawSize, int OriginalIndex);

    /// <summary>
    /// Inspects an on-disk PE image without enforcing a cross-file sandbox hashing budget.
    /// </summary>
    public static PeStaticInspectionResult InspectFile(string filePath, bool yieldEvery1MiB = false)
    {
        long budget = MaxFileHashBytes;
        return InspectFile(filePath, ref budget, yieldEvery1MiB);
    }

    /// <summary>
    /// Inspects an on-disk PE image while debiting <paramref name="sandboxRemainingBudgetBytes"/>
    /// for Authenticode hashing of signed images. Unsigned images hit the 4 KB fast path with 0 bytes hashed.
    /// </summary>
    public static PeStaticInspectionResult InspectFile(
        string filePath,
        ref long sandboxRemainingBudgetBytes,
        bool yieldEvery1MiB = false)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return CreateFailedResult(PeStaticAnomalies.InspectionReadFailed, 0);
        }

        try
        {
            using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: FastPathHeaderReadBytes,
                FileOptions.None);
            return InspectStream(stream, ref sandboxRemainingBudgetBytes, yieldEvery1MiB);
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or ArgumentException
            or NotSupportedException
            or PathTooLongException)
        {
            return CreateFailedResult(PeStaticAnomalies.InspectionReadFailed, 0);
        }
    }

    /// <summary>
    /// Inspects an already-open non-reparse pinned <see cref="SafeFileHandle"/> using <see cref="RandomAccess"/>
    /// without mutating the handle's OS file pointer or taking ownership of the handle.
    /// </summary>
    public static PeStaticInspectionResult InspectHandle(
        SafeFileHandle handle,
        long? knownLength = null,
        bool yieldEvery1MiB = false)
    {
        long budget = MaxFileHashBytes;
        return InspectHandle(handle, ref budget, knownLength, yieldEvery1MiB);
    }

    /// <summary>
    /// Inspects an already-open non-reparse pinned <see cref="SafeFileHandle"/> while debiting
    /// <paramref name="sandboxRemainingBudgetBytes"/>. Images whose digest would cover more than
    /// <paramref name="maxFileHashBytes"/> or the remaining budget are reported as
    /// <see cref="PeStaticAnomalies.OversizedDigestSkipped"/> without hashing.
    /// </summary>
    /// <exception cref="OperationCanceledException">Hashing was cancelled; bytes read so far are still debited.</exception>
    public static PeStaticInspectionResult InspectHandle(
        SafeFileHandle handle,
        ref long sandboxRemainingBudgetBytes,
        long? knownLength = null,
        bool yieldEvery1MiB = false,
        long maxFileHashBytes = MaxFileHashBytes,
        CancellationToken cancellationToken = default)
    {
        if (handle is null || handle.IsInvalid || handle.IsClosed)
        {
            return CreateFailedResult(PeStaticAnomalies.InspectionReadFailed, 0);
        }

        try
        {
            long length = knownLength.HasValue && knownLength.Value >= 0
                ? knownLength.Value
                : RandomAccess.GetLength(handle);
            using var stream = new RandomAccessHandleStream(handle, length);
            return InspectStream(
                stream,
                ref sandboxRemainingBudgetBytes,
                yieldEvery1MiB,
                maxFileHashBytes,
                cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            return CreateFailedResult(PeStaticAnomalies.InspectionReadFailed, 0);
        }
    }

    /// <summary>
    /// Inspects a seekable, readable PE <see cref="Stream"/> and restores its original position before returning.
    /// </summary>
    public static PeStaticInspectionResult InspectStream(Stream stream, bool yieldEvery1MiB = false)
    {
        long budget = MaxFileHashBytes;
        return InspectStream(stream, ref budget, yieldEvery1MiB);
    }

    /// <summary>
    /// Inspects a seekable, readable PE <see cref="Stream"/> while debiting
    /// <paramref name="sandboxRemainingBudgetBytes"/>, restoring the stream's position on exit.
    /// </summary>
    public static PeStaticInspectionResult InspectStream(
        Stream stream,
        ref long sandboxRemainingBudgetBytes,
        bool yieldEvery1MiB = false,
        long maxFileHashBytes = MaxFileHashBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek)
        {
            throw new ArgumentException("PE inspection requires a readable, seekable stream.", nameof(stream));
        }

        long originalPosition = stream.Position;
        long fileLength = stream.Length;
        if (fileLength < MinDosHeaderBytes)
        {
            return CreateNonPeResult(fileLength);
        }

        byte[] headerBuffer = ArrayPool<byte>.Shared.Rent(FastPathHeaderReadBytes);
        try
        {
            stream.Position = 0;
            int headerRead = ReadAtMost(stream, headerBuffer.AsSpan(0, (int)Math.Min(FastPathHeaderReadBytes, fileLength)));
            if (headerRead < MinDosHeaderBytes)
            {
                return CreateNonPeResult(fileLength);
            }

            // Step 0 pre-check on the single 4 KB read before constructing PEReader.
            ReadOnlySpan<byte> prefix = headerBuffer.AsSpan(0, headerRead);
            if (BinaryPrimitives.ReadUInt16LittleEndian(prefix) != DosSignatureMz)
            {
                return CreateNonPeResult(fileLength);
            }

            uint eLfaNew = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(0x3C, 4));
            if (eLfaNew < MinDosHeaderBytes || (long)eLfaNew + 24L > fileLength)
            {
                return CreateNonPeResult(fileLength);
            }

            // Wrap the single 4 KB read so PEReader never performs extra I/O on the unsigned fast path.
            using var prefixStream = new BufferedPrefixStream(stream, headerBuffer, headerRead, fileLength);
            PEReader peReader;
            try
            {
                peReader = new PEReader(prefixStream, PEStreamOptions.LeaveOpen);
            }
            catch (BadImageFormatException)
            {
                return CreateNonPeResult(fileLength);
            }

            using (peReader)
            {
                PEHeaders headers = peReader.PEHeaders;
                PEHeader? optHeader = headers.PEHeader;
                if (optHeader is null)
                {
                    return CreateNonPeResult(fileLength);
                }

                var headerIdentity = new PeHeaderIdentity(
                    TimeDateStamp: unchecked((uint)headers.CoffHeader.TimeDateStamp),
                    SizeOfImage: unchecked((uint)optHeader.SizeOfImage),
                    CheckSum: unchecked((uint)optHeader.CheckSum));

                DirectoryEntry certDir = optHeader.CertificateTableDirectory;
                uint certOffset = unchecked((uint)certDir.RelativeVirtualAddress);
                uint certSize = unchecked((uint)certDir.Size);

                // Step 0 — 4 KB Fast Path: Unsigned PE returns immediately with ZERO bytes hashed and ZERO extra reads.
                if (certOffset == 0u && certSize == 0u)
                {
                    PeInstallerRuntimeMarker fastMarker = DetectHeaderOnlyMarker(headers, optHeader);
                    return new PeStaticInspectionResult(
                        IsPe: true,
                        HasEmbeddedSignature: false,
                        FileSizeBytes: fileLength,
                        BytesHashed: 0,
                        HeaderIdentity: headerIdentity,
                        Flags: PeStaticAnomalies.Unsigned,
                        AuthentihashSha256Hex: null,
                        CertBlobSha256Hex: null,
                        EmbeddedPkcs7Der: null,
                        VersionProfile: new PeStaticVersionProfile(Marker: fastMarker));
                }

                PeStaticAnomalies flags = PeStaticAnomalies.None;

                // Extract bounded static profile (VersionInfo + installer/runtime markers).
                PeStaticVersionProfile versionProfile = ExtractBoundedStaticProfile(
                    prefixStream,
                    headers,
                    optHeader,
                    fileLength,
                    out long endOfLastSection);

                // Validate Security Directory layout bounds.
                int peHeaderStartOffset = headers.PEHeaderStartOffset;
                bool isPe32Plus = optHeader.Magic == PEMagic.PE32Plus;
                int checkSumFieldOffset = peHeaderStartOffset + CheckSumOffsetInOptionalHeader;
                int securityDirFieldOffset = peHeaderStartOffset + (isPe32Plus
                    ? Pe32PlusSecurityDirOffsetInOptionalHeader
                    : Pe32SecurityDirOffsetInOptionalHeader);
                long sizeOfHeaders = (uint)optHeader.SizeOfHeaders;
                long certStart = certOffset;
                long certEnd = certStart + certSize;

                bool layoutMalformed = certOffset == 0u
                    || certSize < 8u
                    || peHeaderStartOffset < MinDosHeaderBytes
                    || sizeOfHeaders < securityDirFieldOffset + 8L
                    || sizeOfHeaders > fileLength
                    || certStart < sizeOfHeaders
                    || certStart < endOfLastSection
                    || certStart >= fileLength
                    || certEnd > fileLength;

                if (layoutMalformed)
                {
                    flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                    return new PeStaticInspectionResult(
                        IsPe: true,
                        HasEmbeddedSignature: true,
                        FileSizeBytes: fileLength,
                        BytesHashed: 0,
                        HeaderIdentity: headerIdentity,
                        Flags: flags,
                        AuthentihashSha256Hex: null,
                        CertBlobSha256Hex: null,
                        EmbeddedPkcs7Der: null,
                        VersionProfile: versionProfile);
                }

                // Check whether CertTable terminates at exact EOF; trailing unhashed bytes indicate overlay tampering.
                if (certEnd < fileLength)
                {
                    flags |= PeStaticAnomalies.UnverifiedTrailingOverlay;
                }

                // Walk WIN_CERTIFICATE entries & run strict CVE-2013-3900 / SigFlip + Omaha TLV checks.
                InspectCertificateTable(
                    prefixStream,
                    certStart,
                    certSize,
                    ref flags,
                    out byte[]? primaryPkcs7Der,
                    out string? certBlobSha256Hex);

                // Compute bounded streaming Authentihash (SHA-256) when layout is valid.
                string? authentihashHex = null;
                long bytesHashed = 0;
                if ((flags & PeStaticAnomalies.MalformedEmbeddedCertTable) == 0)
                {
                    authentihashHex = TryComputeBoundedAuthentihashSha256(
                        prefixStream,
                        headers,
                        checkSumFieldOffset,
                        securityDirFieldOffset,
                        sizeOfHeaders,
                        certStart,
                        fileLength,
                        maxFileHashBytes,
                        ref sandboxRemainingBudgetBytes,
                        yieldEvery1MiB,
                        ref flags,
                        out bytesHashed,
                        cancellationToken);
                }

                return new PeStaticInspectionResult(
                    IsPe: true,
                    HasEmbeddedSignature: true,
                    FileSizeBytes: fileLength,
                    BytesHashed: bytesHashed,
                    HeaderIdentity: headerIdentity,
                    Flags: flags,
                    AuthentihashSha256Hex: authentihashHex,
                    CertBlobSha256Hex: certBlobSha256Hex,
                    EmbeddedPkcs7Der: primaryPkcs7Der,
                    VersionProfile: versionProfile);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            return CreateFailedResult(PeStaticAnomalies.InspectionReadFailed, fileLength);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(headerBuffer);
            try
            {
                if (stream.CanSeek)
                {
                    stream.Position = originalPosition;
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }
        }
    }

    /// <summary>
    /// Extracts bounded (&lt;= 64 KiB total I/O) PE structural anomalies and closed-vocabulary
    /// static capability bits from an already-open pinned <see cref="SafeFileHandle"/> without
    /// mutating the handle's OS file pointer or taking ownership of the handle.
    /// </summary>
    public static LightweightStaticHints ExtractLightweightStaticHints(
        SafeFileHandle handle,
        long? knownLength = null,
        PeInstallerRuntimeMarker existingMarker = PeInstallerRuntimeMarker.None)
    {
        if (handle is null || handle.IsInvalid || handle.IsClosed)
        {
            return default;
        }

        try
        {
            long length = knownLength.HasValue && knownLength.Value >= 0
                ? knownLength.Value
                : RandomAccess.GetLength(handle);
            if (length < MinDosHeaderBytes)
            {
                return default;
            }

            using var stream = new RandomAccessHandleStream(handle, length);
            return ExtractLightweightStaticHints(stream, existingMarker);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            return default;
        }
    }

    /// <summary>
    /// Extracts bounded (&lt;= 64 KiB total I/O) PE structural anomalies and closed-vocabulary
    /// static capability bits from a readable, seekable <see cref="Stream"/>, restoring the
    /// stream's position on exit.
    /// </summary>
    public static LightweightStaticHints ExtractLightweightStaticHints(
        Stream stream,
        PeInstallerRuntimeMarker existingMarker = PeInstallerRuntimeMarker.None)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanSeek)
        {
            return default;
        }

        long originalPosition = stream.Position;
        long fileLength = stream.Length;
        if (fileLength < MinDosHeaderBytes)
        {
            return default;
        }

        const int DosProbeCap = 4096;
        const int MaxEfaNewOffset = 64 * 1024;
        const int MaxPeHeaderWindow = 4096;
        const int MaxSections = 96;
        const int CodeEntropySampleBytes = 16 * 1024;
        const int OverlaySampleBytes = 8 * 1024;
        const int MaxIatWindowBytes = 28 * 1024;

        int remainingBudget = MaxLightweightHintReadBytes;
        byte[] dosBuf = ArrayPool<byte>.Shared.Rent(DosProbeCap);
        byte[] peHdrBuf = ArrayPool<byte>.Shared.Rent(MaxPeHeaderWindow);
        byte[] secTableBuf = ArrayPool<byte>.Shared.Rent(MaxSections * 40);
        try
        {
            int dosRead = ReadBounded(
                stream,
                0,
                fileLength,
                dosBuf.AsSpan(0, (int)Math.Min(DosProbeCap, fileLength)),
                ref remainingBudget);
            if (dosRead < MinDosHeaderBytes)
            {
                return default;
            }

            ReadOnlySpan<byte> dosSpan = dosBuf.AsSpan(0, dosRead);
            if (BinaryPrimitives.ReadUInt16LittleEndian(dosSpan) != DosSignatureMz)
            {
                return default;
            }

            uint eLfaNew = BinaryPrimitives.ReadUInt32LittleEndian(dosSpan.Slice(0x3C, 4));
            if (eLfaNew < MinDosHeaderBytes || (long)eLfaNew + 24L > fileLength || eLfaNew > MaxEfaNewOffset)
            {
                return default;
            }

            // Read COFF + Optional Header directly at eLfaNew so valid PEs with e_lfanew > 8 KiB
            // or padded SizeOfOptionalHeader still emit Tag 12 static hints within the 64 KiB budget.
            int peWant = (int)Math.Min(MaxPeHeaderWindow, fileLength - eLfaNew);
            int peRead = ReadBounded(
                stream,
                eLfaNew,
                fileLength,
                peHdrBuf.AsSpan(0, peWant),
                ref remainingBudget);
            if (peRead < 24)
            {
                return default;
            }

            ReadOnlySpan<byte> hdr = peHdrBuf.AsSpan(0, peRead);
            if (BinaryPrimitives.ReadUInt32LittleEndian(hdr[..4]) != PeSignature)
            {
                return default;
            }

            const int coffOffset = 4;
            ushort coffMachine = BinaryPrimitives.ReadUInt16LittleEndian(hdr.Slice(coffOffset, 2));
            byte architectureCode = coffMachine switch
            {
                0x8664 => 1, // x64
                0x014C => 2, // x86
                0xAA64 => 3, // arm64
                _ => 0,
            };
            ushort rawSectionCount = BinaryPrimitives.ReadUInt16LittleEndian(hdr.Slice(coffOffset + 2, 2));
            ushort sizeOfOptionalHeader = BinaryPrimitives.ReadUInt16LittleEndian(hdr.Slice(coffOffset + 16, 2));
            ushort coffCharacteristics = BinaryPrimitives.ReadUInt16LittleEndian(hdr.Slice(coffOffset + 18, 2));

            const int optOffset = coffOffset + 20;
            int sectionCount = Math.Min((int)rawSectionCount, MaxSections);
            long secTableFileOffset = (long)eLfaNew + optOffset + sizeOfOptionalHeader;
            int secTableBytesWanted = sectionCount * 40;

            if (optOffset + 96 > peRead || sizeOfOptionalHeader < 96)
            {
                return default;
            }

            ushort optMagic = BinaryPrimitives.ReadUInt16LittleEndian(hdr.Slice(optOffset, 2));
            bool isPe32Plus;
            if (optMagic == OptionalHeaderMagicPe32Plus)
            {
                isPe32Plus = true;
            }
            else if (optMagic == OptionalHeaderMagicPe32)
            {
                isPe32Plus = false;
            }
            else
            {
                return default;
            }

            int minOptSize = isPe32Plus ? 112 : 96;
            if (sizeOfOptionalHeader < minOptSize || optOffset + minOptSize > peRead)
            {
                return default;
            }

            int secTableRead = 0;
            if (secTableBytesWanted > 0 && secTableFileOffset < fileLength)
            {
                int secWant = (int)Math.Min(secTableBytesWanted, fileLength - secTableFileOffset);
                secTableRead = ReadBounded(
                    stream,
                    secTableFileOffset,
                    fileLength,
                    secTableBuf.AsSpan(0, secWant),
                    ref remainingBudget);
            }

            ReadOnlySpan<byte> secTableSpan = secTableBuf.AsSpan(0, secTableRead);
            StaticStructuralAnomalies structural = StaticStructuralAnomalies.None;
            StaticCapabilityBits capabilities = StaticCapabilityBits.None;

            // Rich header anomaly check (only when a Rich marker exists before PE header).
            int richProbeLen = (int)Math.Min((long)dosRead, eLfaNew);
            if (HasMalformedRichHeader(dosSpan[..richProbeLen]))
            {
                structural |= StaticStructuralAnomalies.RichHeaderAnomaly;
            }

            uint entryPointRva = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(optOffset + 16, 4));
            ulong imageBase = isPe32Plus
                ? BinaryPrimitives.ReadUInt64LittleEndian(hdr.Slice(optOffset + 24, 8))
                : BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(optOffset + 28, 4));
            uint sizeOfHeaders = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(optOffset + 60, 4));
            ushort subsystem = BinaryPrimitives.ReadUInt16LittleEndian(hdr.Slice(optOffset + 68, 2));
            uint numberOfRvaAndSizes = Math.Min(
                BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(optOffset + (isPe32Plus ? 108 : 92), 4)),
                16u);
            int dataDirBase = optOffset + minOptSize;

            bool isDll = (coffCharacteristics & 0x2000) != 0;
            bool isNativeDriver = subsystem == 1;
            if (subsystem == 2)
            {
                capabilities |= StaticCapabilityBits.GuiApp;
            }
            else if (subsystem == 3)
            {
                capabilities |= StaticCapabilityBits.ConsoleApp;
            }
            else if (isNativeDriver)
            {
                capabilities |= StaticCapabilityBits.DriverOrHardwareIo;
            }

            bool isDotNet = existingMarker == PeInstallerRuntimeMarker.DotNet;
            bool isGo = existingMarker == PeInstallerRuntimeMarker.Go;
            ApplyExistingMarkerCapabilities(existingMarker, ref capabilities);

            static void ReadDataDirectory(
                ReadOnlySpan<byte> headerSpan,
                int dirBase,
                uint dirCount,
                int index,
                out uint rva,
                out uint size)
            {
                int pos = dirBase + (index * 8);
                if (index < dirCount && pos + 8 <= headerSpan.Length)
                {
                    rva = BinaryPrimitives.ReadUInt32LittleEndian(headerSpan.Slice(pos, 4));
                    size = BinaryPrimitives.ReadUInt32LittleEndian(headerSpan.Slice(pos + 4, 4));
                }
                else
                {
                    rva = 0u;
                    size = 0u;
                }
            }

            ReadDataDirectory(hdr, dataDirBase, numberOfRvaAndSizes, 1, out uint importDirRva, out uint importDirSize);
            ReadDataDirectory(hdr, dataDirBase, numberOfRvaAndSizes, 4, out uint certOffset, out uint certSize);
            ReadDataDirectory(hdr, dataDirBase, numberOfRvaAndSizes, 9, out uint tlsDirRva, out uint tlsDirSize);
            ReadDataDirectory(hdr, dataDirBase, numberOfRvaAndSizes, 14, out uint corDirRva, out uint corDirSize);

            if (corDirRva != 0u && corDirSize >= 72u)
            {
                isDotNet = true;
                capabilities |= StaticCapabilityBits.DotNetApp;
            }

            // Section table inspection.
            Span<LightSectionInfo> sections = stackalloc LightSectionInfo[MaxSections];
            int parsedSections = 0;
            long endOfLastSection = sizeOfHeaders;
            int entrySectionIdx = -1;
            int largestExecIdx = -1;
            uint largestExecRawSize = 0u;
            bool hasSuspiciousExpansion = false;

            for (int i = 0; i < sectionCount; i++)
            {
                int off = i * 40;
                if (off + 40 > secTableRead)
                {
                    break;
                }

                ReadOnlySpan<byte> rawName = secTableSpan.Slice(off, 8);
                uint virtualSize = BinaryPrimitives.ReadUInt32LittleEndian(secTableSpan.Slice(off + 8, 4));
                uint virtualAddress = BinaryPrimitives.ReadUInt32LittleEndian(secTableSpan.Slice(off + 12, 4));
                uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(secTableSpan.Slice(off + 16, 4));
                uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(secTableSpan.Slice(off + 20, 4));
                uint characteristics = BinaryPrimitives.ReadUInt32LittleEndian(secTableSpan.Slice(off + 36, 4));

                sections[parsedSections] = new LightSectionInfo(
                    virtualAddress,
                    virtualSize,
                    rawPtr,
                    rawSize,
                    characteristics);

                if (rawSize > 0u)
                {
                    long secEnd = (long)rawPtr + rawSize;
                    if (secEnd > endOfLastSection && secEnd <= fileLength)
                    {
                        endOfLastSection = secEnd;
                    }
                }

                bool isExec = (characteristics & 0x2000_0000u) != 0u;
                bool isWrite = (characteristics & 0x8000_0000u) != 0u;
                if (isExec && isWrite && (rawSize > 0u || virtualSize > 0u))
                {
                    structural |= StaticStructuralAnomalies.RwxSection;
                }

                ClassifySectionName(rawName, isExec, ref structural, ref capabilities, ref isGo);

                if (isExec && virtualSize >= 4096u && rawSize > 0u && virtualSize >= (long)rawSize * 4L)
                {
                    hasSuspiciousExpansion = true;
                }

                if (isExec && rawSize > 0u)
                {
                    uint spanEnd = virtualAddress + Math.Max(virtualSize, rawSize);
                    if (entryPointRva >= virtualAddress && entryPointRva < spanEnd)
                    {
                        entrySectionIdx = parsedSections;
                    }

                    if (rawSize > largestExecRawSize)
                    {
                        largestExecRawSize = rawSize;
                        largestExecIdx = parsedSections;
                    }
                }

                parsedSections++;
            }

            ReadOnlySpan<LightSectionInfo> secSpan = sections[..parsedSections];

            // Bounded executable section entropy sample (<= 16 KiB).
            ushort maxEntropyCenti = 0;
            int codeSecIdx = entrySectionIdx >= 0 ? entrySectionIdx : largestExecIdx;
            if (codeSecIdx >= 0 && remainingBudget > 0)
            {
                LightSectionInfo codeSec = secSpan[codeSecIdx];
                if (codeSec.RawSize >= 4096u && codeSec.RawPointer > 0u && codeSec.RawPointer < fileLength)
                {
                    int toRead = (int)Math.Min(Math.Min(codeSec.RawSize, (uint)CodeEntropySampleBytes), (uint)remainingBudget);
                    byte[] sampleBuf = ArrayPool<byte>.Shared.Rent(toRead);
                    try
                    {
                        int actual = ReadBounded(stream, codeSec.RawPointer, fileLength, sampleBuf.AsSpan(0, toRead), ref remainingBudget);
                        if (actual >= 1024)
                        {
                            double entropy = ComputeShannonEntropy(sampleBuf.AsSpan(0, actual));
                            int centi = (int)Math.Round(Math.Clamp(entropy, 0.0, 8.0) * 100.0, MidpointRounding.AwayFromZero);
                            maxEntropyCenti = (ushort)Math.Clamp(centi, 0, 800);
                            if (entropy >= 7.20 || (hasSuspiciousExpansion && entropy >= 6.80))
                            {
                                structural |= StaticStructuralAnomalies.PackedHighEntropy;
                            }
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(sampleBuf);
                    }
                }
            }

            // TLS callbacks check (verify first callback pointer is non-null).
            uint minTlsSize = isPe32Plus ? 40u : 24u;
            if (tlsDirRva != 0u
                && tlsDirSize >= minTlsSize
                && remainingBudget >= 48
                && TryLightRvaToFileOffset(secSpan, tlsDirRva, fileLength, out long tlsFileOffset, out long tlsAvail)
                && tlsAvail >= minTlsSize)
            {
                Span<byte> tlsBytes = stackalloc byte[40];
                int tlsRead = ReadBounded(stream, tlsFileOffset, fileLength, tlsBytes[..(int)minTlsSize], ref remainingBudget);
                if (tlsRead == (int)minTlsSize)
                {
                    ulong callbacksVa = isPe32Plus
                        ? BinaryPrimitives.ReadUInt64LittleEndian(tlsBytes.Slice(24, 8))
                        : BinaryPrimitives.ReadUInt32LittleEndian(tlsBytes.Slice(12, 4));
                    if (callbacksVa > imageBase)
                    {
                        ulong callbacksRva64 = callbacksVa - imageBase;
                        int ptrSize = isPe32Plus ? 8 : 4;
                        if (callbacksRva64 <= uint.MaxValue
                            && TryLightRvaToFileOffset(secSpan, (uint)callbacksRva64, fileLength, out long cbOffset, out long cbAvail)
                            && cbAvail >= ptrSize)
                        {
                            Span<byte> cbPtr = stackalloc byte[8];
                            int cbRead = ReadBounded(stream, cbOffset, fileLength, cbPtr[..ptrSize], ref remainingBudget);
                            if (cbRead == ptrSize)
                            {
                                ulong firstCb = isPe32Plus
                                    ? BinaryPrimitives.ReadUInt64LittleEndian(cbPtr[..8])
                                    : BinaryPrimitives.ReadUInt32LittleEndian(cbPtr[..4]);
                                if (firstCb != 0ul)
                                {
                                    structural |= StaticStructuralAnomalies.TlsCallbacks;
                                }
                            }
                        }
                    }
                }
            }

            // Overlay marker & high-entropy overlay check (strictly excluding Authenticode CertificateTable).
            long overlayLimit = (certOffset > 0u && certSize > 0u && certOffset >= endOfLastSection && certOffset <= fileLength)
                ? certOffset
                : fileLength;
            long overlayLength = overlayLimit - endOfLastSection;
            if (overlayLength >= 16 && endOfLastSection > 0 && remainingBudget > 0)
            {
                int overlayToRead = (int)Math.Min(Math.Min(overlayLength, OverlaySampleBytes), remainingBudget);
                if (overlayToRead >= 16)
                {
                    byte[] overlayBuf = ArrayPool<byte>.Shared.Rent(overlayToRead);
                    try
                    {
                        int actual = ReadBounded(stream, endOfLastSection, fileLength, overlayBuf.AsSpan(0, overlayToRead), ref remainingBudget);
                        ReadOnlySpan<byte> overlaySpan = overlayBuf.AsSpan(0, actual);
                        if (overlaySpan.IndexOf(NsisOverlayMagic) >= 0)
                        {
                            capabilities |= StaticCapabilityBits.NsisInstaller;
                        }
                        else if (overlaySpan.IndexOf(InnoSetupMagic1) >= 0 || overlaySpan.IndexOf(InnoSetupMagic2) >= 0)
                        {
                            capabilities |= StaticCapabilityBits.InnoInstaller;
                        }

                        if (overlayLength >= 64 * 1024 && actual >= 1024 && ComputeShannonEntropy(overlaySpan) >= 7.40)
                        {
                            structural |= StaticStructuralAnomalies.LargeHighEntropyOverlay;
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(overlayBuf);
                    }
                }
            }

            // Bounded IAT inspection within remaining 64 KiB read budget.
            int totalImports = 0;
            bool sawGetProcAddress = false;
            bool importCountTruncated = false;
            if (importDirRva != 0u && importDirSize >= 20u)
            {
                if (remainingBudget >= 64)
                {
                    InspectBoundedIat(
                        stream,
                        fileLength,
                        secSpan,
                        isPe32Plus,
                        importDirRva,
                        MaxIatWindowBytes,
                        ref remainingBudget,
                        ref capabilities,
                        ref isDotNet,
                        ref isGo,
                        out totalImports,
                        out sawGetProcAddress,
                        out importCountTruncated);
                }
                else
                {
                    importCountTruncated = true;
                }
            }

            if (!isGo && !isDotNet && remainingBudget >= 1024)
            {
                if (HasBoundedGoBuildInfo(stream, fileLength, secTableSpan, 0, parsedSections, ref remainingBudget))
                {
                    isGo = true;
                    capabilities |= StaticCapabilityBits.GoRuntime;
                }
            }

            if (!isDotNet
                && !isGo
                && !isNativeDriver
                && !isDll
                && !importCountTruncated
                && fileLength >= 4096
                && totalImports <= 6)
            {
                structural |= StaticStructuralAnomalies.SparseImports;
                if (sawGetProcAddress)
                {
                    capabilities |= StaticCapabilityBits.DynamicApiResolve;
                }
            }

            ushort clampedImports = (ushort)Math.Clamp(totalImports, 0, ushort.MaxValue);
            byte metricsFlags = importCountTruncated ? (byte)0x01 : (byte)0x00;
            return new LightweightStaticHints(
                structural,
                capabilities,
                architectureCode,
                maxEntropyCenti,
                clampedImports,
                metricsFlags);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            return default;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(dosBuf);
            ArrayPool<byte>.Shared.Return(peHdrBuf);
            ArrayPool<byte>.Shared.Return(secTableBuf);
            try
            {
                if (stream.CanSeek)
                {
                    stream.Position = originalPosition;
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }
        }
    }

    private static int ReadBounded(
        Stream stream,
        long offset,
        long fileLength,
        Span<byte> destination,
        ref int remainingBudget)
    {
        if (remainingBudget <= 0 || offset < 0 || offset >= fileLength || destination.IsEmpty)
        {
            return 0;
        }

        int maxToRead = (int)Math.Min(Math.Min(destination.Length, remainingBudget), fileLength - offset);
        if (maxToRead <= 0)
        {
            return 0;
        }

        stream.Position = offset;
        int actual = ReadAtMost(stream, destination[..maxToRead]);
        remainingBudget = Math.Max(0, remainingBudget - actual);
        return actual;
    }

    private static bool HasMalformedRichHeader(ReadOnlySpan<byte> dosStubRegion)
    {
        if (dosStubRegion.Length <= 0x90)
        {
            return false;
        }

        ReadOnlySpan<byte> searchRegion = dosStubRegion[0x80..];
        int richRel = searchRegion.IndexOf("Rich"u8);
        if (richRel < 0 || richRel + 8 > searchRegion.Length)
        {
            return false;
        }

        uint xorKey = BinaryPrimitives.ReadUInt32LittleEndian(searchRegion.Slice(richRel + 4, 4));
        uint expectedDanS = 0x536E6144u ^ xorKey; // "DanS" little-endian
        for (int i = 0; i + 4 <= richRel; i += 4)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(searchRegion.Slice(i, 4)) == expectedDanS)
            {
                return false;
            }
        }

        return true;
    }

    private static void ApplyExistingMarkerCapabilities(
        PeInstallerRuntimeMarker marker,
        ref StaticCapabilityBits capabilities)
    {
        switch (marker)
        {
            case PeInstallerRuntimeMarker.Nsis:
                capabilities |= StaticCapabilityBits.NsisInstaller;
                break;
            case PeInstallerRuntimeMarker.Inno:
                capabilities |= StaticCapabilityBits.InnoInstaller;
                break;
            case PeInstallerRuntimeMarker.Wix:
                capabilities |= StaticCapabilityBits.WixOrMsiInstaller;
                break;
            case PeInstallerRuntimeMarker.Go:
                capabilities |= StaticCapabilityBits.GoRuntime;
                break;
            case PeInstallerRuntimeMarker.DotNet:
                capabilities |= StaticCapabilityBits.DotNetApp;
                break;
        }
    }

    private static void ClassifySectionName(
        ReadOnlySpan<byte> rawName8,
        bool isExec,
        ref StaticStructuralAnomalies structural,
        ref StaticCapabilityBits capabilities,
        ref bool isGo)
    {
        int len = rawName8.IndexOf((byte)0);
        ReadOnlySpan<byte> name = len >= 0 ? rawName8[..len] : rawName8;
        if (name.IsEmpty)
        {
            if (isExec)
            {
                structural |= StaticStructuralAnomalies.SuspiciousSectionName;
            }

            return;
        }

        for (int i = 0; i < name.Length; i++)
        {
            byte b = name[i];
            if (b < 0x20 || b > 0x7E)
            {
                if (isExec)
                {
                    structural |= StaticStructuralAnomalies.SuspiciousSectionName;
                }

                return;
            }
        }

        if (EqualsAsciiIgnoreCase(name, ".wixburn"u8))
        {
            capabilities |= StaticCapabilityBits.WixOrMsiInstaller;
            return;
        }

        if (EqualsAsciiIgnoreCase(name, ".gopclntab"u8)
            || EqualsAsciiIgnoreCase(name, ".go.buildinfo"u8)
            || EqualsAsciiIgnoreCase(name, "symtab"u8))
        {
            isGo = true;
            capabilities |= StaticCapabilityBits.GoRuntime;
            return;
        }

        if (EqualsAsciiIgnoreCase(name, "UPX0"u8)
            || EqualsAsciiIgnoreCase(name, "UPX1"u8)
            || EqualsAsciiIgnoreCase(name, "UPX2"u8)
            || EqualsAsciiIgnoreCase(name, ".aspack"u8)
            || EqualsAsciiIgnoreCase(name, ".adata"u8)
            || EqualsAsciiIgnoreCase(name, ".nsp0"u8)
            || EqualsAsciiIgnoreCase(name, ".nsp1"u8)
            || EqualsAsciiIgnoreCase(name, ".nsp2"u8)
            || EqualsAsciiIgnoreCase(name, ".packed"u8)
            || EqualsAsciiIgnoreCase(name, ".petite"u8)
            || EqualsAsciiIgnoreCase(name, ".mpress1"u8)
            || EqualsAsciiIgnoreCase(name, ".mpress2"u8)
            || EqualsAsciiIgnoreCase(name, ".enigma1"u8)
            || EqualsAsciiIgnoreCase(name, ".enigma2"u8)
            || EqualsAsciiIgnoreCase(name, ".vmp0"u8)
            || EqualsAsciiIgnoreCase(name, ".vmp1"u8)
            || EqualsAsciiIgnoreCase(name, ".themida"u8)
            || EqualsAsciiIgnoreCase(name, ".winlice"u8)
            || EqualsAsciiIgnoreCase(name, ".pelock"u8)
            || EqualsAsciiIgnoreCase(name, ".fsg"u8)
            || EqualsAsciiIgnoreCase(name, ".mew"u8)
            || EqualsAsciiIgnoreCase(name, ".yP"u8)
            || EqualsAsciiIgnoreCase(name, ".boom"u8)
            || EqualsAsciiIgnoreCase(name, ".stub"u8))
        {
            structural |= StaticStructuralAnomalies.SuspiciousSectionName;
        }
    }

    private static double ComputeShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[256];
        counts.Clear();
        for (int i = 0; i < data.Length; i++)
        {
            counts[data[i]]++;
        }

        double entropy = 0.0;
        double invLen = 1.0 / data.Length;
        for (int i = 0; i < 256; i++)
        {
            int count = counts[i];
            if (count > 0)
            {
                double p = count * invLen;
                entropy -= p * Math.Log2(p);
            }
        }

        return entropy;
    }

    private static bool TryLightRvaToFileOffset(
        ReadOnlySpan<LightSectionInfo> sections,
        uint rva,
        long fileLength,
        out long fileOffset,
        out long availableBytes)
    {
        for (int i = 0; i < sections.Length; i++)
        {
            LightSectionInfo sec = sections[i];
            if (sec.RawSize == 0u || sec.RawPointer == 0u || rva < sec.VirtualAddress)
            {
                continue;
            }

            long mappedLen = sec.VirtualSize > 0u ? Math.Min((long)sec.RawSize, (long)sec.VirtualSize) : sec.RawSize;
            long delta = (long)rva - sec.VirtualAddress;
            if (delta < mappedLen)
            {
                long candidateOffset = (long)sec.RawPointer + delta;
                if (candidateOffset < 0 || candidateOffset >= fileLength)
                {
                    continue;
                }

                fileOffset = candidateOffset;
                availableBytes = Math.Min(mappedLen - delta, fileLength - candidateOffset);
                return true;
            }
        }

        fileOffset = 0;
        availableBytes = 0;
        return false;
    }

    private static void InspectBoundedIat(
        Stream stream,
        long fileLength,
        ReadOnlySpan<LightSectionInfo> sections,
        bool isPe32Plus,
        uint importDirRva,
        int maxWindowBytes,
        ref int remainingBudget,
        ref StaticCapabilityBits capabilities,
        ref bool isDotNet,
        ref bool isGo,
        out int totalImports,
        out bool sawGetProcAddress,
        out bool importCountTruncated)
    {
        totalImports = 0;
        sawGetProcAddress = false;
        importCountTruncated = false;

        if (!TryLightRvaToFileOffset(sections, importDirRva, fileLength, out long importFileOffset, out long importAvail)
            || importAvail < 20
            || importFileOffset >= fileLength)
        {
            return;
        }

        // Read one contiguous window around the import directory (reserving 4 KiB for fallback reads
        // when thunks or Hint/Name entries lie outside the primary window).
        long windowStart = Math.Max(0L, importFileOffset - 2048L);
        long availInFile = fileLength - windowStart;
        if (availInFile < 20)
        {
            return;
        }

        int windowBudgetCap = remainingBudget > 8192 ? remainingBudget - 4096 : remainingBudget;
        long clampedCap = Math.Min(Math.Min((long)maxWindowBytes, windowBudgetCap), availInFile);
        if (clampedCap < 20)
        {
            return;
        }

        int windowCap = (int)clampedCap;

        byte[] windowBuf = ArrayPool<byte>.Shared.Rent(windowCap);
        try
        {
            int windowLen = ReadBounded(stream, windowStart, fileLength, windowBuf.AsSpan(0, windowCap), ref remainingBudget);
            if (windowLen < 20)
            {
                return;
            }

            ReadOnlySpan<byte> window = windowBuf.AsSpan(0, windowLen);
            if (!isGo && window.IndexOf(GoBuildInfoMagic) >= 0)
            {
                isGo = true;
                capabilities |= StaticCapabilityBits.GoRuntime;
            }
            int fallbackReads = 0;
            const int MaxFallbackReads = 48;
            const int MaxDllDescriptors = 64;
            const int MaxTotalApis = 512;

            Span<byte> scratch = stackalloc byte[80];
            int thunkStride = isPe32Plus ? 8 : 4;
            PeImportComboFlags comboFlags = PeImportComboFlags.None;

            bool reachedNullDescriptor = false;
            for (int d = 0; d < MaxDllDescriptors; d++)
            {
                if (totalImports >= MaxTotalApis)
                {
                    importCountTruncated = true;
                    break;
                }

                long descFileOffset = importFileOffset + (d * 20L);
                scoped ReadOnlySpan<byte> descSpan;
                if (descFileOffset >= windowStart && descFileOffset + 20L <= windowStart + windowLen)
                {
                    descSpan = window.Slice((int)(descFileOffset - windowStart), 20);
                }
                else
                {
                    if (fallbackReads >= MaxFallbackReads || remainingBudget < 20)
                    {
                        importCountTruncated = true;
                        break;
                    }

                    fallbackReads++;
                    if (ReadBounded(stream, descFileOffset, fileLength, scratch[..20], ref remainingBudget) < 20)
                    {
                        importCountTruncated = true;
                        break;
                    }

                    descSpan = scratch[..20];
                }

                uint origFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descSpan[..4]);
                uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(descSpan.Slice(12, 4));
                uint firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descSpan.Slice(16, 4));

                if (origFirstThunk == 0u && nameRva == 0u && firstThunk == 0u)
                {
                    reachedNullDescriptor = true;
                    break;
                }

                if (nameRva != 0u && TryLightRvaToFileOffset(sections, nameRva, fileLength, out long dllNameOff, out _))
                {
                    ReadOnlySpan<byte> dllName = ReadAsciiZFromWindowOrStream(
                        stream,
                        fileLength,
                        window,
                        windowStart,
                        dllNameOff,
                        scratch[..64],
                        ref remainingBudget,
                        ref fallbackReads,
                        MaxFallbackReads);
                    if (!dllName.IsEmpty)
                    {
                        ClassifyImportedDll(dllName, ref capabilities, ref isDotNet);
                    }
                }

                uint thunkRva = origFirstThunk != 0u ? origFirstThunk : firstThunk;
                if (thunkRva == 0u || !TryLightRvaToFileOffset(sections, thunkRva, fileLength, out long thunkFileOff, out _))
                {
                    continue;
                }

                bool reachedNullThunk = false;
                for (int t = 0; t < 256; t++)
                {
                    if (totalImports >= MaxTotalApis)
                    {
                        importCountTruncated = true;
                        break;
                    }

                    long entryOff = thunkFileOff + ((long)t * thunkStride);
                    scoped ReadOnlySpan<byte> thunkBytes;
                    if (entryOff >= windowStart && entryOff + thunkStride <= windowStart + windowLen)
                    {
                        thunkBytes = window.Slice((int)(entryOff - windowStart), thunkStride);
                    }
                    else
                    {
                        if (fallbackReads >= MaxFallbackReads || remainingBudget < thunkStride)
                        {
                            importCountTruncated = true;
                            break;
                        }

                        fallbackReads++;
                        if (ReadBounded(stream, entryOff, fileLength, scratch[..thunkStride], ref remainingBudget) < thunkStride)
                        {
                            importCountTruncated = true;
                            break;
                        }

                        thunkBytes = scratch[..thunkStride];
                    }

                    ulong thunkVal = isPe32Plus
                        ? BinaryPrimitives.ReadUInt64LittleEndian(thunkBytes)
                        : BinaryPrimitives.ReadUInt32LittleEndian(thunkBytes);
                    if (thunkVal == 0ul)
                    {
                        reachedNullThunk = true;
                        break;
                    }

                    totalImports++;
                    bool isOrdinal = isPe32Plus
                        ? (thunkVal & 0x8000_0000_0000_0000ul) != 0ul
                        : (thunkVal & 0x8000_0000ul) != 0ul;
                    if (isOrdinal)
                    {
                        continue;
                    }

                    uint hintNameRva = unchecked((uint)thunkVal);
                    if (!TryLightRvaToFileOffset(sections, hintNameRva + 2u, fileLength, out long apiNameOff, out _))
                    {
                        continue;
                    }

                    ReadOnlySpan<byte> apiName = ReadAsciiZFromWindowOrStream(
                        stream,
                        fileLength,
                        window,
                        windowStart,
                        apiNameOff,
                        scratch[..64],
                        ref remainingBudget,
                        ref fallbackReads,
                        MaxFallbackReads);
                    if (!apiName.IsEmpty)
                    {
                        ClassifyImportedApi(apiName, ref capabilities, ref sawGetProcAddress, ref comboFlags);
                    }
                }

                if (!reachedNullThunk)
                {
                    importCountTruncated = true;
                }
            }

            if (!reachedNullDescriptor)
            {
                importCountTruncated = true;
            }

            // Require multi-API injection conjunctions matching StaticCapabilityRuleCatalog so
            // benign runtimes (e.g. Go importing SetThreadContext/QueueUserAPC) never raise
            // ProcessInjection from a single generic API import.
            bool hasWriteAndExecute = (comboFlags & PeImportComboFlags.RemoteWrite) != 0
                && (comboFlags & (PeImportComboFlags.RemoteThread | PeImportComboFlags.ApcQueue | PeImportComboFlags.ThreadContext)) != 0;
            bool hasAllocAndRemoteThread = (comboFlags & PeImportComboFlags.RemoteAlloc) != 0
                && (comboFlags & PeImportComboFlags.RemoteThread) != 0;
            bool hasHollowingPair = (comboFlags & PeImportComboFlags.UnmapSection) != 0
                && (comboFlags & (PeImportComboFlags.ThreadContext | PeImportComboFlags.RemoteWrite)) != 0;
            bool hasSectionInjectTriple = (comboFlags & PeImportComboFlags.MapSection) != 0
                && (comboFlags & PeImportComboFlags.RemoteThread) != 0
                && (comboFlags & PeImportComboFlags.OpenProcess) != 0;
            if (hasWriteAndExecute || hasAllocAndRemoteThread || hasHollowingPair || hasSectionInjectTriple)
            {
                capabilities |= StaticCapabilityBits.ProcessInjection;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(windowBuf);
        }
    }

    private static ReadOnlySpan<byte> ReadAsciiZFromWindowOrStream(
        Stream stream,
        long fileLength,
        scoped ReadOnlySpan<byte> window,
        long windowStart,
        long targetOffset,
        Span<byte> scratch,
        ref int remainingBudget,
        ref int fallbackReads,
        int maxFallbackReads)
    {
        if (targetOffset >= windowStart && targetOffset < windowStart + window.Length)
        {
            int rel = (int)(targetOffset - windowStart);
            int maxLen = Math.Min(scratch.Length, window.Length - rel);
            ReadOnlySpan<byte> slice = window.Slice(rel, maxLen);
            int nul = slice.IndexOf((byte)0);
            int copyLen = nul >= 0 ? nul : slice.Length;
            slice[..copyLen].CopyTo(scratch);
            return scratch[..copyLen];
        }

        if (fallbackReads >= maxFallbackReads || remainingBudget <= 0)
        {
            return ReadOnlySpan<byte>.Empty;
        }

        fallbackReads++;
        int read = ReadBounded(stream, targetOffset, fileLength, scratch, ref remainingBudget);
        if (read <= 0)
        {
            return ReadOnlySpan<byte>.Empty;
        }

        ReadOnlySpan<byte> fallbackSlice = scratch[..read];
        int fallbackNul = fallbackSlice.IndexOf((byte)0);
        return fallbackNul >= 0 ? fallbackSlice[..fallbackNul] : fallbackSlice;
    }

    private static void ClassifyImportedDll(
        ReadOnlySpan<byte> dllName,
        ref StaticCapabilityBits capabilities,
        ref bool isDotNet)
    {
        if (EqualsAsciiIgnoreCase(dllName, "winhttp.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "wininet.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "urlmon.dll"u8))
        {
            capabilities |= StaticCapabilityBits.HttpClient;
        }
        else if (EqualsAsciiIgnoreCase(dllName, "ws2_32.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "wsock32.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "mswsock.dll"u8))
        {
            capabilities |= StaticCapabilityBits.RawSocket;
        }
        else if (EqualsAsciiIgnoreCase(dllName, "crypt32.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "bcrypt.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "ncrypt.dll"u8))
        {
            capabilities |= StaticCapabilityBits.CryptoApi;
        }
        else if (EqualsAsciiIgnoreCase(dllName, "ntoskrnl.exe"u8)
            || EqualsAsciiIgnoreCase(dllName, "hal.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "fltmgr.sys"u8)
            || EqualsAsciiIgnoreCase(dllName, "ndis.sys"u8))
        {
            capabilities |= StaticCapabilityBits.DriverOrHardwareIo;
        }
        else if (EqualsAsciiIgnoreCase(dllName, "vaultcli.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "samlib.dll"u8)
            || EqualsAsciiIgnoreCase(dllName, "dpapi.dll"u8))
        {
            capabilities |= StaticCapabilityBits.CredentialAccess;
        }
        else if (EqualsAsciiIgnoreCase(dllName, "vssapi.dll"u8))
        {
            capabilities |= StaticCapabilityBits.ShadowCopyInhibit;
        }
        else if (EqualsAsciiIgnoreCase(dllName, "mscoree.dll"u8))
        {
            isDotNet = true;
            capabilities |= StaticCapabilityBits.DotNetApp;
        }
    }

    private static void ClassifyImportedApi(
        ReadOnlySpan<byte> api,
        ref StaticCapabilityBits capabilities,
        ref bool sawGetProcAddress,
        ref PeImportComboFlags comboFlags)
    {
        if (EqualsAsciiIgnoreCase(api, "GetProcAddress"u8))
        {
            sawGetProcAddress = true;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "WriteFile"u8)
            || EqualsAsciiIgnoreCase(api, "WriteFileEx"u8)
            || EqualsAsciiIgnoreCase(api, "DeleteFileW"u8)
            || EqualsAsciiIgnoreCase(api, "DeleteFileA"u8)
            || EqualsAsciiIgnoreCase(api, "MoveFileExW"u8)
            || EqualsAsciiIgnoreCase(api, "ReplaceFileW"u8))
        {
            capabilities |= StaticCapabilityBits.FileWrite;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "RegSetValueExW"u8)
            || EqualsAsciiIgnoreCase(api, "RegSetValueExA"u8)
            || EqualsAsciiIgnoreCase(api, "RegCreateKeyExW"u8)
            || EqualsAsciiIgnoreCase(api, "RegCreateKeyExA"u8)
            || EqualsAsciiIgnoreCase(api, "RegDeleteKeyW"u8)
            || EqualsAsciiIgnoreCase(api, "RegDeleteValueW"u8)
            || EqualsAsciiIgnoreCase(api, "NtSetValueKey"u8))
        {
            capabilities |= StaticCapabilityBits.RegistryWrite;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "WinHttpOpen"u8)
            || EqualsAsciiIgnoreCase(api, "WinHttpConnect"u8)
            || EqualsAsciiIgnoreCase(api, "WinHttpSendRequest"u8)
            || EqualsAsciiIgnoreCase(api, "InternetOpenW"u8)
            || EqualsAsciiIgnoreCase(api, "InternetOpenA"u8)
            || EqualsAsciiIgnoreCase(api, "InternetOpenUrlW"u8)
            || EqualsAsciiIgnoreCase(api, "InternetOpenUrlA"u8)
            || EqualsAsciiIgnoreCase(api, "URLDownloadToFileW"u8)
            || EqualsAsciiIgnoreCase(api, "URLDownloadToFileA"u8)
            || EqualsAsciiIgnoreCase(api, "HttpSendRequestW"u8)
            || EqualsAsciiIgnoreCase(api, "HttpSendRequestA"u8))
        {
            capabilities |= StaticCapabilityBits.HttpClient;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "WSAStartup"u8)
            || EqualsAsciiIgnoreCase(api, "socket"u8)
            || EqualsAsciiIgnoreCase(api, "WSASocketW"u8)
            || EqualsAsciiIgnoreCase(api, "WSASocketA"u8)
            || EqualsAsciiIgnoreCase(api, "connect"u8)
            || EqualsAsciiIgnoreCase(api, "WSAConnect"u8)
            || EqualsAsciiIgnoreCase(api, "bind"u8)
            || EqualsAsciiIgnoreCase(api, "listen"u8))
        {
            capabilities |= StaticCapabilityBits.RawSocket;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "CreateServiceW"u8)
            || EqualsAsciiIgnoreCase(api, "CreateServiceA"u8)
            || EqualsAsciiIgnoreCase(api, "ChangeServiceConfigW"u8)
            || EqualsAsciiIgnoreCase(api, "ChangeServiceConfigA"u8)
            || EqualsAsciiIgnoreCase(api, "StartServiceW"u8)
            || EqualsAsciiIgnoreCase(api, "StartServiceA"u8)
            || EqualsAsciiIgnoreCase(api, "ControlService"u8)
            || EqualsAsciiIgnoreCase(api, "DeleteService"u8))
        {
            capabilities |= StaticCapabilityBits.ServiceControl;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "BCryptEncrypt"u8)
            || EqualsAsciiIgnoreCase(api, "BCryptDecrypt"u8)
            || EqualsAsciiIgnoreCase(api, "CryptEncrypt"u8)
            || EqualsAsciiIgnoreCase(api, "CryptDecrypt"u8)
            || EqualsAsciiIgnoreCase(api, "CryptAcquireContextW"u8)
            || EqualsAsciiIgnoreCase(api, "CryptAcquireContextA"u8)
            || EqualsAsciiIgnoreCase(api, "NCryptDecrypt"u8)
            || EqualsAsciiIgnoreCase(api, "NCryptEncrypt"u8))
        {
            capabilities |= StaticCapabilityBits.CryptoApi;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "DeviceIoControl"u8)
            || EqualsAsciiIgnoreCase(api, "NtLoadDriver"u8)
            || EqualsAsciiIgnoreCase(api, "ZwLoadDriver"u8)
            || EqualsAsciiIgnoreCase(api, "IoCreateDevice"u8)
            || EqualsAsciiIgnoreCase(api, "MmMapIoSpace"u8))
        {
            capabilities |= StaticCapabilityBits.DriverOrHardwareIo;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "WriteProcessMemory"u8)
            || EqualsAsciiIgnoreCase(api, "NtWriteVirtualMemory"u8)
            || EqualsAsciiIgnoreCase(api, "ZwWriteVirtualMemory"u8))
        {
            comboFlags |= PeImportComboFlags.RemoteWrite;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "CreateRemoteThread"u8)
            || EqualsAsciiIgnoreCase(api, "CreateRemoteThreadEx"u8)
            || EqualsAsciiIgnoreCase(api, "NtCreateThreadEx"u8)
            || EqualsAsciiIgnoreCase(api, "RtlCreateUserThread"u8))
        {
            comboFlags |= PeImportComboFlags.RemoteThread;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "QueueUserAPC"u8)
            || EqualsAsciiIgnoreCase(api, "NtQueueApcThread"u8)
            || EqualsAsciiIgnoreCase(api, "ZwQueueApcThread"u8))
        {
            comboFlags |= PeImportComboFlags.ApcQueue;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "SetThreadContext"u8)
            || EqualsAsciiIgnoreCase(api, "NtSetContextThread"u8))
        {
            comboFlags |= PeImportComboFlags.ThreadContext;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "NtUnmapViewOfSection"u8)
            || EqualsAsciiIgnoreCase(api, "ZwUnmapViewOfSection"u8))
        {
            comboFlags |= PeImportComboFlags.UnmapSection;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "NtMapViewOfSection"u8)
            || EqualsAsciiIgnoreCase(api, "ZwMapViewOfSection"u8))
        {
            comboFlags |= PeImportComboFlags.MapSection;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "OpenProcess"u8)
            || EqualsAsciiIgnoreCase(api, "NtOpenProcess"u8))
        {
            comboFlags |= PeImportComboFlags.OpenProcess;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "VirtualAllocEx"u8)
            || EqualsAsciiIgnoreCase(api, "NtAllocateVirtualMemory"u8))
        {
            comboFlags |= PeImportComboFlags.RemoteAlloc;
            capabilities |= StaticCapabilityBits.MemoryExecution;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "VirtualAlloc"u8)
            || EqualsAsciiIgnoreCase(api, "VirtualProtect"u8)
            || EqualsAsciiIgnoreCase(api, "VirtualProtectEx"u8)
            || EqualsAsciiIgnoreCase(api, "NtProtectVirtualMemory"u8))
        {
            capabilities |= StaticCapabilityBits.MemoryExecution;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "CryptUnprotectData"u8)
            || EqualsAsciiIgnoreCase(api, "CredEnumerateW"u8)
            || EqualsAsciiIgnoreCase(api, "CredEnumerateA"u8)
            || EqualsAsciiIgnoreCase(api, "CredReadW"u8)
            || EqualsAsciiIgnoreCase(api, "CredReadA"u8)
            || EqualsAsciiIgnoreCase(api, "LsaRetrievePrivateData"u8)
            || EqualsAsciiIgnoreCase(api, "VaultEnumerateItems"u8)
            || EqualsAsciiIgnoreCase(api, "SamIConnect"u8))
        {
            capabilities |= StaticCapabilityBits.CredentialAccess;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "SetWindowsHookExW"u8)
            || EqualsAsciiIgnoreCase(api, "SetWindowsHookExA"u8)
            || EqualsAsciiIgnoreCase(api, "GetAsyncKeyState"u8)
            || EqualsAsciiIgnoreCase(api, "RegisterRawInputDevices"u8))
        {
            capabilities |= StaticCapabilityBits.KeylogHooks;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "BitBlt"u8)
            || EqualsAsciiIgnoreCase(api, "PrintWindow"u8))
        {
            capabilities |= StaticCapabilityBits.ScreenCapture;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "GetClipboardData"u8)
            || EqualsAsciiIgnoreCase(api, "SetClipboardData"u8)
            || EqualsAsciiIgnoreCase(api, "AddClipboardFormatListener"u8))
        {
            capabilities |= StaticCapabilityBits.ClipboardAccess;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "NtSetInformationThread"u8)
            || EqualsAsciiIgnoreCase(api, "ZwSetInformationThread"u8))
        {
            capabilities |= StaticCapabilityBits.AntiDebugOrAntiVm;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "LdrLoadDll"u8)
            || EqualsAsciiIgnoreCase(api, "LdrGetProcedureAddress"u8)
            || EqualsAsciiIgnoreCase(api, "LdrGetDllHandle"u8))
        {
            capabilities |= StaticCapabilityBits.DynamicApiResolve;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "ImpersonateLoggedOnUser"u8)
            || EqualsAsciiIgnoreCase(api, "DuplicateTokenEx"u8)
            || EqualsAsciiIgnoreCase(api, "CreateProcessWithTokenW"u8)
            || EqualsAsciiIgnoreCase(api, "SetThreadToken"u8)
            || EqualsAsciiIgnoreCase(api, "ImpersonateNamedPipeClient"u8)
            || EqualsAsciiIgnoreCase(api, "NtSetInformationToken"u8))
        {
            capabilities |= StaticCapabilityBits.TokenImpersonation;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "NtTraceEvent"u8)
            || EqualsAsciiIgnoreCase(api, "EtwEventWriteFull"u8)
            || EqualsAsciiIgnoreCase(api, "AmsiScanBuffer"u8))
        {
            capabilities |= StaticCapabilityBits.DefenseEvasion;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "RtlDecompressBuffer"u8)
            || EqualsAsciiIgnoreCase(api, "RtlCompressBuffer"u8)
            || EqualsAsciiIgnoreCase(api, "FCIAddFile"u8)
            || EqualsAsciiIgnoreCase(api, "FDICopy"u8))
        {
            capabilities |= StaticCapabilityBits.ArchiveOrCompression;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "WinExec"u8))
        {
            capabilities |= StaticCapabilityBits.ScriptExecution;
            return;
        }

        if (EqualsAsciiIgnoreCase(api, "CreateVssBackupComponentsInternal"u8)
            || EqualsAsciiIgnoreCase(api, "VssDeleteSnapshots"u8)
            || EqualsAsciiIgnoreCase(api, "RmShutdown"u8)
            || EqualsAsciiIgnoreCase(api, "RmRegisterResources"u8))
        {
            capabilities |= StaticCapabilityBits.ShadowCopyInhibit;
        }
    }

    private static bool HasBoundedGoBuildInfo(
        Stream stream,
        long fileLength,
        ReadOnlySpan<byte> headerSpan,
        int secTableOffset,
        int sectionCount,
        ref int remainingBudget)
    {
        const int GoScanCap = 4096;
        byte[] buf = ArrayPool<byte>.Shared.Rent(GoScanCap);
        try
        {
            for (int i = 0; i < sectionCount && remainingBudget >= GoBuildInfoMagic.Length; i++)
            {
                int off = secTableOffset + (i * 40);
                if (off + 40 > headerSpan.Length)
                {
                    break;
                }

                ReadOnlySpan<byte> rawName = headerSpan.Slice(off, 8);
                int nameLen = rawName.IndexOf((byte)0);
                ReadOnlySpan<byte> name = nameLen >= 0 ? rawName[..nameLen] : rawName;
                if (!EqualsAsciiIgnoreCase(name, ".rdata"u8) && !EqualsAsciiIgnoreCase(name, ".data"u8))
                {
                    continue;
                }

                uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(headerSpan.Slice(off + 16, 4));
                uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(headerSpan.Slice(off + 20, 4));
                if (rawPtr == 0u || rawPtr >= fileLength || rawSize < GoBuildInfoMagic.Length)
                {
                    continue;
                }

                int toRead = (int)Math.Min(Math.Min(rawSize, (uint)GoScanCap), (uint)remainingBudget);
                int actual = ReadBounded(stream, rawPtr, fileLength, buf.AsSpan(0, toRead), ref remainingBudget);
                if (actual >= GoBuildInfoMagic.Length && buf.AsSpan(0, actual).IndexOf(GoBuildInfoMagic) >= 0)
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static bool EqualsAsciiIgnoreCase(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length)
        {
            return false;
        }

        for (int i = 0; i < left.Length; i++)
        {
            byte a = left[i];
            byte b = right[i];
            if (a == b)
            {
                continue;
            }

            if ((uint)(a - 'A') <= ('Z' - 'A'))
            {
                a = (byte)(a + 32);
            }

            if ((uint)(b - 'A') <= ('Z' - 'A'))
            {
                b = (byte)(b + 32);
            }

            if (a != b)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Parses <c>(TimeDateStamp, SizeOfImage, CheckSum)</c> directly from a raw mapped PE header buffer
    /// (such as the 4 KB page read from a live process's <c>PEB-&gt;ImageBaseAddress</c>).
    /// </summary>
    public static bool TryReadPeHeaderIdentity(ReadOnlySpan<byte> headerBytes, out PeHeaderIdentity identity)
    {
        identity = default;
        if (headerBytes.Length < MinDosHeaderBytes)
        {
            return false;
        }

        if (BinaryPrimitives.ReadUInt16LittleEndian(headerBytes) != DosSignatureMz)
        {
            return false;
        }

        uint eLfaNew = BinaryPrimitives.ReadUInt32LittleEndian(headerBytes.Slice(0x3C, 4));
        if (eLfaNew < MinDosHeaderBytes || (long)eLfaNew + 24L + 68L > headerBytes.Length)
        {
            return false;
        }

        int peOffset = (int)eLfaNew;
        if (BinaryPrimitives.ReadUInt32LittleEndian(headerBytes.Slice(peOffset, 4)) != PeSignature)
        {
            return false;
        }

        int coffOffset = peOffset + 4;
        uint timeDateStamp = BinaryPrimitives.ReadUInt32LittleEndian(headerBytes.Slice(coffOffset + 4, 4));
        ushort sizeOfOptionalHeader = BinaryPrimitives.ReadUInt16LittleEndian(headerBytes.Slice(coffOffset + 16, 2));
        int optOffset = coffOffset + 20;
        if (sizeOfOptionalHeader < 68 || optOffset + 68 > headerBytes.Length)
        {
            return false;
        }

        ushort optMagic = BinaryPrimitives.ReadUInt16LittleEndian(headerBytes.Slice(optOffset, 2));
        if (optMagic is not (OptionalHeaderMagicPe32 or OptionalHeaderMagicPe32Plus))
        {
            return false;
        }

        uint sizeOfImage = BinaryPrimitives.ReadUInt32LittleEndian(headerBytes.Slice(optOffset + 56, 4));
        uint checkSum = BinaryPrimitives.ReadUInt32LittleEndian(headerBytes.Slice(optOffset + 64, 4));
        identity = new PeHeaderIdentity(timeDateStamp, sizeOfImage, checkSum);
        return true;
    }

    /// <summary>
    /// Strict Google Omaha tag validator for bytes trailing the ASN.1 PKCS#7 DER end inside a
    /// <c>WIN_CERTIFICATE</c> entry.
    /// Recognizes a valid Omaha tag ONLY when ALL hold:
    /// <list type="number">
    /// <item>Starts at DER end or a 0–7 byte <c>0x00</c> pad boundary;</item>
    /// <item>Literal <c>Gact2.0Omaha</c> (12 bytes) + 2-byte big-endian <c>tagLen</c> (&lt;= 1024);</item>
    /// <item>Exact <c>tagLen</c> printable-ASCII bytes matching <c>key=value(&amp;key=value)*</c>;</item>
    /// <item>Only <c>0x00</c> alignment bytes (&lt;= 7) remain to entry end.</item>
    /// </list>
    /// </summary>
    internal static bool IsStrictGoogleOmahaTlv(ReadOnlySpan<byte> intraTrailing)
    {
        if (intraTrailing.IsEmpty)
        {
            return false;
        }

        int leadZeros = 0;
        while (leadZeros < intraTrailing.Length && intraTrailing[leadZeros] == 0)
        {
            leadZeros++;
        }

        if (leadZeros > MaxOmahaAlignmentPadding)
        {
            return false;
        }

        ReadOnlySpan<byte> remaining = intraTrailing[leadZeros..];
        if (remaining.Length < OmahaMagic.Length + 2)
        {
            return false;
        }

        if (!remaining[..OmahaMagic.Length].SequenceEqual(OmahaMagic))
        {
            return false;
        }

        ushort tagLen = BinaryPrimitives.ReadUInt16BigEndian(remaining.Slice(OmahaMagic.Length, 2));
        if (tagLen < 3 || tagLen > MaxOmahaTagLength)
        {
            return false;
        }

        int tagPayloadEnd = OmahaMagic.Length + 2 + tagLen;
        if (tagPayloadEnd > remaining.Length)
        {
            return false;
        }

        ReadOnlySpan<byte> tagBytes = remaining.Slice(OmahaMagic.Length + 2, tagLen);
        if (!IsValidOmahaKeyValueQuery(tagBytes))
        {
            return false;
        }

        ReadOnlySpan<byte> tailPad = remaining[tagPayloadEnd..];
        if (tailPad.Length > MaxOmahaAlignmentPadding || HasAnyNonZeroByte(tailPad))
        {
            return false;
        }

        return true;
    }

    private static bool IsValidOmahaKeyValueQuery(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return false;
        }

        int pos = 0;
        int pairCount = 0;
        while (pos < bytes.Length)
        {
            int ampRel = bytes[pos..].IndexOf((byte)'&');
            ReadOnlySpan<byte> segment = ampRel >= 0 ? bytes.Slice(pos, ampRel) : bytes[pos..];
            if (segment.IsEmpty)
            {
                return false;
            }

            int eq = segment.IndexOf((byte)'=');
            if (eq <= 0)
            {
                return false;
            }

            ReadOnlySpan<byte> key = segment[..eq];
            for (int i = 0; i < key.Length; i++)
            {
                byte b = key[i];
                bool validKeyChar = (b >= (byte)'A' && b <= (byte)'Z')
                    || (b >= (byte)'a' && b <= (byte)'z')
                    || (b >= (byte)'0' && b <= (byte)'9')
                    || b is (byte)'_' or (byte)'-' or (byte)'.';
                if (!validKeyChar)
                {
                    return false;
                }
            }

            ReadOnlySpan<byte> val = segment[(eq + 1)..];
            for (int i = 0; i < val.Length; i++)
            {
                byte b = val[i];
                if (b < 0x20 || b > 0x7E)
                {
                    return false;
                }
            }

            pairCount++;
            if (ampRel < 0)
            {
                break;
            }

            pos += ampRel + 1;
            if (pos == bytes.Length)
            {
                // Trailing '&' with empty next segment.
                return false;
            }
        }

        return pairCount > 0;
    }

    private static void InspectCertificateTable(
        Stream stream,
        long certStart,
        uint certTableSize,
        ref PeStaticAnomalies flags,
        out byte[]? primaryPkcs7Der,
        out string? certBlobSha256Hex)
    {
        primaryPkcs7Der = null;
        certBlobSha256Hex = null;

        if (certTableSize > MaxEmbeddedCertBlobBytes)
        {
            InspectOversizedCertificateTable(
                stream,
                certStart,
                certTableSize,
                ref flags,
                out primaryPkcs7Der,
                out certBlobSha256Hex);
            return;
        }

        int tableSize = (int)certTableSize;
        byte[] tableBuf = ArrayPool<byte>.Shared.Rent(tableSize);
        try
        {
            stream.Position = certStart;
            if (!TryReadExact(stream, tableBuf.AsSpan(0, tableSize)))
            {
                flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                return;
            }

            ReadOnlySpan<byte> certTable = tableBuf.AsSpan(0, tableSize);
            int offset = 0;
            int entryCount = 0;
            bool foundValidOmahaTag = false;
            bool anyNonExemptPadding = false;

            while (offset < tableSize)
            {
                int remaining = tableSize - offset;
                if (remaining < 8)
                {
                    if (HasAnyNonZeroByte(certTable[offset..]))
                    {
                        anyNonExemptPadding = true;
                    }

                    break;
                }

                uint dwLength = BinaryPrimitives.ReadUInt32LittleEndian(certTable.Slice(offset, 4));
                ushort wRevision = BinaryPrimitives.ReadUInt16LittleEndian(certTable.Slice(offset + 4, 2));
                ushort wCertificateType = BinaryPrimitives.ReadUInt16LittleEndian(certTable.Slice(offset + 6, 2));

                if (dwLength == 0u && entryCount > 0)
                {
                    ReadOnlySpan<byte> slack = certTable[offset..];
                    if (HasAnyNonZeroByte(slack))
                    {
                        anyNonExemptPadding = true;
                    }
                    else if (slack.Length > MaxOmahaAlignmentPadding)
                    {
                        flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                    }

                    break;
                }

                if (dwLength < 8u || (long)offset + dwLength > tableSize)
                {
                    flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                    if (HasAnyNonZeroByte(certTable[offset..]))
                    {
                        anyNonExemptPadding = true;
                    }

                    break;
                }

                if (wRevision is not (WinCertRevision10 or WinCertRevision20))
                {
                    flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                }

                long alignedLen = ((long)dwLength + 7L) & ~7L;
                int entryEnd = offset + (int)dwLength;
                int nextOffset = (int)Math.Min(tableSize, offset + alignedLen);
                if (nextOffset > entryEnd && HasAnyNonZeroByte(certTable[entryEnd..nextOffset]))
                {
                    anyNonExemptPadding = true;
                }

                if (wCertificateType != WinCertTypePkcsSignedData)
                {
                    flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                    anyNonExemptPadding = true;
                }
                else if (entryCount > 0)
                {
                    // Standard Authenticode dual-signing nests inside 1.3.6.1.4.1.311.2.4.1 of a
                    // single PKCS#7 WIN_CERTIFICATE entry; extra trailing WIN_CERTIFICATE entries
                    // are outside Authentihash and unverified (CVE-2013-3900 / SigFlip smuggling).
                    anyNonExemptPadding = true;
                }
                else
                {
                    ReadOnlySpan<byte> certPayload = certTable.Slice(offset + 8, (int)dwLength - 8);
                    if (certPayload.IsEmpty)
                    {
                        flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                    }
                    else if (TryReadAsnEncodedLength(certPayload, out int asnConsumed))
                    {
                        ReadOnlySpan<byte> derSpan = certPayload[..asnConsumed];
                        primaryPkcs7Der = derSpan.ToArray();
                        certBlobSha256Hex = Convert.ToHexStringLower(SHA256.HashData(derSpan));

                        ReadOnlySpan<byte> intraTrailing = certPayload[asnConsumed..];
                        if (!intraTrailing.IsEmpty && HasAnyNonZeroByte(intraTrailing))
                        {
                            if (IsStrictGoogleOmahaTlv(intraTrailing))
                            {
                                foundValidOmahaTag = true;
                            }
                            else
                            {
                                anyNonExemptPadding = true;
                            }
                        }
                    }
                    else
                    {
                        flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                    }
                }

                entryCount++;
                offset = nextOffset;
            }

            if (entryCount == 0 || primaryPkcs7Der is null)
            {
                flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
            }

            if (anyNonExemptPadding)
            {
                flags |= PeStaticAnomalies.CertPaddingAnomaly;
            }
            else if (foundValidOmahaTag)
            {
                flags |= PeStaticAnomalies.HasValidOmahaTag;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(tableBuf);
        }
    }

    private static void InspectOversizedCertificateTable(
        Stream stream,
        long certStart,
        uint certTableSize,
        ref PeStaticAnomalies flags,
        out byte[]? primaryPkcs7Der,
        out string? certBlobSha256Hex)
    {
        primaryPkcs7Der = null;
        certBlobSha256Hex = null;

        int inspectLen = (int)Math.Min(certTableSize, MaxEmbeddedCertBlobBytes);
        byte[] prefixBuf = ArrayPool<byte>.Shared.Rent(inspectLen);
        try
        {
            stream.Position = certStart;
            if (!TryReadExact(stream, prefixBuf.AsSpan(0, inspectLen)))
            {
                flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                return;
            }

            ReadOnlySpan<byte> prefix = prefixBuf.AsSpan(0, inspectLen);
            uint dwLength = BinaryPrimitives.ReadUInt32LittleEndian(prefix[..4]);
            ushort wCertificateType = BinaryPrimitives.ReadUInt16LittleEndian(prefix.Slice(6, 2));

            if (dwLength < 8u || dwLength > certTableSize)
            {
                flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                return;
            }

            if (wCertificateType == WinCertTypePkcsSignedData)
            {
                ReadOnlySpan<byte> payloadPrefix = prefix[8..];
                if (TryReadAsnEncodedLength(payloadPrefix, out int asnConsumed)
                    && asnConsumed <= MaxEmbeddedCertBlobBytes)
                {
                    // Valid PKCS#7 <= 256 KiB followed by oversized trailing padding (e.g., megabyte SigFlip).
                    ReadOnlySpan<byte> derSpan = payloadPrefix[..asnConsumed];
                    primaryPkcs7Der = derSpan.ToArray();
                    certBlobSha256Hex = Convert.ToHexStringLower(SHA256.HashData(derSpan));

                    long totalTrailingBytes = (long)certTableSize - (8L + asnConsumed);
                    if (totalTrailingBytes > MaxOmahaAlignmentPadding)
                    {
                        // Trailing region exceeds 7-byte alignment and Omaha cap; flag unconditionally
                        // so zero-padded head/tail cushions cannot hide an unscanned middle payload.
                        flags |= PeStaticAnomalies.CertPaddingAnomaly;
                    }

                    flags |= PeStaticAnomalies.OversizedCertBlobSkipped;
                    return;
                }
            }
            else
            {
                flags |= PeStaticAnomalies.MalformedEmbeddedCertTable | PeStaticAnomalies.CertPaddingAnomaly;
            }

            flags |= PeStaticAnomalies.OversizedCertBlobSkipped;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(prefixBuf);
        }
    }

    private static bool TryReadAsnEncodedLength(ReadOnlySpan<byte> payload, out int bytesConsumed)
    {
        bytesConsumed = 0;
        try
        {
            Asn1Tag tag = AsnDecoder.ReadEncodedValue(
                payload,
                AsnEncodingRules.BER,
                out _,
                out _,
                out bytesConsumed);
            return tag == Asn1Tag.Sequence && bytesConsumed > 0 && bytesConsumed <= payload.Length;
        }
        catch (AsnContentException)
        {
            bytesConsumed = 0;
            return false;
        }
    }

    private static string? TryComputeBoundedAuthentihashSha256(
        Stream stream,
        PEHeaders headers,
        int checkSumFieldOffset,
        int securityDirFieldOffset,
        long sizeOfHeaders,
        long certStart,
        long fileLength,
        long maxFileHashBytes,
        ref long sandboxRemainingBudgetBytes,
        bool yieldEvery1MiB,
        ref PeStaticAnomalies flags,
        out long totalBytesHashed,
        CancellationToken cancellationToken)
    {
        totalBytesHashed = 0;

        // Build sorted section list per Microsoft Authenticode PE Image Hash specification.
        var sections = new List<SectionRange>(headers.SectionHeaders.Length);
        for (int i = 0; i < headers.SectionHeaders.Length; i++)
        {
            SectionHeader sec = headers.SectionHeaders[i];
            uint rawSize = unchecked((uint)sec.SizeOfRawData);
            if (rawSize == 0u)
            {
                continue;
            }

            long rawStart = unchecked((uint)sec.PointerToRawData);
            if (rawStart + rawSize > fileLength || rawStart + rawSize > certStart)
            {
                flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                return null;
            }

            sections.Add(new SectionRange(rawStart, rawSize, i));
        }

        sections.Sort(static (a, b) =>
        {
            int cmp = a.RawStart.CompareTo(b.RawStart);
            return cmp != 0 ? cmp : a.OriginalIndex.CompareTo(b.OriginalIndex);
        });

        // Pre-compute exact planned byte count so oversized files are skipped with zero wasted hashing.
        long plannedHeaderBytes = checkSumFieldOffset
            + (securityDirFieldOffset - (checkSumFieldOffset + 4L))
            + (sizeOfHeaders - (securityDirFieldOffset + 8L));
        long sumOfSectionEnd = sizeOfHeaders;
        long plannedSectionBytes = 0;
        for (int i = 0; i < sections.Count; i++)
        {
            plannedSectionBytes += sections[i].RawSize;
            sumOfSectionEnd += sections[i].RawSize;
        }

        long extraBytes = certStart > sumOfSectionEnd ? certStart - sumOfSectionEnd : 0L;
        long plannedTotal = plannedHeaderBytes + plannedSectionBytes + extraBytes;

        if (plannedTotal < 0
            || plannedTotal > maxFileHashBytes
            || plannedTotal > sandboxRemainingBudgetBytes)
        {
            flags |= PeStaticAnomalies.OversizedDigestSkipped;
            return null;
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent(HashChunkBytes);
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long bytesSinceYield = 0;

        try
        {
            // 1. Header up to CheckSum (4 bytes excluded).
            if (!HashRange(
                stream,
                sha256,
                0,
                checkSumFieldOffset,
                buffer,
                yieldEvery1MiB,
                ref totalBytesHashed,
                ref bytesSinceYield,
                cancellationToken))
            {
                flags |= PeStaticAnomalies.InspectionReadFailed;
                return null;
            }

            // 2. CheckSum+4 up to DataDirectory[4] (8 bytes excluded).
            if (!HashRange(
                stream,
                sha256,
                checkSumFieldOffset + 4L,
                securityDirFieldOffset - (checkSumFieldOffset + 4L),
                buffer,
                yieldEvery1MiB,
                ref totalBytesHashed,
                ref bytesSinceYield,
                cancellationToken))
            {
                flags |= PeStaticAnomalies.InspectionReadFailed;
                return null;
            }

            // 3. DataDirectory[4]+8 up to SizeOfHeaders.
            if (!HashRange(
                stream,
                sha256,
                securityDirFieldOffset + 8L,
                sizeOfHeaders - (securityDirFieldOffset + 8L),
                buffer,
                yieldEvery1MiB,
                ref totalBytesHashed,
                ref bytesSinceYield,
                cancellationToken))
            {
                flags |= PeStaticAnomalies.InspectionReadFailed;
                return null;
            }

            // 4. Sections sorted ascending by PointerToRawData.
            for (int i = 0; i < sections.Count; i++)
            {
                if (!HashRange(
                    stream,
                    sha256,
                    sections[i].RawStart,
                    sections[i].RawSize,
                    buffer,
                    yieldEvery1MiB,
                    ref totalBytesHashed,
                    ref bytesSinceYield,
                    cancellationToken))
                {
                    flags |= PeStaticAnomalies.InspectionReadFailed;
                    return null;
                }
            }

            // 5. Extra data between end of hashed sections and Certificate Table start.
            if (extraBytes > 0)
            {
                if (!HashRange(
                    stream,
                    sha256,
                    sumOfSectionEnd,
                    extraBytes,
                    buffer,
                    yieldEvery1MiB,
                    ref totalBytesHashed,
                    ref bytesSinceYield,
                    cancellationToken))
                {
                    flags |= PeStaticAnomalies.InspectionReadFailed;
                    return null;
                }
            }

            Span<byte> digest = stackalloc byte[32];
            _ = sha256.GetHashAndReset(digest);
            return Convert.ToHexStringLower(digest);
        }
        finally
        {
            // Debit on every exit: a file that vanishes or is truncated mid-hash has still cost the work.
            sandboxRemainingBudgetBytes = Math.Max(0L, sandboxRemainingBudgetBytes - totalBytesHashed);
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static bool HashRange(
        Stream stream,
        IncrementalHash hasher,
        long startOffset,
        long length,
        byte[] buffer,
        bool yieldEvery1MiB,
        ref long totalHashed,
        ref long bytesSinceYield,
        CancellationToken cancellationToken)
    {
        if (length <= 0)
        {
            return true;
        }

        stream.Position = startOffset;
        long remaining = length;
        while (remaining > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int toRead = (int)Math.Min(buffer.Length, remaining);
            int read = stream.Read(buffer, 0, toRead);
            if (read <= 0)
            {
                return false;
            }

            hasher.AppendData(buffer, 0, read);
            remaining -= read;
            totalHashed += read;
            bytesSinceYield += read;

            if (yieldEvery1MiB && bytesSinceYield >= YieldIntervalBytes)
            {
                bytesSinceYield = 0;
                Thread.Yield();
            }
        }

        return true;
    }

    private static PeInstallerRuntimeMarker DetectHeaderOnlyMarker(PEHeaders headers, PEHeader optHeader)
    {
        for (int i = 0; i < headers.SectionHeaders.Length; i++)
        {
            string name = headers.SectionHeaders[i].Name;
            if (string.Equals(name, ".wixburn", StringComparison.OrdinalIgnoreCase))
            {
                return PeInstallerRuntimeMarker.Wix;
            }

            if (string.Equals(name, ".gopclntab", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, ".go.buildinfo", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "symtab", StringComparison.OrdinalIgnoreCase))
            {
                return PeInstallerRuntimeMarker.Go;
            }
        }

        if (optHeader.CorHeaderTableDirectory.Size >= 72 && optHeader.CorHeaderTableDirectory.RelativeVirtualAddress != 0)
        {
            return PeInstallerRuntimeMarker.DotNet;
        }

        return PeInstallerRuntimeMarker.None;
    }

    private static PeStaticVersionProfile ExtractBoundedStaticProfile(
        Stream stream,
        PEHeaders headers,
        PEHeader optHeader,
        long fileLength,
        out long endOfLastSection)
    {
        endOfLastSection = unchecked((uint)optHeader.SizeOfHeaders);
        for (int i = 0; i < headers.SectionHeaders.Length; i++)
        {
            SectionHeader sec = headers.SectionHeaders[i];
            uint rawSize = unchecked((uint)sec.SizeOfRawData);
            if (rawSize > 0u)
            {
                long secEnd = (long)unchecked((uint)sec.PointerToRawData) + rawSize;
                if (secEnd > endOfLastSection)
                {
                    endOfLastSection = secEnd;
                }
            }
        }

        (string? company, string? product, string? originalFileName) =
            TryExtractVersionInfoStrings(stream, headers, optHeader, fileLength);

        PeInstallerRuntimeMarker marker = DetectHeaderOnlyMarker(headers, optHeader);

        // Check bounded installer overlay signatures (NSIS / Inno) at endOfLastSection (max 64 KiB).
        if (marker is PeInstallerRuntimeMarker.None or PeInstallerRuntimeMarker.DotNet
            && endOfLastSection < fileLength)
        {
            PeInstallerRuntimeMarker overlayMarker = DetectBoundedOverlayMarker(stream, endOfLastSection, fileLength);
            if (overlayMarker != PeInstallerRuntimeMarker.None)
            {
                marker = overlayMarker;
            }
        }

        // Check Squirrel / Inno / WiX hints from bounded VersionInfo metadata.
        if (marker is PeInstallerRuntimeMarker.None or PeInstallerRuntimeMarker.DotNet)
        {
            if (ContainsIgnoreCase(product, "Squirrel")
                || ContainsIgnoreCase(company, "Squirrel")
                || (marker == PeInstallerRuntimeMarker.DotNet
                    && string.Equals(originalFileName, "Update.exe", StringComparison.OrdinalIgnoreCase)
                    && ContainsIgnoreCase(product, "Update")))
            {
                marker = PeInstallerRuntimeMarker.Squirrel;
            }
            else if (ContainsIgnoreCase(product, "Inno Setup") || ContainsIgnoreCase(company, "Jordan Russell"))
            {
                marker = PeInstallerRuntimeMarker.Inno;
            }
            else if (ContainsIgnoreCase(product, "WiX") || ContainsIgnoreCase(originalFileName, "burn"))
            {
                marker = PeInstallerRuntimeMarker.Wix;
            }
        }

        // Bounded Go buildinfo check inside .rdata/.data (first 16 KiB only) if still None.
        if (marker == PeInstallerRuntimeMarker.None && HasGoBuildInfoHeader(stream, headers, fileLength))
        {
            marker = PeInstallerRuntimeMarker.Go;
        }

        return new PeStaticVersionProfile(company, product, originalFileName, marker);
    }

    private static PeInstallerRuntimeMarker DetectBoundedOverlayMarker(Stream stream, long overlayOffset, long fileLength)
    {
        int scanLen = (int)Math.Min(MaxMarkerScanBytes, fileLength - overlayOffset);
        if (scanLen < 16)
        {
            return PeInstallerRuntimeMarker.None;
        }

        byte[] buf = ArrayPool<byte>.Shared.Rent(scanLen);
        try
        {
            stream.Position = overlayOffset;
            int read = ReadAtMost(stream, buf.AsSpan(0, scanLen));
            ReadOnlySpan<byte> slice = buf.AsSpan(0, read);

            if (slice.IndexOf(NsisOverlayMagic) >= 0)
            {
                return PeInstallerRuntimeMarker.Nsis;
            }

            if (slice.IndexOf(InnoSetupMagic1) >= 0 || slice.IndexOf(InnoSetupMagic2) >= 0)
            {
                return PeInstallerRuntimeMarker.Inno;
            }

            return PeInstallerRuntimeMarker.None;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static bool HasGoBuildInfoHeader(Stream stream, PEHeaders headers, long fileLength)
    {
        const int GoProbeBytes = 16 * 1024;
        byte[] buf = ArrayPool<byte>.Shared.Rent(GoProbeBytes);
        try
        {
            for (int i = 0; i < headers.SectionHeaders.Length; i++)
            {
                SectionHeader sec = headers.SectionHeaders[i];
                if (!string.Equals(sec.Name, ".rdata", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(sec.Name, ".data", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                long rawStart = unchecked((uint)sec.PointerToRawData);
                long rawSize = unchecked((uint)sec.SizeOfRawData);
                if (rawStart <= 0 || rawStart >= fileLength || rawSize < GoBuildInfoMagic.Length)
                {
                    continue;
                }

                int readLen = (int)Math.Min(Math.Min(rawSize, GoProbeBytes), fileLength - rawStart);
                stream.Position = rawStart;
                int actual = ReadAtMost(stream, buf.AsSpan(0, readLen));
                if (buf.AsSpan(0, actual).IndexOf(GoBuildInfoMagic) >= 0)
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>
    /// Extracts the PE <c>VS_FIXEDFILEINFO</c> file version (<c>dwFileVersionMS</c>/<c>dwFileVersionLS</c>)
    /// purely in managed code from the file's own bounded (&lt;= 64 KiB) <c>RT_VERSION</c> resource without
    /// invoking Win32 <c>version.dll</c> (<c>FileVersionInfo.GetVersionInfo</c>), preventing external MUI
    /// companion symlink resolution on untrusted guest VHDX volumes.
    /// </summary>
    public static bool TryReadFixedFileVersion(
        string fullFilePath,
        out int major,
        out int minor,
        out int build,
        out int revision)
    {
        major = 0;
        minor = 0;
        build = 0;
        revision = 0;

        if (string.IsNullOrWhiteSpace(fullFilePath))
        {
            return false;
        }

        try
        {
            using var fs = new FileStream(
                fullFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            return TryReadFixedFileVersion(fs, out major, out minor, out build, out revision);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    public static bool TryReadFixedFileVersion(
        Stream stream,
        out int major,
        out int minor,
        out int build,
        out int revision)
    {
        major = 0;
        minor = 0;
        build = 0;
        revision = 0;

        if (stream is null || !stream.CanRead || !stream.CanSeek)
        {
            return false;
        }

        long fileLength = stream.Length;
        if (fileLength < MinDosHeaderBytes)
        {
            return false;
        }

        try
        {
            stream.Position = 0;
            using var peReader = new PEReader(stream, PEStreamOptions.LeaveOpen);
            PEHeaders headers = peReader.PEHeaders;
            if (headers.PEHeader is not { } optHeader)
            {
                return false;
            }

            if (!TryReadVersionResourceBytes(stream, headers, optHeader, fileLength, out byte[]? rentedBuf, out int dataSize)
                || rentedBuf is null)
            {
                return false;
            }

            try
            {
                return TryParseFixedFileInfo(rentedBuf.AsSpan(0, dataSize), out major, out minor, out build, out revision);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rentedBuf);
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or IOException or ArgumentOutOfRangeException)
        {
            return false;
        }
    }

    private static bool TryParseFixedFileInfo(
        ReadOnlySpan<byte> block,
        out int major,
        out int minor,
        out int build,
        out int revision)
    {
        major = 0;
        minor = 0;
        build = 0;
        revision = 0;

        // VS_FIXEDFILEINFO signature = 0xFEEF04BD (little-endian: BD 04 EF FE).
        ReadOnlySpan<byte> sig = [0xBD, 0x04, 0xEF, 0xFE];
        int searchLen = Math.Min(block.Length, 160);
        int sigPos = block[..searchLen].IndexOf(sig);
        if (sigPos < 0 || sigPos + 52 > block.Length)
        {
            return false;
        }

        uint fileVerMs = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(sigPos + 8, 4));
        uint fileVerLs = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(sigPos + 12, 4));
        if (fileVerMs == 0u && fileVerLs == 0u)
        {
            return false;
        }

        major = (int)(fileVerMs >> 16);
        minor = (int)(fileVerMs & 0xFFFFu);
        build = (int)(fileVerLs >> 16);
        revision = (int)(fileVerLs & 0xFFFFu);
        return true;
    }

    private static bool TryReadVersionResourceBytes(
        Stream stream,
        PEHeaders headers,
        PEHeader optHeader,
        long fileLength,
        out byte[]? rentedBuf,
        out int dataSizeOut)
    {
        rentedBuf = null;
        dataSizeOut = 0;

        DirectoryEntry rsrcDir = optHeader.ResourceTableDirectory;
        if (rsrcDir.RelativeVirtualAddress <= 0 || rsrcDir.Size < 16)
        {
            return false;
        }

        if (!TryRvaToFileOffset(headers, (uint)rsrcDir.RelativeVirtualAddress, out long rsrcFileBase, out long rsrcAvail))
        {
            return false;
        }

        long rsrcMaxLen = Math.Min(rsrcAvail, Math.Min((uint)rsrcDir.Size, fileLength - rsrcFileBase));
        if (rsrcMaxLen < 16)
        {
            return false;
        }

        if (!TryFindResourceSubDirectoryOffset(stream, rsrcFileBase, rsrcMaxLen, 0, targetId: ResourceTypeVersion, out uint nameDirOffset))
        {
            return false;
        }

        if (!TryFindResourceSubDirectoryOffset(stream, rsrcFileBase, rsrcMaxLen, nameDirOffset, targetId: null, out uint langDirOffset))
        {
            return false;
        }

        if (!TryFindResourceDataEntry(stream, rsrcFileBase, rsrcMaxLen, langDirOffset, out uint dataRva, out uint dataSize))
        {
            return false;
        }

        if (dataSize < 32 || dataSize > MaxVersionResourceBytes)
        {
            return false;
        }

        if (!TryRvaToFileOffset(headers, dataRva, out long dataOffset, out long dataAvail)
            || dataSize > dataAvail
            || dataOffset + dataSize > fileLength)
        {
            return false;
        }

        byte[] verBuf = ArrayPool<byte>.Shared.Rent((int)dataSize);
        try
        {
            stream.Position = dataOffset;
            if (!TryReadExact(stream, verBuf.AsSpan(0, (int)dataSize)))
            {
                ArrayPool<byte>.Shared.Return(verBuf);
                return false;
            }
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(verBuf);
            throw;
        }

        rentedBuf = verBuf;
        dataSizeOut = (int)dataSize;
        return true;
    }

    private static (string? CompanyName, string? ProductName, string? OriginalFileName) TryExtractVersionInfoStrings(
        Stream stream,
        PEHeaders headers,
        PEHeader optHeader,
        long fileLength)
    {
        if (!TryReadVersionResourceBytes(stream, headers, optHeader, fileLength, out byte[]? verBuf, out int dataSize)
            || verBuf is null)
        {
            return (null, null, null);
        }

        try
        {
            return ParseVersionInfoBlock(verBuf.AsSpan(0, dataSize));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(verBuf);
        }
    }

    private static bool TryFindResourceSubDirectoryOffset(
        Stream stream,
        long rsrcFileBase,
        long rsrcMaxLen,
        uint dirRelativeOffset,
        uint? targetId,
        out uint childDirRelativeOffset)
    {
        childDirRelativeOffset = 0;
        if ((long)dirRelativeOffset + 16L > rsrcMaxLen)
        {
            return false;
        }

        Span<byte> dirHeader = stackalloc byte[16];
        stream.Position = rsrcFileBase + dirRelativeOffset;
        if (!TryReadExact(stream, dirHeader))
        {
            return false;
        }

        ushort namedCount = BinaryPrimitives.ReadUInt16LittleEndian(dirHeader.Slice(12, 2));
        ushort idCount = BinaryPrimitives.ReadUInt16LittleEndian(dirHeader.Slice(14, 2));
        int totalEntries = Math.Min(namedCount + idCount, MaxResourceDirectoryEntries);
        if (totalEntries <= 0)
        {
            return false;
        }

        long entriesBytes = (long)totalEntries * 8L;
        if ((long)dirRelativeOffset + 16L + entriesBytes > rsrcMaxLen)
        {
            return false;
        }

        byte[] entriesBuf = ArrayPool<byte>.Shared.Rent((int)entriesBytes);
        try
        {
            if (!TryReadExact(stream, entriesBuf.AsSpan(0, (int)entriesBytes)))
            {
                return false;
            }

            for (int i = 0; i < totalEntries; i++)
            {
                int entryOffset = i * 8;
                uint nameOrId = BinaryPrimitives.ReadUInt32LittleEndian(entriesBuf.AsSpan(entryOffset, 4));
                uint offsetToData = BinaryPrimitives.ReadUInt32LittleEndian(entriesBuf.AsSpan(entryOffset + 4, 4));
                bool isSubDir = (offsetToData & 0x80000000u) != 0u;
                if (!isSubDir)
                {
                    continue;
                }

                if (targetId.HasValue)
                {
                    bool isNamed = (nameOrId & 0x80000000u) != 0u;
                    if (isNamed || nameOrId != targetId.Value)
                    {
                        continue;
                    }
                }

                childDirRelativeOffset = offsetToData & 0x7FFFFFFFu;
                return childDirRelativeOffset < rsrcMaxLen;
            }

            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(entriesBuf);
        }
    }

    private static bool TryFindResourceDataEntry(
        Stream stream,
        long rsrcFileBase,
        long rsrcMaxLen,
        uint dirRelativeOffset,
        out uint dataRva,
        out uint dataSize)
    {
        dataRva = 0;
        dataSize = 0;
        if ((long)dirRelativeOffset + 16L > rsrcMaxLen)
        {
            return false;
        }

        Span<byte> dirHeader = stackalloc byte[16];
        stream.Position = rsrcFileBase + dirRelativeOffset;
        if (!TryReadExact(stream, dirHeader))
        {
            return false;
        }

        ushort namedCount = BinaryPrimitives.ReadUInt16LittleEndian(dirHeader.Slice(12, 2));
        ushort idCount = BinaryPrimitives.ReadUInt16LittleEndian(dirHeader.Slice(14, 2));
        int totalEntries = Math.Min(namedCount + idCount, MaxResourceDirectoryEntries);
        if (totalEntries <= 0 || (long)dirRelativeOffset + 24L > rsrcMaxLen)
        {
            return false;
        }

        Span<byte> entry = stackalloc byte[8];
        if (!TryReadExact(stream, entry))
        {
            return false;
        }

        uint offsetToData = BinaryPrimitives.ReadUInt32LittleEndian(entry.Slice(4, 4));
        if ((offsetToData & 0x80000000u) != 0u || (long)offsetToData + 16L > rsrcMaxLen)
        {
            return false;
        }

        Span<byte> dataEntry = stackalloc byte[16];
        stream.Position = rsrcFileBase + offsetToData;
        if (!TryReadExact(stream, dataEntry))
        {
            return false;
        }

        dataRva = BinaryPrimitives.ReadUInt32LittleEndian(dataEntry[..4]);
        dataSize = BinaryPrimitives.ReadUInt32LittleEndian(dataEntry.Slice(4, 4));
        return dataRva != 0u && dataSize != 0u;
    }

    private static (string? CompanyName, string? ProductName, string? OriginalFileName) ParseVersionInfoBlock(
        ReadOnlySpan<byte> block)
    {
        string? company = null;
        string? product = null;
        string? originalFileName = null;

        if (!TryReadVersionNodeHeader(block, 0, block.Length, out int rootEnd, out int rootValueLen, out _, out string rootKey, out int rootChildrenOffset)
            || !string.Equals(rootKey, "VS_VERSION_INFO", StringComparison.Ordinal))
        {
            return (null, null, null);
        }

        int pos = Align4(rootChildrenOffset + rootValueLen);
        while (pos + 6 <= rootEnd)
        {
            if (!TryReadVersionNodeHeader(block, pos, rootEnd, out int childEnd, out _, out _, out string childKey, out int childBodyStart))
            {
                break;
            }

            if (string.Equals(childKey, "StringFileInfo", StringComparison.Ordinal))
            {
                int tablePos = Align4(childBodyStart);
                while (tablePos + 6 <= childEnd)
                {
                    if (!TryReadVersionNodeHeader(block, tablePos, childEnd, out int tableEnd, out _, out _, out _, out int strPos))
                    {
                        break;
                    }

                    int entryPos = Align4(strPos);
                    while (entryPos + 6 <= tableEnd)
                    {
                        if (!TryReadVersionNodeHeader(
                            block,
                            entryPos,
                            tableEnd,
                            out int entryEnd,
                            out int valueWords,
                            out ushort valueType,
                            out string key,
                            out int valStart))
                        {
                            break;
                        }

                        if (valueType == 1 && valueWords > 0)
                        {
                            int valByteStart = Align4(valStart);
                            int maxValBytes = Math.Min(valueWords * 2, Math.Max(0, entryEnd - valByteStart));
                            if (maxValBytes >= 2)
                            {
                                string? val = DecodeBoundedUtf16Z(block.Slice(valByteStart, maxValBytes));
                                if (!string.IsNullOrEmpty(val))
                                {
                                    if (company is null && string.Equals(key, "CompanyName", StringComparison.OrdinalIgnoreCase))
                                    {
                                        company = val;
                                    }
                                    else if (product is null && string.Equals(key, "ProductName", StringComparison.OrdinalIgnoreCase))
                                    {
                                        product = val;
                                    }
                                    else if (originalFileName is null && string.Equals(key, "OriginalFilename", StringComparison.OrdinalIgnoreCase))
                                    {
                                        originalFileName = val;
                                    }
                                }
                            }
                        }

                        entryPos = Align4(entryEnd);
                    }

                    if (company is not null && product is not null && originalFileName is not null)
                    {
                        return (company, product, originalFileName);
                    }

                    tablePos = Align4(tableEnd);
                }
            }

            pos = Align4(childEnd);
        }

        return (company, product, originalFileName);
    }

    private static bool TryReadVersionNodeHeader(
        ReadOnlySpan<byte> block,
        int offset,
        int limit,
        out int nodeEnd,
        out int valueLength,
        out ushort valueType,
        out string key,
        out int afterKeyOffset)
    {
        nodeEnd = 0;
        valueLength = 0;
        valueType = 0;
        key = string.Empty;
        afterKeyOffset = 0;

        if (offset < 0 || offset + 6 > limit)
        {
            return false;
        }

        ushort length = BinaryPrimitives.ReadUInt16LittleEndian(block.Slice(offset, 2));
        if (length < 6 || offset + length > limit)
        {
            return false;
        }

        valueLength = BinaryPrimitives.ReadUInt16LittleEndian(block.Slice(offset + 2, 2));
        valueType = BinaryPrimitives.ReadUInt16LittleEndian(block.Slice(offset + 4, 2));
        nodeEnd = offset + length;

        int keyStart = offset + 6;
        int cursor = keyStart;
        while (cursor + 1 < nodeEnd)
        {
            if (block[cursor] == 0 && block[cursor + 1] == 0)
            {
                key = Encoding.Unicode.GetString(block.Slice(keyStart, cursor - keyStart));
                afterKeyOffset = cursor + 2;
                return true;
            }

            cursor += 2;
        }

        return false;
    }

    private static string? DecodeBoundedUtf16Z(ReadOnlySpan<byte> bytes)
    {
        int len = bytes.Length & ~1;
        int end = 0;
        while (end + 1 < len && (bytes[end] != 0 || bytes[end + 1] != 0))
        {
            end += 2;
        }

        if (end == 0)
        {
            return null;
        }

        string raw = Encoding.Unicode.GetString(bytes[..end]).Trim();
        if (raw.Length == 0)
        {
            return null;
        }

        return raw.Length > MaxVersionFieldChars ? raw[..MaxVersionFieldChars] : raw;
    }

    private static int Align4(int offset) => (offset + 3) & ~3;

    private static bool TryRvaToFileOffset(PEHeaders headers, uint rva, out long fileOffset, out long availableBytes)
    {
        for (int i = 0; i < headers.SectionHeaders.Length; i++)
        {
            SectionHeader sec = headers.SectionHeaders[i];
            uint secVa = unchecked((uint)sec.VirtualAddress);
            uint secRawSize = unchecked((uint)sec.SizeOfRawData);
            uint secVirtSize = unchecked((uint)sec.VirtualSize);
            uint secRawPtr = unchecked((uint)sec.PointerToRawData);

            if (secRawSize == 0u || secRawPtr == 0u || rva < secVa)
            {
                continue;
            }

            long mappedLen = secVirtSize > 0u ? Math.Min((long)secRawSize, (long)secVirtSize) : secRawSize;
            long delta = (long)rva - secVa;
            if (delta < mappedLen)
            {
                fileOffset = secRawPtr + delta;
                availableBytes = mappedLen - delta;
                return true;
            }
        }

        fileOffset = 0;
        availableBytes = 0;
        return false;
    }

    private static bool ContainsIgnoreCase(string? source, string value) =>
        !string.IsNullOrEmpty(source) && source.Contains(value, StringComparison.OrdinalIgnoreCase);

    private static bool HasAnyNonZeroByte(ReadOnlySpan<byte> span) =>
        span.IndexOfAnyExcept((byte)0) >= 0;

    private static int ReadAtMost(Stream stream, Span<byte> destination)
    {
        int total = 0;
        while (total < destination.Length)
        {
            int read = stream.Read(destination[total..]);
            if (read <= 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static bool TryReadExact(Stream stream, Span<byte> destination) =>
        ReadAtMost(stream, destination) == destination.Length;

    private static PeStaticInspectionResult CreateNonPeResult(long fileLength) =>
        new(
            IsPe: false,
            HasEmbeddedSignature: false,
            FileSizeBytes: fileLength,
            BytesHashed: 0,
            HeaderIdentity: default,
            Flags: PeStaticAnomalies.NotPe,
            AuthentihashSha256Hex: null,
            CertBlobSha256Hex: null,
            EmbeddedPkcs7Der: null,
            VersionProfile: new PeStaticVersionProfile());

    private static PeStaticInspectionResult CreateFailedResult(PeStaticAnomalies flags, long fileLength) =>
        new(
            IsPe: false,
            HasEmbeddedSignature: false,
            FileSizeBytes: fileLength,
            BytesHashed: 0,
            HeaderIdentity: default,
            Flags: flags,
            AuthentihashSha256Hex: null,
            CertBlobSha256Hex: null,
            EmbeddedPkcs7Der: null,
            VersionProfile: new PeStaticVersionProfile());

    /// <summary>
    /// Serves offsets within the initial 4 KB read strictly from RAM without touching the underlying stream,
    /// guaranteeing that the Step 0 fast path reads at most 4 KB from disk/handle.
    /// </summary>
    private sealed class BufferedPrefixStream(Stream inner, byte[] prefixBuffer, int prefixLength, long totalLength) : Stream
    {
        private readonly Stream _inner = inner;
        private readonly byte[] _prefixBuffer = prefixBuffer;
        private readonly int _prefixLength = prefixLength;
        private readonly long _totalLength = totalLength;
        private long _position;

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => _totalLength;

        public override long Position
        {
            get => _position;
            set
            {
                ArgumentOutOfRangeException.ThrowIfNegative(value);
                _position = value;
            }
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return Read(buffer.AsSpan(offset, count));
        }

        public override int Read(Span<byte> buffer)
        {
            if (buffer.IsEmpty || _position >= _totalLength)
            {
                return 0;
            }

            if (_position < _prefixLength)
            {
                int avail = (int)Math.Min(_prefixLength - _position, buffer.Length);
                _prefixBuffer.AsSpan((int)_position, avail).CopyTo(buffer);
                _position += avail;
                return avail;
            }

            _inner.Position = _position;
            int read = _inner.Read(buffer);
            _position += read;
            return read;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long next = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => _totalLength + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin)),
            };
            ArgumentOutOfRangeException.ThrowIfNegative(next);
            _position = next;
            return _position;
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// Non-owning read-only <see cref="Stream"/> backed by <see cref="RandomAccess.Read(SafeFileHandle, Span{byte}, long)"/>
    /// so pinned Plan 9 handles can be inspected without closing them or mutating OS file offsets.
    /// </summary>
    private sealed class RandomAccessHandleStream(SafeFileHandle handle, long length) : Stream
    {
        private readonly SafeFileHandle _handle = handle;
        private readonly long _length = Math.Max(0L, length);
        private long _position;

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => _length;

        public override long Position
        {
            get => _position;
            set
            {
                ArgumentOutOfRangeException.ThrowIfNegative(value);
                _position = value;
            }
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return Read(buffer.AsSpan(offset, count));
        }

        public override int Read(Span<byte> buffer)
        {
            if (buffer.IsEmpty || _position >= _length)
            {
                return 0;
            }

            int toRead = (int)Math.Min(buffer.Length, _length - _position);
            int read = RandomAccess.Read(_handle, buffer[..toRead], _position);
            _position += read;
            return read;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long next = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => _length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin)),
            };
            ArgumentOutOfRangeException.ThrowIfNegative(next);
            _position = next;
            return _position;
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
