using System.Buffers;
using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Pure-managed, zero-dependency, Native AOT-compatible bounded static PE inspector and Authenticode
/// SHA-256 Authentihash / PKCS#7 extractor.
/// <para>
/// Enforces a 4 KB Step 0 fast path for unsigned PEs (zero bytes hashed), strict CVE-2013-3900 / SigFlip
/// certificate padding inspection with a strict Google Omaha TLV validator, trailing overlay detection,
/// bounded 64 MiB per-file / 256 MiB per-sandbox hashing budgets, and bounded version/marker profiling.
/// </para>
/// </summary>
public static class PeStaticInspector
{
    public const long MaxFileHashBytes = 64L * 1024 * 1024;
    public const long DefaultSandboxHashBudgetBytes = 256L * 1024 * 1024;
    public const int MaxEmbeddedCertBlobBytes = 256 * 1024;
    public const int FastPathHeaderReadBytes = 4096;
    public const int YieldIntervalBytes = 1024 * 1024;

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
    /// <paramref name="sandboxRemainingBudgetBytes"/>.
    /// </summary>
    public static PeStaticInspectionResult InspectHandle(
        SafeFileHandle handle,
        ref long sandboxRemainingBudgetBytes,
        long? knownLength = null,
        bool yieldEvery1MiB = false)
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
            return InspectStream(stream, ref sandboxRemainingBudgetBytes, yieldEvery1MiB);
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
        bool yieldEvery1MiB = false)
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
                        ref sandboxRemainingBudgetBytes,
                        yieldEvery1MiB,
                        ref flags,
                        out bytesHashed);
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

                if (wCertificateType == WinCertTypePkcsSignedData)
                {
                    ReadOnlySpan<byte> certPayload = certTable.Slice(offset + 8, (int)dwLength - 8);
                    if (certPayload.IsEmpty)
                    {
                        flags |= PeStaticAnomalies.MalformedEmbeddedCertTable;
                    }
                    else if (TryReadAsnEncodedLength(certPayload, out int asnConsumed))
                    {
                        if (primaryPkcs7Der is null)
                        {
                            ReadOnlySpan<byte> derSpan = certPayload[..asnConsumed];
                            primaryPkcs7Der = derSpan.ToArray();
                            certBlobSha256Hex = Convert.ToHexStringLower(SHA256.HashData(derSpan));
                        }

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

            if (entryCount == 0)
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
                    if (totalTrailingBytes > 0)
                    {
                        bool nonZeroInPrefix = HasAnyNonZeroByte(payloadPrefix[asnConsumed..]);
                        bool nonZeroInTail = !nonZeroInPrefix && ScanTailRegionForNonZero(
                            stream,
                            certStart + 8L + asnConsumed,
                            totalTrailingBytes);
                        if (nonZeroInPrefix || nonZeroInTail)
                        {
                            flags |= PeStaticAnomalies.CertPaddingAnomaly;
                        }
                    }

                    flags |= PeStaticAnomalies.OversizedCertBlobSkipped;
                    return;
                }
            }

            flags |= PeStaticAnomalies.OversizedCertBlobSkipped;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(prefixBuf);
        }
    }

    private static bool ScanTailRegionForNonZero(Stream stream, long regionStart, long regionLength)
    {
        byte[] sample = ArrayPool<byte>.Shared.Rent(MaxMarkerScanBytes);
        try
        {
            int headLen = (int)Math.Min(regionLength, MaxMarkerScanBytes);
            stream.Position = regionStart;
            int readHead = ReadAtMost(stream, sample.AsSpan(0, headLen));
            if (HasAnyNonZeroByte(sample.AsSpan(0, readHead)))
            {
                return true;
            }

            if (regionLength > MaxMarkerScanBytes)
            {
                int tailLen = (int)Math.Min(regionLength - MaxMarkerScanBytes, MaxMarkerScanBytes);
                stream.Position = regionStart + regionLength - tailLen;
                int readTail = ReadAtMost(stream, sample.AsSpan(0, tailLen));
                if (HasAnyNonZeroByte(sample.AsSpan(0, readTail)))
                {
                    return true;
                }
            }

            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(sample);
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
        ref long sandboxRemainingBudgetBytes,
        bool yieldEvery1MiB,
        ref PeStaticAnomalies flags,
        out long totalBytesHashed)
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
            || plannedTotal > MaxFileHashBytes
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
            if (!HashRange(stream, sha256, 0, checkSumFieldOffset, buffer, yieldEvery1MiB, ref totalBytesHashed, ref bytesSinceYield))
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
                ref bytesSinceYield))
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
                ref bytesSinceYield))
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
                    ref bytesSinceYield))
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
                    ref bytesSinceYield))
                {
                    flags |= PeStaticAnomalies.InspectionReadFailed;
                    return null;
                }
            }

            sandboxRemainingBudgetBytes = Math.Max(0L, sandboxRemainingBudgetBytes - totalBytesHashed);
            Span<byte> digest = stackalloc byte[32];
            _ = sha256.GetHashAndReset(digest);
            return Convert.ToHexStringLower(digest);
        }
        finally
        {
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
        ref long bytesSinceYield)
    {
        if (length <= 0)
        {
            return true;
        }

        stream.Position = startOffset;
        long remaining = length;
        while (remaining > 0)
        {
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

    private static (string? CompanyName, string? ProductName, string? OriginalFileName) TryExtractVersionInfoStrings(
        Stream stream,
        PEHeaders headers,
        PEHeader optHeader,
        long fileLength)
    {
        DirectoryEntry rsrcDir = optHeader.ResourceTableDirectory;
        if (rsrcDir.RelativeVirtualAddress <= 0 || rsrcDir.Size < 16)
        {
            return (null, null, null);
        }

        if (!TryRvaToFileOffset(headers, (uint)rsrcDir.RelativeVirtualAddress, out long rsrcFileBase, out long rsrcAvail))
        {
            return (null, null, null);
        }

        long rsrcMaxLen = Math.Min(rsrcAvail, Math.Min((uint)rsrcDir.Size, fileLength - rsrcFileBase));
        if (rsrcMaxLen < 16)
        {
            return (null, null, null);
        }

        // Level 1: Find RT_VERSION (type ID = 16).
        if (!TryFindResourceSubDirectoryOffset(stream, rsrcFileBase, rsrcMaxLen, 0, targetId: ResourceTypeVersion, out uint nameDirOffset))
        {
            return (null, null, null);
        }

        // Level 2: First resource name/ID entry.
        if (!TryFindResourceSubDirectoryOffset(stream, rsrcFileBase, rsrcMaxLen, nameDirOffset, targetId: null, out uint langDirOffset))
        {
            return (null, null, null);
        }

        // Level 3: First language entry -> IMAGE_RESOURCE_DATA_ENTRY.
        if (!TryFindResourceDataEntry(stream, rsrcFileBase, rsrcMaxLen, langDirOffset, out uint dataRva, out uint dataSize))
        {
            return (null, null, null);
        }

        if (dataSize < 32 || dataSize > MaxVersionResourceBytes)
        {
            return (null, null, null);
        }

        if (!TryRvaToFileOffset(headers, dataRva, out long dataOffset, out long dataAvail)
            || dataSize > dataAvail
            || dataOffset + dataSize > fileLength)
        {
            return (null, null, null);
        }

        byte[] verBuf = ArrayPool<byte>.Shared.Rent((int)dataSize);
        try
        {
            stream.Position = dataOffset;
            if (!TryReadExact(stream, verBuf.AsSpan(0, (int)dataSize)))
            {
                return (null, null, null);
            }

            return ParseVersionInfoBlock(verBuf.AsSpan(0, (int)dataSize));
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
