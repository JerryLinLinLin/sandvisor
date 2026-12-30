using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Sandvisor.Core.StaticAnalysis;

/// <summary>
/// Pure .NET 10, zero-NuGet, Native AOT-safe static analyzer for Windows PE binaries,
/// .NET assemblies (via inbox <see cref="MetadataReader"/>), and Go binaries (via bounds-checked
/// <c>.gopclntab</c> v1.18-1.25+ and <c>.go.buildinfo</c> parsing).
/// <para>
/// Enforces hard DoS caps on sections, imports, exports, metadata rows, user strings, Go functions,
/// raw scan window, and per-file wall-clock budget (<c>&lt;= 50 ms</c>).
/// </para>
/// </summary>
public static class PeAndRuntimeStaticAnalyzer
{
    public const int MaxSections = 96;
    public const int MaxImportEntries = 4_096;
    public const int MaxExportEntries = 4_096;
    public const int MaxMetadataRows = 4_096;
    public const int MaxUserStringsBytes = 512 * 1024;
    public const int MaxGoFuncs = 262_144;
    public const int MaxRawScanWindowBytes = 4 * 1024 * 1024;
    public const int MaxScanBudgetMs = 50;

    private const int MaxImportDescriptors = 512;
    private const int MaxTlsCallbacks = 64;
    private const int MaxNameLengthBytes = 256;
    private const int MaxRichHeaderScanBytes = 4096;
    private const int MaxMetadataDirectoryBytes = 16 * 1024 * 1024;
    private const int MaxGoSectionScanBytes = 32 * 1024 * 1024;
    private const int MaxGoBuildInfoProbeBytes = 128 * 1024;
    private const int MaxOverlayScanBytes = 256 * 1024;
    private const int StreamChunkBytes = 64 * 1024;
    private const int GoScanChunkBytes = 256 * 1024;
    private const uint RichSignature = 0x68636952u; // "Rich"
    private const uint DanSSignature = 0x536E6144u; // "DanS"
    private const uint GoPclntabMagic118 = 0xFFFFFFF0u;
    private const uint GoPclntabMagic120 = 0xFFFFFFF1u;

    private static ReadOnlySpan<byte> GoBuildInfoMagic => "\xFF Go buildinf:"u8;
    private static ReadOnlySpan<byte> GoPclntabNeedle120 => [0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00];
    private static ReadOnlySpan<byte> GoPclntabNeedle118 => [0xF0, 0xFF, 0xFF, 0xFF, 0x00, 0x00];
    private static ReadOnlySpan<byte> PyInstallerCookie => [0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E];

    private readonly record struct GoPclntabLocation(
        long FileOffset,
        long AvailableBytes,
        ulong FuncCount,
        long FuncNameTableOffset,
        long FuncNameTableLength);

    internal static StaticCapabilityProfile AnalyzePeStream(
        Stream stream,
        long fileLength,
        string sha256Hex,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        bool truncated = false;
        var evidence = new StaticEvidenceAccumulator
        {
            Facts = StaticFactFlags.FormatIsPe,
        };

        PEReader? peReader = null;
        PEHeaders headers;
        try
        {
            stream.Position = 0;
            peReader = new PEReader(stream, PEStreamOptions.LeaveOpen);
            headers = peReader.PEHeaders;
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or ArgumentException or InvalidOperationException)
        {
            peReader?.Dispose();
            return CreateNonPeFallback(
                sha256Hex,
                guestPathOrArtifactRef,
                sourceKind,
                fileLength,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        using (peReader)
        {
            PEHeader? optHeader = headers.PEHeader;
            if (optHeader is null)
            {
                return CreateNonPeFallback(
                    sha256Hex,
                    guestPathOrArtifactRef,
                    sourceKind,
                    fileLength,
                    stopwatch,
                    linkedProcessId,
                    linkedProcessStartKey);
            }

            bool isPe32Plus = optHeader.Magic == PEMagic.PE32Plus;
            string architecture = MapArchitecture(headers.CoffHeader.Machine);
            // Do not trust an unverified CertificateTableDirectory.Size > 0 to exempt Tier-2 scanning;
            // attackers can set DataDirectory[4].Size = 1 with RVA = 0 (ignored by Windows loader).
            bool isSignedPe = false;
            bool isDll = (headers.CoffHeader.Characteristics & Characteristics.Dll) != 0;

            if (!isDll)
            {
                if (optHeader.Subsystem == Subsystem.WindowsGui)
                {
                    evidence.Facts |= StaticFactFlags.SubsystemGui;
                }
                else if (optHeader.Subsystem == Subsystem.WindowsCui)
                {
                    evidence.Facts |= StaticFactFlags.SubsystemConsole;
                }
            }

            ImmutableArray<SectionHeader> sections = headers.SectionHeaders;
            int sectionCount = Math.Min(sections.Length, MaxSections);
            if (sections.Length > MaxSections)
            {
                truncated = true;
            }

            // 1. Rich Header anomaly check (bounded <= 4 KiB).
            if (HasRichHeaderAnomaly(stream, headers.PEHeaderStartOffset, fileLength))
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.RichHeaderAnomaly;
            }

            // 2. Section structural scan: entropy, RWX, suspicious packer names, WiX/Go markers, max section end.
            string? packerOrRuntimeTag = null;
            double maxCodeOrContentEntropy = 0.0;
            long maxSectionEnd = Math.Min(fileLength, unchecked((uint)optHeader.SizeOfHeaders));
            int primaryExecSectionIndex = -1;
            int entryPointSectionIndex = -1;
            uint entryPointRva = unchecked((uint)optHeader.AddressOfEntryPoint);
            int primaryRdataSectionIndex = -1;
            bool hasAnyExecSection = false;
            int entropyBudgetRemaining = MaxRawScanWindowBytes;

            for (int i = 0; i < sectionCount; i++)
            {
                SectionHeader sec = sections[i];
                string secName = sec.Name;
                long rawOffset = unchecked((uint)sec.PointerToRawData);
                long rawSize = unchecked((uint)sec.SizeOfRawData);
                long clampedEnd = ClampEnd(rawOffset, rawSize, fileLength);
                if (clampedEnd > maxSectionEnd)
                {
                    maxSectionEnd = clampedEnd;
                }

                uint secVa = unchecked((uint)sec.VirtualAddress);
                uint secSpan = Math.Max(unchecked((uint)sec.VirtualSize), unchecked((uint)sec.SizeOfRawData));
                if (entryPointSectionIndex < 0
                    && entryPointRva > 0u
                    && entryPointRva >= secVa
                    && (ulong)entryPointRva < (ulong)secVa + secSpan
                    && rawSize > 0
                    && rawOffset < fileLength)
                {
                    entryPointSectionIndex = i;
                }

                bool isExec = (sec.SectionCharacteristics & (SectionCharacteristics.MemExecute | SectionCharacteristics.ContainsCode)) != 0;
                bool isWrite = (sec.SectionCharacteristics & SectionCharacteristics.MemWrite) != 0;
                if (isExec)
                {
                    hasAnyExecSection = true;
                    if (primaryExecSectionIndex < 0 && rawSize > 0 && rawOffset < fileLength)
                    {
                        primaryExecSectionIndex = i;
                    }
                }

                if (primaryRdataSectionIndex < 0
                    && (secName.Equals(".rdata", StringComparison.OrdinalIgnoreCase)
                        || secName.Equals(".data", StringComparison.OrdinalIgnoreCase))
                    && rawSize > 0
                    && rawOffset < fileLength)
                {
                    primaryRdataSectionIndex = i;
                }

                if ((sec.SectionCharacteristics & SectionCharacteristics.MemExecute) != 0 && isWrite)
                {
                    evidence.StructuralFlags |= StaticStructuralAnomalies.RwxSection;
                }

                if (TryClassifyPackerSectionName(secName, out string? detectedPacker))
                {
                    evidence.StructuralFlags |= StaticStructuralAnomalies.SuspiciousSectionName;
                    packerOrRuntimeTag ??= detectedPacker;
                }

                if (secName.Equals(".wixburn", StringComparison.OrdinalIgnoreCase))
                {
                    evidence.Facts |= StaticFactFlags.WixMarker;
                    packerOrRuntimeTag ??= "WiX";
                }

                if (secName.StartsWith(".gopclnt", StringComparison.OrdinalIgnoreCase)
                    || secName.Equals(".go.buildinfo", StringComparison.OrdinalIgnoreCase))
                {
                    evidence.Facts |= StaticFactFlags.FormatIsGo;
                    packerOrRuntimeTag ??= "Go";
                }

                if (!IsBudgetExceeded(stopwatch, ref truncated) && rawSize > 0 && rawOffset < fileLength && entropyBudgetRemaining > 0)
                {
                    int toSample = (int)Math.Min(Math.Min(clampedEnd - rawOffset, 512 * 1024L), entropyBudgetRemaining);
                    if (toSample > 0)
                    {
                        double secEntropy = ComputeStreamSliceEntropy(stream, rawOffset, toSample);
                        entropyBudgetRemaining -= toSample;
                        bool isResourceOrReloc = secName.Equals(".rsrc", StringComparison.OrdinalIgnoreCase)
                            || secName.Equals(".reloc", StringComparison.OrdinalIgnoreCase);

                        if (!isResourceOrReloc && secEntropy > maxCodeOrContentEntropy)
                        {
                            maxCodeOrContentEntropy = secEntropy;
                        }
                        else if (maxCodeOrContentEntropy == 0.0 && secEntropy > maxCodeOrContentEntropy)
                        {
                            maxCodeOrContentEntropy = secEntropy;
                        }

                        if ((isExec && rawSize >= 4096 && secEntropy >= 7.2)
                            || (!isResourceOrReloc && rawSize >= 8192 && secEntropy >= 7.5))
                        {
                            evidence.StructuralFlags |= StaticStructuralAnomalies.PackedHighEntropy;
                        }
                    }
                }
            }

            // 3. Overlay size, entropy, installer markers, and embedded PE detection.
            (long overlayOffset, long overlaySize) = ComputeEffectiveOverlayRange(
                maxSectionEnd,
                fileLength,
                optHeader.CertificateTableDirectory);
            double? overlayEntropy = null;
            if (overlaySize > 0 && !IsBudgetExceeded(stopwatch, ref truncated))
            {
                int overlayProbeLen = (int)Math.Min(overlaySize, MaxOverlayScanBytes);
                byte[] overlayBuf = ArrayPool<byte>.Shared.Rent(overlayProbeLen);
                try
                {
                    int read = ReadSlice(stream, overlayOffset, overlayBuf.AsSpan(0, overlayProbeLen));
                    if (read > 0)
                    {
                        ReadOnlySpan<byte> overlaySpan = overlayBuf.AsSpan(0, read);
                        overlayEntropy = ComputeEntropy(overlaySpan);
                        if (overlaySize >= 64 * 1024 && overlayEntropy.Value >= 7.2)
                        {
                            evidence.StructuralFlags |= StaticStructuralAnomalies.LargeHighEntropyOverlay;
                        }

                        StaticCapabilityRuleCatalog.RawLiteralMatcher.Scan(overlaySpan, evidence.RawLiteralBitsSpan);

                        if (overlaySpan.IndexOf(PyInstallerCookie) >= 0)
                        {
                            evidence.Facts |= StaticFactFlags.PyInstallerMarker;
                            packerOrRuntimeTag ??= "PyInstaller";
                        }

                        bool isKnownInstallerOverlay = evidence.HasLit(StaticLiteralId.NullsoftInst)
                            || evidence.HasLit(StaticLiteralId.InnoSetupData)
                            || evidence.HasLit(StaticLiteralId.InnoRdlPts)
                            || evidence.HasFact(StaticFactFlags.WixMarker);

                        if (evidence.HasLit(StaticLiteralId.NullsoftInst))
                        {
                            evidence.Facts |= StaticFactFlags.NsisMarker;
                            packerOrRuntimeTag ??= "NSIS";
                        }
                        else if (evidence.HasAnyLit(StaticLiteralId.InnoSetupData, StaticLiteralId.InnoRdlPts))
                        {
                            evidence.Facts |= StaticFactFlags.InnoMarker;
                            packerOrRuntimeTag ??= "InnoSetup";
                        }

                        if (!isKnownInstallerOverlay && ContainsEmbeddedPeHeader(overlaySpan, startOffset: 0))
                        {
                            evidence.Facts |= StaticFactFlags.EmbeddedPeDetected;
                        }
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(overlayBuf);
                }
            }

            // Also check trailing overlay bytes for PyInstaller CArchive cookie (tail 4 KiB of overlay).
            // Real PyInstaller CArchive footers always reside in the PE overlay, never inside compiled sections.
            if (!evidence.HasFact(StaticFactFlags.PyInstallerMarker) && overlaySize >= 64 && fileLength >= 64)
            {
                int tailProbe = (int)Math.Min(4096L, overlaySize);
                Span<byte> tailBuf = stackalloc byte[tailProbe];
                int tailRead = ReadSlice(stream, fileLength - tailProbe, tailBuf);
                if (tailRead > 0 && tailBuf[..tailRead].IndexOf(PyInstallerCookie) >= 0)
                {
                    evidence.Facts |= StaticFactFlags.PyInstallerMarker;
                    packerOrRuntimeTag ??= "PyInstaller";
                }
            }

            // 4. Imports, Delay Imports, Imphash, Exports, Debug, TLS callbacks.
            // Always run bounded import parsing before stopwatch-heavy scans so cold-start jitter
            // never drops the PE IAT and causes false SparseImports.
            var imphashEntries = new List<string>(64);
            bool importScanTruncated = false;
            int importCount = ParseImportTable(
                stream,
                fileLength,
                sections,
                sectionCount,
                optHeader.ImportTableDirectory,
                isPe32Plus,
                evidence,
                imphashEntries,
                MaxImportEntries,
                stopwatch,
                ref importScanTruncated);
            truncated |= importScanTruncated;

            if (!IsBudgetExceeded(stopwatch, ref truncated) && importCount < MaxImportEntries)
            {
                importCount += ParseDelayImportTable(
                    stream,
                    fileLength,
                    sections,
                    sectionCount,
                    optHeader.DelayImportTableDirectory,
                    optHeader.ImageBase,
                    isPe32Plus,
                    evidence,
                    MaxImportEntries - importCount,
                    stopwatch,
                    ref truncated);
            }

            string? imphashMd5 = ComputeImphashMd5(imphashEntries);

            int exportCount = 0;
            if (!IsBudgetExceeded(stopwatch, ref truncated))
            {
                exportCount = ParseExportTable(
                    stream,
                    fileLength,
                    sections,
                    sectionCount,
                    optHeader.ExportTableDirectory,
                    evidence,
                    stopwatch,
                    ref truncated);
            }

            if (optHeader.DebugTableDirectory.Size is > 0 and <= 4096
                && !IsBudgetExceeded(stopwatch, ref truncated))
            {
                InspectDebugDirectory(peReader, evidence);
            }
            else if (optHeader.DebugTableDirectory.Size > 4096)
            {
                truncated = true;
            }

            if (!IsBudgetExceeded(stopwatch, ref truncated)
                && HasActiveTlsCallbacks(
                    stream,
                    fileLength,
                    sections,
                    sectionCount,
                    optHeader.ThreadLocalStorageTableDirectory,
                    optHeader.ImageBase,
                    optHeader.SizeOfImage,
                    isPe32Plus))
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.TlsCallbacks;
            }

            // 5. .NET ECMA-335 Metadata parsing (100% Native AOT compatible).
            // Recognize CLR header presence unconditionally (O(1) header check) so cold-start or
            // CPU contention never misclassifies a .NET assembly as PeNative or triggers SparseImports.
            bool isDotNet = false;
            if (headers.CorHeader is { } corHeader
                && corHeader.MetadataDirectory.Size > 0
                && TryHasDotNetMetadata(peReader))
            {
                isDotNet = true;
                evidence.Facts |= StaticFactFlags.FormatIsDotNet;
                packerOrRuntimeTag ??= "DotNet";

                if (corHeader.MetadataDirectory.Size <= MaxMetadataDirectoryBytes
                    && !IsBudgetExceeded(stopwatch, ref truncated))
                {
                    _ = TryInspectDotNetMetadata(peReader, evidence, stopwatch, ref truncated);
                }
                else if (corHeader.MetadataDirectory.Size > MaxMetadataDirectoryBytes)
                {
                    truncated = true;
                }
            }

            // 6. Go .go.buildinfo + .gopclntab v1.18-1.25+ parsing (< 15 ms even on 111 MiB Go binaries).
            bool isGo = evidence.HasFact(StaticFactFlags.FormatIsGo);
            if (!isDotNet && !IsBudgetExceeded(stopwatch, ref truncated))
            {
                if (TryInspectGoRuntime(
                    stream,
                    fileLength,
                    sections,
                    sectionCount,
                    isPe32Plus,
                    evidence,
                    stopwatch,
                    ref truncated))
                {
                    isGo = true;
                    evidence.Facts |= StaticFactFlags.FormatIsGo;
                    packerOrRuntimeTag ??= "Go";
                }
            }

            if (isGo)
            {
                packerOrRuntimeTag ??= "Go";
            }

            // 7. Sparse imports check (native executables with code; skip .NET, pure resource DLLs, and truncated IAT scans).
            bool isResourceOnlyDll = isDll && !hasAnyExecSection && optHeader.AddressOfEntryPoint == 0;
            if (!isDotNet
                && !isResourceOnlyDll
                && !importScanTruncated
                && importCount <= Tier2OpcodePatternScanner.SparseImportThreshold)
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.SparseImports;
            }

            // 8. Section-prioritized raw literal scan (strictly bounded <= 4 MiB & <= 50 ms).
            if (!IsBudgetExceeded(stopwatch, ref truncated))
            {
                ScanPeSectionsForLiterals(
                    stream,
                    fileLength,
                    sections,
                    sectionCount,
                    evidence,
                    stopwatch,
                    ref truncated);
            }

            // Re-check installer tags that may have surfaced in .rdata/.rsrc raw scan.
            if (evidence.HasLit(StaticLiteralId.NullsoftInst))
            {
                evidence.Facts |= StaticFactFlags.NsisMarker;
                packerOrRuntimeTag ??= "NSIS";
            }
            else if (evidence.HasAnyLit(StaticLiteralId.InnoSetupData, StaticLiteralId.InnoRdlPts))
            {
                evidence.Facts |= StaticFactFlags.InnoMarker;
                packerOrRuntimeTag ??= "InnoSetup";
            }

            // 9. Optional Tier-2 opcode pattern scanning (strictly gated).
            bool tier2Used = false;
            if (Tier2OpcodePatternScanner.ShouldRunTier2(
                sourceKind,
                fileLength,
                isPe: true,
                importCount,
                evidence.StructuralFlags,
                isSignedPe,
                allowTier2)
                && !IsBudgetExceeded(stopwatch, ref truncated))
            {
                tier2Used = true;
                RunTier2OnPe(
                    stream,
                    fileLength,
                    sections,
                    sectionCount,
                    entryPointSectionIndex >= 0 ? entryPointSectionIndex : primaryExecSectionIndex,
                    entryPointRva,
                    primaryRdataSectionIndex,
                    evidence,
                    stopwatch,
                    ref truncated);
            }

            // 10. Evaluate ~150 curated capability rules.
            StaticCapabilityEvaluation eval = StaticCapabilityRuleCatalog.Evaluate(evidence);
            StaticStructuralAnomalies finalFlags = evidence.StructuralFlags | eval.AddedStructuralFlags;

            StaticArtifactFormatKind formatKind = isDotNet
                ? StaticArtifactFormatKind.PeDotNet
                : (isGo ? StaticArtifactFormatKind.PeGo : StaticArtifactFormatKind.PeNative);

            stopwatch.Stop();
            return new StaticCapabilityProfile(
                Sha256Hex: sha256Hex,
                GuestPathOrArtifactRef: guestPathOrArtifactRef,
                SourceKind: sourceKind,
                FormatKind: formatKind,
                Architecture: architecture,
                FileSizeBytes: fileLength,
                MaxCodeOrContentEntropy: Math.Round(maxCodeOrContentEntropy, 3, MidpointRounding.AwayFromZero),
                OverlaySizeBytes: overlaySize,
                OverlayEntropy: overlayEntropy.HasValue
                    ? Math.Round(overlayEntropy.Value, 3, MidpointRounding.AwayFromZero)
                    : null,
                ImportCount: importCount,
                ExportCount: exportCount,
                ImphashMd5: imphashMd5,
                PackerOrRuntimeTag: packerOrRuntimeTag,
                StructuralFlags: finalFlags,
                CapabilityBits: eval.CapabilityBits,
                Capabilities: eval.Hits,
                Namespaces: eval.Namespaces,
                AttckIds: eval.AttckIds,
                MbcIds: eval.MbcIds,
                ScanDurationMs: (int)Math.Clamp(stopwatch.ElapsedMilliseconds, 0, int.MaxValue),
                Tier2DisasmUsed: tier2Used,
                ScanTruncated: truncated,
                LinkedProcessId: linkedProcessId,
                LinkedProcessStartKey: linkedProcessStartKey);
        }
    }

    internal static bool IsPeMagicPrefix(ReadOnlySpan<byte> prefix, long fileLength)
    {
        if (prefix.Length < 0x40 || fileLength < 0x40)
        {
            return false;
        }

        if (prefix[0] != (byte)'M' || prefix[1] != (byte)'Z')
        {
            return false;
        }

        uint eLfaNew = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(0x3C, 4));
        if (eLfaNew < 0x40u || (long)eLfaNew + 24L > fileLength)
        {
            return false;
        }

        if ((long)eLfaNew + 4L <= prefix.Length)
        {
            return BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice((int)eLfaNew, 4)) == 0x00004550u;
        }

        return eLfaNew <= 1024u * 1024u;
    }

    internal static bool IsPeMagicPrefix(Stream stream, ReadOnlySpan<byte> prefix, long fileLength)
    {
        if (!IsPeMagicPrefix(prefix, fileLength))
        {
            return false;
        }

        uint eLfaNew = BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(0x3C, 4));
        if ((long)eLfaNew + 4L <= prefix.Length)
        {
            return true;
        }

        Span<byte> sig = stackalloc byte[4];
        return ReadSlice(stream, eLfaNew, sig) == 4
            && BinaryPrimitives.ReadUInt32LittleEndian(sig) == 0x00004550u;
    }

    internal static bool ContainsEmbeddedPeHeader(ReadOnlySpan<byte> data, int startOffset)
    {
        if (data.Length - startOffset < 0x80)
        {
            return false;
        }

        ReadOnlySpan<byte> mz = [(byte)'M', (byte)'Z'];
        int pos = startOffset;
        while (pos <= data.Length - 0x80)
        {
            int rel = data[pos..].IndexOf(mz);
            if (rel < 0)
            {
                return false;
            }

            int candidate = pos + rel;
            if (candidate + 0x40 <= data.Length)
            {
                uint eLfaNew = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(candidate + 0x3C, 4));
                if (eLfaNew is >= 0x40u and <= 0x1000u
                    && candidate + (int)eLfaNew + 26 <= data.Length)
                {
                    int pePos = candidate + (int)eLfaNew;
                    if (BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pePos, 4)) == 0x00004550u)
                    {
                        ushort machine = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pePos + 4, 2));
                        ushort optMagic = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pePos + 24, 2));
                        if ((machine is 0x014C or 0x8664 or 0xAA64)
                            && (optMagic is 0x010B or 0x020B))
                        {
                            return true;
                        }
                    }
                }
            }

            pos = candidate + 2;
        }

        return false;
    }

    internal static double ComputeEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0.0;
        }

        Span<int> counts = stackalloc int[256];
        for (int i = 0; i < data.Length; i++)
        {
            counts[data[i]]++;
        }

        return ComputeEntropyFromCounts(counts, data.Length);
    }

    internal static double ComputeEntropyFromCounts(ReadOnlySpan<int> counts, long totalBytes)
    {
        if (totalBytes <= 0)
        {
            return 0.0;
        }

        double invTotal = 1.0 / totalBytes;
        double entropy = 0.0;
        for (int i = 0; i < 256; i++)
        {
            int c = counts[i];
            if (c > 0)
            {
                double p = c * invTotal;
                entropy -= p * Math.Log2(p);
            }
        }

        return entropy;
    }

    internal static int ReadSlice(Stream stream, long offset, Span<byte> destination)
    {
        if (offset < 0 || destination.IsEmpty)
        {
            return 0;
        }

        stream.Position = offset;
        int totalRead = 0;
        while (totalRead < destination.Length)
        {
            int read = stream.Read(destination[totalRead..]);
            if (read <= 0)
            {
                break;
            }

            totalRead += read;
        }

        return totalRead;
    }

    private static bool IsBudgetExceeded(Stopwatch stopwatch, ref bool truncated)
    {
        if (stopwatch.ElapsedMilliseconds >= MaxScanBudgetMs)
        {
            truncated = true;
            return true;
        }

        return false;
    }

    private static long ClampEnd(long offset, long size, long fileLength)
    {
        if (offset < 0 || size <= 0 || offset >= fileLength)
        {
            return Math.Min(Math.Max(0L, offset), fileLength);
        }

        long maxAvail = fileLength - offset;
        return offset + Math.Min(size, maxAvail);
    }

    private static double ComputeStreamSliceEntropy(Stream stream, long offset, int length)
    {
        Span<int> counts = stackalloc int[256];
        byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Min(length, StreamChunkBytes));
        try
        {
            long pos = offset;
            int remaining = length;
            long total = 0;
            while (remaining > 0)
            {
                int want = Math.Min(remaining, buf.Length);
                int read = ReadSlice(stream, pos, buf.AsSpan(0, want));
                if (read <= 0)
                {
                    break;
                }

                for (int i = 0; i < read; i++)
                {
                    counts[buf[i]]++;
                }

                pos += read;
                remaining -= read;
                total += read;
            }

            return ComputeEntropyFromCounts(counts, total);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static (long OverlayOffset, long OverlaySize) ComputeEffectiveOverlayRange(
        long maxSectionEnd,
        long fileLength,
        DirectoryEntry certDir)
    {
        if (maxSectionEnd >= fileLength)
        {
            return (fileLength, 0L);
        }

        long certOffset = unchecked((uint)certDir.RelativeVirtualAddress);
        long certSize = unchecked((uint)certDir.Size);
        if (certOffset > 0 && certSize > 0 && certOffset >= maxSectionEnd && certOffset + certSize <= fileLength)
        {
            if (certOffset > maxSectionEnd)
            {
                return (maxSectionEnd, certOffset - maxSectionEnd);
            }

            long afterCert = certOffset + certSize;
            return afterCert < fileLength ? (afterCert, fileLength - afterCert) : (fileLength, 0L);
        }

        return (maxSectionEnd, fileLength - maxSectionEnd);
    }

    private static bool HasRichHeaderAnomaly(Stream stream, int peHeaderStartOffset, long fileLength)
    {
        int scanLen = (int)Math.Min(Math.Min((long)peHeaderStartOffset, MaxRichHeaderScanBytes), fileLength);
        if (scanLen < 0x90)
        {
            return false;
        }

        byte[] buf = ArrayPool<byte>.Shared.Rent(scanLen);
        try
        {
            int read = ReadSlice(stream, 0, buf.AsSpan(0, scanLen));
            if (read < 0x90)
            {
                return false;
            }

            ReadOnlySpan<byte> stub = buf.AsSpan(0, read);
            int richOffset = -1;
            for (int off = read - 8; off >= 0x80; off -= 4)
            {
                if (BinaryPrimitives.ReadUInt32LittleEndian(stub.Slice(off, 4)) == RichSignature)
                {
                    richOffset = off;
                    break;
                }
            }

            if (richOffset < 0)
            {
                return false; // Absence of Rich Header is normal for Go/MinGW/.NET/Clang.
            }

            uint xorKey = BinaryPrimitives.ReadUInt32LittleEndian(stub.Slice(richOffset + 4, 4));
            int dansOffset = -1;
            for (int off = richOffset - 4; off >= 0x80; off -= 4)
            {
                uint decrypted = BinaryPrimitives.ReadUInt32LittleEndian(stub.Slice(off, 4)) ^ xorKey;
                if (decrypted == DanSSignature)
                {
                    dansOffset = off;
                    break;
                }
            }

            if (dansOffset < 0 || richOffset - dansOffset < 16 || ((richOffset - dansOffset) & 7) != 0)
            {
                return true;
            }

            // Verify 3 zero padding dwords immediately following "DanS".
            for (int p = 1; p <= 3; p++)
            {
                uint pad = BinaryPrimitives.ReadUInt32LittleEndian(stub.Slice(dansOffset + (p * 4), 4)) ^ xorKey;
                if (pad != 0u)
                {
                    return true;
                }
            }

            // Verify standard PE linker rotated checksum against xorKey.
            uint checksum = unchecked((uint)dansOffset);
            for (int i = 0; i < dansOffset; i++)
            {
                if (i is >= 0x3C and < 0x40)
                {
                    continue;
                }

                checksum = unchecked(checksum + System.Numerics.BitOperations.RotateLeft(stub[i], i & 31));
            }

            for (int off = dansOffset + 16; off + 8 <= richOffset; off += 8)
            {
                uint compId = BinaryPrimitives.ReadUInt32LittleEndian(stub.Slice(off, 4)) ^ xorKey;
                uint count = BinaryPrimitives.ReadUInt32LittleEndian(stub.Slice(off + 4, 4)) ^ xorKey;
                checksum = unchecked(checksum + System.Numerics.BitOperations.RotateLeft(compId, (int)(count & 31u)));
            }

            return checksum != xorKey;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static bool TryRvaToFileOffset(
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        uint rva,
        long fileLength,
        out long fileOffset)
    {
        for (int i = 0; i < sectionCount; i++)
        {
            SectionHeader sec = sections[i];
            uint secVa = unchecked((uint)sec.VirtualAddress);
            uint secSize = Math.Max(unchecked((uint)sec.VirtualSize), unchecked((uint)sec.SizeOfRawData));
            if (secSize == 0u || rva < secVa)
            {
                continue;
            }

            uint delta = rva - secVa;
            uint rawSize = unchecked((uint)sec.SizeOfRawData);
            if (delta < rawSize)
            {
                long offset = unchecked((uint)sec.PointerToRawData) + (long)delta;
                if (offset >= 0 && offset < fileLength)
                {
                    fileOffset = offset;
                    return true;
                }
            }
        }

        fileOffset = 0;
        return false;
    }

    private static int ParseImportTable(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        DirectoryEntry importDir,
        bool isPe32Plus,
        StaticEvidenceAccumulator evidence,
        List<string> imphashEntries,
        int maxEntries,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        if (importDir.RelativeVirtualAddress <= 0 || importDir.Size < 20)
        {
            return 0;
        }

        uint dirRva = unchecked((uint)importDir.RelativeVirtualAddress);
        if (!TryRvaToFileOffset(sections, sectionCount, dirRva, fileLength, out long descFileOffset))
        {
            return 0;
        }

        int totalImports = 0;
        int thunkSize = isPe32Plus ? 8 : 4;
        Span<byte> descBuf = stackalloc byte[20];
        Span<byte> thunkBuf = stackalloc byte[8];
        Span<byte> nameBuf = stackalloc byte[MaxNameLengthBytes];

        for (int d = 0; d < MaxImportDescriptors; d++)
        {
            if (d > 0 && (d & 0x0F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
            {
                break;
            }

            long currentDescOffset = descFileOffset + ((long)d * 20L);
            if (currentDescOffset + 20 > fileLength
                || ReadSlice(stream, currentDescOffset, descBuf) < 20)
            {
                break;
            }

            uint origFirstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.Slice(0, 4));
            uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.Slice(12, 4));
            uint firstThunk = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.Slice(16, 4));
            if (origFirstThunk == 0u && nameRva == 0u && firstThunk == 0u)
            {
                break;
            }

            string? dllName = ReadNullTerminatedAsciiAtRva(stream, fileLength, sections, sectionCount, nameRva, nameBuf);
            if (string.IsNullOrEmpty(dllName))
            {
                continue;
            }

            string dllStem = NormalizeImphashDllStem(dllName);
            uint thunkTableRva = origFirstThunk != 0u ? origFirstThunk : firstThunk;
            if (!TryRvaToFileOffset(sections, sectionCount, thunkTableRva, fileLength, out long thunkOffset))
            {
                continue;
            }

            while (totalImports < maxEntries)
            {
                if (totalImports > 0 && (totalImports & 0x7F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                if (thunkOffset + thunkSize > fileLength
                    || ReadSlice(stream, thunkOffset, thunkBuf[..thunkSize]) < thunkSize)
                {
                    break;
                }

                thunkOffset += thunkSize;

                ulong thunkVal = isPe32Plus
                    ? BinaryPrimitives.ReadUInt64LittleEndian(thunkBuf)
                    : BinaryPrimitives.ReadUInt32LittleEndian(thunkBuf);
                if (thunkVal == 0ul)
                {
                    break;
                }

                bool isOrdinal = isPe32Plus
                    ? (thunkVal & 0x8000_0000_0000_0000ul) != 0
                    : (thunkVal & 0x8000_0000ul) != 0;

                totalImports++;
                if (isOrdinal)
                {
                    ushort ordinal = unchecked((ushort)(thunkVal & 0xFFFFul));
                    string resolved = ResolveCommonOrdinalName(dllStem, ordinal);
                    evidence.AddImport(dllStem, resolved);
                    imphashEntries.Add(string.Concat(dllStem, ".", FoldAsciiLower(resolved)));
                }
                else
                {
                    uint hintNameRva = unchecked((uint)(thunkVal & 0x7FFF_FFFFul));
                    if (hintNameRva > 0u
                        && TryRvaToFileOffset(sections, sectionCount, hintNameRva + 2u, fileLength, out long funcNameOff))
                    {
                        string? funcName = ReadNullTerminatedAsciiAtOffset(stream, fileLength, funcNameOff, nameBuf);
                        if (!string.IsNullOrEmpty(funcName))
                        {
                            evidence.AddImport(dllStem, funcName);
                            imphashEntries.Add(string.Concat(dllStem, ".", FoldAsciiLower(funcName)));
                        }
                    }
                }
            }

            if (totalImports >= maxEntries)
            {
                truncated = true;
                break;
            }
        }

        return totalImports;
    }

    private static int ParseDelayImportTable(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        DirectoryEntry delayDir,
        ulong imageBase,
        bool isPe32Plus,
        StaticEvidenceAccumulator evidence,
        int remainingBudget,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        if (delayDir.RelativeVirtualAddress <= 0 || delayDir.Size < 32 || remainingBudget <= 0)
        {
            return 0;
        }

        uint dirRva = unchecked((uint)delayDir.RelativeVirtualAddress);
        if (!TryRvaToFileOffset(sections, sectionCount, dirRva, fileLength, out long descFileOffset))
        {
            return 0;
        }

        int totalDelay = 0;
        int thunkSize = isPe32Plus ? 8 : 4;
        Span<byte> descBuf = stackalloc byte[32];
        Span<byte> thunkBuf = stackalloc byte[8];
        Span<byte> nameBuf = stackalloc byte[MaxNameLengthBytes];

        for (int d = 0; d < 128 && totalDelay < remainingBudget; d++)
        {
            if ((d & 0x0F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
            {
                break;
            }

            long off = descFileOffset + ((long)d * 32L);
            if (off + 32 > fileLength || ReadSlice(stream, off, descBuf) < 32)
            {
                break;
            }

            uint grAttrs = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.Slice(0, 4));
            uint dllNameField = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.Slice(4, 4));
            uint intField = BinaryPrimitives.ReadUInt32LittleEndian(descBuf.Slice(16, 4));
            if (dllNameField == 0u && intField == 0u)
            {
                break;
            }

            bool isRvaMode = (grAttrs & 1u) != 0u;
            if (!TryNormalizeDelayFieldToRva(dllNameField, isRvaMode, imageBase, out uint dllNameRva)
                || !TryNormalizeDelayFieldToRva(intField, isRvaMode, imageBase, out uint intRva))
            {
                continue;
            }

            string? dllName = ReadNullTerminatedAsciiAtRva(stream, fileLength, sections, sectionCount, dllNameRva, nameBuf);
            if (string.IsNullOrEmpty(dllName))
            {
                continue;
            }

            string dllStem = NormalizeImphashDllStem(dllName);
            if (!TryRvaToFileOffset(sections, sectionCount, intRva, fileLength, out long thunkOffset))
            {
                continue;
            }

            while (totalDelay < remainingBudget)
            {
                if ((totalDelay & 0x7F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                if (thunkOffset + thunkSize > fileLength
                    || ReadSlice(stream, thunkOffset, thunkBuf[..thunkSize]) < thunkSize)
                {
                    break;
                }

                thunkOffset += thunkSize;
                ulong thunkVal = isPe32Plus
                    ? BinaryPrimitives.ReadUInt64LittleEndian(thunkBuf)
                    : BinaryPrimitives.ReadUInt32LittleEndian(thunkBuf);
                if (thunkVal == 0ul)
                {
                    break;
                }

                bool isOrdinal = isPe32Plus
                    ? (thunkVal & 0x8000_0000_0000_0000ul) != 0
                    : (thunkVal & 0x8000_0000ul) != 0;

                totalDelay++;
                if (isOrdinal)
                {
                    ushort ordinal = unchecked((ushort)(thunkVal & 0xFFFFul));
                    evidence.AddImport(dllStem, ResolveCommonOrdinalName(dllStem, ordinal));
                }
                else if (TryNormalizeDelayFieldToRva(thunkVal, isRvaMode, imageBase, out uint hintNameRva)
                    && TryRvaToFileOffset(sections, sectionCount, hintNameRva + 2u, fileLength, out long funcNameOff))
                {
                    string? funcName = ReadNullTerminatedAsciiAtOffset(stream, fileLength, funcNameOff, nameBuf);
                    if (!string.IsNullOrEmpty(funcName))
                    {
                        evidence.AddImport(dllStem, funcName);
                    }
                }
            }
        }

        return totalDelay;
    }

    private static bool TryNormalizeDelayFieldToRva(ulong raw, bool isRvaMode, ulong imageBase, out uint rva)
    {
        if (isRvaMode)
        {
            if (raw <= uint.MaxValue)
            {
                rva = (uint)raw;
                return rva != 0u;
            }

            rva = 0u;
            return false;
        }

        if (raw >= imageBase && (raw - imageBase) <= uint.MaxValue)
        {
            rva = (uint)(raw - imageBase);
            return rva != 0u;
        }

        rva = 0u;
        return false;
    }

    private static int ParseExportTable(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        DirectoryEntry exportDir,
        StaticEvidenceAccumulator evidence,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        if (exportDir.RelativeVirtualAddress <= 0 || exportDir.Size < 40)
        {
            return 0;
        }

        uint dirRva = unchecked((uint)exportDir.RelativeVirtualAddress);
        if (!TryRvaToFileOffset(sections, sectionCount, dirRva, fileLength, out long dirOff))
        {
            return 0;
        }

        Span<byte> hdr = stackalloc byte[40];
        if (ReadSlice(stream, dirOff, hdr) < 40)
        {
            return 0;
        }

        uint numFuncs = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(20, 4));
        uint numNames = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(24, 4));
        uint addrOfNamesRva = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(32, 4));

        int reportedCount = (int)Math.Min(Math.Max(numFuncs, numNames), (uint)MaxExportEntries);
        if (numFuncs > MaxExportEntries || numNames > MaxExportEntries)
        {
            truncated = true;
        }

        int namesToRead = (int)Math.Min(numNames, (uint)MaxExportEntries);
        if (namesToRead == 0 || addrOfNamesRva == 0u
            || !TryRvaToFileOffset(sections, sectionCount, addrOfNamesRva, fileLength, out long namesTableOff))
        {
            return reportedCount;
        }

        Span<byte> rvaBuf = stackalloc byte[4];
        Span<byte> nameBuf = stackalloc byte[MaxNameLengthBytes];
        for (int i = 0; i < namesToRead; i++)
        {
            if ((i & 0x7F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
            {
                break;
            }

            long entryOff = namesTableOff + ((long)i * 4L);
            if (entryOff + 4 > fileLength || ReadSlice(stream, entryOff, rvaBuf) < 4)
            {
                break;
            }

            uint nameRva = BinaryPrimitives.ReadUInt32LittleEndian(rvaBuf);
            string? exportName = ReadNullTerminatedAsciiAtRva(stream, fileLength, sections, sectionCount, nameRva, nameBuf);
            if (!string.IsNullOrEmpty(exportName))
            {
                evidence.AddExport(exportName);
                if (exportName.Contains("ReflectiveLoader", StringComparison.OrdinalIgnoreCase))
                {
                    evidence.Facts |= StaticFactFlags.ReflectiveLoaderExport;
                }
                else if (exportName.Equals("DllMain", StringComparison.OrdinalIgnoreCase)
                    || exportName.Equals("DllRegisterServer", StringComparison.OrdinalIgnoreCase))
                {
                    evidence.Facts |= StaticFactFlags.HasExportedDllMain;
                }
            }
        }

        return reportedCount;
    }

    private static void InspectDebugDirectory(PEReader peReader, StaticEvidenceAccumulator evidence)
    {
        try
        {
            ImmutableArray<DebugDirectoryEntry> entries = peReader.ReadDebugDirectory();
            int limit = Math.Min(entries.Length, 16);
            for (int i = 0; i < limit; i++)
            {
                if (entries[i].Type == DebugDirectoryEntryType.CodeView)
                {
                    evidence.Facts |= StaticFactFlags.HasPdbDebugInfo;
                    break;
                }
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or ArgumentOutOfRangeException)
        {
            // Ignore malformed debug directory safely.
        }
    }

    private static bool HasActiveTlsCallbacks(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        DirectoryEntry tlsDir,
        ulong imageBase,
        int sizeOfImage,
        bool isPe32Plus)
    {
        int tlsStructSize = isPe32Plus ? 40 : 24;
        if (tlsDir.RelativeVirtualAddress <= 0 || tlsDir.Size < tlsStructSize)
        {
            return false;
        }

        if (!TryRvaToFileOffset(sections, sectionCount, unchecked((uint)tlsDir.RelativeVirtualAddress), fileLength, out long tlsOff))
        {
            return false;
        }

        Span<byte> tlsBuf = stackalloc byte[40];
        if (ReadSlice(stream, tlsOff, tlsBuf[..tlsStructSize]) < tlsStructSize)
        {
            return false;
        }

        ulong callbacksVa = isPe32Plus
            ? BinaryPrimitives.ReadUInt64LittleEndian(tlsBuf.Slice(24, 8))
            : BinaryPrimitives.ReadUInt32LittleEndian(tlsBuf.Slice(12, 4));
        if (callbacksVa == 0ul || callbacksVa < imageBase)
        {
            return false;
        }

        ulong rva64 = callbacksVa - imageBase;
        if (rva64 == 0ul || rva64 >= (ulong)Math.Max(0, sizeOfImage))
        {
            return false;
        }

        if (!TryRvaToFileOffset(sections, sectionCount, (uint)rva64, fileLength, out long cbOff))
        {
            return false;
        }

        int ptrSize = isPe32Plus ? 8 : 4;
        Span<byte> ptrBuf = stackalloc byte[8];
        for (int i = 0; i < MaxTlsCallbacks; i++)
        {
            long pos = cbOff + ((long)i * ptrSize);
            if (pos + ptrSize > fileLength || ReadSlice(stream, pos, ptrBuf[..ptrSize]) < ptrSize)
            {
                break;
            }

            ulong cbVa = isPe32Plus
                ? BinaryPrimitives.ReadUInt64LittleEndian(ptrBuf)
                : BinaryPrimitives.ReadUInt32LittleEndian(ptrBuf);
            if (cbVa == 0ul)
            {
                break;
            }

            if (cbVa > imageBase && (cbVa - imageBase) < (ulong)Math.Max(0, sizeOfImage))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryInspectDotNetMetadata(
        PEReader peReader,
        StaticEvidenceAccumulator evidence,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        MetadataReader md;
        try
        {
            md = peReader.GetMetadataReader();
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or IOException)
        {
            return false;
        }

        try
        {
            const int MaxMetadataStringBytes = 256;
            const int MaxMetadataDecodedBytesTotal = 512 * 1024;
            int stringHeapSize = md.GetHeapSize(HeapIndex.String);
            int remainingStringBudget = MaxMetadataDecodedBytesTotal;
            int oversizedSpanStart = -1;
            int oversizedSpanEnd = -1;

            bool TryReadBoundedString(StringHandle sh, ref bool trunc, out string value)
            {
                value = string.Empty;
                if (sh.IsNil)
                {
                    return true;
                }

                int off = MetadataTokens.GetHeapOffset(sh);
                if (off < 0 || off >= stringHeapSize)
                {
                    trunc = true;
                    return false;
                }

                // O(1) suffix skip inside an already-observed oversized #Strings entry.
                if (off >= oversizedSpanStart && off < oversizedSpanEnd)
                {
                    trunc = true;
                    return false;
                }

                StringHandle next = md.GetNextHandle(sh);
                int end = next.IsNil ? stringHeapSize : MetadataTokens.GetHeapOffset(next);
                int byteLen = end - off;
                if (byteLen <= 0)
                {
                    return true;
                }

                if (byteLen > MaxMetadataStringBytes)
                {
                    oversizedSpanStart = off;
                    oversizedSpanEnd = end;
                    trunc = true;
                    return false;
                }

                if (remainingStringBudget < byteLen)
                {
                    trunc = true;
                    return false;
                }

                remainingStringBudget -= byteLen;
                value = md.GetString(sh);
                return true;
            }

            // 1. TypeRef table
            int count = 0;
            foreach (TypeReferenceHandle handle in md.TypeReferences)
            {
                if (++count > MaxMetadataRows || remainingStringBudget <= 0)
                {
                    truncated = true;
                    break;
                }

                if ((count & 0x1F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                TypeReference tr = md.GetTypeReference(handle);
                if (TryReadBoundedString(tr.Namespace, ref truncated, out string ns)
                    && TryReadBoundedString(tr.Name, ref truncated, out string name))
                {
                    evidence.AddDotNetType(ns, name);
                }
            }

            // 2. MemberRef table
            count = 0;
            foreach (MemberReferenceHandle handle in md.MemberReferences)
            {
                if (++count > MaxMetadataRows || remainingStringBudget <= 0)
                {
                    truncated = true;
                    break;
                }

                if ((count & 0x1F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                MemberReference mr = md.GetMemberReference(handle);
                if (!TryReadBoundedString(mr.Name, ref truncated, out string memberName))
                {
                    continue;
                }

                (string? parentNs, string? parentName) = ResolveMemberParentBounded(
                    md,
                    mr.Parent,
                    stringHeapSize,
                    ref remainingStringBudget,
                    ref oversizedSpanStart,
                    ref oversizedSpanEnd,
                    ref truncated);
                if (!string.IsNullOrEmpty(parentName))
                {
                    evidence.AddDotNetMember(parentNs, parentName, memberName);
                }
            }

            // 3. MethodDefinitions + ImplMap (P/Invoke!) + obfuscated name density
            int inspectedNames = 0;
            int obfuscatedNames = 0;
            int controlOrHighUnicodeNames = 0;
            bool pInvokeHasAlloc = false;
            bool pInvokeHasWrite = false;
            bool pInvokeHasExec = false;

            count = 0;
            foreach (TypeDefinitionHandle typeHandle in md.TypeDefinitions)
            {
                if (++count > MaxMetadataRows || remainingStringBudget <= 0)
                {
                    truncated = true;
                    break;
                }

                if ((count & 0x1F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                TypeDefinition td = md.GetTypeDefinition(typeHandle);
                if (TryReadBoundedString(td.Name, ref truncated, out string typeName)
                    && !typeName.Equals("<Module>", StringComparison.Ordinal))
                {
                    CheckNameObfuscation(typeName, ref inspectedNames, ref obfuscatedNames, ref controlOrHighUnicodeNames);
                }
            }

            count = 0;
            foreach (MethodDefinitionHandle methodHandle in md.MethodDefinitions)
            {
                if (++count > MaxMetadataRows || remainingStringBudget <= 0)
                {
                    truncated = true;
                    break;
                }

                if ((count & 0x1F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                MethodDefinition method = md.GetMethodDefinition(methodHandle);
                _ = TryReadBoundedString(method.Name, ref truncated, out string methodName);
                CheckNameObfuscation(methodName, ref inspectedNames, ref obfuscatedNames, ref controlOrHighUnicodeNames);

                MethodImport import = method.GetImport();
                if (!import.Module.IsNil)
                {
                    ModuleReference modRef = md.GetModuleReference(import.Module);
                    bool dllOk = TryReadBoundedString(modRef.Name, ref truncated, out string dllName);
                    string funcName = methodName;
                    bool funcOk = true;
                    if (!import.Name.IsNil)
                    {
                        funcOk = TryReadBoundedString(import.Name, ref truncated, out funcName);
                    }

                    if (!dllOk || !funcOk || string.IsNullOrEmpty(funcName))
                    {
                        continue;
                    }

                    string dllStem = NormalizeImphashDllStem(dllName);
                    evidence.AddImport(dllStem, funcName);

                    if (funcName.StartsWith("VirtualAllocEx", StringComparison.OrdinalIgnoreCase)
                        || funcName.StartsWith("NtAllocateVirtualMemory", StringComparison.OrdinalIgnoreCase))
                    {
                        pInvokeHasAlloc = true;
                    }
                    else if (funcName.StartsWith("WriteProcessMemory", StringComparison.OrdinalIgnoreCase)
                        || funcName.StartsWith("NtWriteVirtualMemory", StringComparison.OrdinalIgnoreCase))
                    {
                        pInvokeHasWrite = true;
                    }
                    else if (funcName.StartsWith("CreateRemoteThread", StringComparison.OrdinalIgnoreCase)
                        || funcName.StartsWith("NtCreateThreadEx", StringComparison.OrdinalIgnoreCase)
                        || funcName.StartsWith("QueueUserAPC", StringComparison.OrdinalIgnoreCase))
                    {
                        pInvokeHasExec = true;
                    }
                }
            }

            if (pInvokeHasAlloc && pInvokeHasWrite && pInvokeHasExec)
            {
                evidence.Facts |= StaticFactFlags.DotNetPInvokeInjection;
            }

            // 4. PropertyDefinitions (bounded obfuscation & security symbol check)
            count = 0;
            foreach (PropertyDefinitionHandle propHandle in md.PropertyDefinitions)
            {
                if (++count > MaxMetadataRows || remainingStringBudget <= 0)
                {
                    truncated = true;
                    break;
                }

                if ((count & 0x1F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                PropertyDefinition prop = md.GetPropertyDefinition(propHandle);
                if (TryReadBoundedString(prop.Name, ref truncated, out string propName))
                {
                    CheckNameObfuscation(propName, ref inspectedNames, ref obfuscatedNames, ref controlOrHighUnicodeNames);
                }
            }

            if (controlOrHighUnicodeNames >= 8
                || (inspectedNames >= 20 && ((double)obfuscatedNames / inspectedNames) >= 0.35))
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.DotNetObfuscatedNames;
            }

            // 5. #US UserStrings heap scan (bounded <= 512 KiB total and <= 64 KiB per string, direct UTF-16LE bytes -> Aho-Corasick).
            const int MaxSingleUserStringBytes = 64 * 1024;
            int usHeapSize = md.GetHeapSize(HeapIndex.UserString);
            int userStringBytesRead = 0;
            int userStringCount = 0;
            int maxUserStrings = MaxMetadataRows * 4;
            ByteAhoCorasickMatcher literalMatcher = StaticCapabilityRuleCatalog.RawLiteralMatcher;
            UserStringHandle usHandle = usHeapSize > 1 ? MetadataTokens.UserStringHandle(1) : default;

            while (!usHandle.IsNil && userStringBytesRead < MaxUserStringsBytes && userStringCount < maxUserStrings)
            {
                if ((userStringCount & 0x1F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                UserStringHandle next;
                try
                {
                    next = md.GetNextHandle(usHandle);
                }
                catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException)
                {
                    break;
                }

                int curUsOff = MetadataTokens.GetHeapOffset(usHandle);
                int nextUsOff = next.IsNil ? usHeapSize : MetadataTokens.GetHeapOffset(next);
                int approxUsBytes = nextUsOff - curUsOff;
                userStringCount++;

                if (approxUsBytes > 0 && approxUsBytes <= MaxSingleUserStringBytes && userStringBytesRead + approxUsBytes <= MaxUserStringsBytes)
                {
                    string value;
                    try
                    {
                        value = md.GetUserString(usHandle);
                    }
                    catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException)
                    {
                        break;
                    }

                    if (value.Length > 0)
                    {
                        int byteLen = value.Length * sizeof(char);
                        userStringBytesRead += byteLen;
                        if (userStringBytesRead > MaxUserStringsBytes)
                        {
                            truncated = true;
                            break;
                        }

                        ReadOnlySpan<byte> utf16Bytes = MemoryMarshal.AsBytes(value.AsSpan());
                        literalMatcher.Scan(utf16Bytes, evidence.RawLiteralBitsSpan);
                    }
                }
                else if (approxUsBytes > MaxSingleUserStringBytes)
                {
                    truncated = true;
                }

                if (next.IsNil || MetadataTokens.GetHeapOffset(next) <= curUsOff)
                {
                    break;
                }

                usHandle = next;
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or ArgumentOutOfRangeException or IOException)
        {
            // Keep partial evidence gathered before corrupt metadata row.
        }

        return true;
    }

    private static (string? Ns, string? Name) ResolveMemberParentBounded(
        MetadataReader md,
        EntityHandle parent,
        int stringHeapSize,
        ref int remainingStringBudget,
        ref int oversizedSpanStart,
        ref int oversizedSpanEnd,
        ref bool truncated)
    {
        const int MaxMetadataStringBytes = 256;

        bool ReadOne(StringHandle sh, ref int remBudget, ref int ovStart, ref int ovEnd, ref bool trunc, out string val)
        {
            val = string.Empty;
            if (sh.IsNil)
            {
                return true;
            }

            int off = MetadataTokens.GetHeapOffset(sh);
            if (off < 0 || off >= stringHeapSize || (off >= ovStart && off < ovEnd))
            {
                trunc = true;
                return false;
            }

            StringHandle next = md.GetNextHandle(sh);
            int end = next.IsNil ? stringHeapSize : MetadataTokens.GetHeapOffset(next);
            int len = end - off;
            if (len <= 0)
            {
                return true;
            }

            if (len > MaxMetadataStringBytes)
            {
                ovStart = off;
                ovEnd = end;
                trunc = true;
                return false;
            }

            if (remBudget < len)
            {
                trunc = true;
                return false;
            }

            remBudget -= len;
            val = md.GetString(sh);
            return true;
        }

        if (parent.Kind == HandleKind.TypeReference)
        {
            TypeReference tr = md.GetTypeReference((TypeReferenceHandle)parent);
            if (ReadOne(tr.Namespace, ref remainingStringBudget, ref oversizedSpanStart, ref oversizedSpanEnd, ref truncated, out string ns)
                && ReadOne(tr.Name, ref remainingStringBudget, ref oversizedSpanStart, ref oversizedSpanEnd, ref truncated, out string name))
            {
                return (ns, name);
            }
        }
        else if (parent.Kind == HandleKind.TypeDefinition)
        {
            TypeDefinition td = md.GetTypeDefinition((TypeDefinitionHandle)parent);
            if (ReadOne(td.Namespace, ref remainingStringBudget, ref oversizedSpanStart, ref oversizedSpanEnd, ref truncated, out string ns)
                && ReadOne(td.Name, ref remainingStringBudget, ref oversizedSpanStart, ref oversizedSpanEnd, ref truncated, out string name))
            {
                return (ns, name);
            }
        }

        return (null, null);
    }

    private static void CheckNameObfuscation(
        string name,
        ref int inspectedNames,
        ref int obfuscatedNames,
        ref int controlOrHighUnicodeNames)
    {
        if (string.IsNullOrEmpty(name))
        {
            return;
        }

        // Skip standard C# compiler-generated names and constructors.
        if (name[0] == '<' || name[0] == '.' || name.StartsWith("get_", StringComparison.Ordinal) || name.StartsWith("set_", StringComparison.Ordinal))
        {
            return;
        }

        inspectedNames++;
        bool hasSuspiciousUnicode = false;
        int vowels = 0;
        int asciiLetters = 0;
        int digits = 0;

        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            if (c < 0x20 || c >= 0x7F)
            {
                hasSuspiciousUnicode = true;
                break;
            }

            if ((c is >= 'a' and <= 'z') || (c is >= 'A' and <= 'Z'))
            {
                asciiLetters++;
                char lower = (char)(c | 0x20);
                if (lower is 'a' or 'e' or 'i' or 'o' or 'u' or 'y')
                {
                    vowels++;
                }
            }
            else if (c is >= '0' and <= '9')
            {
                digits++;
            }
        }

        if (hasSuspiciousUnicode)
        {
            obfuscatedNames++;
            controlOrHighUnicodeNames++;
        }
        else if (name.Length >= 10 && asciiLetters >= 8 && vowels == 0)
        {
            obfuscatedNames++;
        }
        else if (name.Length >= 16 && digits >= name.Length / 2 && vowels <= 1)
        {
            obfuscatedNames++;
        }
    }

    private static bool TryInspectGoRuntime(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        bool isPe32Plus,
        StaticEvidenceAccumulator evidence,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        bool foundBuildInfo = ProbeGoBuildInfo(stream, fileLength, sections, sectionCount);

        if (TryDiscoverGoPclntab(
            stream,
            fileLength,
            sections,
            sectionCount,
            isPe32Plus,
            stopwatch,
            ref truncated,
            out GoPclntabLocation location))
        {
            ScanGoFuncNameTable(stream, location, evidence, stopwatch, ref truncated);
            return true;
        }

        return foundBuildInfo;
    }

    private static bool ProbeGoBuildInfo(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(MaxGoBuildInfoProbeBytes);
        try
        {
            for (int i = 0; i < sectionCount; i++)
            {
                SectionHeader sec = sections[i];
                string name = sec.Name;
                if (!name.Equals(".go.buildinfo", StringComparison.OrdinalIgnoreCase)
                    && !name.Equals(".data", StringComparison.OrdinalIgnoreCase)
                    && !name.Equals(".rdata", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                long rawOff = unchecked((uint)sec.PointerToRawData);
                long rawSize = unchecked((uint)sec.SizeOfRawData);
                long avail = ClampEnd(rawOff, rawSize, fileLength) - rawOff;
                if (avail < GoBuildInfoMagic.Length)
                {
                    continue;
                }

                int want = (int)Math.Min(avail, MaxGoBuildInfoProbeBytes);
                int read = ReadSlice(stream, rawOff, buf.AsSpan(0, want));
                if (read >= GoBuildInfoMagic.Length && buf.AsSpan(0, read).IndexOf(GoBuildInfoMagic) >= 0)
                {
                    return true;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }

        return false;
    }

    private static bool TryDiscoverGoPclntab(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        bool isPe32Plus,
        Stopwatch stopwatch,
        ref bool truncated,
        out GoPclntabLocation location)
    {
        location = default;
        byte expectedPtrSize = isPe32Plus ? (byte)8 : (byte)4;

        // Pass 0: .gopclnt/.gopclntab, Pass 1: .rdata, Pass 2: .text (bounded).
        for (int pass = 0; pass < 3; pass++)
        {
            for (int i = 0; i < sectionCount; i++)
            {
                if (IsBudgetExceeded(stopwatch, ref truncated))
                {
                    return false;
                }

                SectionHeader sec = sections[i];
                bool matchesPass = pass switch
                {
                    0 => sec.Name.StartsWith(".gopclnt", StringComparison.OrdinalIgnoreCase),
                    1 => sec.Name.Equals(".rdata", StringComparison.OrdinalIgnoreCase),
                    _ => sec.Name.Equals(".text", StringComparison.OrdinalIgnoreCase),
                };

                if (!matchesPass)
                {
                    continue;
                }

                long secStart = unchecked((uint)sec.PointerToRawData);
                long secEnd = ClampEnd(secStart, unchecked((uint)sec.SizeOfRawData), fileLength);
                long secAvail = secEnd - secStart;
                if (secAvail < 40)
                {
                    continue;
                }

                // Cap .text scan tightly to 2 MiB; allow up to 32 MiB SIMD scan in .rdata/.gopclntab.
                long maxScan = pass == 2 ? Math.Min(secAvail, 2 * 1024 * 1024L) : Math.Min(secAvail, MaxGoSectionScanBytes);
                if (ScanSectionForGoPclntab(
                    stream,
                    secStart,
                    secEnd,
                    maxScan,
                    expectedPtrSize,
                    stopwatch,
                    ref truncated,
                    out location))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool ScanSectionForGoPclntab(
        Stream stream,
        long secStart,
        long secEnd,
        long maxScanBytes,
        byte expectedPtrSize,
        Stopwatch stopwatch,
        ref bool truncated,
        out GoPclntabLocation location)
    {
        location = default;
        byte[] chunk = ArrayPool<byte>.Shared.Rent(GoScanChunkBytes);
        try
        {
            long pos = secStart;
            long scanLimit = secStart + maxScanBytes;
            const int Overlap = 16;
            int remainingValidations = 64;

            while (pos < scanLimit && remainingValidations > 0)
            {
                if (IsBudgetExceeded(stopwatch, ref truncated))
                {
                    return false;
                }

                int want = (int)Math.Min(GoScanChunkBytes, scanLimit - pos);
                int read = ReadSlice(stream, pos, chunk.AsSpan(0, want));
                if (read < 8)
                {
                    break;
                }

                ReadOnlySpan<byte> span = chunk.AsSpan(0, read);
                if (TryFindMagicInChunk(stream, pos, secEnd, span, GoPclntabNeedle120, expectedPtrSize, stopwatch, ref remainingValidations, ref truncated, out location)
                    || TryFindMagicInChunk(stream, pos, secEnd, span, GoPclntabNeedle118, expectedPtrSize, stopwatch, ref remainingValidations, ref truncated, out location))
                {
                    return true;
                }

                if (read < want || pos + read >= scanLimit || read <= Overlap)
                {
                    break;
                }

                pos += read - Overlap;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }

        return false;
    }

    private static bool TryFindMagicInChunk(
        Stream stream,
        long chunkFileOffset,
        long sectionEnd,
        ReadOnlySpan<byte> chunk,
        ReadOnlySpan<byte> needle,
        byte expectedPtrSize,
        Stopwatch stopwatch,
        ref int remainingValidations,
        ref bool truncated,
        out GoPclntabLocation location)
    {
        location = default;
        int searchStart = 0;
        int candidatesChecked = 0;
        int headerSize = expectedPtrSize == 8 ? 72 : 40;
        while (searchStart <= chunk.Length - needle.Length && remainingValidations > 0)
        {
            int rel = chunk[searchStart..].IndexOf(needle);
            if (rel < 0)
            {
                return false;
            }

            int idx = searchStart + rel;
            long candidateFileOff = chunkFileOffset + idx;
            if ((candidateFileOff & 3L) == 0L)
            {
                candidatesChecked++;
                if ((candidatesChecked & 0x0F) == 0 && IsBudgetExceeded(stopwatch, ref truncated))
                {
                    return false;
                }

                // Pre-validate header fields directly from the in-memory chunk before spending any ReadSlice I/O.
                bool inChunkHeaderValid = true;
                if (idx + headerSize <= chunk.Length)
                {
                    ReadOnlySpan<byte> inChunkHdr = chunk.Slice(idx, headerSize);
                    long avail = sectionEnd - candidateFileOff;
                    ulong nfunc = expectedPtrSize == 8
                        ? BinaryPrimitives.ReadUInt64LittleEndian(inChunkHdr.Slice(8, 8))
                        : BinaryPrimitives.ReadUInt32LittleEndian(inChunkHdr.Slice(8, 4));
                    ulong funcnameOff = expectedPtrSize == 8
                        ? BinaryPrimitives.ReadUInt64LittleEndian(inChunkHdr.Slice(32, 8))
                        : BinaryPrimitives.ReadUInt32LittleEndian(inChunkHdr.Slice(20, 4));
                    ulong pclnOff = expectedPtrSize == 8
                        ? BinaryPrimitives.ReadUInt64LittleEndian(inChunkHdr.Slice(64, 8))
                        : BinaryPrimitives.ReadUInt32LittleEndian(inChunkHdr.Slice(36, 4));

                    if (avail < headerSize
                        || nfunc == 0ul
                        || nfunc > (ulong)MaxGoFuncs
                        || funcnameOff < (ulong)headerSize
                        || funcnameOff >= (ulong)avail
                        || pclnOff < (ulong)headerSize
                        || pclnOff >= (ulong)avail
                        || (ulong)avail - pclnOff < (nfunc + 1ul) * 8ul)
                    {
                        inChunkHeaderValid = false;
                    }
                }

                if (inChunkHeaderValid)
                {
                    remainingValidations--;
                    if (TryValidateGoPclntabHeader(stream, candidateFileOff, sectionEnd, expectedPtrSize, out location))
                    {
                        return true;
                    }
                }
            }

            searchStart = idx + 4;
        }

        if (remainingValidations <= 0)
        {
            truncated = true;
        }

        return false;
    }

    private static bool TryValidateGoPclntabHeader(
        Stream stream,
        long pclntabFileOff,
        long sectionEnd,
        byte expectedPtrSize,
        out GoPclntabLocation location)
    {
        location = default;
        long avail = sectionEnd - pclntabFileOff;
        int headerSize = expectedPtrSize == 8 ? 72 : 40;
        if (avail < headerSize)
        {
            return false;
        }

        Span<byte> hdr = stackalloc byte[72];
        if (ReadSlice(stream, pclntabFileOff, hdr[..headerSize]) < headerSize)
        {
            return false;
        }

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(hdr.Slice(0, 4));
        if (magic != GoPclntabMagic120 && magic != GoPclntabMagic118)
        {
            return false;
        }

        if (hdr[4] != 0 || hdr[5] != 0)
        {
            return false;
        }

        byte minLc = hdr[6];
        byte ptrSize = hdr[7];
        if ((minLc is not (1 or 2 or 4)) || ptrSize != expectedPtrSize)
        {
            return false;
        }

        ulong ReadWord(ReadOnlySpan<byte> buf, int wordIndex) =>
            ptrSize == 8
                ? BinaryPrimitives.ReadUInt64LittleEndian(buf.Slice(8 + (wordIndex * 8), 8))
                : BinaryPrimitives.ReadUInt32LittleEndian(buf.Slice(8 + (wordIndex * 4), 4));

        ulong nfunc = ReadWord(hdr, 0);
        ulong funcnameOff = ReadWord(hdr, 3);
        ulong cuOff = ReadWord(hdr, 4);
        ulong filetabOff = ReadWord(hdr, 5);
        ulong pctabOff = ReadWord(hdr, 6);
        ulong pclnOff = ReadWord(hdr, 7);

        if (nfunc == 0ul || nfunc > (ulong)MaxGoFuncs)
        {
            return false;
        }

        if (funcnameOff < (ulong)headerSize || funcnameOff >= (ulong)avail
            || pclnOff < (ulong)headerSize || pclnOff >= (ulong)avail)
        {
            return false;
        }

        ulong functabAvail = (ulong)avail - pclnOff;
        ulong requiredFunctabBytes = (nfunc + 1ul) * 8ul;
        if (requiredFunctabBytes > functabAvail)
        {
            return false;
        }

        // Cross-check first 2 functab entries and first _func name to reject accidental magic collisions.
        long functabFileOff = pclntabFileOff + (long)pclnOff;
        long funcnameFileOff = pclntabFileOff + (long)funcnameOff;
        ulong funcnameAvail = (ulong)avail - funcnameOff;

        Span<byte> probeEntries = stackalloc byte[16];
        if (ReadSlice(stream, functabFileOff, probeEntries) < 16)
        {
            return false;
        }

        uint entry0Off = BinaryPrimitives.ReadUInt32LittleEndian(probeEntries.Slice(0, 4));
        uint func0Off = BinaryPrimitives.ReadUInt32LittleEndian(probeEntries.Slice(4, 4));
        uint entry1Off = BinaryPrimitives.ReadUInt32LittleEndian(probeEntries.Slice(8, 4));
        if (entry1Off < entry0Off || (ulong)func0Off + 8ul > functabAvail)
        {
            return false;
        }

        Span<byte> func0Prefix = stackalloc byte[8];
        if (ReadSlice(stream, functabFileOff + func0Off, func0Prefix) < 8)
        {
            return false;
        }

        uint infoEntryOff = BinaryPrimitives.ReadUInt32LittleEndian(func0Prefix.Slice(0, 4));
        int nameOff = BinaryPrimitives.ReadInt32LittleEndian(func0Prefix.Slice(4, 4));
        if (infoEntryOff != entry0Off || nameOff < 0 || (ulong)nameOff >= funcnameAvail)
        {
            return false;
        }

        Span<byte> firstNameProbe = stackalloc byte[4];
        int nameProbeRead = ReadSlice(stream, funcnameFileOff + nameOff, firstNameProbe);
        if (nameProbeRead == 0 || firstNameProbe[0] < 0x21 || firstNameProbe[0] > 0x7E)
        {
            return false;
        }

        // Compute tight upper bound for funcnametab using the next table offset after funcnameOff.
        ulong endOff = (ulong)avail;
        if (cuOff > funcnameOff && cuOff < endOff)
        {
            endOff = cuOff;
        }

        if (filetabOff > funcnameOff && filetabOff < endOff)
        {
            endOff = filetabOff;
        }

        if (pctabOff > funcnameOff && pctabOff < endOff)
        {
            endOff = pctabOff;
        }

        if (pclnOff > funcnameOff && pclnOff < endOff)
        {
            endOff = pclnOff;
        }

        long funcnameLen = (long)Math.Min(endOff - funcnameOff, (ulong)MaxRawScanWindowBytes);
        location = new GoPclntabLocation(pclntabFileOff, avail, nfunc, funcnameFileOff, funcnameLen);
        return true;
    }

    private static void ScanGoFuncNameTable(
        Stream stream,
        GoPclntabLocation loc,
        StaticEvidenceAccumulator evidence,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        if (loc.FuncNameTableLength <= 0)
        {
            return;
        }

        ByteAhoCorasickMatcher goMatcher = StaticCapabilityRuleCatalog.GoSymbolMatcher;
        byte[] buf = ArrayPool<byte>.Shared.Rent(StreamChunkBytes);
        try
        {
            long pos = loc.FuncNameTableOffset;
            long remaining = loc.FuncNameTableLength;
            int goState = 0;

            while (remaining > 0)
            {
                if (IsBudgetExceeded(stopwatch, ref truncated))
                {
                    break;
                }

                int want = (int)Math.Min(remaining, buf.Length);
                int read = ReadSlice(stream, pos, buf.AsSpan(0, want));
                if (read <= 0)
                {
                    break;
                }

                goState = goMatcher.ScanChunk(buf.AsSpan(0, read), goState, evidence.GoSymbolBitsSpan, out _);
                pos += read;
                remaining -= read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static void ScanPeSectionsForLiterals(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        StaticEvidenceAccumulator evidence,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        // Priority passes: 0 = .rdata/.rodata, 1 = .data, 2 = exec/code, 3 = remaining (bounded .rsrc).
        ByteAhoCorasickMatcher matcher = StaticCapabilityRuleCatalog.RawLiteralMatcher;
        byte[] buf = ArrayPool<byte>.Shared.Rent(StreamChunkBytes);
        int windowRemaining = MaxRawScanWindowBytes;

        try
        {
            for (int pass = 0; pass < 4 && windowRemaining > 0; pass++)
            {
                for (int i = 0; i < sectionCount && windowRemaining > 0; i++)
                {
                    if (IsBudgetExceeded(stopwatch, ref truncated))
                    {
                        return;
                    }

                    SectionHeader sec = sections[i];
                    string name = sec.Name;
                    bool isRdata = name.Equals(".rdata", StringComparison.OrdinalIgnoreCase)
                        || name.Equals(".rodata", StringComparison.OrdinalIgnoreCase);
                    bool isData = name.Equals(".data", StringComparison.OrdinalIgnoreCase);
                    bool isExec = (sec.SectionCharacteristics & (SectionCharacteristics.MemExecute | SectionCharacteristics.ContainsCode)) != 0;

                    bool matchPass = pass switch
                    {
                        0 => isRdata,
                        1 => isData,
                        2 => isExec && !isRdata && !isData,
                        _ => !isRdata && !isData && !isExec && !name.Equals(".reloc", StringComparison.OrdinalIgnoreCase),
                    };

                    if (!matchPass)
                    {
                        continue;
                    }

                    long rawOff = unchecked((uint)sec.PointerToRawData);
                    long rawSize = unchecked((uint)sec.SizeOfRawData);
                    long avail = ClampEnd(rawOff, rawSize, fileLength) - rawOff;
                    if (avail <= 0)
                    {
                        continue;
                    }

                    int perSectionCap = pass switch
                    {
                        0 => 1_536 * 1024,
                        1 => 1_024 * 1024,
                        2 => 1_024 * 1024,
                        _ => 256 * 1024,
                    };

                    int toScan = (int)Math.Min(Math.Min(avail, perSectionCap), windowRemaining);
                    if (avail > toScan)
                    {
                        truncated = true;
                    }

                    long pos = rawOff;
                    int remaining = toScan;
                    int state = 0;
                    while (remaining > 0)
                    {
                        if (IsBudgetExceeded(stopwatch, ref truncated))
                        {
                            return;
                        }

                        int want = Math.Min(remaining, buf.Length);
                        int read = ReadSlice(stream, pos, buf.AsSpan(0, want));
                        if (read <= 0)
                        {
                            break;
                        }

                        state = matcher.ScanChunk(buf.AsSpan(0, read), state, evidence.RawLiteralBitsSpan, out _);
                        pos += read;
                        remaining -= read;
                        windowRemaining -= read;
                    }
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static void RunTier2OnPe(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        int primaryExecSectionIndex,
        uint entryPointRva,
        int dataSectionIndex,
        StaticEvidenceAccumulator evidence,
        Stopwatch stopwatch,
        ref bool truncated)
    {
        byte[]? codeBuf = null;
        byte[]? dataBuf = null;
        int codeLen = 0;
        int dataLen = 0;

        try
        {
            int remainingCodeBudget = Tier2OpcodePatternScanner.MaxCodeScanBytes;
            if (primaryExecSectionIndex >= 0 && primaryExecSectionIndex < sectionCount)
            {
                codeBuf = ArrayPool<byte>.Shared.Rent(Tier2OpcodePatternScanner.MaxCodeScanBytes);

                // 1. Anchor primary scan around AddressOfEntryPoint inside the EP/primary exec section
                //    so NOP-sled prefix padding before EP cannot evade Tier-2 opcode detectors.
                SectionHeader primarySec = sections[primaryExecSectionIndex];
                long primaryRawOff = unchecked((uint)primarySec.PointerToRawData);
                long primaryEnd = ClampEnd(primaryRawOff, unchecked((uint)primarySec.SizeOfRawData), fileLength);
                long primaryAvail = primaryEnd - primaryRawOff;
                if (primaryAvail > 0)
                {
                    long scanStart = primaryRawOff;
                    uint secVa = unchecked((uint)primarySec.VirtualAddress);
                    if (entryPointRva >= secVa)
                    {
                        long epDelta = (long)entryPointRva - secVa;
                        if (epDelta > 4096 && epDelta < primaryAvail)
                        {
                            scanStart = primaryRawOff + Math.Max(0L, epDelta - 4096L);
                        }
                    }

                    long availFromStart = primaryEnd - scanStart;
                    int want = (int)Math.Min(availFromStart, remainingCodeBudget);
                    int read = ReadSlice(stream, scanStart, codeBuf.AsSpan(codeLen, want));
                    codeLen += read;
                    remainingCodeBudget -= read;
                }

                // 2. Scan additional executable sections within the shared Tier-2 budget so a dummy
                //    first executable section cannot hide shellcode placed in a second code section.
                for (int i = 0; i < sectionCount && remainingCodeBudget >= 64; i++)
                {
                    if (i == primaryExecSectionIndex)
                    {
                        continue;
                    }

                    SectionHeader sec = sections[i];
                    if ((sec.SectionCharacteristics & (SectionCharacteristics.MemExecute | SectionCharacteristics.ContainsCode)) == 0)
                    {
                        continue;
                    }

                    long rawOff = unchecked((uint)sec.PointerToRawData);
                    long avail = ClampEnd(rawOff, unchecked((uint)sec.SizeOfRawData), fileLength) - rawOff;
                    if (avail <= 0)
                    {
                        continue;
                    }

                    int want = (int)Math.Min(avail, remainingCodeBudget);
                    int read = ReadSlice(stream, rawOff, codeBuf.AsSpan(codeLen, want));
                    codeLen += read;
                    remainingCodeBudget -= read;
                }
            }
            else if (fileLength > 0)
            {
                // Header-stomped, zero-section, or packer-obfuscated PEs without an executable
                // section flag still get bounded raw image Tier-2 opcode scanning.
                int want = (int)Math.Min(fileLength, Tier2OpcodePatternScanner.MaxCodeScanBytes);
                codeBuf = ArrayPool<byte>.Shared.Rent(want);
                codeLen = ReadSlice(stream, 0, codeBuf.AsSpan(0, want));
            }

            if (dataSectionIndex >= 0 && dataSectionIndex < sections.Length)
            {
                SectionHeader sec = sections[dataSectionIndex];
                long rawOff = unchecked((uint)sec.PointerToRawData);
                long avail = ClampEnd(rawOff, unchecked((uint)sec.SizeOfRawData), fileLength) - rawOff;
                if (avail > 0)
                {
                    int want = (int)Math.Min(avail, Tier2OpcodePatternScanner.MaxCodeScanBytes);
                    dataBuf = ArrayPool<byte>.Shared.Rent(want);
                    dataLen = ReadSlice(stream, rawOff, dataBuf.AsSpan(0, want));
                }
            }

            int remainingMs = Math.Max(1, MaxScanBudgetMs - (int)stopwatch.ElapsedMilliseconds);
            StaticStructuralAnomalies tier2Flags = Tier2OpcodePatternScanner.Scan(
                codeBuf is not null ? codeBuf.AsSpan(0, codeLen) : ReadOnlySpan<byte>.Empty,
                dataBuf is not null ? dataBuf.AsSpan(0, dataLen) : ReadOnlySpan<byte>.Empty,
                stopwatch,
                remainingMs,
                out bool tier2Truncated);

            evidence.StructuralFlags |= tier2Flags;
            if (tier2Truncated)
            {
                truncated = true;
            }
        }
        finally
        {
            if (codeBuf is not null)
            {
                ArrayPool<byte>.Shared.Return(codeBuf);
            }

            if (dataBuf is not null)
            {
                ArrayPool<byte>.Shared.Return(dataBuf);
            }
        }
    }

    private static string? ReadNullTerminatedAsciiAtRva(
        Stream stream,
        long fileLength,
        ImmutableArray<SectionHeader> sections,
        int sectionCount,
        uint rva,
        Span<byte> scratch)
    {
        if (rva == 0u || !TryRvaToFileOffset(sections, sectionCount, rva, fileLength, out long off))
        {
            return null;
        }

        return ReadNullTerminatedAsciiAtOffset(stream, fileLength, off, scratch);
    }

    private static string? ReadNullTerminatedAsciiAtOffset(
        Stream stream,
        long fileLength,
        long offset,
        Span<byte> scratch)
    {
        if (offset < 0 || offset >= fileLength)
        {
            return null;
        }

        int want = (int)Math.Min(scratch.Length, fileLength - offset);
        int read = ReadSlice(stream, offset, scratch[..want]);
        if (read <= 0)
        {
            return null;
        }

        int end = scratch[..read].IndexOf((byte)0);
        int len = end >= 0 ? end : read;
        if (len == 0)
        {
            return null;
        }

        return Encoding.ASCII.GetString(scratch[..len]);
    }

    private static string NormalizeImphashDllStem(string dllName)
    {
        string lower = FoldAsciiLower(dllName.Trim());
        if (lower.EndsWith(".dll", StringComparison.Ordinal)
            || lower.EndsWith(".ocx", StringComparison.Ordinal)
            || lower.EndsWith(".sys", StringComparison.Ordinal))
        {
            return lower[..^4];
        }

        return lower;
    }

    private static string FoldAsciiLower(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        bool needsFold = false;
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] is >= 'A' and <= 'Z')
            {
                needsFold = true;
                break;
            }
        }

        if (!needsFold)
        {
            return input;
        }

        return string.Create(input.Length, input, static (span, src) =>
        {
            for (int i = 0; i < src.Length; i++)
            {
                char c = src[i];
                span[i] = c is >= 'A' and <= 'Z' ? (char)(c | 0x20) : c;
            }
        });
    }

    private static string ResolveCommonOrdinalName(string dllStem, ushort ordinal)
    {
        if (dllStem.Equals("ws2_32", StringComparison.Ordinal)
            || dllStem.Equals("wsock32", StringComparison.Ordinal))
        {
            return ordinal switch
            {
                1 => "accept",
                2 => "bind",
                3 => "closesocket",
                4 => "connect",
                9 => "htons",
                11 => "inet_addr",
                13 => "listen",
                16 => "recv",
                17 => "recvfrom",
                18 => "select",
                19 => "send",
                20 => "sendto",
                23 => "socket",
                52 => "gethostbyname",
                115 => "WSAStartup",
                116 => "WSACleanup",
                _ => $"ord{ordinal}",
            };
        }

        if (dllStem.Equals("oleaut32", StringComparison.Ordinal))
        {
            return ordinal switch
            {
                2 => "SysAllocString",
                4 => "SysAllocStringLen",
                6 => "SysFreeString",
                7 => "SysStringLen",
                8 => "VariantInit",
                9 => "VariantClear",
                10 => "VariantCopy",
                150 => "SysAllocStringByteLen",
                _ => $"ord{ordinal}",
            };
        }

        return $"ord{ordinal}";
    }

    [SuppressMessage(
        "Security",
        "CA5351:Do Not Use Broken Cryptographic Algorithms",
        Justification = "Standard PE Imphash fingerprint specification requires MD5; not used for cryptographic security.")]
    private static string? ComputeImphashMd5(List<string> imphashEntries)
    {
        if (imphashEntries.Count == 0)
        {
            return null;
        }

        string joined = string.Join(',', imphashEntries);
        byte[] utf8 = Encoding.ASCII.GetBytes(joined);
        Span<byte> digest = stackalloc byte[16];
        _ = MD5.HashData(utf8, digest);
        return Convert.ToHexStringLower(digest);
    }

    private static bool TryClassifyPackerSectionName(string sectionName, out string? packerTag)
    {
        if (sectionName.StartsWith("UPX", StringComparison.OrdinalIgnoreCase)
            || sectionName.StartsWith(".UPX", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "UPX";
            return true;
        }

        if (sectionName.StartsWith(".vmp", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "VMProtect";
            return true;
        }

        if (sectionName.StartsWith(".themida", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "Themida";
            return true;
        }

        if (sectionName.StartsWith(".enigma", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "Enigma";
            return true;
        }

        if (sectionName.StartsWith(".aspack", StringComparison.OrdinalIgnoreCase)
            || sectionName.Equals(".adata", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "ASPack";
            return true;
        }

        if (sectionName.StartsWith(".petite", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "Petite";
            return true;
        }

        if (sectionName.StartsWith(".nsp", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "NsPack";
            return true;
        }

        if (sectionName.StartsWith(".mpress", StringComparison.OrdinalIgnoreCase))
        {
            packerTag = "MPRESS";
            return true;
        }

        packerTag = null;
        return false;
    }

    private static string MapArchitecture(Machine machine) =>
        machine switch
        {
            Machine.Amd64 => "x64",
            Machine.I386 => "x86",
            Machine.Arm64 => "arm64",
            Machine.Arm or Machine.ArmThumb2 => "arm",
            _ => "unknown",
        };

    private static bool TryHasDotNetMetadata(PEReader peReader)
    {
        try
        {
            return peReader.HasMetadata;
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or InvalidOperationException)
        {
            return false;
        }
    }

    private static StaticCapabilityProfile CreateNonPeFallback(
        string sha256Hex,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        long fileLength,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        stopwatch.Stop();
        return new StaticCapabilityProfile(
            Sha256Hex: sha256Hex,
            GuestPathOrArtifactRef: guestPathOrArtifactRef,
            SourceKind: sourceKind,
            FormatKind: StaticArtifactFormatKind.Unknown,
            Architecture: "unknown",
            FileSizeBytes: fileLength,
            MaxCodeOrContentEntropy: 0.0,
            OverlaySizeBytes: 0,
            OverlayEntropy: null,
            ImportCount: 0,
            ExportCount: 0,
            ImphashMd5: null,
            PackerOrRuntimeTag: null,
            StructuralFlags: StaticStructuralAnomalies.None,
            CapabilityBits: StaticCapabilityBits.None,
            Capabilities: [],
            Namespaces: [],
            AttckIds: [],
            MbcIds: [],
            ScanDurationMs: (int)Math.Clamp(stopwatch.ElapsedMilliseconds, 0, int.MaxValue),
            Tier2DisasmUsed: false,
            ScanTruncated: false,
            LinkedProcessId: linkedProcessId,
            LinkedProcessStartKey: linkedProcessStartKey);
    }
}
