using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Core.StaticAnalysis;

/// <summary>
/// Thread-safe, Native AOT-safe public facade for <c>Sandvisor.StaticAnalyzer</c> with a bounded
/// 4,096-entry SHA-256 LRU cache.
/// <para>
/// Supports non-destructive <see cref="SafeFileHandle"/> inspection (via <see cref="RandomAccess"/>),
/// seek-preserving <see cref="Stream"/> inspection, on-disk file inspection, in-memory PE/shellcode/AMSI
/// script inspection, Guest Tag 12 hint synthesis, and zero-guest-string Zone 1 Julius formatting.
/// </para>
/// </summary>
public sealed class StaticIntentAnalyzer
{
    public const int DefaultMaxCacheEntries = 4_096;

    // Files <= 8 MiB receive a full-file SHA-256 digest; larger binaries (e.g., 100+ MiB Go binaries)
    // use a deterministic sampled SHA-256 (2 MiB head + 1 MiB mid + 1 MiB tail + 8-byte length) so
    // analysis stays well within the 50 ms budget without reading huge installers/binaries sequentially.
    private const long MaxFullSha256Bytes = 8L * 1024 * 1024;
    private const int SampleHeadBytes = 2 * 1024 * 1024;
    private const int SampleMidBytes = 1024 * 1024;
    private const int SampleTailBytes = 1024 * 1024;
    private const int HeaderProbeBytes = 4096;
    private const int HashChunkBytes = 64 * 1024;

    private readonly record struct CacheKey(string Sha256Hex, string ExtensionBucket, byte ModeFlags);

    private readonly record struct CacheEntry(CacheKey Key, StaticCapabilityProfile Profile);

    private readonly int _maxCacheEntries;
    private readonly Lock _cacheLock = new();
    private readonly Dictionary<CacheKey, LinkedListNode<CacheEntry>> _cacheMap;
    private readonly LinkedList<CacheEntry> _cacheLru = new();

    public static StaticIntentAnalyzer Shared { get; } = new();

    public StaticIntentAnalyzer(int maxCacheEntries = DefaultMaxCacheEntries)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxCacheEntries);
        _maxCacheEntries = maxCacheEntries;
        _cacheMap = new Dictionary<CacheKey, LinkedListNode<CacheEntry>>(Math.Min(maxCacheEntries, 256));
    }

    public int CachedEntryCount
    {
        get
        {
            lock (_cacheLock)
            {
                return _cacheMap.Count;
            }
        }
    }

    public void ClearCache()
    {
        lock (_cacheLock)
        {
            _cacheMap.Clear();
            _cacheLru.Clear();
        }
    }

    /// <summary>
    /// Analyzes an already-open <see cref="SafeFileHandle"/> non-destructively via
    /// <see cref="RandomAccess"/> without moving the handle's OS file pointer or closing the handle.
    /// </summary>
    public StaticCapabilityProfile AnalyzeHandle(
        SafeFileHandle handle,
        string guestPath,
        StaticArtifactSourceKind sourceKind,
        long? knownLength = null,
        bool allowTier2 = false)
    {
        ArgumentNullException.ThrowIfNull(handle);
        string safeRef = guestPath ?? string.Empty;

        if (handle.IsInvalid || handle.IsClosed)
        {
            return CreateEmptyProfile(string.Empty, safeRef, sourceKind, 0);
        }

        try
        {
            long length = knownLength.HasValue && knownLength.Value >= 0
                ? knownLength.Value
                : RandomAccess.GetLength(handle);
            using var stream = new NonOwningRandomAccessStream(handle, length);
            return AnalyzeSeekableStreamCore(
                stream,
                length,
                safeRef,
                sourceKind,
                allowTier2,
                linkedProcessId: null,
                linkedProcessStartKey: 0);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            return CreateEmptyProfile(string.Empty, safeRef, sourceKind, 0);
        }
    }

    /// <summary>
    /// Analyzes a readable <see cref="Stream"/> and restores <see cref="Stream.Position"/> before returning.
    /// </summary>
    public StaticCapabilityProfile AnalyzeStream(
        Stream stream,
        string guestPath,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2 = false)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead)
        {
            throw new ArgumentException("Static analysis requires a readable stream.", nameof(stream));
        }

        string safeRef = guestPath ?? string.Empty;
        if (!stream.CanSeek)
        {
            byte[] buffered = ReadBoundedNonSeekableStream(stream, PeAndRuntimeStaticAnalyzer.MaxRawScanWindowBytes);
            using var mem = new MemoryStream(buffered, writable: false);
            return AnalyzeSeekableStreamCore(
                mem,
                buffered.Length,
                safeRef,
                sourceKind,
                allowTier2,
                linkedProcessId: null,
                linkedProcessStartKey: 0);
        }

        long originalPosition = stream.Position;
        try
        {
            long fileLength = stream.Length;
            return AnalyzeSeekableStreamCore(
                stream,
                fileLength,
                safeRef,
                sourceKind,
                allowTier2,
                linkedProcessId: null,
                linkedProcessStartKey: 0);
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }

    /// <summary>
    /// Analyzes an on-disk file read-only with shared read/write/delete access.
    /// </summary>
    public StaticCapabilityProfile AnalyzeFile(
        string filePath,
        string guestPath,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2 = false)
    {
        string safeRef = guestPath ?? filePath ?? string.Empty;
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return CreateEmptyProfile(string.Empty, safeRef, sourceKind, 0);
        }

        try
        {
            using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: HeaderProbeBytes,
                FileOptions.None);
            return AnalyzeSeekableStreamCore(
                stream,
                stream.Length,
                safeRef,
                sourceKind,
                allowTier2,
                linkedProcessId: null,
                linkedProcessStartKey: 0);
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or ArgumentException
            or NotSupportedException
            or PathTooLongException)
        {
            return CreateEmptyProfile(string.Empty, safeRef, sourceKind, 0);
        }
    }

    /// <summary>
    /// Analyzes an in-memory capture buffer (unpacked PE, raw shellcode, or AMSI script content).
    /// Automatically enables Tier-2 opcode pattern scanning for <see cref="StaticArtifactSourceKind.MemoryCapturePe"/>
    /// and <see cref="StaticArtifactSourceKind.MemoryCaptureShellcode"/>, and runs the script analyzer
    /// for <see cref="StaticArtifactSourceKind.MemoryCaptureAmsiScript"/>.
    /// </summary>
    /// <param name="bytes">The captured memory.</param>
    /// <param name="artifactRef">Name of the capture.</param>
    /// <param name="sourceKind">What the capture is expected to contain.</param>
    /// <param name="linkedProcessId">The process the memory belongs to.</param>
    /// <param name="linkedProcessStartKey">The start key of that process.</param>
    /// <param name="isRemoteWrite">
    /// The bytes are what one process wrote into another. Only then can they be a table of addresses. Memory that a
    /// program made executable is meant to be code, whatever it looks like.
    /// </param>
    public StaticCapabilityProfile AnalyzeMemoryBytes(
        ReadOnlySpan<byte> bytes,
        string artifactRef,
        StaticArtifactSourceKind sourceKind,
        int? linkedProcessId = null,
        ulong linkedProcessStartKey = 0,
        bool isRemoteWrite = false)
    {
        string safeRef = artifactRef ?? string.Empty;
        if (bytes.IsEmpty)
        {
            return CreateEmptyProfile(string.Empty, safeRef, sourceKind, 0, linkedProcessId, linkedProcessStartKey);
        }

        StaticCapabilityRuleCatalog.EnsureInitialized();
        var stopwatch = Stopwatch.StartNew();
        string sha256Hex = ComputeSpanSha256Hex(bytes);
        string ext = ExtractNormalizedExtension(safeRef);
        bool allowTier2 = sourceKind is StaticArtifactSourceKind.MemoryCapturePe
            or StaticArtifactSourceKind.MemoryCaptureShellcode;

        // Whether the bytes may be read as a table is part of the answer, so both answers are kept apart.
        bool isAddressTable = isRemoteWrite && IsPointerTable(bytes);
        CacheKey cacheKey = BuildCacheKey(sha256Hex, ext, sourceKind, allowTier2, isAddressTable);
        if (TryGetCached(cacheKey, out StaticCapabilityProfile? cached))
        {
            return RebindProfileMetadata(cached, safeRef, sourceKind, linkedProcessId, linkedProcessStartKey);
        }

        StaticCapabilityProfile result;
        if (sourceKind == StaticArtifactSourceKind.MemoryCaptureAmsiScript)
        {
            bool truncated = bytes.Length > PeAndRuntimeStaticAnalyzer.MaxRawScanWindowBytes;
            ReadOnlySpan<byte> window = truncated
                ? bytes[..PeAndRuntimeStaticAnalyzer.MaxRawScanWindowBytes]
                : bytes;
            result = NonPeStaticAnalyzer.AnalyzeScriptBytes(
                window,
                bytes.Length,
                sha256Hex,
                safeRef,
                ext,
                sourceKind,
                stopwatch,
                truncated,
                linkedProcessId,
                linkedProcessStartKey);
        }
        else if (PeAndRuntimeStaticAnalyzer.IsPeMagicPrefix(bytes, bytes.Length))
        {
            byte[] rented = ArrayPool<byte>.Shared.Rent(bytes.Length);
            try
            {
                bytes.CopyTo(rented);
                using var mem = new MemoryStream(rented, 0, bytes.Length, writable: false);
                result = PeAndRuntimeStaticAnalyzer.AnalyzePeStream(
                    mem,
                    bytes.Length,
                    sha256Hex,
                    safeRef,
                    sourceKind,
                    allowTier2,
                    stopwatch,
                    linkedProcessId,
                    linkedProcessStartKey);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }

            // If an in-memory PE capture had stomped/truncated headers causing PEReader fallback to Unknown,
            // fall back cleanly to raw shellcode + Tier-2 scanning so obfuscated/stomped payloads still get analyzed.
            if (result.FormatKind == StaticArtifactFormatKind.Unknown
                && sourceKind is StaticArtifactSourceKind.MemoryCapturePe or StaticArtifactSourceKind.MemoryCaptureShellcode)
            {
                stopwatch.Restart();
                result = AnalyzeRawShellcodeBytes(
                    bytes,
                    sha256Hex,
                    safeRef,
                    sourceKind,
                    stopwatch,
                    linkedProcessId,
                    linkedProcessStartKey,
                    isAddressTable: false);
            }
        }
        else if (sourceKind == StaticArtifactSourceKind.MemoryCaptureShellcode
            || sourceKind == StaticArtifactSourceKind.MemoryCapturePe)
        {
            result = AnalyzeRawShellcodeBytes(
                bytes,
                sha256Hex,
                safeRef,
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey,
                isAddressTable);
        }
        else
        {
            byte[] rented = ArrayPool<byte>.Shared.Rent(bytes.Length);
            try
            {
                bytes.CopyTo(rented);
                using var mem = new MemoryStream(rented, 0, bytes.Length, writable: false);
                result = DispatchStreamAnalysis(
                    mem,
                    bytes.Length,
                    bytes[..Math.Min(bytes.Length, HeaderProbeBytes)],
                    sha256Hex,
                    safeRef,
                    ext,
                    sourceKind,
                    allowTier2,
                    stopwatch,
                    linkedProcessId,
                    linkedProcessStartKey);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        PutCached(cacheKey, result);
        return result;
    }

    /// <summary>
    /// Synthesizes a <see cref="StaticCapabilityProfile"/> from a Guest SVE2 Tag 12 lightweight
    /// PE header/IAT summary without touching Guest files.
    /// </summary>
    public static StaticCapabilityProfile FromGuestTag12Hint(GuestProcessImageSignatureEvent sig)
    {
        ArgumentNullException.ThrowIfNull(sig);

        StaticCapabilityBits bits = sig.StaticCapabilityBits;
        StaticStructuralAnomalies flags = sig.StaticStructuralAnomalies;
        string? runtimeTag = null;

        switch (sig.Marker)
        {
            case PeInstallerRuntimeMarker.Nsis:
                bits |= StaticCapabilityBits.NsisInstaller;
                runtimeTag = "NSIS";
                break;
            case PeInstallerRuntimeMarker.Inno:
                bits |= StaticCapabilityBits.InnoInstaller;
                runtimeTag = "InnoSetup";
                break;
            case PeInstallerRuntimeMarker.Wix:
                bits |= StaticCapabilityBits.WixOrMsiInstaller;
                runtimeTag = "WiX";
                break;
            case PeInstallerRuntimeMarker.Squirrel:
                runtimeTag = "Squirrel";
                break;
            case PeInstallerRuntimeMarker.Go:
                bits |= StaticCapabilityBits.GoRuntime;
                runtimeTag = "Go";
                break;
            case PeInstallerRuntimeMarker.DotNet:
                bits |= StaticCapabilityBits.DotNetApp;
                runtimeTag = "DotNet";
                break;
        }

        StaticArtifactFormatKind formatKind;
        if ((sig.StaticFlags & PeStaticAnomalies.NotPe) != 0)
        {
            formatKind = StaticArtifactFormatKind.Unknown;
        }
        else if ((bits & StaticCapabilityBits.DotNetApp) != 0 || sig.Marker == PeInstallerRuntimeMarker.DotNet)
        {
            formatKind = StaticArtifactFormatKind.PeDotNet;
        }
        else if ((bits & StaticCapabilityBits.GoRuntime) != 0 || sig.Marker == PeInstallerRuntimeMarker.Go)
        {
            formatKind = StaticArtifactFormatKind.PeGo;
        }
        else
        {
            formatKind = StaticArtifactFormatKind.PeNative;
        }

        StaticCapabilityEvaluation synthesized = StaticCapabilityRuleCatalog.SynthesizeFromBitsAndFlags(bits, flags);

        string architecture = sig.ArchitectureCode switch
        {
            1 => "x64",
            2 => "x86",
            3 => "arm64",
            _ => "unknown",
        };
        double maxEntropy = sig.MaxEntropyCenti > 0
            ? Math.Round(Math.Clamp(sig.MaxEntropyCenti, (ushort)0, (ushort)800) / 100.0, 2, MidpointRounding.AwayFromZero)
            : ((flags & StaticStructuralAnomalies.PackedHighEntropy) != 0 ? 7.5 : 0.0);

        return new StaticCapabilityProfile(
            Sha256Hex: sig.AuthentihashSha256Hex ?? string.Empty,
            GuestPathOrArtifactRef: sig.ImagePath ?? string.Empty,
            SourceKind: StaticArtifactSourceKind.GuestLaunchedPeHint,
            FormatKind: formatKind,
            Architecture: architecture,
            FileSizeBytes: Math.Max(0L, sig.FileSizeBytes),
            MaxCodeOrContentEntropy: maxEntropy,
            OverlaySizeBytes: 0,
            OverlayEntropy: null,
            ImportCount: sig.ImportCount,
            ExportCount: 0,
            ImphashMd5: null,
            PackerOrRuntimeTag: runtimeTag,
            StructuralFlags: flags,
            CapabilityBits: synthesized.CapabilityBits,
            Capabilities: synthesized.Hits,
            Namespaces: synthesized.Namespaces,
            AttckIds: synthesized.AttckIds,
            MbcIds: synthesized.MbcIds,
            ScanDurationMs: 0,
            Tier2DisasmUsed: false,
            ScanTruncated: (sig.StaticMetricsFlags & 0x01) != 0,
            LinkedProcessId: sig.ProcessId > 0 ? sig.ProcessId : null,
            LinkedProcessStartKey: sig.ProcessStartKey);
    }

    /// <summary>
    /// Formats a strictly zero-guest-string Zone 1 static intent line for Julius v4 prompts.
    /// Emits exclusively host-authored closed vocabulary tokens (enums, numeric stats, closed
    /// <c>cap:*</c> tags, structural anomaly codes, and validated ATT&amp;CK IDs); zero guest paths,
    /// filenames, or binary strings ever appear in the output.
    /// </summary>
    public static string FormatJuliusStaticIntentLine(StaticCapabilityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var sb = new StringBuilder(256);
        long sizeKb = profile.FileSizeBytes > 0 ? Math.Max(1L, (profile.FileSizeBytes + 512L) / 1024L) : 0L;
        double safeEntropy = double.IsFinite(profile.MaxCodeOrContentEntropy)
            ? Math.Clamp(profile.MaxCodeOrContentEntropy, 0.0, 8.0)
            : 0.0;

        sb.Append("- src=").Append(MapSourceKindToken(profile.SourceKind));
        sb.Append(" fmt=").Append(MapFormatKindToken(profile.FormatKind));
        sb.Append(" arch=").Append(SanitizeArchToken(profile.Architecture));
        sb.Append(" size_kb=").Append(sizeKb.ToString(CultureInfo.InvariantCulture));
        sb.Append(" ent=").Append(safeEntropy.ToString("F1", CultureInfo.InvariantCulture));

        if (profile.FormatKind is StaticArtifactFormatKind.PeNative
            or StaticArtifactFormatKind.PeDotNet
            or StaticArtifactFormatKind.PeGo)
        {
            sb.Append(" imp=").Append(Math.Max(0, profile.ImportCount).ToString(CultureInfo.InvariantCulture));
        }

        sb.Append(" high_spec=").Append(profile.HasHighSpecificityMaliciousPrimitive ? '1' : '0');
        if (profile.Tier2DisasmUsed)
        {
            sb.Append(" tier2=1");
        }

        string? safeRuntime = SanitizeAllowedRuntimeTag(profile.PackerOrRuntimeTag);
        if (safeRuntime is not null)
        {
            sb.Append(" rt=").Append(safeRuntime);
        }

        if (profile.LinkedProcessId is > 0 and int pid)
        {
            sb.Append(" pid=").Append(pid.ToString(CultureInfo.InvariantCulture));
        }

        AppendCompactStructuralTokens(sb, profile.StructuralFlags);

        IReadOnlyList<string> capTags = StaticCapabilityProfile.FormatCompactCapabilityTags(
            profile.CapabilityBits,
            profile.StructuralFlags,
            maxTags: 6);
        if (capTags.Count > 0)
        {
            sb.Append(" caps=");
            for (int i = 0; i < capTags.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append(',');
                }

                sb.Append(capTags[i]);
            }
        }

        if (profile.AttckIds is { Count: > 0 } attck)
        {
            int written = 0;
            for (int i = 0; i < attck.Count && written < 4; i++)
            {
                string id = attck[i];
                if (!IsValidAttckId(id))
                {
                    continue;
                }

                sb.Append(written == 0 ? " attck=" : ",");
                sb.Append(id);
                written++;
            }
        }

        return sb.ToString();
    }

    private StaticCapabilityProfile AnalyzeSeekableStreamCore(
        Stream stream,
        long fileLength,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        if (fileLength <= 0)
        {
            return CreateEmptyProfile(string.Empty, guestPathOrArtifactRef, sourceKind, 0, linkedProcessId, linkedProcessStartKey);
        }

        StaticCapabilityRuleCatalog.EnsureInitialized();
        var stopwatch = Stopwatch.StartNew();
        string sha256Hex = ComputeBoundedStreamSha256Hex(stream, fileLength);
        string ext = ExtractNormalizedExtension(guestPathOrArtifactRef);
        bool effectiveAllowTier2 = allowTier2
            || sourceKind is StaticArtifactSourceKind.MemoryCapturePe or StaticArtifactSourceKind.MemoryCaptureShellcode;

        CacheKey cacheKey = BuildCacheKey(sha256Hex, ext, sourceKind, effectiveAllowTier2);
        if (TryGetCached(cacheKey, out StaticCapabilityProfile? cached))
        {
            return RebindProfileMetadata(cached, guestPathOrArtifactRef, sourceKind, linkedProcessId, linkedProcessStartKey);
        }

        int probeLen = (int)Math.Min(HeaderProbeBytes, fileLength);
        byte[] probeBuf = ArrayPool<byte>.Shared.Rent(probeLen);
        StaticCapabilityProfile result;
        try
        {
            int read = PeAndRuntimeStaticAnalyzer.ReadSlice(stream, 0, probeBuf.AsSpan(0, probeLen));
            result = DispatchStreamAnalysis(
                stream,
                fileLength,
                probeBuf.AsSpan(0, read),
                sha256Hex,
                guestPathOrArtifactRef,
                ext,
                sourceKind,
                effectiveAllowTier2,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(probeBuf);
        }

        PutCached(cacheKey, result);
        return result;
    }

    private static StaticCapabilityProfile DispatchStreamAnalysis(
        Stream stream,
        long fileLength,
        ReadOnlySpan<byte> prefix,
        string sha256Hex,
        string guestPathOrArtifactRef,
        string normalizedExt,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        // 1. Explicit AMSI script capture always uses the script analyzer.
        if (sourceKind == StaticArtifactSourceKind.MemoryCaptureAmsiScript)
        {
            return NonPeStaticAnalyzer.AnalyzeScript(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                normalizedExt,
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        // 2. Magic-byte format detection (resilient against spoofed extensions).
        //    If a file prepends a fake 68-byte MZ...PE\0\0 stub to an HTA/BAT/script polyglot
        //    whose headers fail PEReader validation (returning FormatKind.Unknown), fall through
        //    so script/LNK/OOXML/raw scanning still analyzes the payload.
        if (PeAndRuntimeStaticAnalyzer.IsPeMagicPrefix(stream, prefix, fileLength))
        {
            StaticCapabilityProfile peProfile = PeAndRuntimeStaticAnalyzer.AnalyzePeStream(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                sourceKind,
                allowTier2,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
            if (peProfile.FormatKind != StaticArtifactFormatKind.Unknown
                || peProfile.Tier2DisasmUsed
                || peProfile.Capabilities.Count > 0)
            {
                return peProfile;
            }

            // CreateNonPeFallback stops stopwatch when PE header parsing fails; resume it so fallback
            // analyzers (LNK, OOXML, script, raw shellcode) retain their wall-clock cutoff budget.
            stopwatch.Start();
        }

        if (sourceKind == StaticArtifactSourceKind.MemoryCaptureShellcode)
        {
            int cap = (int)Math.Min(fileLength, Tier2OpcodePatternScanner.MaxEligibleFileSizeBytes);
            byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Max(1, cap));
            try
            {
                int read = PeAndRuntimeStaticAnalyzer.ReadSlice(stream, 0, buf.AsSpan(0, cap));
                return AnalyzeRawShellcodeBytes(
                    buf.AsSpan(0, read),
                    sha256Hex,
                    guestPathOrArtifactRef,
                    sourceKind,
                    stopwatch,
                    linkedProcessId,
                    linkedProcessStartKey,
                    isAddressTable: false);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }

        if (ShellLinkParser.IsShellLink(prefix) || normalizedExt.Equals(".lnk", StringComparison.Ordinal))
        {
            return NonPeStaticAnalyzer.AnalyzeLnk(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        if (NonPeStaticAnalyzer.IsZipMagic(prefix)
            && (NonPeStaticAnalyzer.IsOoxmlExtension(normalizedExt)
                || normalizedExt is ".doc" or ".xls" or ".ppt"
                || prefix.IndexOf("[Content_Types].xml"u8) >= 0))
        {
            return NonPeStaticAnalyzer.AnalyzeOoxml(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        if (NonPeStaticAnalyzer.IsPdfMagic(prefix) || normalizedExt.Equals(".pdf", StringComparison.Ordinal))
        {
            return NonPeStaticAnalyzer.AnalyzeBoundedMagicContainer(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                StaticArtifactFormatKind.PdfDocument,
                "PDF",
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        if (NonPeStaticAnalyzer.IsRtfMagic(prefix) || normalizedExt.Equals(".rtf", StringComparison.Ordinal))
        {
            return NonPeStaticAnalyzer.AnalyzeBoundedMagicContainer(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                StaticArtifactFormatKind.OfficeDocument,
                "RTF",
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        if (NonPeStaticAnalyzer.IsOleCompoundMagic(prefix)
            || normalizedExt is ".msi" or ".msp" or ".mst")
        {
            bool isMsi = normalizedExt is ".msi" or ".msp" or ".mst";
            return NonPeStaticAnalyzer.AnalyzeBoundedMagicContainer(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                isMsi ? StaticArtifactFormatKind.MsiPackage : StaticArtifactFormatKind.OfficeDocument,
                isMsi ? "MSI" : "OLE",
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        // 3. Extension-based or content-heuristic script detection.
        if (NonPeStaticAnalyzer.IsScriptExtension(normalizedExt) || LooksLikeScriptText(prefix))
        {
            return NonPeStaticAnalyzer.AnalyzeScript(
                stream,
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                normalizedExt,
                sourceKind,
                stopwatch,
                linkedProcessId,
                linkedProcessStartKey);
        }

        // 4. Generic bounded raw scan fallback (entropy + literal matcher + embedded PE check).
        return AnalyzeUnknownRawStream(
            stream,
            fileLength,
            sha256Hex,
            guestPathOrArtifactRef,
            sourceKind,
            stopwatch,
            linkedProcessId,
            linkedProcessStartKey);
    }

    /// <summary>
    /// Whether the bytes are nothing but addresses inside loaded libraries, such as the import table that a launcher
    /// fills in for the process it starts. Read as instructions, addresses form decoding loops by chance.
    /// </summary>
    /// <remarks>
    /// Code that was written for it can still take this shape, with at most four free bytes in every eight. The
    /// write or the mapping that placed it is reported either way, and so is every other finding about the bytes.
    /// </remarks>
    private static bool IsPointerTable(ReadOnlySpan<byte> bytes)
    {
        // Windows normally loads 64-bit libraries between 0x7FF0_0000_0000 and 0x7FFF_FFFF_FFFF.
        const uint LowestLibraryUpperHalf = 0x7FF0u;
        const uint HighestLibraryUpperHalf = 0x7FFFu;
        if (bytes.Length < 2 * sizeof(ulong) || bytes.Length % sizeof(ulong) != 0)
        {
            return false;
        }

        uint sharedUpperHalf = 0u;
        for (int offset = 0; offset < bytes.Length; offset += sizeof(ulong))
        {
            ulong address = BinaryPrimitives.ReadUInt64LittleEndian(bytes[offset..]);
            if (address == 0ul)
            {
                continue;
            }

            uint upperHalf = (uint)(address >> 32);
            if (upperHalf is < LowestLibraryUpperHalf or > HighestLibraryUpperHalf
                || (sharedUpperHalf != 0u && upperHalf != sharedUpperHalf))
            {
                return false;
            }

            sharedUpperHalf = upperHalf;
        }

        return sharedUpperHalf != 0u;
    }

    private static StaticCapabilityProfile AnalyzeRawShellcodeBytes(
        ReadOnlySpan<byte> bytes,
        string sha256Hex,
        string artifactRef,
        StaticArtifactSourceKind sourceKind,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey,
        bool isAddressTable)
    {
        bool truncated = bytes.Length > Tier2OpcodePatternScanner.MaxCodeScanBytes;
        var evidence = new StaticEvidenceAccumulator
        {
            Facts = StaticFactFlags.FormatIsShellcode,
            ExplicitCapabilityBits = StaticCapabilityBits.MemoryExecution,
        };

        ReadOnlySpan<byte> scanSlice = bytes.Length > PeAndRuntimeStaticAnalyzer.MaxRawScanWindowBytes
            ? bytes[..PeAndRuntimeStaticAnalyzer.MaxRawScanWindowBytes]
            : bytes;

        double entropy = PeAndRuntimeStaticAnalyzer.ComputeEntropy(scanSlice);
        StaticCapabilityRuleCatalog.RawLiteralMatcher.Scan(scanSlice, evidence.RawLiteralBitsSpan);

        if (PeAndRuntimeStaticAnalyzer.ContainsEmbeddedPeHeader(scanSlice, startOffset: 0))
        {
            evidence.Facts |= StaticFactFlags.EmbeddedPeDetected;
        }

        bool tier2Used = false;
        if (bytes.Length <= Tier2OpcodePatternScanner.MaxEligibleFileSizeBytes && !isAddressTable)
        {
            tier2Used = true;
            int remainingMs = Math.Max(1, PeAndRuntimeStaticAnalyzer.MaxScanBudgetMs - (int)stopwatch.ElapsedMilliseconds);
            StaticStructuralAnomalies tier2Flags = Tier2OpcodePatternScanner.Scan(
                scanSlice,
                ReadOnlySpan<byte>.Empty,
                stopwatch,
                remainingMs,
                out bool tier2Truncated);
            evidence.StructuralFlags |= tier2Flags;
            truncated |= tier2Truncated;
        }

        StaticCapabilityEvaluation eval = StaticCapabilityRuleCatalog.Evaluate(evidence);
        StaticStructuralAnomalies finalFlags = evidence.StructuralFlags | eval.AddedStructuralFlags;
        stopwatch.Stop();

        return new StaticCapabilityProfile(
            Sha256Hex: sha256Hex,
            GuestPathOrArtifactRef: artifactRef,
            SourceKind: sourceKind,
            FormatKind: StaticArtifactFormatKind.RawShellcode,
            Architecture: "shellcode",
            FileSizeBytes: bytes.Length,
            MaxCodeOrContentEntropy: Math.Round(entropy, 3, MidpointRounding.AwayFromZero),
            OverlaySizeBytes: 0,
            OverlayEntropy: null,
            ImportCount: 0,
            ExportCount: 0,
            ImphashMd5: null,
            PackerOrRuntimeTag: "Shellcode",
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

    private static StaticCapabilityProfile AnalyzeUnknownRawStream(
        Stream stream,
        long fileLength,
        string sha256Hex,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        bool truncated = fileLength > NonPeStaticAnalyzer.MaxMagicScanBytes;
        int scanLen = (int)Math.Min(fileLength, NonPeStaticAnalyzer.MaxMagicScanBytes);
        var evidence = new StaticEvidenceAccumulator();
        Span<int> counts = stackalloc int[256];
        long totalRead = 0;

        byte[] buf = ArrayPool<byte>.Shared.Rent(HashChunkBytes);
        try
        {
            ByteAhoCorasickMatcher matcher = StaticCapabilityRuleCatalog.RawLiteralMatcher;
            int state = 0;
            long pos = 0;
            int remaining = scanLen;

            while (remaining > 0)
            {
                if (stopwatch.ElapsedMilliseconds >= PeAndRuntimeStaticAnalyzer.MaxScanBudgetMs)
                {
                    truncated = true;
                    break;
                }

                int want = Math.Min(remaining, buf.Length);
                int read = PeAndRuntimeStaticAnalyzer.ReadSlice(stream, pos, buf.AsSpan(0, want));
                if (read <= 0)
                {
                    break;
                }

                ReadOnlySpan<byte> slice = buf.AsSpan(0, read);
                state = matcher.ScanChunk(slice, state, evidence.RawLiteralBitsSpan, out _);
                for (int i = 0; i < read; i++)
                {
                    counts[slice[i]]++;
                }

                totalRead += read;
                pos += read;
                remaining -= read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }

        double entropy = PeAndRuntimeStaticAnalyzer.ComputeEntropyFromCounts(counts, totalRead);
        StaticCapabilityEvaluation eval = StaticCapabilityRuleCatalog.Evaluate(evidence);
        StaticStructuralAnomalies finalFlags = evidence.StructuralFlags | eval.AddedStructuralFlags;
        stopwatch.Stop();

        return new StaticCapabilityProfile(
            Sha256Hex: sha256Hex,
            GuestPathOrArtifactRef: guestPathOrArtifactRef,
            SourceKind: sourceKind,
            FormatKind: StaticArtifactFormatKind.Unknown,
            Architecture: "unknown",
            FileSizeBytes: fileLength,
            MaxCodeOrContentEntropy: Math.Round(entropy, 3, MidpointRounding.AwayFromZero),
            OverlaySizeBytes: 0,
            OverlayEntropy: null,
            ImportCount: 0,
            ExportCount: 0,
            ImphashMd5: null,
            PackerOrRuntimeTag: null,
            StructuralFlags: finalFlags,
            CapabilityBits: eval.CapabilityBits,
            Capabilities: eval.Hits,
            Namespaces: eval.Namespaces,
            AttckIds: eval.AttckIds,
            MbcIds: eval.MbcIds,
            ScanDurationMs: (int)Math.Clamp(stopwatch.ElapsedMilliseconds, 0, int.MaxValue),
            Tier2DisasmUsed: false,
            ScanTruncated: truncated,
            LinkedProcessId: linkedProcessId,
            LinkedProcessStartKey: linkedProcessStartKey);
    }

    private bool TryGetCached(CacheKey key, [NotNullWhen(true)] out StaticCapabilityProfile? profile)
    {
        lock (_cacheLock)
        {
            if (_cacheMap.TryGetValue(key, out LinkedListNode<CacheEntry>? node))
            {
                _cacheLru.Remove(node);
                _cacheLru.AddFirst(node);
                profile = node.Value.Profile;
                return true;
            }
        }

        profile = null;
        return false;
    }

    private void PutCached(CacheKey key, StaticCapabilityProfile profile)
    {
        if (string.IsNullOrEmpty(key.Sha256Hex))
        {
            return;
        }

        lock (_cacheLock)
        {
            if (_cacheMap.TryGetValue(key, out LinkedListNode<CacheEntry>? existing))
            {
                _cacheLru.Remove(existing);
                existing.Value = new CacheEntry(key, profile);
                _cacheLru.AddFirst(existing);
                return;
            }

            if (_cacheMap.Count >= _maxCacheEntries && _cacheLru.Last is { } lruTail)
            {
                _cacheLru.RemoveLast();
                _cacheMap.Remove(lruTail.Value.Key);
            }

            var node = new LinkedListNode<CacheEntry>(new CacheEntry(key, profile));
            _cacheLru.AddFirst(node);
            _cacheMap[key] = node;
        }
    }

    private static CacheKey BuildCacheKey(
        string sha256Hex,
        string normalizedExt,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2,
        bool isAddressTable = false)
    {
        byte modeFlags = 0;
        if (allowTier2)
        {
            modeFlags |= 1;
        }

        if (sourceKind == StaticArtifactSourceKind.MemoryCaptureShellcode)
        {
            modeFlags |= 2;
        }

        if (sourceKind == StaticArtifactSourceKind.MemoryCaptureAmsiScript)
        {
            modeFlags |= 4;
        }

        if (isAddressTable)
        {
            modeFlags |= 8;
        }

        return new CacheKey(sha256Hex, normalizedExt, modeFlags);
    }

    private static StaticCapabilityProfile RebindProfileMetadata(
        StaticCapabilityProfile cached,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        if (cached.GuestPathOrArtifactRef.Equals(guestPathOrArtifactRef, StringComparison.Ordinal)
            && cached.SourceKind == sourceKind
            && cached.LinkedProcessId == linkedProcessId
            && cached.LinkedProcessStartKey == linkedProcessStartKey)
        {
            return cached;
        }

        return cached with
        {
            GuestPathOrArtifactRef = guestPathOrArtifactRef,
            SourceKind = sourceKind,
            LinkedProcessId = linkedProcessId,
            LinkedProcessStartKey = linkedProcessStartKey,
        };
    }

    private static string ComputeSpanSha256Hex(ReadOnlySpan<byte> bytes)
    {
        Span<byte> digest = stackalloc byte[32];
        _ = SHA256.HashData(bytes, digest);
        return Convert.ToHexStringLower(digest);
    }

    private static string ComputeBoundedStreamSha256Hex(Stream stream, long fileLength)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = ArrayPool<byte>.Shared.Rent(HashChunkBytes);
        try
        {
            if (fileLength <= MaxFullSha256Bytes)
            {
                AppendStreamRangeToHash(stream, 0, fileLength, hasher, buf);
            }
            else
            {
                // Sampled deterministic digest for multi-tens-of-MiB binaries (< 2 ms).
                AppendStreamRangeToHash(stream, 0, SampleHeadBytes, hasher, buf);
                long midStart = Math.Max(SampleHeadBytes, (fileLength / 2) - (SampleMidBytes / 2));
                AppendStreamRangeToHash(stream, midStart, SampleMidBytes, hasher, buf);
                long tailStart = Math.Max(0L, fileLength - SampleTailBytes);
                AppendStreamRangeToHash(stream, tailStart, SampleTailBytes, hasher, buf);

                Span<byte> lenBytes = stackalloc byte[8];
                BinaryPrimitives.WriteInt64LittleEndian(lenBytes, fileLength);
                hasher.AppendData(lenBytes);
            }

            Span<byte> digest = stackalloc byte[32];
            _ = hasher.GetCurrentHash(digest);
            return Convert.ToHexStringLower(digest);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static void AppendStreamRangeToHash(
        Stream stream,
        long startOffset,
        long byteCount,
        IncrementalHash hasher,
        byte[] buffer)
    {
        long pos = startOffset;
        long remaining = byteCount;
        while (remaining > 0)
        {
            int want = (int)Math.Min(remaining, buffer.Length);
            int read = PeAndRuntimeStaticAnalyzer.ReadSlice(stream, pos, buffer.AsSpan(0, want));
            if (read <= 0)
            {
                break;
            }

            hasher.AppendData(buffer, 0, read);
            pos += read;
            remaining -= read;
        }
    }

    private static byte[] ReadBoundedNonSeekableStream(Stream stream, int maxBytes)
    {
        using var ms = new MemoryStream(Math.Min(maxBytes, 64 * 1024));
        byte[] buf = ArrayPool<byte>.Shared.Rent(HashChunkBytes);
        try
        {
            int remaining = maxBytes;
            while (remaining > 0)
            {
                int want = Math.Min(remaining, buf.Length);
                int read = stream.Read(buf, 0, want);
                if (read <= 0)
                {
                    break;
                }

                ms.Write(buf, 0, read);
                remaining -= read;
            }

            return ms.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static bool LooksLikeScriptText(ReadOnlySpan<byte> prefix)
    {
        if (prefix.Length < 12)
        {
            return false;
        }

        int printable = 0;
        int checkLen = Math.Min(prefix.Length, 512);
        for (int i = 0; i < checkLen; i++)
        {
            byte b = prefix[i];
            if (b is (>= 0x20 and <= 0x7E) or (byte)'\r' or (byte)'\n' or (byte)'\t')
            {
                printable++;
            }
        }

        if (((double)printable / checkLen) < 0.85)
        {
            return false;
        }

        string sample = Encoding.ASCII.GetString(prefix[..checkLen]);
        return sample.Contains("powershell", StringComparison.OrdinalIgnoreCase)
            || sample.Contains("Invoke-Expression", StringComparison.OrdinalIgnoreCase)
            || sample.Contains("WScript.Shell", StringComparison.OrdinalIgnoreCase)
            || sample.Contains("CreateObject(", StringComparison.OrdinalIgnoreCase)
            || sample.Contains("ActiveXObject", StringComparison.OrdinalIgnoreCase)
            || sample.Contains("@echo off", StringComparison.OrdinalIgnoreCase)
            || sample.Contains("<script", StringComparison.OrdinalIgnoreCase)
            || sample.Contains("<hta:application", StringComparison.OrdinalIgnoreCase);
    }

    private static string ExtractNormalizedExtension(string pathOrRef)
    {
        if (string.IsNullOrWhiteSpace(pathOrRef))
        {
            return string.Empty;
        }

        int lastDot = pathOrRef.LastIndexOf('.');
        int lastSep = Math.Max(pathOrRef.LastIndexOf('\\'), pathOrRef.LastIndexOf('/'));
        if (lastDot <= lastSep || lastDot >= pathOrRef.Length - 1)
        {
            return string.Empty;
        }

        int extLen = pathOrRef.Length - lastDot;
        if (extLen > 12)
        {
            return string.Empty;
        }

        return string.Create(extLen, pathOrRef.AsSpan(lastDot, extLen), static (dest, src) =>
        {
            for (int i = 0; i < src.Length; i++)
            {
                char c = src[i];
                dest[i] = c is >= 'A' and <= 'Z' ? (char)(c | 0x20) : c;
            }
        });
    }

    private static StaticCapabilityProfile CreateEmptyProfile(
        string sha256Hex,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        long fileSizeBytes,
        int? linkedProcessId = null,
        ulong linkedProcessStartKey = 0) =>
        new(
            Sha256Hex: sha256Hex,
            GuestPathOrArtifactRef: guestPathOrArtifactRef,
            SourceKind: sourceKind,
            FormatKind: StaticArtifactFormatKind.Unknown,
            Architecture: "unknown",
            FileSizeBytes: Math.Max(0L, fileSizeBytes),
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
            ScanDurationMs: 0,
            Tier2DisasmUsed: false,
            ScanTruncated: false,
            LinkedProcessId: linkedProcessId,
            LinkedProcessStartKey: linkedProcessStartKey);

    private static string MapSourceKindToken(StaticArtifactSourceKind kind) =>
        kind switch
        {
            StaticArtifactSourceKind.PreLaunchMapped => "pre_mapped",
            StaticArtifactSourceKind.PreLaunchCopied => "pre_copied",
            StaticArtifactSourceKind.RuntimeCopied => "rt_copied",
            StaticArtifactSourceKind.MemoryCapturePe => "mem_pe",
            StaticArtifactSourceKind.MemoryCaptureShellcode => "mem_shellcode",
            StaticArtifactSourceKind.MemoryCaptureAmsiScript => "mem_amsi",
            StaticArtifactSourceKind.OfflineDiskDrop => "disk_drop",
            StaticArtifactSourceKind.GuestLaunchedPeHint => "tag12_hint",
            _ => "unknown",
        };

    private static string MapFormatKindToken(StaticArtifactFormatKind kind) =>
        kind switch
        {
            StaticArtifactFormatKind.PeNative => "pe_native",
            StaticArtifactFormatKind.PeDotNet => "pe_dotnet",
            StaticArtifactFormatKind.PeGo => "pe_go",
            StaticArtifactFormatKind.RawShellcode => "shellcode",
            StaticArtifactFormatKind.PowerShell => "ps1",
            StaticArtifactFormatKind.Batch => "bat",
            StaticArtifactFormatKind.VbScript => "vbs",
            StaticArtifactFormatKind.JScript => "js",
            StaticArtifactFormatKind.HtaWsf => "hta",
            StaticArtifactFormatKind.LnkShortcut => "lnk",
            StaticArtifactFormatKind.MsiPackage => "msi",
            StaticArtifactFormatKind.OfficeDocument => "office",
            StaticArtifactFormatKind.PdfDocument => "pdf",
            _ => "unknown",
        };

    private static string SanitizeArchToken(string? arch) =>
        arch switch
        {
            "x64" or "x86" or "arm64" or "arm" or "script" or "lnk" or "ooxml" or "shellcode" => arch,
            "PDF" => "pdf",
            "RTF" => "rtf",
            "MSI" => "msi",
            "OLE" => "ole",
            _ => "unknown",
        };

    private static string? SanitizeAllowedRuntimeTag(string? tag) =>
        tag switch
        {
            "UPX" or "VMProtect" or "Themida" or "Enigma" or "ASPack" or "Petite"
                or "NsPack" or "MPRESS" or "NSIS" or "InnoSetup" or "WiX" or "Squirrel"
                or "Go" or "DotNet" or "PyInstaller" or "AutoIt" or "OOXML" or "PDF"
                or "RTF" or "MSI" or "OLE" or "LNK" or "Shellcode" => tag,
            _ => null,
        };

    private static void AppendCompactStructuralTokens(StringBuilder sb, StaticStructuralAnomalies flags)
    {
        if (flags == StaticStructuralAnomalies.None)
        {
            return;
        }

        int written = 0;

        void Add(StaticStructuralAnomalies bit, string token)
        {
            if ((flags & bit) != 0 && written < 6)
            {
                sb.Append(written == 0 ? " anom=" : ",");
                sb.Append(token);
                written++;
            }
        }

        Add(StaticStructuralAnomalies.Tier2DirectSyscall, "t2_syscall");
        Add(StaticStructuralAnomalies.Tier2PebAccess, "t2_peb");
        Add(StaticStructuralAnomalies.Tier2ApiHashLoop, "t2_apihash");
        Add(StaticStructuralAnomalies.Tier2NzxorLoop, "t2_nzxor");
        Add(StaticStructuralAnomalies.Tier2StackStrings, "t2_stackstr");
        Add(StaticStructuralAnomalies.Tier2AntiDebugInsn, "t2_antidebug");
        Add(StaticStructuralAnomalies.Tier2CryptoOrSocketImmediates, "t2_crypto");
        Add(StaticStructuralAnomalies.ScriptAmsiOrEtwBypass, "amsi_bypass");
        Add(StaticStructuralAnomalies.ScriptEncodedObfuscated, "enc_script");
        Add(StaticStructuralAnomalies.LnkIconMasquerade, "lnk_icon_masq");
        Add(StaticStructuralAnomalies.LnkHiddenWindow, "lnk_hidden");
        Add(StaticStructuralAnomalies.LnkTrailingOverlay, "lnk_overlay");
        Add(StaticStructuralAnomalies.OfficeMacroPresent, "office_macro");
        Add(StaticStructuralAnomalies.OfficeExternalTemplate, "office_ext_tpl");
        Add(StaticStructuralAnomalies.PdfJsOrLaunchAction, "pdf_active");
        Add(StaticStructuralAnomalies.MsiScriptCustomAction, "msi_script_ca");
        Add(StaticStructuralAnomalies.RwxSection, "rwx_sec");
        Add(StaticStructuralAnomalies.PackedHighEntropy, "packed_ent");
        Add(StaticStructuralAnomalies.SuspiciousSectionName, "packer_sec");
        Add(StaticStructuralAnomalies.SparseImports, "sparse_imp");
        Add(StaticStructuralAnomalies.TlsCallbacks, "tls_cb");
        Add(StaticStructuralAnomalies.RichHeaderAnomaly, "rich_anom");
        Add(StaticStructuralAnomalies.DotNetObfuscatedNames, "dotnet_obf");
        Add(StaticStructuralAnomalies.LargeHighEntropyOverlay, "hi_ent_overlay");
    }

    private static bool IsValidAttckId(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length is not (5 or 9) || id[0] != 'T')
        {
            return false;
        }

        for (int i = 1; i <= 4; i++)
        {
            if (id[i] is < '0' or > '9')
            {
                return false;
            }
        }

        if (id.Length == 5)
        {
            return true;
        }

        return id[5] == '.'
            && id[6] is >= '0' and <= '9'
            && id[7] is >= '0' and <= '9'
            && id[8] is >= '0' and <= '9';
    }

    /// <summary>
    /// Non-owning read-only <see cref="Stream"/> backed strictly by
    /// <see cref="RandomAccess.Read(SafeFileHandle, Span{byte}, long)"/> so caller-owned handles
    /// are never closed and their OS file pointer is never mutated.
    /// </summary>
    private sealed class NonOwningRandomAccessStream(SafeFileHandle handle, long length) : Stream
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
