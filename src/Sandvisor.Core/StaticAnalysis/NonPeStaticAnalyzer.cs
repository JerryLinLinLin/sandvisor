using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Sandvisor.Core.StaticAnalysis;

/// <summary>
/// Pure .NET 10, zero-NuGet, Native AOT-safe static intent analyzer for non-PE Windows attack surfaces:
/// scripts (PowerShell, Batch, VBScript, JScript, HTA/WSF, and raw AMSI buffers), MS-SHLLINK <c>.lnk</c>
/// shortcuts, bomb-proof OOXML containers, and zero-parser bounded magic/byte scans for MSI, RTF, and PDF.
/// </summary>
public static partial class NonPeStaticAnalyzer
{
    public const int MaxLnkFileBytes = 1024 * 1024;
    public const int MaxZipEntries = 256;
    public const int MaxEntryDecompressedBytes = 2 * 1024 * 1024;
    public const int MaxTotalDecompressedBytes = 4 * 1024 * 1024;
    public const int MaxCompressionRatio = 100;
    public const int MaxMagicScanBytes = 2 * 1024 * 1024;
    public const int MaxScriptRegexWindowBytes = 256 * 1024;
    public const int MaxLnkTrailingThresholdBytes = 4096;

    private const uint ShellLinkHeaderSize = 0x0000004Cu;
    private const uint LnkFlagHasTargetIdList = 0x00000001u;
    private const uint LnkFlagHasLinkInfo = 0x00000002u;
    private const uint LnkFlagHasName = 0x00000004u;
    private const uint LnkFlagHasRelativePath = 0x00000008u;
    private const uint LnkFlagHasWorkingDir = 0x00000010u;
    private const uint LnkFlagHasArguments = 0x00000020u;
    private const uint LnkFlagHasIconLocation = 0x00000040u;
    private const uint LnkFlagIsUnicode = 0x00000080u;
    private const uint LnkExtraEnvVarSignature = 0xA0000001u;
    private const uint LnkExtraIconEnvSignature = 0xA0000007u;
    private const int MaxLnkExtraBlocks = 64;

    private static ReadOnlySpan<byte> ShellLinkClsid =>
    [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ];

    private static ReadOnlySpan<byte> PdfMagic => "%PDF-"u8;
    private static ReadOnlySpan<byte> RtfMagic => "{\\rtf"u8;
    private static ReadOnlySpan<byte> ZipMagic => [0x50, 0x4B, 0x03, 0x04];
    private static ReadOnlySpan<byte> OleCompoundMagic => [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

    private enum NonPeTokenId : int
    {
        PdfJavaScript = 0,
        PdfJsShort = 1,
        PdfOpenAction = 2,
        PdfAdditionalAction = 3,
        PdfLaunch = 4,
        PdfEmbeddedFile = 5,
        RtfObjData = 6,
        RtfObjUpdate = 7,
        RtfObjAutoLink = 8,
        RtfEquationClsid = 9,
        RtfEquationClass = 10,
        RtfOleHexMagic = 11,
        MsiCustomAction = 12,
        MsiScriptVbs = 13,
        MsiScriptJs = 14,
        MsiScriptPs = 15,
        MsiScriptCmd = 16,
        MsiScriptWscript = 17,
        MsiScriptMshta = 18,
        MsiScriptRundll = 19,
        OoxmlDdeAuto = 20,
        OoxmlExternalTarget = 21,
        OoxmlVbaAutoExec = 22,
        Count = 23,
    }

    private static readonly Lazy<ByteAhoCorasickMatcher> s_nonPeMagicMatcher = new(BuildNonPeMagicMatcher);

    private static readonly string[] s_lolBinTargets =
    [
        "powershell.exe",
        "powershell",
        "pwsh.exe",
        "pwsh",
        "cmd.exe",
        "%comspec%",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "msiexec.exe",
        "forfiles.exe",
        "conhost.exe",
        "bash.exe",
        "wsl.exe",
    ];

    private static readonly string[] s_masqueradeIconIndicators =
    [
        "shell32.dll",
        "imageres.dll",
        "explorer.exe",
        "wordicon.exe",
        "xlicons.exe",
        "pptico.exe",
        "acrord32.exe",
        "msedge.exe",
        "notepad.exe",
        ".pdf",
        ".doc",
        ".xls",
        ".ppt",
        ".txt",
        ".ico",
        ".png",
        ".jpg",
    ];

    private static readonly string[] s_doubleExtensionDisguises =
    [
        ".pdf.lnk",
        ".doc.lnk",
        ".docx.lnk",
        ".xls.lnk",
        ".xlsx.lnk",
        ".ppt.lnk",
        ".pptx.lnk",
        ".txt.lnk",
        ".jpg.lnk",
        ".png.lnk",
    ];

    // Linear-time NonBacktracking source-generated regexes (100% ReDoS-proof & Native AOT safe).
    [GeneratedRegex(
        @"(?:-e(?:nc(?:odedcommand)?)?|/e(?:nc)?)\s+[A-Za-z0-9+/=]{24,}|FromBase64String|IO\.Compression\.(?:GZipStream|DeflateStream)",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex EncodedScriptRegex();

    [GeneratedRegex(
        @"AmsiUtils|amsiInitFailed|AmsiScanBuffer|AmsiInitialize|amsiContext|EtwEventWrite|NtTraceEvent|System\.Management\.Automation\.Amsi",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex AmsiEtwBypassRegex();

    [GeneratedRegex(
        @"(?:Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Net\.WebClient|DownloadString|DownloadFile|DownloadData|MSXML2\.XMLHTTP|WinHttpRequest|ADODB\.Stream|certutil(?:\.exe)?\s+[^\r\n]{0,40}-urlcache|bitsadmin(?:\.exe)?\s+[^\r\n]{0,40}/transfer)",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex DownloadCradleRegex();

    [GeneratedRegex(
        @"(?:Invoke-Expression|\biex\b|Start-Process|\bcmd(?:\.exe)?\s+/c|\.Run\s*\(|\.Exec\s*\(|\beval\s*\(|\bExecute\s*\(|powershell(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?)",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex ExecTriggerRegex();

    [GeneratedRegex(
        @"(?:Reflection\.Assembly\]::Load|Assembly\.Load\s*\(|\bAdd-Type\b|GetDelegateForFunctionPointer|VirtualAlloc|DllImport\s*\()",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex DotNetReflectionScriptRegex();

    [GeneratedRegex(
        @"(?:WScript\.Shell|Shell\.Application|ActiveXObject\s*\(|CreateObject\s*\(|MSScriptControl|Schedule\.Service|Scripting\.FileSystemObject)",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex ComWscriptRegex();

    [GeneratedRegex(
        @"\b(?:mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript|powershell|pwsh)(?:\.exe)?\b",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex LolBinScriptRegex();

    [GeneratedRegex(
        @"(?:Net\.Sockets\.TCPClient|GetStream\s*\(|StreamReader|StreamWriter)",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex ReverseShellScriptRegex();

    [GeneratedRegex(
        @"(?:\[char\]\s*\d+\s*[\+,]\s*){4,}|(?:\{\d+\}){4,}\s*-f\b|(?:String\.fromCharCode|ChrW?\s*\()\s*\d+",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex ObfuscationChainRegex();

    [GeneratedRegex(
        @"[A-Za-z0-9+/]{120,}={0,2}",
        RegexOptions.NonBacktracking)]
    private static partial Regex LongBase64BlobRegex();

    [GeneratedRegex(
        @"TargetMode\s*=\s*[""']External[""']",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex OoxmlExternalTargetRegex();

    internal static bool IsLnkMagic(ReadOnlySpan<byte> prefix) =>
        prefix.Length >= 20
        && BinaryPrimitives.ReadUInt32LittleEndian(prefix.Slice(0, 4)) == ShellLinkHeaderSize
        && prefix.Slice(4, 16).SequenceEqual(ShellLinkClsid);

    internal static bool IsPdfMagic(ReadOnlySpan<byte> prefix) =>
        prefix.Length >= PdfMagic.Length && prefix[..PdfMagic.Length].SequenceEqual(PdfMagic);

    internal static bool IsRtfMagic(ReadOnlySpan<byte> prefix) =>
        prefix.Length >= RtfMagic.Length && prefix[..RtfMagic.Length].SequenceEqual(RtfMagic);

    internal static bool IsZipMagic(ReadOnlySpan<byte> prefix) =>
        prefix.Length >= ZipMagic.Length && prefix[..ZipMagic.Length].SequenceEqual(ZipMagic);

    internal static bool IsOleCompoundMagic(ReadOnlySpan<byte> prefix) =>
        prefix.Length >= OleCompoundMagic.Length && prefix[..OleCompoundMagic.Length].SequenceEqual(OleCompoundMagic);

    internal static bool IsScriptExtension(string normalizedExt) =>
        normalizedExt is ".ps1" or ".psm1" or ".psd1" or ".bat" or ".cmd"
            or ".vbs" or ".vbe" or ".js" or ".jse" or ".hta" or ".wsf" or ".wsh";

    internal static bool IsOoxmlExtension(string normalizedExt) =>
        normalizedExt is ".docx" or ".docm" or ".dotm" or ".dotx"
            or ".xlsx" or ".xlsm" or ".xltm" or ".xltx"
            or ".pptx" or ".pptm" or ".potm" or ".ppsm";

    internal static StaticCapabilityProfile AnalyzeScript(
        Stream stream,
        long fileLength,
        string sha256Hex,
        string guestPathOrArtifactRef,
        string normalizedExt,
        StaticArtifactSourceKind sourceKind,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        bool truncated = fileLength > PeAndRuntimeStaticAnalyzer.MaxRawScanWindowBytes;
        int toRead = (int)Math.Min(fileLength, PeAndRuntimeStaticAnalyzer.MaxRawScanWindowBytes);
        byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Max(1, toRead));
        try
        {
            int read = toRead > 0 ? PeAndRuntimeStaticAnalyzer.ReadSlice(stream, 0, buf.AsSpan(0, toRead)) : 0;
            return AnalyzeScriptBytes(
                buf.AsSpan(0, read),
                fileLength,
                sha256Hex,
                guestPathOrArtifactRef,
                normalizedExt,
                sourceKind,
                stopwatch,
                truncated,
                linkedProcessId,
                linkedProcessStartKey);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    internal static StaticCapabilityProfile AnalyzeScriptBytes(
        ReadOnlySpan<byte> rawBytes,
        long fileLength,
        string sha256Hex,
        string guestPathOrArtifactRef,
        string normalizedExt,
        StaticArtifactSourceKind sourceKind,
        Stopwatch stopwatch,
        bool alreadyTruncated,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        bool truncated = alreadyTruncated;
        var evidence = new StaticEvidenceAccumulator
        {
            Facts = StaticFactFlags.FormatIsScript,
            ExplicitCapabilityBits = StaticCapabilityBits.ScriptExecution,
        };

        double entropy = PeAndRuntimeStaticAnalyzer.ComputeEntropy(rawBytes);

        // Pass 1: Zero-allocation Aho-Corasick scan over raw bytes (catches ASCII + UTF-16LE).
        StaticCapabilityRuleCatalog.RawLiteralMatcher.Scan(rawBytes, evidence.RawLiteralBitsSpan);

        // Pass 2: Bounded text decoding (head 192 KiB + tail 64 KiB if > 256 KiB) + de-obfuscation.
        string textWindow = DecodeBoundedScriptWindow(rawBytes, ref truncated);
        InspectScriptText(textWindow, normalizedExt, evidence);

        // De-obfuscation normalization for PowerShell backticks and Batch carets.
        if (textWindow.Length > 0 && (textWindow.Contains('`') || textWindow.Contains('^')))
        {
            string normalized = StripScriptObfuscationChars(textWindow, out int strippedCount);
            if (strippedCount >= 8 && ((double)strippedCount / Math.Max(1, textWindow.Length)) >= 0.03)
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.ScriptEncodedObfuscated;
            }

            if (strippedCount > 0)
            {
                InspectScriptText(normalized, normalizedExt, evidence);
                byte[] normUtf8 = Encoding.UTF8.GetBytes(normalized);
                StaticCapabilityRuleCatalog.RawLiteralMatcher.Scan(normUtf8, evidence.RawLiteralBitsSpan);
            }
        }

        StaticArtifactFormatKind formatKind = ClassifyScriptFormat(normalizedExt, textWindow, sourceKind);
        StaticCapabilityEvaluation eval = StaticCapabilityRuleCatalog.Evaluate(evidence);
        StaticStructuralAnomalies finalFlags = evidence.StructuralFlags | eval.AddedStructuralFlags;

        stopwatch.Stop();
        return new StaticCapabilityProfile(
            Sha256Hex: sha256Hex,
            GuestPathOrArtifactRef: guestPathOrArtifactRef,
            SourceKind: sourceKind,
            FormatKind: formatKind,
            Architecture: "script",
            FileSizeBytes: fileLength,
            MaxCodeOrContentEntropy: Math.Round(entropy, 3, MidpointRounding.AwayFromZero),
            OverlaySizeBytes: 0,
            OverlayEntropy: null,
            ImportCount: 0,
            ExportCount: 0,
            ImphashMd5: null,
            PackerOrRuntimeTag: formatKind.ToString(),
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

    /// <summary>
    /// Pure iterative MS-SHLLINK <c>.lnk</c> binary parser (<c>&lt;= 1 MiB</c>, zero recursion).
    /// Extracts ShowCommand, LinkInfo, StringData, EnvironmentVariableDataBlock, IconEnvironmentDataBlock,
    /// and trailing overlay payloads past the TerminalBlock EOF.
    /// </summary>
    internal static StaticCapabilityProfile AnalyzeLnk(
        Stream stream,
        long fileLength,
        string sha256Hex,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        bool truncated = fileLength > MaxLnkFileBytes;
        int toRead = (int)Math.Min(fileLength, MaxLnkFileBytes);
        byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Max(1, toRead));

        try
        {
            int read = toRead > 0 ? PeAndRuntimeStaticAnalyzer.ReadSlice(stream, 0, buf.AsSpan(0, toRead)) : 0;
            ReadOnlySpan<byte> data = buf.AsSpan(0, read);
            var evidence = new StaticEvidenceAccumulator
            {
                Facts = StaticFactFlags.FormatIsLnk,
            };

            double entropy = PeAndRuntimeStaticAnalyzer.ComputeEntropy(data);
            StaticCapabilityRuleCatalog.RawLiteralMatcher.Scan(data, evidence.RawLiteralBitsSpan);

            long overlaySize = 0;
            double? overlayEntropy = null;

            if (data.Length >= (int)ShellLinkHeaderSize && IsLnkMagic(data))
            {
                uint linkFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0x14, 4));
                uint showCommand = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0x3C, 4));
                bool isUnicode = (linkFlags & LnkFlagIsUnicode) != 0u;

                // SW_HIDE (0), SW_SHOWMINIMIZED (2), SW_MINIMIZE (6), SW_SHOWMINNOACTIVE (7)
                if (showCommand is 0u or 2u or 6u or 7u)
                {
                    evidence.StructuralFlags |= StaticStructuralAnomalies.LnkHiddenWindow;
                }

                int pos = (int)ShellLinkHeaderSize;

                // Section 1: LinkTargetIDList (preserve slice for LOLBin inspection so TargetIDList-only
                // phishing .lnk files without LinkInfo/RelativePath cannot bypass masquerade detection).
                ReadOnlySpan<byte> targetIdListSlice = ReadOnlySpan<byte>.Empty;
                if ((linkFlags & LnkFlagHasTargetIdList) != 0u && pos + 2 <= data.Length)
                {
                    ushort idListSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2));
                    pos += 2;
                    if (pos + idListSize <= data.Length)
                    {
                        targetIdListSlice = data.Slice(pos, idListSize);
                        pos += idListSize;
                    }
                    else
                    {
                        targetIdListSlice = data[pos..];
                        pos = data.Length;
                    }
                }

                // Section 2: LinkInfo
                string? localBasePath = null;
                if ((linkFlags & LnkFlagHasLinkInfo) != 0u && pos + 28 <= data.Length)
                {
                    uint linkInfoSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
                    uint linkInfoHeaderSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos + 4, 4));
                    if (linkInfoSize >= 28u && pos + linkInfoSize <= (uint)data.Length)
                    {
                        ReadOnlySpan<byte> infoSlice = data.Slice(pos, (int)linkInfoSize);
                        uint localBaseOffset = BinaryPrimitives.ReadUInt32LittleEndian(infoSlice.Slice(16, 4));
                        if (linkInfoHeaderSize >= 0x24u && infoSlice.Length >= 36)
                        {
                            uint unicodeBaseOffset = BinaryPrimitives.ReadUInt32LittleEndian(infoSlice.Slice(28, 4));
                            if (unicodeBaseOffset >= linkInfoHeaderSize && unicodeBaseOffset < linkInfoSize)
                            {
                                localBasePath = ReadNullTerminatedUtf16(infoSlice[(int)unicodeBaseOffset..]);
                            }
                        }

                        if (string.IsNullOrEmpty(localBasePath)
                            && localBaseOffset >= 28u
                            && localBaseOffset < linkInfoSize)
                        {
                            localBasePath = ReadNullTerminatedAnsi(infoSlice[(int)localBaseOffset..]);
                        }

                        pos += (int)linkInfoSize;
                    }
                }

                // Section 3: StringData (strict MS-SHLLINK order)
                if ((linkFlags & LnkFlagHasName) != 0u)
                {
                    _ = TryReadLnkStringData(data, ref pos, isUnicode);
                }

                string? relativePath = (linkFlags & LnkFlagHasRelativePath) != 0u
                    ? TryReadLnkStringData(data, ref pos, isUnicode)
                    : null;
                string? workingDir = (linkFlags & LnkFlagHasWorkingDir) != 0u
                    ? TryReadLnkStringData(data, ref pos, isUnicode)
                    : null;
                string? arguments = (linkFlags & LnkFlagHasArguments) != 0u
                    ? TryReadLnkStringData(data, ref pos, isUnicode)
                    : null;
                string? iconLocation = (linkFlags & LnkFlagHasIconLocation) != 0u
                    ? TryReadLnkStringData(data, ref pos, isUnicode)
                    : null;

                // Section 4: ExtraData blocks (iterative, bounded)
                const uint MaxBenignUnknownExtraBlockBytes = 4096u;
                string? envTarget = null;
                string? iconEnvTarget = null;
                bool reachedTerminalBlock = false;
                bool sawOversizedUnknownExtraBlock = false;
                for (int b = 0; b < MaxLnkExtraBlocks && pos + 4 <= data.Length; b++)
                {
                    uint blockSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos, 4));
                    if (blockSize < 4u)
                    {
                        pos += 4;
                        reachedTerminalBlock = true;
                        break;
                    }

                    if (blockSize < 8u || pos + blockSize > (uint)data.Length)
                    {
                        break;
                    }

                    uint signature = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos + 4, 4));
                    ReadOnlySpan<byte> block = data.Slice(pos, (int)blockSize);
                    if (signature == LnkExtraEnvVarSignature && block.Length >= 788)
                    {
                        envTarget = ReadNullTerminatedUtf16(block.Slice(268, 520));
                        if (string.IsNullOrEmpty(envTarget))
                        {
                            envTarget = ReadNullTerminatedAnsi(block.Slice(8, 260));
                        }
                    }
                    else if (signature == LnkExtraIconEnvSignature && block.Length >= 788)
                    {
                        iconEnvTarget = ReadNullTerminatedUtf16(block.Slice(268, 520));
                        if (string.IsNullOrEmpty(iconEnvTarget))
                        {
                            iconEnvTarget = ReadNullTerminatedAnsi(block.Slice(8, 260));
                        }
                    }
                    else if (blockSize > MaxBenignUnknownExtraBlockBytes
                        && (signature & 0xFFFF0000u) != 0xA0000000u)
                    {
                        // Unknown oversized ExtraData block ignored by Windows Shell -> common payload smuggle vector.
                        sawOversizedUnknownExtraBlock = true;
                    }

                    pos += (int)blockSize;
                }

                // Scan the full bounded LNK body past ShellLinkHeaderSize for smuggled PE headers
                // (even inside unknown ExtraData blocks or after >64 tiny blocks).
                bool hasEmbeddedPeAnywhere = PeAndRuntimeStaticAnalyzer.ContainsEmbeddedPeHeader(
                    data,
                    startOffset: (int)ShellLinkHeaderSize);
                if (hasEmbeddedPeAnywhere)
                {
                    evidence.Facts |= StaticFactFlags.EmbeddedPeDetected;
                    evidence.StructuralFlags |= StaticStructuralAnomalies.LnkTrailingOverlay;
                }

                if (sawOversizedUnknownExtraBlock)
                {
                    evidence.StructuralFlags |= StaticStructuralAnomalies.LnkTrailingOverlay;
                }

                // Trailing overlay detection past logical LNK EOF or unconsumed bytes past ExtraData loop exit.
                if (pos < fileLength)
                {
                    long remainingBytes = fileLength - pos;
                    ReadOnlySpan<byte> trailingInBuf = pos < data.Length ? data[pos..] : ReadOnlySpan<byte>.Empty;
                    if (reachedTerminalBlock || remainingBytes > MaxLnkTrailingThresholdBytes)
                    {
                        overlaySize = remainingBytes;
                        if (!trailingInBuf.IsEmpty)
                        {
                            overlayEntropy = PeAndRuntimeStaticAnalyzer.ComputeEntropy(trailingInBuf);
                        }

                        bool hasEmbeddedPayloadHint = hasEmbeddedPeAnywhere
                            || HasTrailingScriptOrArchiveMagic(trailingInBuf);
                        if (overlaySize > MaxLnkTrailingThresholdBytes || hasEmbeddedPayloadHint)
                        {
                            evidence.StructuralFlags |= StaticStructuralAnomalies.LnkTrailingOverlay;
                        }
                    }
                }
                else if (fileLength > MaxLnkFileBytes)
                {
                    overlaySize = fileLength - data.Length;
                    evidence.StructuralFlags |= StaticStructuralAnomalies.LnkTrailingOverlay;
                }

                // Analyze target + arguments + icon masquerade.
                string combinedTarget = string.Join(' ', new[] { localBasePath, relativePath, envTarget, workingDir }.Where(static s => !string.IsNullOrEmpty(s)));
                string combinedIcon = string.Join(' ', new[] { iconLocation, iconEnvTarget }.Where(static s => !string.IsNullOrEmpty(s)));
                string fullCommand = string.IsNullOrEmpty(arguments)
                    ? combinedTarget
                    : string.Concat(combinedTarget, " ", arguments);

                if (ContainsHiddenWindowArg(arguments))
                {
                    evidence.StructuralFlags |= StaticStructuralAnomalies.LnkHiddenWindow;
                }

                bool targetsLolBin = ContainsAnyOrdinalIgnoreCase(combinedTarget, s_lolBinTargets)
                    || ContainsAnyOrdinalIgnoreCase(arguments, s_lolBinTargets)
                    || (!targetIdListSlice.IsEmpty && ContainsLolBinTokenInRawBytes(targetIdListSlice));
                if (targetsLolBin)
                {
                    evidence.Facts |= StaticFactFlags.ScriptLolBinCall;
                    bool hasDisguisedIcon = ContainsAnyOrdinalIgnoreCase(combinedIcon, s_masqueradeIconIndicators)
                        || ContainsAnyOrdinalIgnoreCase(guestPathOrArtifactRef, s_doubleExtensionDisguises);
                    if (hasDisguisedIcon)
                    {
                        evidence.StructuralFlags |= StaticStructuralAnomalies.LnkIconMasquerade;
                    }
                }

                if (!string.IsNullOrWhiteSpace(fullCommand))
                {
                    InspectScriptText(fullCommand, ".ps1", evidence);
                    byte[] cmdUtf8 = Encoding.UTF8.GetBytes(fullCommand);
                    StaticCapabilityRuleCatalog.RawLiteralMatcher.Scan(cmdUtf8, evidence.RawLiteralBitsSpan);
                }
            }

            StaticCapabilityEvaluation eval = StaticCapabilityRuleCatalog.Evaluate(evidence);
            StaticStructuralAnomalies finalFlags = evidence.StructuralFlags | eval.AddedStructuralFlags;
            stopwatch.Stop();

            return new StaticCapabilityProfile(
                Sha256Hex: sha256Hex,
                GuestPathOrArtifactRef: guestPathOrArtifactRef,
                SourceKind: sourceKind,
                FormatKind: StaticArtifactFormatKind.LnkShortcut,
                Architecture: "lnk",
                FileSizeBytes: fileLength,
                MaxCodeOrContentEntropy: Math.Round(entropy, 3, MidpointRounding.AwayFromZero),
                OverlaySizeBytes: overlaySize,
                OverlayEntropy: overlayEntropy.HasValue
                    ? Math.Round(overlayEntropy.Value, 3, MidpointRounding.AwayFromZero)
                    : null,
                ImportCount: 0,
                ExportCount: 0,
                ImphashMd5: null,
                PackerOrRuntimeTag: "LNK",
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
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>
    /// Bomb-proof OOXML container analyzer enforcing <see cref="MaxZipEntries"/>,
    /// <see cref="MaxEntryDecompressedBytes"/>, <see cref="MaxTotalDecompressedBytes"/>,
    /// <see cref="MaxCompressionRatio"/>, and zero nested ZIP recursion.
    /// </summary>
    /// <summary>
    /// Pre-validates ZIP End-of-Central-Directory (EOCD) entry count and central directory byte size
    /// before instantiating <see cref="ZipArchive"/> so crafted central-directory bombs cannot force
    /// unbounded entry/string allocations before <see cref="MaxZipEntries"/> runs.
    /// </summary>
    private static bool IsZipCentralDirectoryWithinSafeBounds(
        Stream stream,
        long fileLength,
        int maxEntries,
        uint maxCentralDirBytes)
    {
        if (fileLength < 22)
        {
            return false;
        }

        const int MaxEocdWindowBytes = 65_557; // 22-byte EOCD + max 65,535-byte ZIP comment
        int windowLen = (int)Math.Min(fileLength, MaxEocdWindowBytes);
        byte[] buf = ArrayPool<byte>.Shared.Rent(windowLen);
        try
        {
            long startOff = fileLength - windowLen;
            int read = PeAndRuntimeStaticAnalyzer.ReadSlice(stream, startOff, buf.AsSpan(0, windowLen));
            if (read < 22)
            {
                return false;
            }

            ReadOnlySpan<byte> span = buf.AsSpan(0, read);
            for (int i = read - 22; i >= 0; i--)
            {
                if (span[i] == 0x50 && span[i + 1] == 0x4B && span[i + 2] == 0x05 && span[i + 3] == 0x06)
                {
                    ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(i + 20, 2));
                    if (i + 22 + commentLen != read)
                    {
                        continue;
                    }

                    ushort totalEntries = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(i + 10, 2));
                    uint cdSize = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(i + 12, 4));
                    uint cdOffset = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(i + 16, 4));

                    // Reject ZIP64 sentinel values or oversized central directories before ZipArchive allocates.
                    if (totalEntries == 0xFFFF || cdSize == 0xFFFF_FFFFu || cdOffset == 0xFFFF_FFFFu)
                    {
                        return false;
                    }

                    if (totalEntries > maxEntries || cdSize > maxCentralDirBytes)
                    {
                        return false;
                    }

                    if ((long)cdOffset + cdSize > fileLength)
                    {
                        return false;
                    }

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

    internal static StaticCapabilityProfile AnalyzeOoxml(
        Stream stream,
        long fileLength,
        string sha256Hex,
        string guestPathOrArtifactRef,
        StaticArtifactSourceKind sourceKind,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        bool truncated = false;
        var evidence = new StaticEvidenceAccumulator
        {
            Facts = StaticFactFlags.FormatIsOoxml,
        };

        double entropy = ComputeStreamPrefixEntropy(stream, fileLength, 64 * 1024);
        long totalDecompressedBytes = 0;

        const long MaxOoxmlArchiveFileBytes = 32L * 1024 * 1024;
        const int MaxPreScanZipEntries = 4_096;
        const uint MaxPreScanCentralDirBytes = 1024u * 1024u;

        if (fileLength > MaxOoxmlArchiveFileBytes
            || !IsZipCentralDirectoryWithinSafeBounds(stream, fileLength, MaxPreScanZipEntries, MaxPreScanCentralDirBytes))
        {
            truncated = true;
        }
        else
        {
            try
            {
                stream.Position = 0;
                using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);

                int entryCount = archive.Entries.Count;
                int metadataLimit = Math.Min(entryCount, MaxPreScanZipEntries);
                int decompressedEntries = 0;
                if (entryCount > MaxPreScanZipEntries)
                {
                    truncated = true;
                }

                byte[] chunkBuf = ArrayPool<byte>.Shared.Rent(32 * 1024);
                Span<ulong> magicBits = stackalloc ulong[1];

                try
                {
                    // Scan entry.FullName structural metadata across all <= 4,096 entries (zero decompression),
                    // while capping actual decompressed entries at MaxZipEntries (256) so >256 dummy padding
                    // entries cannot hide word/vbaProject.bin or word/_rels/settings.xml.rels.
                    for (int i = 0; i < metadataLimit; i++)
                    {
                        if (stopwatch.ElapsedMilliseconds >= PeAndRuntimeStaticAnalyzer.MaxScanBudgetMs)
                        {
                            truncated = true;
                            break;
                        }

                        ZipArchiveEntry entry = archive.Entries[i];
                        string entryPath = entry.FullName.Replace('\\', '/');

                        // Structural entry path detections (zero decompression needed).
                        bool isVba = entryPath.EndsWith("/vbaProject.bin", StringComparison.OrdinalIgnoreCase)
                            || entryPath.Equals("vbaProject.bin", StringComparison.OrdinalIgnoreCase)
                            || entryPath.StartsWith("xl/macrosheets/", StringComparison.OrdinalIgnoreCase)
                            || entryPath.StartsWith("xl/dialogsheets/", StringComparison.OrdinalIgnoreCase);

                        if (isVba)
                        {
                            evidence.StructuralFlags |= StaticStructuralAnomalies.OfficeMacroPresent;
                        }

                        bool isOleEmbedding = entryPath.Contains("/embeddings/oleObject", StringComparison.OrdinalIgnoreCase)
                            || entryPath.Contains("/activeX/activeX", StringComparison.OrdinalIgnoreCase);
                        if (isOleEmbedding)
                        {
                            evidence.Facts |= StaticFactFlags.OfficeDdeOrOle;
                        }

                        bool isRels = entryPath.EndsWith(".rels", StringComparison.OrdinalIgnoreCase);
                        bool isDdeXml = entryPath.Equals("word/document.xml", StringComparison.OrdinalIgnoreCase)
                            || entryPath.StartsWith("word/header", StringComparison.OrdinalIgnoreCase)
                            || entryPath.StartsWith("word/footer", StringComparison.OrdinalIgnoreCase)
                            || entryPath.StartsWith("xl/worksheets/sheet", StringComparison.OrdinalIgnoreCase)
                            || entryPath.Equals("xl/sharedStrings.xml", StringComparison.OrdinalIgnoreCase);

                        // Skip nested archives and irrelevant binary media (PNG/JPEG/fonts) completely.
                        if (!isVba && !isOleEmbedding && !isRels && !isDdeXml)
                        {
                            continue;
                        }

                        if (decompressedEntries >= MaxZipEntries || totalDecompressedBytes >= MaxTotalDecompressedBytes)
                        {
                            truncated = true;
                            continue;
                        }

                        decompressedEntries++;

                        // Header-level zip-bomb pre-check before opening entry stream.
                        long declaredRatioCap = Math.Max(1024L, entry.CompressedLength) * MaxCompressionRatio;
                        if (entry.Length > MaxEntryDecompressedBytes || entry.Length > declaredRatioCap)
                        {
                            truncated = true;
                            continue;
                        }

                        long entryMaxAllowed = Math.Min(
                            Math.Min(MaxEntryDecompressedBytes, declaredRatioCap),
                            MaxTotalDecompressedBytes - totalDecompressedBytes);
                        if (entryMaxAllowed <= 0)
                        {
                            truncated = true;
                            break;
                        }

                        using Stream rawEntryStream = entry.Open();
                        using var bounded = new BoundedReadStream(rawEntryStream, entryMaxAllowed);

                        if (isRels)
                        {
                            // Stream-scan the entire bounded .rels entry (handles >32 KiB XML comment padding
                            // and UTF-16LE/UTF-16BE encoded .rels payloads cleanly across odd DeflateStream reads).
                            bool isSettingsRels = entryPath.EndsWith("settings.xml.rels", StringComparison.OrdinalIgnoreCase);
                            bool sawExternalTarget = false;
                            bool sawSuspiciousRelType = false;
                            Decoder? decoder = null;
                            string tailCarry = string.Empty;

                            // Buffer an initial header probe (at least 64 bytes or EOF) before selecting encoding
                            // so tiny DeflateStream reads cannot misclassify BOM-less UTF-16LE XML as UTF-8.
                            int initialBytes = 0;
                            const int MinProbeBytes = 64;
                            while (initialBytes < MinProbeBytes && initialBytes < chunkBuf.Length)
                            {
                                int n = bounded.Read(chunkBuf, initialBytes, chunkBuf.Length - initialBytes);
                                if (n <= 0)
                                {
                                    break;
                                }

                                initialBytes += n;
                            }

                            char[] charBuf = ArrayPool<char>.Shared.Rent(chunkBuf.Length + 4);
                            try
                            {
                                bool firstChunk = true;
                                while (true)
                                {
                                    int read;
                                    if (firstChunk)
                                    {
                                        firstChunk = false;
                                        read = initialBytes;
                                    }
                                    else
                                    {
                                        read = bounded.Read(chunkBuf, 0, chunkBuf.Length);
                                    }

                                    if (read <= 0)
                                    {
                                        break;
                                    }

                                    totalDecompressedBytes += read;
                                    int decodeOffset = 0;
                                    if (decoder is null)
                                    {
                                        Encoding detectedEnc;
                                        if (read >= 2 && chunkBuf[0] == 0xFF && chunkBuf[1] == 0xFE)
                                        {
                                            detectedEnc = Encoding.Unicode;
                                            decodeOffset = 2;
                                        }
                                        else if (read >= 2 && chunkBuf[0] == 0xFE && chunkBuf[1] == 0xFF)
                                        {
                                            detectedEnc = Encoding.BigEndianUnicode;
                                            decodeOffset = 2;
                                        }
                                        else if (LooksLikeUtf16LeXml(chunkBuf.AsSpan(0, read)))
                                        {
                                            detectedEnc = Encoding.Unicode;
                                        }
                                        else
                                        {
                                            detectedEnc = Encoding.UTF8;
                                        }

                                        decoder = detectedEnc.GetDecoder();
                                    }

                                    int decodeLen = read - decodeOffset;
                                    if (decodeLen > 0)
                                    {
                                        int charCount = decoder.GetChars(
                                            chunkBuf,
                                            decodeOffset,
                                            decodeLen,
                                            charBuf,
                                            0,
                                            flush: false);
                                        if (charCount > 0)
                                        {
                                            string chunkText = new(charBuf, 0, charCount);
                                            string window = tailCarry.Length > 0 ? string.Concat(tailCarry, chunkText) : chunkText;
                                            if (!sawExternalTarget && OoxmlExternalTargetRegex().IsMatch(window))
                                            {
                                                sawExternalTarget = true;
                                            }

                                            if (!sawSuspiciousRelType
                                                && (window.Contains("attachedTemplate", StringComparison.OrdinalIgnoreCase)
                                                    || window.Contains("oleObject", StringComparison.OrdinalIgnoreCase)
                                                    || window.Contains("subDocument", StringComparison.OrdinalIgnoreCase)
                                                    || window.Contains("relationships/frame", StringComparison.OrdinalIgnoreCase)))
                                            {
                                                sawSuspiciousRelType = true;
                                            }

                                            tailCarry = window.Length > 256 ? window[^256..] : window;
                                        }
                                    }

                                    if (sawExternalTarget && (isSettingsRels || sawSuspiciousRelType))
                                    {
                                        evidence.StructuralFlags |= StaticStructuralAnomalies.OfficeExternalTemplate;
                                        break;
                                    }

                                    if (bounded.LimitReached || stopwatch.ElapsedMilliseconds >= PeAndRuntimeStaticAnalyzer.MaxScanBudgetMs)
                                    {
                                        truncated = true;
                                        break;
                                    }
                                }
                            }
                            finally
                            {
                                ArrayPool<char>.Shared.Return(charBuf);
                            }
                        }
                        else
                        {
                            int rawState = 0;
                            int magicState = 0;
                            bool firstChunk = true;
                            ByteAhoCorasickMatcher rawMatcher = StaticCapabilityRuleCatalog.RawLiteralMatcher;
                            ByteAhoCorasickMatcher nonPeMatcher = s_nonPeMagicMatcher.Value;

                            while (true)
                            {
                                int read = bounded.Read(chunkBuf, 0, chunkBuf.Length);
                                if (read <= 0)
                                {
                                    break;
                                }

                                totalDecompressedBytes += read;
                                ReadOnlySpan<byte> slice = chunkBuf.AsSpan(0, read);
                                rawState = rawMatcher.ScanChunk(slice, rawState, evidence.RawLiteralBitsSpan, out _);
                                magicState = nonPeMatcher.ScanChunk(slice, magicState, magicBits, out _);

                                if (firstChunk && isOleEmbedding && PeAndRuntimeStaticAnalyzer.ContainsEmbeddedPeHeader(slice, 0))
                                {
                                    evidence.Facts |= StaticFactFlags.EmbeddedPeDetected;
                                }

                                firstChunk = false;
                                if (bounded.LimitReached || stopwatch.ElapsedMilliseconds >= PeAndRuntimeStaticAnalyzer.MaxScanBudgetMs)
                                {
                                    truncated = true;
                                    break;
                                }
                            }
                        }
                    }

                if (ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.OoxmlDdeAuto))
                {
                    evidence.Facts |= StaticFactFlags.OfficeDdeOrOle;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(chunkBuf);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
        {
            truncated = true;
        }
        }

        StaticCapabilityEvaluation eval = StaticCapabilityRuleCatalog.Evaluate(evidence);
        StaticStructuralAnomalies finalFlags = evidence.StructuralFlags | eval.AddedStructuralFlags;
        stopwatch.Stop();

        return new StaticCapabilityProfile(
            Sha256Hex: sha256Hex,
            GuestPathOrArtifactRef: guestPathOrArtifactRef,
            SourceKind: sourceKind,
            FormatKind: StaticArtifactFormatKind.OfficeDocument,
            Architecture: "ooxml",
            FileSizeBytes: fileLength,
            MaxCodeOrContentEntropy: Math.Round(entropy, 3, MidpointRounding.AwayFromZero),
            OverlaySizeBytes: 0,
            OverlayEntropy: null,
            ImportCount: 0,
            ExportCount: 0,
            ImphashMd5: null,
            PackerOrRuntimeTag: "OOXML",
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

    /// <summary>
    /// Zero-parser bounded magic and byte scanner (<c>&lt;= 2 MiB</c>, zero recursion, zero decompression)
    /// for MSI packages, RTF documents, legacy OLE Office documents, and PDF files.
    /// </summary>
    internal static StaticCapabilityProfile AnalyzeBoundedMagicContainer(
        Stream stream,
        long fileLength,
        string sha256Hex,
        string guestPathOrArtifactRef,
        StaticArtifactFormatKind formatKind,
        string containerTag,
        StaticArtifactSourceKind sourceKind,
        Stopwatch stopwatch,
        int? linkedProcessId,
        ulong linkedProcessStartKey)
    {
        bool truncated = fileLength > MaxMagicScanBytes;
        int scanLen = (int)Math.Min(fileLength, MaxMagicScanBytes);
        var evidence = new StaticEvidenceAccumulator();

        switch (formatKind)
        {
            case StaticArtifactFormatKind.MsiPackage:
                evidence.Facts |= StaticFactFlags.FormatIsMsi;
                break;
            case StaticArtifactFormatKind.PdfDocument:
                evidence.Facts |= StaticFactFlags.FormatIsPdf;
                break;
            case StaticArtifactFormatKind.OfficeDocument when containerTag.Equals("RTF", StringComparison.Ordinal):
                evidence.Facts |= StaticFactFlags.FormatIsRtf;
                break;
        }

        Span<ulong> magicBits = stackalloc ulong[1];
        Span<int> entropyCounts = stackalloc int[256];
        long entropyTotal = 0;

        byte[] buf = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            ByteAhoCorasickMatcher rawMatcher = StaticCapabilityRuleCatalog.RawLiteralMatcher;
            ByteAhoCorasickMatcher magicMatcher = s_nonPeMagicMatcher.Value;
            int rawState = 0;
            int magicState = 0;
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
                rawState = rawMatcher.ScanChunk(slice, rawState, evidence.RawLiteralBitsSpan, out _);
                magicState = magicMatcher.ScanChunk(slice, magicState, magicBits, out _);

                for (int i = 0; i < read; i++)
                {
                    entropyCounts[slice[i]]++;
                }

                entropyTotal += read;

                if (formatKind == StaticArtifactFormatKind.PdfDocument)
                {
                    if (HasPdfDelimitedToken(slice, "/JS"u8))
                    {
                        ByteAhoCorasickMatcher.SetRuleMatched(magicBits, (int)NonPeTokenId.PdfJsShort);
                    }

                    if (HasPdfDelimitedToken(slice, "/AA"u8))
                    {
                        ByteAhoCorasickMatcher.SetRuleMatched(magicBits, (int)NonPeTokenId.PdfAdditionalAction);
                    }
                }

                if (formatKind == StaticArtifactFormatKind.MsiPackage
                    && !evidence.HasFact(StaticFactFlags.EmbeddedPeDetected)
                    && PeAndRuntimeStaticAnalyzer.ContainsEmbeddedPeHeader(slice, 0))
                {
                    evidence.Facts |= StaticFactFlags.EmbeddedPeDetected;
                }

                pos += read;
                remaining -= read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }

        if (formatKind == StaticArtifactFormatKind.PdfDocument)
        {
            if (ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.PdfJavaScript)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.PdfJsShort)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.PdfLaunch))
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.PdfJsOrLaunchAction;
            }
        }
        else if (formatKind == StaticArtifactFormatKind.MsiPackage)
        {
            bool hasCustomAction = ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiCustomAction);
            bool hasScriptOrLolBin = ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiScriptVbs)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiScriptJs)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiScriptPs)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiScriptCmd)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiScriptWscript)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiScriptMshta)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.MsiScriptRundll);
            if (hasCustomAction && hasScriptOrLolBin)
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.MsiScriptCustomAction;
            }
        }
        else if (containerTag.Equals("RTF", StringComparison.Ordinal))
        {
            bool hasObj = ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.RtfObjData)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.RtfObjUpdate)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.RtfObjAutoLink)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.RtfEquationClsid)
                || ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.RtfEquationClass);
            if (hasObj)
            {
                evidence.Facts |= StaticFactFlags.RtfOleExploit;
                if (ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.RtfObjAutoLink))
                {
                    evidence.StructuralFlags |= StaticStructuralAnomalies.OfficeExternalTemplate;
                }
            }
        }
        else if (containerTag.Equals("OLE", StringComparison.Ordinal))
        {
            if (ByteAhoCorasickMatcher.IsRuleMatched(magicBits, (int)NonPeTokenId.OoxmlVbaAutoExec))
            {
                evidence.StructuralFlags |= StaticStructuralAnomalies.OfficeMacroPresent;
            }
        }

        double entropy = PeAndRuntimeStaticAnalyzer.ComputeEntropyFromCounts(entropyCounts, entropyTotal);
        StaticCapabilityEvaluation eval = StaticCapabilityRuleCatalog.Evaluate(evidence);
        StaticStructuralAnomalies finalFlags = evidence.StructuralFlags | eval.AddedStructuralFlags;
        stopwatch.Stop();

        return new StaticCapabilityProfile(
            Sha256Hex: sha256Hex,
            GuestPathOrArtifactRef: guestPathOrArtifactRef,
            SourceKind: sourceKind,
            FormatKind: formatKind,
            Architecture: containerTag,
            FileSizeBytes: fileLength,
            MaxCodeOrContentEntropy: Math.Round(entropy, 3, MidpointRounding.AwayFromZero),
            OverlaySizeBytes: 0,
            OverlayEntropy: null,
            ImportCount: 0,
            ExportCount: 0,
            ImphashMd5: null,
            PackerOrRuntimeTag: containerTag,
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

    private static void InspectScriptText(string text, string normalizedExt, StaticEvidenceAccumulator evidence)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        if (AmsiEtwBypassRegex().IsMatch(text)
            || (text.Contains("NonPublic,Static", StringComparison.OrdinalIgnoreCase)
                && text.Contains("SetValue", StringComparison.OrdinalIgnoreCase)
                && text.Contains("amsi", StringComparison.OrdinalIgnoreCase)))
        {
            evidence.StructuralFlags |= StaticStructuralAnomalies.ScriptAmsiOrEtwBypass;
            evidence.ExplicitCapabilityBits |= StaticCapabilityBits.ScriptAmsiOrEtwBypass;
        }

        if (EncodedScriptRegex().IsMatch(text)
            || ObfuscationChainRegex().IsMatch(text)
            || LongBase64BlobRegex().IsMatch(text))
        {
            evidence.StructuralFlags |= StaticStructuralAnomalies.ScriptEncodedObfuscated;
        }

        bool hasDownload = DownloadCradleRegex().IsMatch(text);
        bool hasExec = ExecTriggerRegex().IsMatch(text);
        if (hasDownload && (hasExec || normalizedExt is ".ps1" or ".hta" or ".vbs" or ".js" or ".bat" or ".cmd"))
        {
            evidence.Facts |= StaticFactFlags.ScriptDownloadCradle;
            evidence.ExplicitCapabilityBits |= StaticCapabilityBits.HttpClient;
        }

        if (DotNetReflectionScriptRegex().IsMatch(text))
        {
            evidence.Facts |= StaticFactFlags.ScriptDotNetReflection;
        }

        if (ComWscriptRegex().IsMatch(text))
        {
            evidence.Facts |= StaticFactFlags.ScriptComShell;
        }

        if (LolBinScriptRegex().IsMatch(text))
        {
            evidence.Facts |= StaticFactFlags.ScriptLolBinCall;
        }

        if (ReverseShellScriptRegex().IsMatch(text) && text.Contains("GetStream", StringComparison.OrdinalIgnoreCase))
        {
            evidence.Facts |= StaticFactFlags.ScriptReverseShell;
        }
    }

    private static string DecodeBoundedScriptWindow(ReadOnlySpan<byte> rawBytes, ref bool truncated)
    {
        if (rawBytes.IsEmpty)
        {
            return string.Empty;
        }

        bool looksUtf16Le = rawBytes.Length >= 2
            && ((rawBytes[0] == 0xFF && rawBytes[1] == 0xFE)
                || (rawBytes.Length >= 16 && IsLikelyUtf16Le(rawBytes[..Math.Min(rawBytes.Length, 256)])));

        Encoding enc = looksUtf16Le ? Encoding.Unicode : Encoding.UTF8;
        if (rawBytes.Length <= MaxScriptRegexWindowBytes)
        {
            return enc.GetString(rawBytes);
        }

        // Head 192 KiB + tail 64 KiB defeats prefix-padding evasion while keeping regex work O(256 KiB).
        truncated = true;
        const int HeadBytes = 192 * 1024;
        const int TailBytes = 64 * 1024;
        int headLen = looksUtf16Le ? (HeadBytes & ~1) : HeadBytes;
        int tailStart = rawBytes.Length - (looksUtf16Le ? (TailBytes & ~1) : TailBytes);
        return string.Concat(
            enc.GetString(rawBytes[..headLen]),
            "\n",
            enc.GetString(rawBytes[tailStart..]));
    }

    private static bool IsLikelyUtf16Le(ReadOnlySpan<byte> sample)
    {
        int evenPrintable = 0;
        int oddZero = 0;
        int pairs = sample.Length / 2;
        for (int i = 0; i < pairs; i++)
        {
            byte lo = sample[i * 2];
            byte hi = sample[(i * 2) + 1];
            if (hi == 0)
            {
                oddZero++;
                if (lo is >= 0x20 and <= 0x7E or (byte)'\r' or (byte)'\n' or (byte)'\t')
                {
                    evenPrintable++;
                }
            }
        }

        return pairs >= 8 && oddZero >= (pairs * 3) / 4 && evenPrintable >= pairs / 2;
    }

    private static string StripScriptObfuscationChars(string text, out int strippedCount)
    {
        int removed = 0;
        var sb = new StringBuilder(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is '`' or '^')
            {
                removed++;
                continue;
            }

            sb.Append(c);
        }

        strippedCount = removed;
        return removed > 0 ? sb.ToString() : text;
    }

    private static StaticArtifactFormatKind ClassifyScriptFormat(
        string normalizedExt,
        string textWindow,
        StaticArtifactSourceKind sourceKind)
    {
        return normalizedExt switch
        {
            ".ps1" or ".psm1" or ".psd1" => StaticArtifactFormatKind.PowerShell,
            ".bat" or ".cmd" => StaticArtifactFormatKind.Batch,
            ".vbs" or ".vbe" => StaticArtifactFormatKind.VbScript,
            ".js" or ".jse" => StaticArtifactFormatKind.JScript,
            ".hta" or ".wsf" or ".wsh" => StaticArtifactFormatKind.HtaWsf,
            _ when sourceKind == StaticArtifactSourceKind.MemoryCaptureAmsiScript => InferScriptFormatFromText(textWindow),
            _ => InferScriptFormatFromText(textWindow),
        };
    }

    private static StaticArtifactFormatKind InferScriptFormatFromText(string text)
    {
        if (text.Contains("<hta:application", StringComparison.OrdinalIgnoreCase)
            || text.Contains("<job", StringComparison.OrdinalIgnoreCase))
        {
            return StaticArtifactFormatKind.HtaWsf;
        }

        if (text.Contains("ActiveXObject", StringComparison.OrdinalIgnoreCase)
            || text.Contains("var ", StringComparison.Ordinal))
        {
            return StaticArtifactFormatKind.JScript;
        }

        if (text.Contains("CreateObject(", StringComparison.OrdinalIgnoreCase)
            && (text.Contains("Dim ", StringComparison.OrdinalIgnoreCase)
                || text.Contains("Sub ", StringComparison.OrdinalIgnoreCase)))
        {
            return StaticArtifactFormatKind.VbScript;
        }

        if (text.Contains("@echo off", StringComparison.OrdinalIgnoreCase))
        {
            return StaticArtifactFormatKind.Batch;
        }

        return StaticArtifactFormatKind.PowerShell;
    }

    private static string? TryReadLnkStringData(ReadOnlySpan<byte> data, ref int pos, bool isUnicode)
    {
        if (pos + 2 > data.Length)
        {
            return null;
        }

        ushort charCount = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2));
        pos += 2;
        int byteLen = charCount * (isUnicode ? 2 : 1);
        if (byteLen == 0)
        {
            return string.Empty;
        }

        if (pos + byteLen > data.Length)
        {
            pos = data.Length;
            return null;
        }

        ReadOnlySpan<byte> slice = data.Slice(pos, byteLen);
        pos += byteLen;
        return isUnicode ? Encoding.Unicode.GetString(slice) : Encoding.ASCII.GetString(slice);
    }

    private static string ReadNullTerminatedAnsi(ReadOnlySpan<byte> slice)
    {
        int nul = slice.IndexOf((byte)0);
        ReadOnlySpan<byte> span = nul >= 0 ? slice[..nul] : slice;
        return span.IsEmpty ? string.Empty : Encoding.ASCII.GetString(span);
    }

    private static string ReadNullTerminatedUtf16(ReadOnlySpan<byte> slice)
    {
        int maxBytes = slice.Length & ~1;
        int byteLen = maxBytes;
        for (int i = 0; i < maxBytes; i += 2)
        {
            if (slice[i] == 0 && slice[i + 1] == 0)
            {
                byteLen = i;
                break;
            }
        }

        return byteLen == 0 ? string.Empty : Encoding.Unicode.GetString(slice[..byteLen]);
    }

    private static bool ContainsHiddenWindowArg(string? arguments)
    {
        if (string.IsNullOrWhiteSpace(arguments))
        {
            return false;
        }

        return arguments.Contains("-WindowStyle Hidden", StringComparison.OrdinalIgnoreCase)
            || arguments.Contains("-w hidden", StringComparison.OrdinalIgnoreCase)
            || arguments.Contains("-w h ", StringComparison.OrdinalIgnoreCase)
            || arguments.Contains("-win hidden", StringComparison.OrdinalIgnoreCase)
            || arguments.Contains("/min", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasTrailingScriptOrArchiveMagic(ReadOnlySpan<byte> trailing)
    {
        if (trailing.Length < 4)
        {
            return false;
        }

        ReadOnlySpan<byte> probe = trailing.Length > 4096 ? trailing[..4096] : trailing;
        return probe.IndexOf(ZipMagic) >= 0
            || probe.IndexOf("powershell"u8) >= 0
            || probe.IndexOf("PowerShell"u8) >= 0
            || probe.IndexOf("<script"u8) >= 0
            || probe.IndexOf("WScript"u8) >= 0
            || probe.IndexOf("<?xml"u8) >= 0;
    }

    private static bool ContainsAnyOrdinalIgnoreCase(string? haystack, string[] needles)
    {
        if (string.IsNullOrWhiteSpace(haystack))
        {
            return false;
        }

        for (int i = 0; i < needles.Length; i++)
        {
            if (haystack.Contains(needles[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasPdfDelimitedToken(ReadOnlySpan<byte> slice, ReadOnlySpan<byte> needle)
    {
        int pos = 0;
        while (pos <= slice.Length - needle.Length)
        {
            int rel = slice[pos..].IndexOf(needle);
            if (rel < 0)
            {
                return false;
            }

            int after = pos + rel + needle.Length;
            if (after >= slice.Length
                || slice[after] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'
                    or (byte)'(' or (byte)'<' or (byte)'/')
            {
                return true;
            }

            pos = after;
        }

        return false;
    }

    private static int ReadBoundedEntryToBuffer(
        BoundedReadStream bounded,
        byte[] buffer,
        ref long totalDecompressedBytes,
        ref bool truncated)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = bounded.Read(buffer, total, buffer.Length - total);
            if (read <= 0)
            {
                break;
            }

            total += read;
            totalDecompressedBytes += read;
            if (bounded.LimitReached)
            {
                truncated = true;
                break;
            }
        }

        return total;
    }

    private static double ComputeStreamPrefixEntropy(Stream stream, long fileLength, int maxBytes)
    {
        int want = (int)Math.Min(fileLength, maxBytes);
        if (want <= 0)
        {
            return 0.0;
        }

        byte[] buf = ArrayPool<byte>.Shared.Rent(want);
        try
        {
            int read = PeAndRuntimeStaticAnalyzer.ReadSlice(stream, 0, buf.AsSpan(0, want));
            return PeAndRuntimeStaticAnalyzer.ComputeEntropy(buf.AsSpan(0, read));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static ByteAhoCorasickMatcher BuildNonPeMagicMatcher()
    {
        ByteAhoCorasickMatcher.Builder b = ByteAhoCorasickMatcher.CreateBuilder(ignoreAsciiCase: true);

        b.AddPattern("/JavaScript", (int)NonPeTokenId.PdfJavaScript, BytePatternEncoding.Ascii);
        b.AddPattern("/OpenAction", (int)NonPeTokenId.PdfOpenAction, BytePatternEncoding.Ascii);
        b.AddPattern("/AA ", (int)NonPeTokenId.PdfAdditionalAction, BytePatternEncoding.Ascii);
        b.AddPattern("/AA<<", (int)NonPeTokenId.PdfAdditionalAction, BytePatternEncoding.Ascii);
        b.AddPattern("/Launch", (int)NonPeTokenId.PdfLaunch, BytePatternEncoding.Ascii);
        b.AddPattern("/EmbeddedFile", (int)NonPeTokenId.PdfEmbeddedFile, BytePatternEncoding.Ascii);

        b.AddPattern("\\objdata", (int)NonPeTokenId.RtfObjData, BytePatternEncoding.Ascii);
        b.AddPattern("\\objupdate", (int)NonPeTokenId.RtfObjUpdate, BytePatternEncoding.Ascii);
        b.AddPattern("\\objautlink", (int)NonPeTokenId.RtfObjAutoLink, BytePatternEncoding.Ascii);
        b.AddPattern("02ce0200", (int)NonPeTokenId.RtfEquationClsid, BytePatternEncoding.Ascii);
        b.AddPattern("0002ce02", (int)NonPeTokenId.RtfEquationClsid, BytePatternEncoding.Ascii);
        b.AddPattern("Equation.3", (int)NonPeTokenId.RtfEquationClass, BytePatternEncoding.Ascii);
        b.AddPattern("d0cf11e0", (int)NonPeTokenId.RtfOleHexMagic, BytePatternEncoding.Ascii);

        b.AddPattern("CustomAction", (int)NonPeTokenId.MsiCustomAction, BytePatternEncoding.Both);
        b.AddPattern("VBScript", (int)NonPeTokenId.MsiScriptVbs, BytePatternEncoding.Both);
        b.AddPattern("JScript", (int)NonPeTokenId.MsiScriptJs, BytePatternEncoding.Both);
        b.AddPattern("powershell", (int)NonPeTokenId.MsiScriptPs, BytePatternEncoding.Both);
        b.AddPattern("cmd.exe", (int)NonPeTokenId.MsiScriptCmd, BytePatternEncoding.Both);
        b.AddPattern("WScript.Shell", (int)NonPeTokenId.MsiScriptWscript, BytePatternEncoding.Both);
        b.AddPattern("mshta", (int)NonPeTokenId.MsiScriptMshta, BytePatternEncoding.Both);
        b.AddPattern("rundll32", (int)NonPeTokenId.MsiScriptRundll, BytePatternEncoding.Both);

        b.AddPattern("DDEAUTO", (int)NonPeTokenId.OoxmlDdeAuto, BytePatternEncoding.Both);
        b.AddPattern("TargetMode=\"External\"", (int)NonPeTokenId.OoxmlExternalTarget, BytePatternEncoding.Both);
        b.AddPattern("vbaProject", (int)NonPeTokenId.OoxmlVbaAutoExec, BytePatternEncoding.Both);
        b.AddPattern("_VBA_PROJECT", (int)NonPeTokenId.OoxmlVbaAutoExec, BytePatternEncoding.Both);
        b.AddPattern("AutoOpen", (int)NonPeTokenId.OoxmlVbaAutoExec, BytePatternEncoding.Both);
        b.AddPattern("Document_Open", (int)NonPeTokenId.OoxmlVbaAutoExec, BytePatternEncoding.Both);
        b.AddPattern("Workbook_Open", (int)NonPeTokenId.OoxmlVbaAutoExec, BytePatternEncoding.Both);

        return b.Build();
    }

    private static bool ContainsLolBinTokenInRawBytes(ReadOnlySpan<byte> rawBytes)
    {
        if (rawBytes.Length < 4)
        {
            return false;
        }

        // Check both ANSI/UTF-8 and UTF-16LE representations embedded inside MS-SHLLINK LinkTargetIDList
        // items so TargetIDList-only shortcuts (without LinkInfo or RelativePath) still flag LOLBins.
        string asciiView = Encoding.Latin1.GetString(rawBytes);
        if (ContainsAnyOrdinalIgnoreCase(asciiView, s_lolBinTargets))
        {
            return true;
        }

        if (rawBytes.Length >= 8)
        {
            string utf16View = Encoding.Unicode.GetString(rawBytes[..(rawBytes.Length & ~1)]);
            if (ContainsAnyOrdinalIgnoreCase(utf16View, s_lolBinTargets))
            {
                return true;
            }
        }

        return false;
    }

    private static bool LooksLikeUtf16LeXml(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8)
        {
            return false;
        }

        // Look for UTF-16LE "<?xml" (3C 00 3F 00) or high odd-NUL ratio in first 64 bytes.
        int probe = Math.Min(bytes.Length, 64) & ~1;
        int oddZeros = 0;
        int evenZeros = 0;
        for (int i = 0; i < probe; i += 2)
        {
            if (bytes[i] == 0)
            {
                evenZeros++;
            }

            if (bytes[i + 1] == 0)
            {
                oddZeros++;
            }
        }

        return oddZeros >= 4 && evenZeros == 0;
    }

    /// <summary>
    /// Hard-counting wrapper stream that terminates decompression deterministically the instant
    /// an OOXML ZIP entry reaches its byte or compression-ratio ceiling.
    /// </summary>
    private sealed class BoundedReadStream(Stream inner, long maxBytes) : Stream
    {
        private readonly Stream _inner = inner;
        private readonly long _maxBytes = Math.Max(0L, maxBytes);
        private long _bytesRead;

        public bool LimitReached { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => _bytesRead;
            set => throw new NotSupportedException();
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
            if (buffer.IsEmpty)
            {
                return 0;
            }

            long remaining = _maxBytes - _bytesRead;
            if (remaining <= 0)
            {
                LimitReached = true;
                return 0;
            }

            int toRead = (int)Math.Min(buffer.Length, remaining);
            int read = _inner.Read(buffer[..toRead]);
            _bytesRead += read;
            if (_bytesRead >= _maxBytes && read > 0)
            {
                LimitReached = true;
            }

            return read;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
