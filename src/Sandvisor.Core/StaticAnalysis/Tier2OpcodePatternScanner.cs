using System.Buffers.Binary;
using System.Diagnostics;

namespace Sandvisor.Core.StaticAnalysis;

/// <summary>
/// Deterministic, zero-dependency, masked byte-pattern opcode scanner for Tier-2 shellcode and
/// sparse/packed unsigned PE inspection.
/// <para>
/// Enforces hard eligibility gating (<c>&lt;= 2 MiB</c> memory captures or sparse/RWX/high-entropy
/// unsigned PEs), <c>&lt;= 256 KiB</c> executable code scanning, and a <c>&lt;= 50 ms</c> stopwatch
/// cutoff with zero Native AOT bloat and zero instruction-desync risk.
/// </para>
/// </summary>
public static class Tier2OpcodePatternScanner
{
    public const int MaxCodeScanBytes = 256 * 1024;
    public const int MaxEligibleFileSizeBytes = 2 * 1024 * 1024;
    public const int MaxScanBudgetMs = 50;
    public const int SparseImportThreshold = 5;

    private static ReadOnlySpan<byte> ChaCha20Sigma => "expand 32-byte k"u8;
    private static ReadOnlySpan<byte> ChaCha20Tau => "expand 16-byte k"u8;

    private static ReadOnlySpan<byte> AesForwardSboxPrefix =>
    [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
        0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    ];

    private static ReadOnlySpan<byte> AesInverseSboxPrefix =>
    [
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
        0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    ];

    // SHA-256 initial hash values H0..H3 (little-endian and big-endian).
    private static ReadOnlySpan<byte> Sha256IvLittleEndian =>
    [
        0x67, 0xE6, 0x09, 0x6A, 0x85, 0xAE, 0x67, 0xBB,
        0x72, 0xF3, 0x6E, 0x3C, 0x3A, 0xF5, 0x4F, 0xA5,
    ];

    private static ReadOnlySpan<byte> Sha256IvBigEndian =>
    [
        0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85,
        0x3C, 0x6E, 0xF3, 0x72, 0xA5, 0x4F, 0xF5, 0x3A,
    ];

    // SHA-256 round constants K0..K3 (little-endian and big-endian).
    private static ReadOnlySpan<byte> Sha256KLittleEndian =>
    [
        0x98, 0x2F, 0x8A, 0x42, 0x91, 0x44, 0x37, 0x71,
        0xCF, 0xFB, 0xC0, 0xB5, 0xA5, 0xDB, 0xB5, 0xE9,
    ];

    private static ReadOnlySpan<byte> Sha256KBigEndian =>
    [
        0x42, 0x8A, 0x2F, 0x98, 0x71, 0x37, 0x44, 0x91,
        0xB5, 0xC0, 0xFB, 0xCF, 0xE9, 0xB5, 0xDB, 0xA5,
    ];

    // Standard MD5 / SHA-1 chained IV bytes (little-endian).
    private static ReadOnlySpan<byte> Md5Sha1IvLittleEndian =>
    [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
    ];

    // Well-known ROR-13 Win32 / WinSock / WinINet API hash immediates used in shellcode loaders.
    private static readonly uint[] s_knownRor13SocketAndLoaderHashes =
    [
        0x0726774Cu, // kernel32!LoadLibraryA
        0xE553A458u, // kernel32!VirtualAlloc
        0x60AAF9ECu, // kernel32!VirtualAllocEx
        0x7946C61Bu, // kernel32!VirtualProtect
        0x160D6838u, // kernel32!CreateRemoteThread
        0xE0DF0FEAu, // ws2_32!WSAStartup
        0x6174A599u, // ws2_32!WSAConnect
        0x7C0DFCAAu, // kernel32!GetProcAddress
        0xADF509D9u, // ws2_32!WSASocketA
        0x3B2E55EBu, // wininet!InternetOpenA
        0x7B18062Du, // wininet!InternetConnectA
        0x56A2B5F0u, // kernel32!ExitProcess
    ];

    /// <summary>
    /// Enforces Tier-2 eligibility gating so Tier-2 never runs unconditionally on large or signed binaries.
    /// </summary>
    public static bool ShouldRunTier2(
        StaticArtifactSourceKind sourceKind,
        long fileSizeBytes,
        bool isPe,
        int importCount,
        StaticStructuralAnomalies structuralFlags,
        bool isSignedPe,
        bool allowTier2)
    {
        if (!allowTier2 || fileSizeBytes <= 0 || fileSizeBytes > MaxEligibleFileSizeBytes)
        {
            return false;
        }

        if (sourceKind is StaticArtifactSourceKind.MemoryCapturePe
            or StaticArtifactSourceKind.MemoryCaptureShellcode)
        {
            return true;
        }

        if (isPe && !isSignedPe)
        {
            return importCount <= SparseImportThreshold
                || (structuralFlags & (StaticStructuralAnomalies.SparseImports
                    | StaticStructuralAnomalies.RwxSection
                    | StaticStructuralAnomalies.PackedHighEntropy)) != 0;
        }

        return false;
    }

    /// <summary>
    /// Scans up to <see cref="MaxCodeScanBytes"/> of executable x64/x86 machine code (plus optional
    /// bounded data bytes for embedded crypto/socket constants) within <paramref name="stopwatch"/>'s budget.
    /// </summary>
    public static StaticStructuralAnomalies Scan(
        ReadOnlySpan<byte> codeBytes,
        ReadOnlySpan<byte> supplementalDataBytes,
        Stopwatch stopwatch,
        int budgetMs,
        out bool truncated)
    {
        truncated = false;
        if (codeBytes.IsEmpty && supplementalDataBytes.IsEmpty)
        {
            return StaticStructuralAnomalies.None;
        }

        int effectiveBudgetMs = Math.Clamp(budgetMs, 1, MaxScanBudgetMs);
        long deadlineMs = stopwatch.ElapsedMilliseconds + effectiveBudgetMs;
        ReadOnlySpan<byte> code = codeBytes;
        if (code.Length > MaxCodeScanBytes)
        {
            code = code[..MaxCodeScanBytes];
            truncated = true;
        }

        ReadOnlySpan<byte> data = supplementalDataBytes;
        if (data.Length > MaxCodeScanBytes)
        {
            data = data[..MaxCodeScanBytes];
        }

        StaticStructuralAnomalies flags = StaticStructuralAnomalies.None;

        if (!code.IsEmpty)
        {
            if (HasPebAccess(code, stopwatch, deadlineMs, ref truncated))
            {
                flags |= StaticStructuralAnomalies.Tier2PebAccess;
            }

            if (!IsBudgetExceeded(stopwatch, deadlineMs, ref truncated)
                && HasDirectSyscall(code, stopwatch, deadlineMs, ref truncated))
            {
                flags |= StaticStructuralAnomalies.Tier2DirectSyscall;
            }

            if (!IsBudgetExceeded(stopwatch, deadlineMs, ref truncated)
                && HasApiHashLoop(code, stopwatch, deadlineMs, ref truncated))
            {
                flags |= StaticStructuralAnomalies.Tier2ApiHashLoop;
            }

            if (!IsBudgetExceeded(stopwatch, deadlineMs, ref truncated)
                && HasNzxorLoop(code, stopwatch, deadlineMs, ref truncated))
            {
                flags |= StaticStructuralAnomalies.Tier2NzxorLoop;
            }

            if (!IsBudgetExceeded(stopwatch, deadlineMs, ref truncated)
                && HasStackStrings(code, stopwatch, deadlineMs, ref truncated))
            {
                flags |= StaticStructuralAnomalies.Tier2StackStrings;
            }

            if (!IsBudgetExceeded(stopwatch, deadlineMs, ref truncated)
                && HasAntiDebugInstructionCluster(code, stopwatch, deadlineMs, ref truncated))
            {
                flags |= StaticStructuralAnomalies.Tier2AntiDebugInsn;
            }
        }

        if (!IsBudgetExceeded(stopwatch, deadlineMs, ref truncated)
            && (HasCryptoOrSocketImmediates(code) || HasCryptoOrSocketImmediates(data)))
        {
            flags |= StaticStructuralAnomalies.Tier2CryptoOrSocketImmediates;
        }

        return flags;
    }

    private static bool IsBudgetExceeded(Stopwatch stopwatch, long deadlineMs, ref bool truncated)
    {
        if (stopwatch.ElapsedMilliseconds >= deadlineMs)
        {
            truncated = true;
            return true;
        }

        return false;
    }

    /// <summary>
    /// Detects direct PEB traversal via x64 <c>gs:[0x60]</c>, x86 <c>fs:[0x30]</c>,
    /// or TEB (<c>gs:[0x30]</c> / <c>fs:[0x18]</c>) followed immediately by PEB dereference.
    /// </summary>
    private static bool HasPebAccess(
        ReadOnlySpan<byte> code,
        Stopwatch stopwatch,
        long deadlineMs,
        ref bool truncated)
    {
        for (int i = 0; i < code.Length - 4; i++)
        {
            if ((i & 0x3FFF) == 0 && IsBudgetExceeded(stopwatch, deadlineMs, ref truncated))
            {
                return false;
            }

            byte b0 = code[i];

            // x64 GS segment prefix (0x65)
            if (b0 == 0x65)
            {
                // 65 48/4C 8B <modrm> ...
                if (i + 4 < code.Length && (code[i + 1] == 0x48 || code[i + 1] == 0x4C) && code[i + 2] == 0x8B)
                {
                    byte modRm = code[i + 3];
                    byte mod = (byte)(modRm >> 6);
                    byte rm = (byte)(modRm & 0x07);

                    // SIB absolute disp32: 65 48 8B [04|0C|14|1C|24|2C|34|3C] 25 <disp32>
                    if (mod == 0 && rm == 4 && i + 8 < code.Length && code[i + 4] == 0x25)
                    {
                        uint disp = BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(i + 5, 4));
                        if (disp == 0x60u)
                        {
                            return true;
                        }

                        // TEB gs:[0x30] followed by PEB load [reg+0x60] within 32 bytes
                        if (disp == 0x30u && HasNearbyByteOffsetLoad(code, i + 9, 32, 0x60, is64Bit: true))
                        {
                            return true;
                        }
                    }

                    // Register-indexed gs:[reg+0x60]: 65 48 8B [40..7F] 60
                    if (mod == 1 && rm != 4 && code[i + 4] == 0x60)
                    {
                        return true;
                    }

                    // SIB disp8: 65 48 8B [44..7C] <sib> 60
                    if (mod == 1 && rm == 4 && i + 5 < code.Length && code[i + 5] == 0x60)
                    {
                        return true;
                    }
                }

                // 65 48 A1 60 00 00 00 00 00 00 00 (mov rax, gs:[0x60])
                if (i + 10 < code.Length
                    && code[i + 1] == 0x48
                    && code[i + 2] == 0xA1
                    && BinaryPrimitives.ReadUInt64LittleEndian(code.Slice(i + 3, 8)) == 0x60ul)
                {
                    return true;
                }

                // 65 48 8B ... without REX? Check 65 8B 04 25 60 00 00 00 (32-bit zero-extended)
                if (i + 7 < code.Length
                    && code[i + 1] == 0x8B
                    && (code[i + 2] & 0xC7) == 0x04
                    && code[i + 3] == 0x25
                    && BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(i + 4, 4)) == 0x60u)
                {
                    return true;
                }
            }
            // x86 FS segment prefix (0x64)
            else if (b0 == 0x64)
            {
                // 64 A1 30 00 00 00 (mov eax, fs:[0x30])
                if (i + 5 < code.Length && code[i + 1] == 0xA1)
                {
                    uint disp = BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(i + 2, 4));
                    if (disp == 0x30u)
                    {
                        return true;
                    }

                    if (disp == 0x18u && HasNearbyByteOffsetLoad(code, i + 6, 32, 0x30, is64Bit: false))
                    {
                        return true;
                    }
                }

                // 64 8B <modrm> ...
                if (i + 3 < code.Length && code[i + 1] == 0x8B)
                {
                    byte modRm = code[i + 2];
                    byte mod = (byte)(modRm >> 6);
                    byte rm = (byte)(modRm & 0x07);

                    // Absolute disp32: 64 8B [05|0D|15|1D|25|2D|35|3D] 30 00 00 00
                    if (mod == 0 && rm == 5 && i + 6 < code.Length)
                    {
                        uint disp = BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(i + 3, 4));
                        if (disp == 0x30u)
                        {
                            return true;
                        }

                        if (disp == 0x18u && HasNearbyByteOffsetLoad(code, i + 7, 32, 0x30, is64Bit: false))
                        {
                            return true;
                        }
                    }

                    // Register-indexed fs:[reg+0x30]: 64 8B [40..7F] 30
                    if (mod == 1 && rm != 4 && code[i + 3] == 0x30)
                    {
                        return true;
                    }
                }

                // 64 FF 35 30 00 00 00 (push dword ptr fs:[0x30])
                if (i + 6 < code.Length
                    && code[i + 1] == 0xFF
                    && code[i + 2] == 0x35
                    && BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(i + 3, 4)) == 0x30u)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasNearbyByteOffsetLoad(
        ReadOnlySpan<byte> code,
        int start,
        int windowBytes,
        byte targetOffset,
        bool is64Bit)
    {
        int end = Math.Min(code.Length - 2, start + windowBytes);
        for (int j = start; j < end; j++)
        {
            if (is64Bit)
            {
                if (j + 3 < code.Length
                    && (code[j] == 0x48 || code[j] == 0x4C)
                    && code[j + 1] == 0x8B
                    && (code[j + 2] >> 6) == 1
                    && code[j + 3] == targetOffset)
                {
                    return true;
                }
            }
            else if (code[j] == 0x8B && (code[j + 1] >> 6) == 1 && code[j + 2] == targetOffset)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Detects direct NT syscall stubs (<c>mov r10, rcx; mov eax, imm32; syscall/int 0x2e</c>
    /// and x86 <c>mov eax, ssn; int 0x2e / sysenter / call fs:[0xC0]</c>).
    /// </summary>
    private static bool HasDirectSyscall(
        ReadOnlySpan<byte> code,
        Stopwatch stopwatch,
        long deadlineMs,
        ref bool truncated)
    {
        for (int i = 0; i < code.Length - 6; i++)
        {
            if ((i & 0x3FFF) == 0 && IsBudgetExceeded(stopwatch, deadlineMs, ref truncated))
            {
                return false;
            }

            // Pattern A (x64 canonical): 4C 8B D1 (mov r10, rcx) -> B8 <ssn:u16> 00 00 -> 0F 05 / CD 2E
            if (code[i] == 0x4C && code[i + 1] == 0x8B && code[i + 2] == 0xD1)
            {
                int searchEnd = Math.Min(code.Length - 2, i + 36);
                bool foundSsn = false;
                for (int j = i + 3; j < searchEnd; j++)
                {
                    if (code[j] == 0xB8 && j + 4 < code.Length)
                    {
                        uint ssn = BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(j + 1, 4));
                        if (ssn <= 0x2000u)
                        {
                            foundSsn = true;
                        }
                    }

                    if (foundSsn && IsSyscallTrapOpcode(code, j))
                    {
                        return true;
                    }
                }
            }

            // Pattern B (reordered x64 or x86): B8 <ssn:u16> 00 00 -> (4C 8B D1)? -> 0F 05 / CD 2E / 0F 34 / call fs:[0xC0]
            if (code[i] == 0xB8 && i + 6 < code.Length)
            {
                uint ssn = BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(i + 1, 4));
                if (ssn > 0x2000u)
                {
                    continue;
                }

                int searchEnd = Math.Min(code.Length - 1, i + 28);
                bool sawMovR10Rcx = false;
                for (int j = i + 5; j < searchEnd; j++)
                {
                    if (j + 2 < code.Length && code[j] == 0x4C && code[j + 1] == 0x8B && code[j + 2] == 0xD1)
                    {
                        sawMovR10Rcx = true;
                    }

                    if (sawMovR10Rcx && IsSyscallTrapOpcode(code, j))
                    {
                        return true;
                    }

                    // x86 explicit int 0x2e (CD 2E) or sysenter (0F 34) or WoW64 fast syscall (64 FF 15 C0 00 00 00)
                    if (code[j] == 0xCD && code[j + 1] == 0x2E)
                    {
                        return true;
                    }

                    if (code[j] == 0x0F && code[j + 1] == 0x34)
                    {
                        return true;
                    }

                    if (j + 6 < code.Length
                        && code[j] == 0x64
                        && code[j + 1] == 0xFF
                        && code[j + 2] == 0x15
                        && BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(j + 3, 4)) == 0xC0u)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static bool IsSyscallTrapOpcode(ReadOnlySpan<byte> code, int index) =>
        index + 1 < code.Length
        && ((code[index] == 0x0F && code[index + 1] == 0x05)
            || (code[index] == 0xCD && code[index + 1] == 0x2E));

    /// <summary>
    /// Detects API export hashing loops (<c>ror reg, 0x0d</c> / <c>0x07</c> / <c>0x0b</c> / <c>0x13</c>,
    /// hardware <c>crc32</c>, or DJB2/FNV-1a multiply) enclosed by or adjacent to a tight backward branch.
    /// </summary>
    private static bool HasApiHashLoop(
        ReadOnlySpan<byte> code,
        Stopwatch stopwatch,
        long deadlineMs,
        ref bool truncated)
    {
        for (int i = 0; i < code.Length - 3; i++)
        {
            if ((i & 0x3FFF) == 0 && IsBudgetExceeded(stopwatch, deadlineMs, ref truncated))
            {
                return false;
            }

            bool isHashOp = false;

            // C1 [C8..CF] <imm8>: ror r32, imm8 (classic ROR13 = 0x0D, ROR7 = 0x07, ROR11 = 0x0B, ROR19 = 0x13)
            if (code[i] == 0xC1
                && code[i + 1] is >= 0xC8 and <= 0xCF
                && code[i + 2] is 0x0D or 0x07 or 0x0B or 0x13)
            {
                isHashOp = true;
            }
            // F2 0F 38 F0/F1: hardware CRC32
            else if (i + 4 < code.Length
                && code[i] == 0xF2
                && code[i + 1] == 0x0F
                && code[i + 2] == 0x38
                && (code[i + 3] == 0xF0 || code[i + 3] == 0xF1))
            {
                isHashOp = true;
            }
            // 69 <modrm> 93 01 00 01: FNV-1a prime (0x01000193)
            else if (i + 5 < code.Length
                && code[i] == 0x69
                && (code[i + 1] >> 6) == 3
                && BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(i + 2, 4)) == 0x01000193u)
            {
                isHashOp = true;
            }
            // 6B <modrm> 21: DJB2 imul reg, reg, 33
            else if (code[i] == 0x6B && (code[i + 1] >> 6) == 3 && code[i + 2] == 0x21)
            {
                isHashOp = true;
            }

            if (isHashOp && HasEnclosingBackwardShortBranch(code, i, maxForwardDistance: 40, maxLoopSpan: 64))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Detects non-zeroing memory-operand XOR decryption loops enclosed within a tight backward branch.
    /// </summary>
    private static bool HasNzxorLoop(
        ReadOnlySpan<byte> code,
        Stopwatch stopwatch,
        long deadlineMs,
        ref bool truncated)
    {
        for (int i = 0; i < code.Length - 4; i++)
        {
            if ((i & 0x3FFF) == 0 && IsBudgetExceeded(stopwatch, deadlineMs, ref truncated))
            {
                return false;
            }

            byte op = code[i];
            bool isNonZeroingMemXor = false;

            // 30 / 31 / 32 / 33: xor r/m8,r8 | r/m32,r32 | r8,r/m8 | r32,r/m32 with memory operand (mod != 3)
            if (op is 0x30 or 0x31 or 0x32 or 0x33)
            {
                byte modRm = code[i + 1];
                byte mod = (byte)(modRm >> 6);
                if (mod != 3)
                {
                    isNonZeroingMemXor = true;
                }
            }
            // 80 /6 imm8 (xor byte ptr [mem], imm8 != 0) or 83 /6 imm8 (xor dword/qword ptr [mem], imm8 != 0)
            else if (op is 0x80 or 0x83)
            {
                byte modRm = code[i + 1];
                byte mod = (byte)(modRm >> 6);
                byte regOp = (byte)((modRm >> 3) & 0x07);
                if (regOp == 6 && mod != 3)
                {
                    int immOffset = EstimateModRmImmediateOffset(code, i + 1);
                    if (immOffset > 0 && immOffset < code.Length && code[immOffset] != 0)
                    {
                        isNonZeroingMemXor = true;
                    }
                }
            }
            // 81 /6 imm32 (xor dword ptr [mem], imm32 != 0)
            else if (op == 0x81)
            {
                byte modRm = code[i + 1];
                byte mod = (byte)(modRm >> 6);
                byte regOp = (byte)((modRm >> 3) & 0x07);
                if (regOp == 6 && mod != 3)
                {
                    int immOffset = EstimateModRmImmediateOffset(code, i + 1);
                    if (immOffset > 0
                        && immOffset + 4 <= code.Length
                        && BinaryPrimitives.ReadUInt32LittleEndian(code.Slice(immOffset, 4)) != 0u)
                    {
                        isNonZeroingMemXor = true;
                    }
                }
            }

            if (isNonZeroingMemXor
                && HasEnclosingBackwardShortBranch(code, i, maxForwardDistance: 32, maxLoopSpan: 48))
            {
                return true;
            }
        }

        return false;
    }

    private static int EstimateModRmImmediateOffset(ReadOnlySpan<byte> code, int modRmIndex)
    {
        if (modRmIndex >= code.Length)
        {
            return -1;
        }

        byte modRm = code[modRmIndex];
        byte mod = (byte)(modRm >> 6);
        byte rm = (byte)(modRm & 0x07);
        int pos = modRmIndex + 1;

        if (mod == 3)
        {
            return pos;
        }

        if (rm == 4)
        {
            if (pos >= code.Length)
            {
                return -1;
            }

            byte sib = code[pos++];
            if (mod == 0 && (sib & 0x07) == 5)
            {
                pos += 4;
            }
        }
        else if (mod == 0 && rm == 5)
        {
            pos += 4;
        }

        if (mod == 1)
        {
            pos += 1;
        }
        else if (mod == 2)
        {
            pos += 4;
        }

        return pos;
    }

    private static bool HasEnclosingBackwardShortBranch(
        ReadOnlySpan<byte> code,
        int targetOpIndex,
        int maxForwardDistance,
        int maxLoopSpan)
    {
        int scanEnd = Math.Min(code.Length - 2, targetOpIndex + maxForwardDistance);
        for (int j = targetOpIndex + 2; j <= scanEnd; j++)
        {
            byte branchOp = code[j];
            // Short conditional jumps (70..7F), loop/loopne/loope (E0..E2), or short jmp (EB)
            if ((branchOp is >= 0x70 and <= 0x7F) || branchOp is 0xE0 or 0xE1 or 0xE2 or 0xEB)
            {
                sbyte rel8 = unchecked((sbyte)code[j + 1]);
                if (rel8 < -2)
                {
                    int branchTarget = j + 2 + rel8;
                    int loopSize = (j + 2) - branchTarget;
                    if (branchTarget >= 0
                        && branchTarget <= targetOpIndex
                        && loopSize >= 4
                        && loopSize <= maxLoopSpan)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Detects stack-string construction (<c>&gt;= 8</c> consecutive ASCII immediate stores into
    /// <c>[rsp+disp]</c> / <c>[rbp+disp]</c> / <c>[esp+disp]</c> / <c>[ebp+disp]</c>).
    /// </summary>
    private static bool HasStackStrings(
        ReadOnlySpan<byte> code,
        Stopwatch stopwatch,
        long deadlineMs,
        ref bool truncated)
    {
        int consecutiveStores = 0;
        int asciiCharsConstructed = 0;
        int lastStoreEnd = -1;

        for (int i = 0; i < code.Length - 4; i++)
        {
            if ((i & 0x3FFF) == 0 && IsBudgetExceeded(stopwatch, deadlineMs, ref truncated))
            {
                return false;
            }

            if (lastStoreEnd >= 0 && (i - lastStoreEnd) > 16)
            {
                consecutiveStores = 0;
                asciiCharsConstructed = 0;
                lastStoreEnd = -1;
            }

            if (TryMatchStackImmediateAsciiStore(code, i, out int insnLen, out int charWeight))
            {
                consecutiveStores++;
                asciiCharsConstructed += charWeight;
                lastStoreEnd = i + insnLen;

                if ((consecutiveStores >= 8 && asciiCharsConstructed >= 6)
                    || (consecutiveStores >= 4 && asciiCharsConstructed >= 12))
                {
                    return true;
                }

                i = lastStoreEnd - 1;
            }
        }

        return false;
    }

    private static bool TryMatchStackImmediateAsciiStore(
        ReadOnlySpan<byte> code,
        int pos,
        out int instructionLength,
        out int asciiCharCount)
    {
        instructionLength = 0;
        asciiCharCount = 0;
        byte b0 = code[pos];

        // C6 44 24 <disp8> <imm8>: mov byte ptr [rsp/esp + disp8], imm8
        if (b0 == 0xC6 && pos + 4 < code.Length && code[pos + 1] == 0x44 && code[pos + 2] == 0x24)
        {
            if (IsStackStringByte(code[pos + 4]))
            {
                instructionLength = 5;
                asciiCharCount = IsPrintableAscii(code[pos + 4]) ? 1 : 0;
                return true;
            }

            return false;
        }

        // C6 84 24 <disp32> <imm8>: mov byte ptr [rsp/esp + disp32], imm8
        if (b0 == 0xC6 && pos + 7 < code.Length && code[pos + 1] == 0x84 && code[pos + 2] == 0x24)
        {
            if (IsStackStringByte(code[pos + 7]))
            {
                instructionLength = 8;
                asciiCharCount = IsPrintableAscii(code[pos + 7]) ? 1 : 0;
                return true;
            }

            return false;
        }

        // C6 45 <disp8> <imm8>: mov byte ptr [rbp/ebp + disp8], imm8
        if (b0 == 0xC6 && pos + 3 < code.Length && code[pos + 1] == 0x45)
        {
            if (IsStackStringByte(code[pos + 3]))
            {
                instructionLength = 4;
                asciiCharCount = IsPrintableAscii(code[pos + 3]) ? 1 : 0;
                return true;
            }

            return false;
        }

        // C6 85 <disp32> <imm8>: mov byte ptr [rbp/ebp + disp32], imm8
        if (b0 == 0xC6 && pos + 6 < code.Length && code[pos + 1] == 0x85)
        {
            if (IsStackStringByte(code[pos + 6]))
            {
                instructionLength = 7;
                asciiCharCount = IsPrintableAscii(code[pos + 6]) ? 1 : 0;
                return true;
            }

            return false;
        }

        // 66 C7 44 24 <disp8> <imm16> or 66 C7 45 <disp8> <imm16>: UTF-16LE / 2-byte ASCII stack store
        if (b0 == 0x66 && pos + 5 < code.Length && code[pos + 1] == 0xC7)
        {
            if (code[pos + 2] == 0x44 && code[pos + 3] == 0x24 && pos + 6 < code.Length)
            {
                int chars = CountAsciiInWord(code[pos + 5], code[pos + 6]);
                if (chars > 0)
                {
                    instructionLength = 7;
                    asciiCharCount = chars;
                    return true;
                }
            }
            else if (code[pos + 2] == 0x45)
            {
                int chars = CountAsciiInWord(code[pos + 4], code[pos + 5]);
                if (chars > 0)
                {
                    instructionLength = 6;
                    asciiCharCount = chars;
                    return true;
                }
            }

            return false;
        }

        // C7 44 24 <disp8> <imm32> or C7 45 <disp8> <imm32>: 4-byte ASCII / 2-char UTF-16LE stack store
        if (b0 == 0xC7 && pos + 6 < code.Length)
        {
            if (code[pos + 1] == 0x44 && code[pos + 2] == 0x24 && pos + 7 < code.Length)
            {
                int chars = CountAsciiInDword(code.Slice(pos + 4, 4));
                if (chars >= 2)
                {
                    instructionLength = 8;
                    asciiCharCount = chars;
                    return true;
                }
            }
            else if (code[pos + 1] == 0x45)
            {
                int chars = CountAsciiInDword(code.Slice(pos + 3, 4));
                if (chars >= 2)
                {
                    instructionLength = 7;
                    asciiCharCount = chars;
                    return true;
                }
            }
        }

        return false;
    }

    private static bool IsPrintableAscii(byte b) => b is >= 0x20 and <= 0x7E;

    private static bool IsStackStringByte(byte b) => IsPrintableAscii(b) || b == 0x00;

    private static int CountAsciiInWord(byte b0, byte b1)
    {
        if (IsPrintableAscii(b0) && b1 == 0x00)
        {
            return 1;
        }

        if (IsPrintableAscii(b0) && IsPrintableAscii(b1))
        {
            return 2;
        }

        return 0;
    }

    private static int CountAsciiInDword(ReadOnlySpan<byte> bytes)
    {
        // UTF-16LE pair: [ascii, 0, ascii, 0]
        if (IsPrintableAscii(bytes[0]) && bytes[1] == 0x00 && IsPrintableAscii(bytes[2]) && bytes[3] == 0x00)
        {
            return 2;
        }

        // 3 or 4 printable ASCII chars (optionally NUL-terminated at byte 3)
        if (IsPrintableAscii(bytes[0]) && IsPrintableAscii(bytes[1]) && IsPrintableAscii(bytes[2])
            && (IsPrintableAscii(bytes[3]) || bytes[3] == 0x00))
        {
            return bytes[3] == 0x00 ? 3 : 4;
        }

        return 0;
    }

    /// <summary>
    /// Detects anti-debug and VM-exit timing instruction clusters (<c>rdtsc</c> pairs,
    /// <c>rdtsc</c>+<c>cpuid</c>, <c>int 2d</c>, <c>icebp</c> clusters, or VMware backdoor magic).
    /// </summary>
    private static bool HasAntiDebugInstructionCluster(
        ReadOnlySpan<byte> code,
        Stopwatch stopwatch,
        long deadlineMs,
        ref bool truncated)
    {
        int lastRdtscPos = -1;
        int lastCpuidPos = -1;
        int int2dCount = 0;

        for (int i = 0; i < code.Length - 1; i++)
        {
            if ((i & 0x3FFF) == 0 && IsBudgetExceeded(stopwatch, deadlineMs, ref truncated))
            {
                return false;
            }

            byte b0 = code[i];
            byte b1 = code[i + 1];

            // 0F 31 (rdtsc) or 0F 01 F9 (rdtscp)
            if ((b0 == 0x0F && b1 == 0x31)
                || (i + 2 < code.Length && b0 == 0x0F && b1 == 0x01 && code[i + 2] == 0xF9))
            {
                if (lastRdtscPos >= 0 && (i - lastRdtscPos) <= 128)
                {
                    return true;
                }

                if (lastCpuidPos >= 0 && (i - lastCpuidPos) <= 64)
                {
                    return true;
                }

                lastRdtscPos = i;
            }
            // 0F A2 (cpuid)
            else if (b0 == 0x0F && b1 == 0xA2)
            {
                if (lastRdtscPos >= 0 && (i - lastRdtscPos) <= 64)
                {
                    return true;
                }

                lastCpuidPos = i;
            }
            // CD 2D (int 0x2d anti-debug interrupt)
            else if (b0 == 0xCD && b1 == 0x2D)
            {
                int2dCount++;
                bool hasAdjacentAntiDebug = (lastRdtscPos >= 0 && (i - lastRdtscPos) <= 128)
                    || (i >= 2 && ((code[i - 2] == 0x33 && code[i - 1] == 0xC0)
                        || (code[i - 2] == 0x31 && code[i - 1] == 0xC0)))
                    || (i + 2 < code.Length && code[i + 2] == 0xF1);
                if (int2dCount >= 2 || hasAdjacentAntiDebug)
                {
                    return true;
                }
            }
            // VMware I/O backdoor magic: 0x564D5868 ("VMXh") near 0x5658 ("VX")
            else if (i + 3 < code.Length
                && b0 == 0x68
                && b1 == 0x58
                && code[i + 2] == 0x4D
                && code[i + 3] == 0x56)
            {
                int searchEnd = Math.Min(code.Length - 2, i + 32);
                for (int j = Math.Max(0, i - 16); j < searchEnd; j++)
                {
                    if (code[j] == 0x58 && code[j + 1] == 0x56)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Detects statically embedded cryptographic constants (ChaCha20/Salsa20, AES S-boxes,
    /// SHA-256 IVs/round constants, MD5/SHA-1 IVs) or multiple well-known shellcode API hashes.
    /// </summary>
    private static bool HasCryptoOrSocketImmediates(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 16)
        {
            return false;
        }

        if (bytes.IndexOf(ChaCha20Sigma) >= 0
            || bytes.IndexOf(ChaCha20Tau) >= 0
            || bytes.IndexOf(AesForwardSboxPrefix) >= 0
            || bytes.IndexOf(AesInverseSboxPrefix) >= 0
            || bytes.IndexOf(Sha256IvLittleEndian) >= 0
            || bytes.IndexOf(Sha256IvBigEndian) >= 0
            || bytes.IndexOf(Sha256KLittleEndian) >= 0
            || bytes.IndexOf(Sha256KBigEndian) >= 0
            || bytes.IndexOf(Md5Sha1IvLittleEndian) >= 0)
        {
            return true;
        }

        // Check for >= 2 distinct classic ROR-13 shellcode loader/socket API hashes.
        int matchedHashCount = 0;
        Span<byte> needle = stackalloc byte[4];
        for (int h = 0; h < s_knownRor13SocketAndLoaderHashes.Length; h++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(needle, s_knownRor13SocketAndLoaderHashes[h]);
            if (bytes.IndexOf(needle) >= 0)
            {
                matchedHashCount++;
                if (matchedHashCount >= 2)
                {
                    return true;
                }
            }
        }

        return false;
    }
}
