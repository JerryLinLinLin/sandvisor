using System.Buffers.Binary;
using System.Text;

namespace Sandvisor.Core.Shell;

/// <summary>
/// Raw fields of an MS-SHLLINK <c>.lnk</c> file. Every string is untrusted input.
/// </summary>
public readonly ref struct ParsedShellLink
{
    public uint ShowCommand { get; init; }

    public ReadOnlySpan<byte> TargetIdList { get; init; }

    public string? LocalBasePath { get; init; }

    public string? RelativePath { get; init; }

    public string? WorkingDirectory { get; init; }

    public string? Arguments { get; init; }

    public string? IconLocation { get; init; }

    public string? EnvironmentTarget { get; init; }

    public string? IconEnvironmentTarget { get; init; }

    /// <summary>Offset of the first byte after the parsed content.</summary>
    public int EndPosition { get; init; }

    public bool ReachedTerminalBlock { get; init; }

    public bool HasOversizedUnknownExtraBlock { get; init; }
}

/// <summary>
/// Bounded, iterative MS-SHLLINK <c>.lnk</c> parser for untrusted files.
/// Unlike <see cref="ShellShortcutWriter.TryReadShortcut"/> it never calls the Windows Shell, so the host can read
/// shortcuts that come from a guest disk.
/// </summary>
public static class ShellLinkParser
{
    public const int HeaderSize = 0x4C;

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
    private const uint MaxBenignUnknownExtraBlockBytes = 4096u;

    private static ReadOnlySpan<byte> ShellLinkClsid =>
    [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
    ];

    public static bool IsShellLink(ReadOnlySpan<byte> prefix) =>
        prefix.Length >= 20
        && BinaryPrimitives.ReadUInt32LittleEndian(prefix[..4]) == HeaderSize
        && prefix.Slice(4, 16).SequenceEqual(ShellLinkClsid);

    public static bool TryParse(ReadOnlySpan<byte> data, out ParsedShellLink link)
    {
        link = default;
        if (data.Length < HeaderSize || !IsShellLink(data))
        {
            return false;
        }

        uint linkFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0x14, 4));
        uint showCommand = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0x3C, 4));
        bool isUnicode = (linkFlags & LnkFlagIsUnicode) != 0u;

        int pos = HeaderSize;

        // Section 1: LinkTargetIDList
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

        link = new ParsedShellLink
        {
            ShowCommand = showCommand,
            TargetIdList = targetIdListSlice,
            LocalBasePath = localBasePath,
            RelativePath = relativePath,
            WorkingDirectory = workingDir,
            Arguments = arguments,
            IconLocation = iconLocation,
            EnvironmentTarget = envTarget,
            IconEnvironmentTarget = iconEnvTarget,
            EndPosition = pos,
            ReachedTerminalBlock = reachedTerminalBlock,
            HasOversizedUnknownExtraBlock = sawOversizedUnknownExtraBlock,
        };
        return true;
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
}
