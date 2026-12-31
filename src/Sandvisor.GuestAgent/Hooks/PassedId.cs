using System.Buffers.Binary;

namespace Sandvisor.GuestAgent.Hooks;

/// <summary>
/// Process and thread IDs as a program passed them to Windows. Windows ignores the last two bits: opening ID + 1, + 2
/// or + 3 opens the same process or thread. They are rounded where the agent first reads them, so that everything
/// after that sees the real ID. IDs that come from Windows itself need none of this.
/// </summary>
internal static class PassedId
{
    private const uint IgnoredBits = 3u;
    private const ulong Low = IgnoredBits;
    private const ulong High = (ulong)IgnoredBits << 32;

    public static uint Round(uint id) => id & ~IgnoredBits;

    /// <summary>Rounds the IDs in the arguments and in the extra value of a hook record.</summary>
    public static void RoundAll(ref SvApiEventRecord record, Span<byte> tlv)
    {
        (int firstSlot, int lastSlot, ulong extraBits) = (SvApiId)record.ApiId switch
        {
            SvApiId.NtOpenProcess => (0, 0, High),
            SvApiId.NtOpenThread => (0, 1, High | Low),
            SvApiId.CreateToolhelp32Snapshot => (1, 1, Low),
            SvApiId.MiniDumpWriteDump => (0, 0, High),
            SvApiId.SetWindowsHookExW or SvApiId.SetWindowsHookExA => (1, 1, Low),
            _ => (0, -1, 0ul),
        };
        record.AuxValue &= ~extraBits;

        // Slot, type and value. All arguments up to the last ID have four bytes.
        const int EntrySize = 2 + sizeof(uint);
        while (tlv.Length >= EntrySize
            && tlv[0] <= lastSlot
            && (SvTlvWireType)tlv[1] is SvTlvWireType.U32 or SvTlvWireType.I32)
        {
            if (tlv[0] >= firstSlot)
            {
                Span<byte> value = tlv.Slice(2, sizeof(uint));
                BinaryPrimitives.WriteUInt32LittleEndian(value, Round(BinaryPrimitives.ReadUInt32LittleEndian(value)));
            }

            tlv = tlv[EntrySize..];
        }
    }
}
