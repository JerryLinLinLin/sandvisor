using System.Buffers.Binary;

namespace Sandvisor.GuestAgent.Hooks;

/// <summary>
/// Repeats what the Windows loader does to a program that does not run at its preferred address. The table comes
/// from a file that may be hostile, so every value in it is checked before use.
/// </summary>
internal static class BaseRelocations
{
    /// <summary>The widest fixup. Callers that compare a range need this much of the file around it.</summary>
    public const int MaxFixupBytes = sizeof(ulong);

    private const int BlockHeaderBytes = 8;
    private const uint PageSize = 0x1000u;

    private enum FixupType
    {
        High = 1,
        Low = 2,
        HighLow = 3,
        Dir64 = 10,
    }

    /// <summary>
    /// Adds <paramref name="delta"/> to every address that <paramref name="table"/> lists and that lies completely
    /// inside <paramref name="code"/>, which starts at <paramref name="codeRva"/>. A malformed table ends the walk.
    /// </summary>
    public static void Apply(Span<byte> code, uint codeRva, ReadOnlySpan<byte> table, ulong delta)
    {
        ulong codeEnd = (ulong)codeRva + (uint)code.Length;
        while (table.Length >= BlockHeaderBytes)
        {
            uint pageRva = BinaryPrimitives.ReadUInt32LittleEndian(table);
            uint blockBytes = BinaryPrimitives.ReadUInt32LittleEndian(table[sizeof(uint)..]);
            if (blockBytes < BlockHeaderBytes || blockBytes > (uint)table.Length)
            {
                return;
            }

            if (pageRva < codeEnd && (ulong)pageRva + PageSize > codeRva)
            {
                ApplyBlock(code, codeRva, pageRva, table[BlockHeaderBytes..(int)blockBytes], delta);
            }

            table = table[(int)blockBytes..];
        }
    }

    private static void ApplyBlock(Span<byte> code, uint codeRva, uint pageRva, ReadOnlySpan<byte> entries, ulong delta)
    {
        for (; entries.Length >= sizeof(ushort); entries = entries[sizeof(ushort)..])
        {
            ushort entry = BinaryPrimitives.ReadUInt16LittleEndian(entries);
            var type = (FixupType)(entry >> 12);
            int width = type switch
            {
                FixupType.High or FixupType.Low => sizeof(ushort),
                FixupType.HighLow => sizeof(uint),
                FixupType.Dir64 => sizeof(ulong),
                _ => 0,
            };

            long offset = (long)pageRva + (entry & 0xFFF) - codeRva;
            if (width == 0 || offset < 0 || offset + width > code.Length)
            {
                continue;
            }

            Span<byte> target = code.Slice((int)offset, width);
            switch (type)
            {
                case FixupType.High:
                    BinaryPrimitives.WriteUInt16LittleEndian(
                        target,
                        unchecked((ushort)(BinaryPrimitives.ReadUInt16LittleEndian(target) + (ushort)(delta >> 16))));
                    break;
                case FixupType.Low:
                    BinaryPrimitives.WriteUInt16LittleEndian(
                        target,
                        unchecked((ushort)(BinaryPrimitives.ReadUInt16LittleEndian(target) + (ushort)delta)));
                    break;
                case FixupType.HighLow:
                    BinaryPrimitives.WriteUInt32LittleEndian(
                        target,
                        unchecked(BinaryPrimitives.ReadUInt32LittleEndian(target) + (uint)delta));
                    break;
                case FixupType.Dir64:
                    BinaryPrimitives.WriteUInt64LittleEndian(
                        target,
                        unchecked(BinaryPrimitives.ReadUInt64LittleEndian(target) + delta));
                    break;
            }
        }
    }
}
