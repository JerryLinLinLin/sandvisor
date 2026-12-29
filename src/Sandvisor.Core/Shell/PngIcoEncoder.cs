using System.Buffers.Binary;

namespace Sandvisor.Core.Shell;

public readonly record struct PngIcoFrame(int Size, byte[] PngBytes);

/// <summary>
/// Zero-dependency Native AOT multi-resolution Windows ICO encoder embedding Vista+ PNG frames
/// (16, 32, 48, 128, 256 px) directly into standard ICONDIR / ICONDIRENTRY containers.
/// </summary>
public static class PngIcoEncoder
{
    private const int IconDirHeaderSize = 6;
    private const int IconDirEntrySize = 16;
    private const int MaxFrames = 8;

    private static ReadOnlySpan<byte> PngSignature => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    public static byte[] Encode(IReadOnlyList<PngIcoFrame> frames)
    {
        ArgumentNullException.ThrowIfNull(frames);
        if (frames.Count == 0 || frames.Count > MaxFrames)
        {
            throw new ArgumentOutOfRangeException(
                nameof(frames),
                $"ICO encoding requires between 1 and {MaxFrames} PNG frames.");
        }

        long totalPngBytes = 0;
        for (int i = 0; i < frames.Count; i++)
        {
            PngIcoFrame frame = frames[i];
            if (frame.Size is < 1 or > 256)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(frames),
                    $"ICO frame dimension {frame.Size} must be between 1 and 256 pixels.");
            }

            if (frame.PngBytes is null
                || frame.PngBytes.Length < PngSignature.Length
                || !frame.PngBytes.AsSpan(0, PngSignature.Length).SequenceEqual(PngSignature))
            {
                throw new ArgumentException("Every ICO frame must contain valid PNG-encoded bytes.", nameof(frames));
            }

            totalPngBytes += frame.PngBytes.Length;
        }

        int headerBytes = IconDirHeaderSize + (frames.Count * IconDirEntrySize);
        long totalLength = headerBytes + totalPngBytes;
        if (totalLength > 8L * 1024 * 1024)
        {
            throw new ArgumentException("Encoded ICO payload exceeds the 8 MiB safety cap.", nameof(frames));
        }

        byte[] output = new byte[totalLength];
        Span<byte> span = output;

        // ICONDIR: idReserved (0), idType (1 = icon), idCount
        BinaryPrimitives.WriteUInt16LittleEndian(span[0..2], 0);
        BinaryPrimitives.WriteUInt16LittleEndian(span[2..4], 1);
        BinaryPrimitives.WriteUInt16LittleEndian(span[4..6], checked((ushort)frames.Count));

        int imageOffset = headerBytes;
        for (int i = 0; i < frames.Count; i++)
        {
            PngIcoFrame frame = frames[i];
            int entryOffset = IconDirHeaderSize + (i * IconDirEntrySize);
            byte encodedDimension = frame.Size >= 256 ? (byte)0 : (byte)frame.Size;

            span[entryOffset] = encodedDimension;          // bWidth (0 means 256)
            span[entryOffset + 1] = encodedDimension;      // bHeight (0 means 256)
            span[entryOffset + 2] = 0;                     // bColorCount
            span[entryOffset + 3] = 0;                     // bReserved
            BinaryPrimitives.WriteUInt16LittleEndian(span[(entryOffset + 4)..(entryOffset + 6)], 1);   // wPlanes
            BinaryPrimitives.WriteUInt16LittleEndian(span[(entryOffset + 6)..(entryOffset + 8)], 32);  // wBitCount
            BinaryPrimitives.WriteUInt32LittleEndian(span[(entryOffset + 8)..(entryOffset + 12)], checked((uint)frame.PngBytes.Length));
            BinaryPrimitives.WriteUInt32LittleEndian(span[(entryOffset + 12)..(entryOffset + 16)], checked((uint)imageOffset));

            frame.PngBytes.CopyTo(span.Slice(imageOffset, frame.PngBytes.Length));
            imageOffset += frame.PngBytes.Length;
        }

        return output;
    }
}
