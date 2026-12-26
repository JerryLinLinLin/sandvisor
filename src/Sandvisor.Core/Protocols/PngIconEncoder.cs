using System.Buffers.Binary;
using System.IO.Compression;

namespace Sandvisor.Core.Protocols;

/// <summary>
/// Zero-dependency, Native AOT-safe 32-bit BGRA to PNG encoder for host Shell and guest process icons.
/// </summary>
public static class PngIconEncoder
{
    private static readonly uint[] s_crc32Table = BuildCrc32Table();

    private static ReadOnlySpan<byte> PngSignature => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    /// <summary>
    /// Converts premultiplied 32-bit BGRA pixels (such as DIB sections returned by Windows Shell
    /// <c>IShellItemImageFactory::GetImage</c>) into straight-alpha BGRA in place so encoded PNGs
    /// do not suffer double-premultiplication dark fringing when composited by Avalonia/Skia.
    /// Pixels that already use straight alpha are left untouched.
    /// </summary>
    public static void UnpremultiplyBgraInPlaceIfNeeded(Span<byte> bgraPixels)
    {
        bool hasSemiTransparent = false;
        for (int i = 0; i + 3 < bgraPixels.Length; i += 4)
        {
            byte a = bgraPixels[i + 3];
            if (a is > 0 and < 255)
            {
                hasSemiTransparent = true;
                if (bgraPixels[i] > a || bgraPixels[i + 1] > a || bgraPixels[i + 2] > a)
                {
                    // Already straight alpha (channel exceeds alpha).
                    return;
                }
            }
        }

        if (!hasSemiTransparent)
        {
            return;
        }

        for (int i = 0; i + 3 < bgraPixels.Length; i += 4)
        {
            byte a = bgraPixels[i + 3];
            if (a == 0)
            {
                bgraPixels[i] = 0;
                bgraPixels[i + 1] = 0;
                bgraPixels[i + 2] = 0;
            }
            else if (a < 255)
            {
                int half = a >> 1;
                bgraPixels[i] = (byte)Math.Min(255, ((bgraPixels[i] * 255) + half) / a);
                bgraPixels[i + 1] = (byte)Math.Min(255, ((bgraPixels[i + 1] * 255) + half) / a);
                bgraPixels[i + 2] = (byte)Math.Min(255, ((bgraPixels[i + 2] * 255) + half) / a);
            }
        }
    }

    public static byte[] EncodeStraightBgraToPng(ReadOnlySpan<byte> bgraPixels, int width, int height)
    {
        if (width <= 0 || height <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(width), "Icon dimensions must be positive.");
        }

        int srcStride = width * 4;
        if (bgraPixels.Length < height * srcStride)
        {
            throw new ArgumentException("Pixel buffer is smaller than width * height * 4.", nameof(bgraPixels));
        }

        int rawScanlineStride = 1 + srcStride;
        var rawScanlines = new byte[height * rawScanlineStride];

        for (int y = 0; y < height; y++)
        {
            int srcRowOffset = y * srcStride;
            int dstRowOffset = y * rawScanlineStride;
            rawScanlines[dstRowOffset] = 0; // PNG filter type 0 (None)

            for (int x = 0; x < width; x++)
            {
                int srcPixel = srcRowOffset + (x * 4);
                int dstPixel = dstRowOffset + 1 + (x * 4);
                rawScanlines[dstPixel] = bgraPixels[srcPixel + 2];     // R
                rawScanlines[dstPixel + 1] = bgraPixels[srcPixel + 1]; // G
                rawScanlines[dstPixel + 2] = bgraPixels[srcPixel];     // B
                rawScanlines[dstPixel + 3] = bgraPixels[srcPixel + 3]; // A
            }
        }

        using var compressedStream = new MemoryStream(capacity: (rawScanlines.Length / 2) + 64);
        using (var zlib = new ZLibStream(compressedStream, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(rawScanlines);
        }

        ReadOnlySpan<byte> compressedData = compressedStream.TryGetBuffer(out ArraySegment<byte> buffer)
            ? buffer.AsSpan()
            : compressedStream.ToArray().AsSpan();

        Span<byte> ihdr = stackalloc byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr[0..4], width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr[4..8], height);
        ihdr[8] = 8; // Bit depth: 8 bits per channel
        ihdr[9] = 6; // Color type: Truecolor with alpha (RGBA)
        ihdr[10] = 0; // Compression method: DEFLATE
        ihdr[11] = 0; // Filter method: adaptive
        ihdr[12] = 0; // Interlace method: none

        var pngBytes = new byte[PngSignature.Length + 25 + (12 + compressedData.Length) + 12];
        PngSignature.CopyTo(pngBytes);

        int offset = PngSignature.Length;
        offset += WritePngChunk(pngBytes.AsSpan(offset), "IHDR"u8, ihdr);
        offset += WritePngChunk(pngBytes.AsSpan(offset), "IDAT"u8, compressedData);
        _ = WritePngChunk(pngBytes.AsSpan(offset), "IEND"u8, ReadOnlySpan<byte>.Empty);

        return pngBytes;
    }

    private static int WritePngChunk(Span<byte> destination, ReadOnlySpan<byte> chunkType, ReadOnlySpan<byte> data)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)data.Length);
        chunkType.CopyTo(destination.Slice(4, 4));
        if (!data.IsEmpty)
        {
            data.CopyTo(destination.Slice(8, data.Length));
        }

        uint crc = ComputeCrc32(chunkType, data);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(8 + data.Length, 4), crc);
        return 12 + data.Length;
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> chunkType, ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < chunkType.Length; i++)
        {
            crc = s_crc32Table[(crc ^ chunkType[i]) & 0xFFu] ^ (crc >> 8);
        }

        for (int i = 0; i < data.Length; i++)
        {
            crc = s_crc32Table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
        }

        return crc ^ 0xFFFFFFFFu;
    }

    private static uint[] BuildCrc32Table()
    {
        var table = new uint[256];
        for (int i = 0; i < 256; i++)
        {
            uint crc = (uint)i;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 1u) != 0u
                    ? (crc >> 1) ^ 0xEDB88320u
                    : crc >> 1;
            }

            table[i] = crc;
        }

        return table;
    }
}
