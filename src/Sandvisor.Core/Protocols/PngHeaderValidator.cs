using System.Buffers.Binary;

namespace Sandvisor.Core.Protocols;

/// <summary>
/// Validates untrusted PNG icon payloads (byte length, magic signature, and IHDR bounds)
/// before storing them in SQLite telemetry or handing them to an image decoder, preventing
/// decompression pixel-bomb DoS attacks.
/// </summary>
public static class PngHeaderValidator
{
    public const int MaxIconBytes = 64 * 1024;
    public const int MaxIconDimension = 256;
    public const int MaxIconBase64Length = ((MaxIconBytes + 2) / 3) * 4 + 16;

    private const int MinimumPngHeaderBytes = 33; // 8B sig + 4B len + 4B "IHDR" + 13B IHDR + 4B CRC
    private const uint ExpectedIhdrLength = 13u;

    private static ReadOnlySpan<byte> PngSignature => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    private static ReadOnlySpan<byte> IhdrChunkType => "IHDR"u8;

    public static bool TryValidateAndDecodeBase64(
        string? base64,
        out byte[] pngBytes,
        int maxBytes = MaxIconBytes,
        int maxDimension = MaxIconDimension)
    {
        pngBytes = [];
        if (string.IsNullOrWhiteSpace(base64))
        {
            return false;
        }

        string trimmed = base64.Trim();
        int maxEncodedLength = ((maxBytes + 2) / 3) * 4 + 16;
        if (trimmed.Length == 0 || trimmed.Length > maxEncodedLength)
        {
            return false;
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(trimmed);
        }
        catch (FormatException)
        {
            return false;
        }

        if (!IsValidPng(decoded, maxBytes, maxDimension))
        {
            return false;
        }

        pngBytes = decoded;
        return true;
    }

    public static bool IsValidPng(
        ReadOnlySpan<byte> bytes,
        int maxBytes = MaxIconBytes,
        int maxDimension = MaxIconDimension)
    {
        return TryReadValidatedDimensions(bytes, out _, out _, maxBytes, maxDimension);
    }

    public static bool TryReadValidatedDimensions(
        ReadOnlySpan<byte> bytes,
        out int width,
        out int height,
        int maxBytes = MaxIconBytes,
        int maxDimension = MaxIconDimension)
    {
        width = 0;
        height = 0;

        if (bytes.Length < MinimumPngHeaderBytes || bytes.Length > maxBytes)
        {
            return false;
        }

        if (!bytes[..8].SequenceEqual(PngSignature))
        {
            return false;
        }

        uint ihdrLength = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(8, 4));
        if (ihdrLength != ExpectedIhdrLength)
        {
            return false;
        }

        if (!bytes.Slice(12, 4).SequenceEqual(IhdrChunkType))
        {
            return false;
        }

        uint parsedWidth = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(16, 4));
        uint parsedHeight = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(20, 4));
        if (parsedWidth == 0 || parsedHeight == 0
            || parsedWidth > (uint)maxDimension
            || parsedHeight > (uint)maxDimension)
        {
            return false;
        }

        byte bitDepth = bytes[24];
        byte colorType = bytes[25];
        byte compression = bytes[26];
        byte filter = bytes[27];
        byte interlace = bytes[28];

        if (bitDepth is not (1 or 2 or 4 or 8 or 16))
        {
            return false;
        }

        if (colorType is not (0 or 2 or 3 or 4 or 6))
        {
            return false;
        }

        if (compression != 0 || filter != 0 || interlace > 1)
        {
            return false;
        }

        width = (int)parsedWidth;
        height = (int)parsedHeight;
        return true;
    }
}
