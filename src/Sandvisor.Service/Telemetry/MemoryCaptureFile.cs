using System.Security.Cryptography;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// On-disk container for host-side memory captures. Captured payloads are often live malware, so they are
/// AES-256-GCM encrypted in memory before they reach the disk; otherwise host antivirus software deletes them.
/// The random key sits in the file header: the container keeps signatures from matching and is not meant to
/// keep the content secret (the directory ACL does that).
/// </summary>
/// <remarks>Layout: magic and version (8) | key (32) | nonce (12) | tag (16) | ciphertext.</remarks>
internal static class MemoryCaptureFile
{
    internal const int HeaderBytes = MagicBytes + KeyBytes + NonceBytes + TagBytes;

    private const string ConversionTempSuffix = ".converting";

    private const int MagicBytes = 8;
    private const int KeyBytes = 32;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    private static ReadOnlySpan<byte> Magic => "SVMCAP\0\u0001"u8;

    /// <summary>An interrupted conversion left this file behind. It is not a capture.</summary>
    public static bool IsConversionTempFile(string path) =>
        path.EndsWith(ConversionTempSuffix, StringComparison.OrdinalIgnoreCase);

    public static void Write(string path, ReadOnlySpan<byte> content, FileMode mode)
    {
        byte[] container = Encrypt(content);
        using var stream = new FileStream(path, mode, FileAccess.Write, FileShare.Read);
        stream.Write(container);
    }

    /// <summary>Reads and decrypts a capture file into memory.</summary>
    /// <exception cref="InvalidDataException">The file is not a capture container, or it was changed.</exception>
    public static byte[] Read(string path, long maxContentBytes)
    {
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        long length = stream.Length;
        if (length < HeaderBytes)
        {
            throw new InvalidDataException("The memory capture file is incomplete.");
        }

        if (length - HeaderBytes > maxContentBytes)
        {
            throw new IOException($"The memory capture exceeds the maximum allowed size ({maxContentBytes} bytes).");
        }

        Span<byte> header = stackalloc byte[HeaderBytes];
        stream.ReadExactly(header);
        if (!header[..MagicBytes].SequenceEqual(Magic))
        {
            throw new InvalidDataException("The memory capture file has an unknown format.");
        }

        byte[] content = new byte[length - HeaderBytes];
        stream.ReadExactly(content);
        try
        {
            using var aes = new AesGcm(header.Slice(MagicBytes, KeyBytes), TagBytes);
            aes.Decrypt(
                header.Slice(MagicBytes + KeyBytes, NonceBytes),
                content,
                header.Slice(MagicBytes + KeyBytes + NonceBytes, TagBytes),
                content,
                header[..MagicBytes]);
        }
        catch (AuthenticationTagMismatchException ex)
        {
            throw new InvalidDataException("The memory capture file was changed after it was saved.", ex);
        }

        return content;
    }

    /// <summary>
    /// Replaces a capture that a release before the encrypted format saved as plain bytes. Returns
    /// <see langword="false"/> when the file already uses the container format.
    /// </summary>
    public static bool ConvertLegacyFile(string path, long maxContentBytes)
    {
        byte[] content;
        DateTime lastWriteUtc;
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Span<byte> prefix = stackalloc byte[MagicBytes];
            int read = stream.ReadAtLeast(prefix, MagicBytes, throwOnEndOfStream: false);
            if (prefix[..read].SequenceEqual(Magic))
            {
                return false;
            }

            if (stream.Length > maxContentBytes)
            {
                throw new IOException($"The memory capture exceeds the maximum allowed size ({maxContentBytes} bytes).");
            }

            content = new byte[stream.Length];
            stream.Position = 0;
            stream.ReadExactly(content);
            lastWriteUtc = File.GetLastWriteTimeUtc(stream.SafeFileHandle);
        }

        string tempPath = path + ConversionTempSuffix;
        try
        {
            using (var stream = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                stream.Write(Encrypt(content));

                // The original is the only copy, so the new file has to be on the disk before it is replaced.
                stream.Flush(flushToDisk: true);
            }

            File.SetLastWriteTimeUtc(tempPath, lastWriteUtc);
            File.Move(tempPath, path, overwrite: true);
            return true;
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The next conversion deletes it.
        }
    }

    private static byte[] Encrypt(ReadOnlySpan<byte> content)
    {
        byte[] container = new byte[HeaderBytes + content.Length];
        Magic.CopyTo(container);
        Span<byte> key = container.AsSpan(MagicBytes, KeyBytes);
        Span<byte> nonce = container.AsSpan(MagicBytes + KeyBytes, NonceBytes);
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(nonce);

        using var aes = new AesGcm(key, TagBytes);
        aes.Encrypt(
            nonce,
            content,
            container.AsSpan(HeaderBytes),
            container.AsSpan(MagicBytes + KeyBytes + NonceBytes, TagBytes),
            container.AsSpan(0, MagicBytes));
        return container;
    }
}
