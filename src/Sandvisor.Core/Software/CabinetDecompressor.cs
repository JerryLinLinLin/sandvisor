using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Software;

/// <summary>
/// Zero-dependency Native AOT wrapper around Windows' built-in <c>cabinet.dll</c> Compression API
/// used to decompress Microsoft WinGet v2 CDN <c>versionData.mszyml</c> (MSZIP) payloads with
/// strict pre-allocation decompression-bomb bounds.
/// </summary>
public static partial class CabinetDecompressor
{
    private const uint CompressAlgorithmMszip = 2;
    private const int ErrorInsufficientBuffer = 122;
    public const int DefaultMaxUncompressedBytes = 1024 * 1024;

    public static byte[] DecompressMszip(
        ReadOnlySpan<byte> compressedData,
        int maxUncompressedBytes = DefaultMaxUncompressedBytes)
    {
        if (compressedData.IsEmpty)
        {
            throw new InvalidDataException("Compressed MSZIP payload is empty.");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxUncompressedBytes);

        if (!CreateDecompressor(CompressAlgorithmMszip, IntPtr.Zero, out SafeDecompressorHandle handle))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new InvalidDataException($"Failed to create Windows MSZIP decompressor (Win32 error {err}).");
        }

        using (handle)
        {
            unsafe
            {
                fixed (byte* srcPtr = compressedData)
                {
                    nuint requiredSize = 0;
                    bool probeOk = Decompress(
                        handle,
                        srcPtr,
                        (nuint)compressedData.Length,
                        null,
                        0,
                        out requiredSize);
                    int probeErr = Marshal.GetLastPInvokeError();

                    if (probeOk || probeErr != ErrorInsufficientBuffer)
                    {
                        throw new InvalidDataException(
                            $"Invalid MSZIP payload header (probeOk={probeOk}, Win32 error {probeErr}).");
                    }

                    // Enforce decompression-bomb cap BEFORE allocating any output buffer.
                    if (requiredSize == 0 || requiredSize > (nuint)maxUncompressedBytes)
                    {
                        throw new InvalidDataException(
                            $"Declared MSZIP uncompressed size ({requiredSize} bytes) exceeds limit ({maxUncompressedBytes} bytes).");
                    }

                    byte[] output = new byte[(int)requiredSize];
                    fixed (byte* dstPtr = output)
                    {
                        if (!Decompress(
                            handle,
                            srcPtr,
                            (nuint)compressedData.Length,
                            dstPtr,
                            (nuint)output.Length,
                            out nuint actualSize))
                        {
                            int err = Marshal.GetLastPInvokeError();
                            throw new InvalidDataException($"MSZIP decompression failed (Win32 error {err}).");
                        }

                        if (actualSize > (nuint)output.Length)
                        {
                            throw new InvalidDataException("MSZIP decompression reported more bytes than buffer capacity.");
                        }

                        if ((int)actualSize == output.Length)
                        {
                            return output;
                        }

                        byte[] trimmed = new byte[(int)actualSize];
                        Buffer.BlockCopy(output, 0, trimmed, 0, (int)actualSize);
                        return trimmed;
                    }
                }
            }
        }
    }

    [LibraryImport("cabinet.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateDecompressor(
        uint algorithm,
        IntPtr allocationRoutines,
        out SafeDecompressorHandle decompressorHandle);

    [LibraryImport("cabinet.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool Decompress(
        SafeDecompressorHandle decompressorHandle,
        byte* compressedData,
        nuint compressedDataSize,
        byte* uncompressedBuffer,
        nuint uncompressedBufferSize,
        out nuint uncompressedDataSize);

    [LibraryImport("cabinet.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseDecompressor(IntPtr decompressorHandle);

    private sealed class SafeDecompressorHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeDecompressorHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => CloseDecompressor(handle);
    }
}
