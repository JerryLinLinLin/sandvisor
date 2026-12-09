using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Sandvisor.Core.Interop;

public static class DpapiProtector
{
    public const string EntropyTag = "Sandvisor.Credential.v1";

    private static readonly byte[] s_entropyBytes = Encoding.UTF8.GetBytes(EntropyTag);

    public static unsafe string ProtectString(string plaintext, bool localMachineScope = false)
    {
        ArgumentNullException.ThrowIfNull(plaintext);

        byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        DATA_BLOB outputBlob = default;

        try
        {
            byte emptySentinel = 0;
            uint flags = DpapiNative.CRYPTPROTECT_UI_FORBIDDEN;
            if (localMachineScope)
            {
                flags |= DpapiNative.CRYPTPROTECT_LOCAL_MACHINE;
            }

            fixed (byte* plaintextPtr = plaintextBytes)
            fixed (byte* entropyPtr = s_entropyBytes)
            {
                DATA_BLOB inputBlob = new()
                {
                    cbData = (uint)plaintextBytes.Length,
                    pbData = plaintextBytes.Length == 0 ? (nint)(&emptySentinel) : (nint)plaintextPtr,
                };

                DATA_BLOB entropyBlob = new()
                {
                    cbData = (uint)s_entropyBytes.Length,
                    pbData = (nint)entropyPtr,
                };

                if (!DpapiNative.CryptProtectData(
                        in inputBlob,
                        EntropyTag,
                        in entropyBlob,
                        nint.Zero,
                        nint.Zero,
                        flags,
                        out outputBlob))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(error, $"CryptProtectData failed with Win32 error {error}.");
                }
            }

            if (outputBlob.pbData == nint.Zero || outputBlob.cbData == 0)
            {
                throw new InvalidOperationException("CryptProtectData succeeded but returned an empty buffer.");
            }

            ReadOnlySpan<byte> protectedSpan = new((void*)outputBlob.pbData, checked((int)outputBlob.cbData));
            return Convert.ToBase64String(protectedSpan);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);

            if (outputBlob.pbData != nint.Zero)
            {
                _ = DpapiNative.LocalFree(outputBlob.pbData);
            }
        }
    }

    public static unsafe string UnprotectString(string base64Ciphertext)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(base64Ciphertext);

        byte[] ciphertextBytes = Convert.FromBase64String(base64Ciphertext);
        if (ciphertextBytes.Length == 0)
        {
            throw new ArgumentException("Protected payload cannot be empty.", nameof(base64Ciphertext));
        }

        DATA_BLOB outputBlob = default;

        try
        {
            fixed (byte* ciphertextPtr = ciphertextBytes)
            fixed (byte* entropyPtr = s_entropyBytes)
            {
                DATA_BLOB inputBlob = new()
                {
                    cbData = (uint)ciphertextBytes.Length,
                    pbData = (nint)ciphertextPtr,
                };

                DATA_BLOB entropyBlob = new()
                {
                    cbData = (uint)s_entropyBytes.Length,
                    pbData = (nint)entropyPtr,
                };

                if (!DpapiNative.CryptUnprotectData(
                        in inputBlob,
                        nint.Zero,
                        in entropyBlob,
                        nint.Zero,
                        nint.Zero,
                        DpapiNative.CRYPTPROTECT_UI_FORBIDDEN,
                        out outputBlob))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(error, $"CryptUnprotectData failed with Win32 error {error}.");
                }
            }

            if (outputBlob.cbData == 0 || outputBlob.pbData == nint.Zero)
            {
                return string.Empty;
            }

            return Encoding.UTF8.GetString((byte*)outputBlob.pbData, checked((int)outputBlob.cbData));
        }
        finally
        {
            if (outputBlob.pbData != nint.Zero)
            {
                if (outputBlob.cbData > 0)
                {
                    CryptographicOperations.ZeroMemory(
                        new Span<byte>((void*)outputBlob.pbData, checked((int)outputBlob.cbData)));
                }

                _ = DpapiNative.LocalFree(outputBlob.pbData);
            }
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct DATA_BLOB
{
    public uint cbData;
    public nint pbData;
}

internal static partial class DpapiNative
{
    internal const uint CRYPTPROTECT_UI_FORBIDDEN = 0x01;
    internal const uint CRYPTPROTECT_LOCAL_MACHINE = 0x04;

    private const string Crypt32Dll = "crypt32.dll";
    private const string Kernel32Dll = "kernel32.dll";

    [LibraryImport(Crypt32Dll, EntryPoint = "CryptProtectData", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptProtectData(
        in DATA_BLOB pDataIn,
        string? szDataDescr,
        in DATA_BLOB pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [LibraryImport(Crypt32Dll, EntryPoint = "CryptUnprotectData", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptUnprotectData(
        in DATA_BLOB pDataIn,
        nint ppszDataDescr,
        in DATA_BLOB pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [LibraryImport(Kernel32Dll, EntryPoint = "LocalFree", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint hMem);
}
