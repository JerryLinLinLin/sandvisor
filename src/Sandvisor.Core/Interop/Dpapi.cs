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
        try
        {
            byte[] protectedBytes = ProtectBytesCore(plaintextBytes, s_entropyBytes, EntropyTag, localMachineScope);
            return Convert.ToBase64String(protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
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

        byte[] plaintextBytes = UnprotectBytes(ciphertextBytes, s_entropyBytes);
        try
        {
            return plaintextBytes.Length == 0
                ? string.Empty
                : Encoding.UTF8.GetString(plaintextBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
    }

    public static byte[] ProtectBytes(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> additionalEntropy,
        bool localMachineScope = false)
    {
        return ProtectBytesCore(plaintext, additionalEntropy, dataDescription: null, localMachineScope);
    }

    public static unsafe byte[] UnprotectBytes(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> additionalEntropy,
        bool localMachineScope = false)
    {
        // DPAPI records the protection scope in the encrypted blob header; localMachineScope is accepted
        // for symmetric API ergonomics with ProtectBytes.
        _ = localMachineScope;

        if (ciphertext.IsEmpty)
        {
            throw new ArgumentException("Protected payload cannot be empty.", nameof(ciphertext));
        }

        DATA_BLOB outputBlob = default;

        try
        {
            fixed (byte* ciphertextPtr = ciphertext)
            fixed (byte* entropyPtr = additionalEntropy)
            {
                DATA_BLOB inputBlob = new()
                {
                    cbData = checked((uint)ciphertext.Length),
                    pbData = (nint)ciphertextPtr,
                };

                DATA_BLOB entropyBlob = new()
                {
                    cbData = checked((uint)additionalEntropy.Length),
                    pbData = (nint)entropyPtr,
                };

                DATA_BLOB* entropyBlobPtr = additionalEntropy.IsEmpty ? null : &entropyBlob;

                if (!DpapiNative.CryptUnprotectData(
                        in inputBlob,
                        nint.Zero,
                        entropyBlobPtr,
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
                return [];
            }

            int plaintextLength = checked((int)outputBlob.cbData);
            byte[] result = new byte[plaintextLength];
            new ReadOnlySpan<byte>((void*)outputBlob.pbData, plaintextLength).CopyTo(result);
            return result;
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

                _ = Kernel32.LocalFree(outputBlob.pbData);
            }
        }
    }

    private static unsafe byte[] ProtectBytesCore(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> additionalEntropy,
        string? dataDescription,
        bool localMachineScope)
    {
        DATA_BLOB outputBlob = default;

        try
        {
            byte emptySentinel = 0;
            uint flags = DpapiNative.CRYPTPROTECT_UI_FORBIDDEN;
            if (localMachineScope)
            {
                flags |= DpapiNative.CRYPTPROTECT_LOCAL_MACHINE;
            }

            fixed (byte* plaintextPtr = plaintext)
            fixed (byte* entropyPtr = additionalEntropy)
            {
                DATA_BLOB inputBlob = new()
                {
                    cbData = checked((uint)plaintext.Length),
                    pbData = plaintext.IsEmpty ? (nint)(&emptySentinel) : (nint)plaintextPtr,
                };

                DATA_BLOB entropyBlob = new()
                {
                    cbData = checked((uint)additionalEntropy.Length),
                    pbData = (nint)entropyPtr,
                };

                DATA_BLOB* entropyBlobPtr = additionalEntropy.IsEmpty ? null : &entropyBlob;

                if (!DpapiNative.CryptProtectData(
                        in inputBlob,
                        dataDescription,
                        entropyBlobPtr,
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

            int protectedLength = checked((int)outputBlob.cbData);
            byte[] protectedBytes = new byte[protectedLength];
            new ReadOnlySpan<byte>((void*)outputBlob.pbData, protectedLength).CopyTo(protectedBytes);
            return protectedBytes;
        }
        finally
        {
            if (outputBlob.pbData != nint.Zero)
            {
                _ = Kernel32.LocalFree(outputBlob.pbData);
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

    [LibraryImport(Crypt32Dll, EntryPoint = "CryptProtectData", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptProtectData(
        in DATA_BLOB pDataIn,
        string? szDataDescr,
        DATA_BLOB* pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [LibraryImport(Crypt32Dll, EntryPoint = "CryptUnprotectData", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptUnprotectData(
        in DATA_BLOB pDataIn,
        nint ppszDataDescr,
        DATA_BLOB* pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);
}
