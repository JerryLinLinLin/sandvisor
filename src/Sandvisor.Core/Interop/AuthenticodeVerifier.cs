using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace Sandvisor.Core.Interop;

public static class AuthenticodeVerifier
{
    private readonly record struct SignerCacheKey(
        string NormalizedPath,
        long LastWriteTimeUtcTicks,
        long FileLength);

    private const int MaxCacheEntries = 512;

    private static readonly Guid s_wintrustActionGenericVerifyV2 = new(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        0x8C,
        0xC2,
        0x00,
        0xC0,
        0x4F,
        0xC2,
        0x95,
        0xEE);

    private static readonly ConcurrentDictionary<SignerCacheKey, string?> s_thumbprintCache = new();

    public static string? TryGetSignerThumbprint(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        string fullPath;
        FileInfo fileInfo;
        try
        {
            fullPath = Path.GetFullPath(filePath);
            fileInfo = new FileInfo(fullPath);
            if (!fileInfo.Exists)
            {
                return null;
            }
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            return null;
        }
        catch (PathTooLongException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }

        var cacheKey = new SignerCacheKey(
            fullPath.ToUpperInvariant(),
            fileInfo.LastWriteTimeUtc.Ticks,
            fileInfo.Length);

        if (s_thumbprintCache.TryGetValue(cacheKey, out string? cachedThumbprint))
        {
            return cachedThumbprint;
        }

        string? thumbprint = VerifyAuthenticodeSignatureOffline(fullPath)
            ? ExtractEmbeddedSignerSha256Thumbprint(fullPath)
            : null;

        if (s_thumbprintCache.Count > MaxCacheEntries)
        {
            s_thumbprintCache.Clear();
        }

        s_thumbprintCache[cacheKey] = thumbprint;
        return thumbprint;
    }

    public static (bool Allowed, string Reason) EvaluateClientAccess(
        string? clientImagePath,
        string? serviceImagePath,
        string? serviceSignerThumbprint,
        IReadOnlySet<string> allowedClientFileNames,
        Func<string, string?>? signerThumbprintResolver = null)
    {
        ArgumentNullException.ThrowIfNull(allowedClientFileNames);

        if (string.IsNullOrEmpty(serviceSignerThumbprint))
        {
            return (true, "UnsignedServiceBypass");
        }

        if (string.IsNullOrWhiteSpace(clientImagePath) || string.IsNullOrWhiteSpace(serviceImagePath))
        {
            return (false, "MissingImagePath");
        }

        string fullClientPath;
        string fullServicePath;
        try
        {
            fullClientPath = Path.GetFullPath(clientImagePath);
            fullServicePath = Path.GetFullPath(serviceImagePath);
        }
        catch (ArgumentException)
        {
            return (false, "MissingImagePath");
        }
        catch (NotSupportedException)
        {
            return (false, "MissingImagePath");
        }
        catch (PathTooLongException)
        {
            return (false, "MissingImagePath");
        }

        string? clientDirectory = Path.GetDirectoryName(fullClientPath);
        string? serviceDirectory = Path.GetDirectoryName(fullServicePath);
        if (string.IsNullOrEmpty(clientDirectory)
            || string.IsNullOrEmpty(serviceDirectory)
            || !string.Equals(clientDirectory, serviceDirectory, StringComparison.OrdinalIgnoreCase))
        {
            return (false, "InstallDirectoryMismatch");
        }

        string clientFileName = Path.GetFileName(fullClientPath);
        if (!ContainsFileNameIgnoreCase(allowedClientFileNames, clientFileName))
        {
            return (false, "ExecutableNotAllowed");
        }

        Func<string, string?> resolver = signerThumbprintResolver ?? TryGetSignerThumbprint;
        string? clientThumbprint = resolver(fullClientPath);
        if (string.IsNullOrEmpty(clientThumbprint)
            || !string.Equals(clientThumbprint, serviceSignerThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            return (false, "SignerThumbprintMismatch");
        }

        return (true, "Verified");
    }

    private static bool ContainsFileNameIgnoreCase(IReadOnlySet<string> allowedClientFileNames, string fileName)
    {
        if (allowedClientFileNames.Contains(fileName))
        {
            return true;
        }

        foreach (string allowed in allowedClientFileNames)
        {
            if (string.Equals(allowed, fileName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static unsafe bool VerifyAuthenticodeSignatureOffline(string fullPath)
    {
        Guid actionId = s_wintrustActionGenericVerifyV2;
        fixed (char* filePathPtr = fullPath)
        {
            WINTRUST_FILE_INFO fileInfo = new()
            {
                cbStruct = (uint)sizeof(WINTRUST_FILE_INFO),
                pcwszFilePath = filePathPtr,
                hFile = nint.Zero,
                pgKnownSubject = null,
            };

            WINTRUST_DATA trustData = new()
            {
                cbStruct = (uint)sizeof(WINTRUST_DATA),
                pPolicyCallbackData = nint.Zero,
                pSIPClientData = nint.Zero,
                dwUIChoice = AuthenticodeNative.WTD_UI_NONE,
                fdwRevocationChecks = AuthenticodeNative.WTD_REVOKE_NONE,
                dwUnionChoice = AuthenticodeNative.WTD_CHOICE_FILE,
                pFile = &fileInfo,
                dwStateAction = AuthenticodeNative.WTD_STATEACTION_VERIFY,
                hWVTStateData = nint.Zero,
                pwszURLReference = null,
                dwProvFlags = AuthenticodeNative.WTD_REVOCATION_CHECK_NONE
                    | AuthenticodeNative.WTD_CACHE_ONLY_URL_RETRIEVAL,
                dwUIContext = AuthenticodeNative.WTD_UICONTEXT_EXECUTE,
                pSignatureSettings = nint.Zero,
            };

            int status;
            try
            {
                status = AuthenticodeNative.WinVerifyTrust(
                    AuthenticodeNative.s_invalidHandleValue,
                    ref actionId,
                    &trustData);
            }
            finally
            {
                trustData.dwStateAction = AuthenticodeNative.WTD_STATEACTION_CLOSE;
                _ = AuthenticodeNative.WinVerifyTrust(
                    AuthenticodeNative.s_invalidHandleValue,
                    ref actionId,
                    &trustData);
            }

            return status == 0;
        }
    }

    private static unsafe string? ExtractEmbeddedSignerSha256Thumbprint(string fullPath)
    {
        nint certStore = nint.Zero;
        nint cryptMsg = nint.Zero;
        nint certContext = nint.Zero;

        try
        {
            fixed (char* filePathPtr = fullPath)
            {
                bool queried = AuthenticodeNative.CryptQueryObject(
                    AuthenticodeNative.CERT_QUERY_OBJECT_FILE,
                    filePathPtr,
                    AuthenticodeNative.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                    AuthenticodeNative.CERT_QUERY_FORMAT_FLAG_BINARY,
                    0,
                    null,
                    null,
                    null,
                    out certStore,
                    out cryptMsg,
                    null);

                if (!queried || certStore == nint.Zero || cryptMsg == nint.Zero)
                {
                    return null;
                }
            }

            uint certInfoLength = 0;
            if (!AuthenticodeNative.CryptMsgGetParam(
                    cryptMsg,
                    AuthenticodeNative.CMSG_SIGNER_CERT_INFO_PARAM,
                    0,
                    null,
                    ref certInfoLength)
                || certInfoLength == 0)
            {
                return null;
            }

            byte[] certInfoBuffer = new byte[certInfoLength];
            fixed (byte* certInfoPtr = certInfoBuffer)
            {
                if (!AuthenticodeNative.CryptMsgGetParam(
                        cryptMsg,
                        AuthenticodeNative.CMSG_SIGNER_CERT_INFO_PARAM,
                        0,
                        certInfoPtr,
                        ref certInfoLength))
                {
                    return null;
                }

                certContext = AuthenticodeNative.CertFindCertificateInStore(
                    certStore,
                    AuthenticodeNative.X509_ASN_ENCODING | AuthenticodeNative.PKCS_7_ASN_ENCODING,
                    0,
                    AuthenticodeNative.CERT_FIND_SUBJECT_CERT,
                    certInfoPtr,
                    nint.Zero);

                if (certContext == nint.Zero)
                {
                    return null;
                }
            }

            Span<byte> sha256Hash = stackalloc byte[32];
            uint hashLength = (uint)sha256Hash.Length;
            fixed (byte* hashPtr = sha256Hash)
            {
                if (!AuthenticodeNative.CertGetCertificateContextProperty(
                        certContext,
                        AuthenticodeNative.CERT_SHA256_HASH_PROP_ID,
                        hashPtr,
                        ref hashLength)
                    || hashLength != 32)
                {
                    return null;
                }
            }

            return Convert.ToHexStringLower(sha256Hash);
        }
        finally
        {
            if (certContext != nint.Zero)
            {
                _ = AuthenticodeNative.CertFreeCertificateContext(certContext);
            }

            if (cryptMsg != nint.Zero)
            {
                _ = AuthenticodeNative.CryptMsgClose(cryptMsg);
            }

            if (certStore != nint.Zero)
            {
                _ = AuthenticodeNative.CertCloseStore(certStore, 0);
            }
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct WINTRUST_FILE_INFO
{
    public uint cbStruct;
    public char* pcwszFilePath;
    public nint hFile;
    public Guid* pgKnownSubject;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct WINTRUST_DATA
{
    public uint cbStruct;
    public nint pPolicyCallbackData;
    public nint pSIPClientData;
    public uint dwUIChoice;
    public uint fdwRevocationChecks;
    public uint dwUnionChoice;
    public WINTRUST_FILE_INFO* pFile;
    public uint dwStateAction;
    public nint hWVTStateData;
    public char* pwszURLReference;
    public uint dwProvFlags;
    public uint dwUIContext;
    public nint pSignatureSettings;
}

internal static partial class AuthenticodeNative
{
    internal const uint WTD_UI_NONE = 2;
    internal const uint WTD_REVOKE_NONE = 0;
    internal const uint WTD_CHOICE_FILE = 1;
    internal const uint WTD_STATEACTION_VERIFY = 1;
    internal const uint WTD_STATEACTION_CLOSE = 2;
    internal const uint WTD_REVOCATION_CHECK_NONE = 0x00000010u;
    internal const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000u;
    internal const uint WTD_UICONTEXT_EXECUTE = 0;

    internal const uint CERT_QUERY_OBJECT_FILE = 1;
    internal const uint CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1u << 10;
    internal const uint CERT_QUERY_FORMAT_FLAG_BINARY = 1u << 1;
    internal const uint X509_ASN_ENCODING = 0x00000001u;
    internal const uint PKCS_7_ASN_ENCODING = 0x00010000u;
    internal const uint CMSG_SIGNER_CERT_INFO_PARAM = 7;
    internal const uint CERT_FIND_SUBJECT_CERT = 11u << 16;
    internal const uint CERT_SHA256_HASH_PROP_ID = 107;

    internal static readonly nint s_invalidHandleValue = new(-1);

    private const string WintrustDll = "wintrust.dll";
    private const string Crypt32Dll = "crypt32.dll";

    [LibraryImport(WintrustDll, EntryPoint = "WinVerifyTrust")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial int WinVerifyTrust(
        nint hwnd,
        ref Guid pgActionID,
        WINTRUST_DATA* pWVTData);

    [LibraryImport(Crypt32Dll, EntryPoint = "CryptQueryObject", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptQueryObject(
        uint dwObjectType,
        void* pvObject,
        uint dwExpectedContentTypeFlags,
        uint dwExpectedFormatTypeFlags,
        uint dwFlags,
        uint* pdwMsgAndCertEncodingType,
        uint* pdwContentType,
        uint* pdwFormatType,
        out nint phCertStore,
        out nint phMsg,
        void** ppvContext);

    [LibraryImport(Crypt32Dll, EntryPoint = "CryptMsgGetParam", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptMsgGetParam(
        nint hCryptMsg,
        uint dwParamType,
        uint dwIndex,
        void* pvData,
        ref uint pcbData);

    [LibraryImport(Crypt32Dll, EntryPoint = "CertFindCertificateInStore", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial nint CertFindCertificateInStore(
        nint hCertStore,
        uint dwCertEncodingType,
        uint dwFindFlags,
        uint dwFindType,
        void* pvFindPara,
        nint pPrevCertContext);

    [LibraryImport(Crypt32Dll, EntryPoint = "CertGetCertificateContextProperty", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CertGetCertificateContextProperty(
        nint pCertContext,
        uint dwPropId,
        void* pvData,
        ref uint pcbData);

    [LibraryImport(Crypt32Dll, EntryPoint = "CertFreeCertificateContext", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CertFreeCertificateContext(nint pCertContext);

    [LibraryImport(Crypt32Dll, EntryPoint = "CertCloseStore", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CertCloseStore(nint hCertStore, uint dwFlags);

    [LibraryImport(Crypt32Dll, EntryPoint = "CryptMsgClose", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptMsgClose(nint hCryptMsg);
}
