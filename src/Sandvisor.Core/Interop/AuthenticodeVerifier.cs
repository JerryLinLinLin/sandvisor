using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Models;
using Sandvisor.Core.Versioning;

namespace Sandvisor.Core.Interop;

public enum BinarySignatureState
{
    VerifiedSigned = 0,
    ConfirmedUnsigned = 1,
    VerificationError = 2,
}

public sealed record SignerIdentity(
    string Sha256Thumbprint,
    string NormalizedSubject,
    string? IssuerOrganization,
    string? RootSha256Thumbprint = null);

public sealed record UpdatePackageVerificationResult(
    bool IsValid,
    string? FailureCode = null,
    string? FailureReason = null,
    string? VerifiedVersion = null,
    string? ComputedSha256 = null,
    SignerIdentity? Signer = null);

public static class AuthenticodeVerifier
{
    private readonly record struct SignerCacheKey(
        string NormalizedPath,
        long LastWriteTimeUtcTicks,
        long FileLength);

    public const string ExpectedInstallerProductName = "Sandvisor";
    public const string ExpectedInstallerOriginalFilename = "Sandvisor.Setup.dll";
    public const string ExpectedInstallerInternalName = "Sandvisor.Setup.dll";
    public const string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";
    public const string TimeStampingEkuOid = "1.3.6.1.5.5.7.3.8";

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

    private static readonly ConcurrentDictionary<SignerCacheKey, string> s_thumbprintCache = new();

    public static BinarySignatureState GetBinarySignatureState(string? filePath) =>
        GetBinarySignatureState(filePath, out SignerIdentity? _);

    public static BinarySignatureState GetBinarySignatureState(
        string? filePath,
        out SignerIdentity? verifiedSigner)
    {
        verifiedSigner = null;
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return BinarySignatureState.VerificationError;
        }

        try
        {
            string fullPath = Path.GetFullPath(filePath);
            if (!File.Exists(fullPath))
            {
                return BinarySignatureState.VerificationError;
            }

            using SafeFileHandle handle = File.OpenHandle(
                fullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read | FileShare.Delete);

            (int status, SignerIdentity? identity, _, _) = VerifyTrustAndExtractChainOnHandle(
                handle,
                fullPath,
                revocationMode: RevocationCheckMode.None,
                requireTimestampCounterSigner: false);

            if (status == 0 && identity is not null)
            {
                verifiedSigner = identity;
                return BinarySignatureState.VerifiedSigned;
            }

            if (status == AuthenticodeNative.TRUST_E_NOSIGNATURE
                && IsConfirmedUnsignedPeHandle(handle))
            {
                return BinarySignatureState.ConfirmedUnsigned;
            }

            return BinarySignatureState.VerificationError;
        }
        catch (Exception ex) when (ex is ArgumentException
            or NotSupportedException
            or PathTooLongException
            or IOException
            or UnauthorizedAccessException)
        {
            return BinarySignatureState.VerificationError;
        }
    }

    public static BinarySignatureState GetBinarySignatureState(string? filePath, out string? verifiedSignerThumbprint)
    {
        BinarySignatureState state = GetBinarySignatureState(filePath, out SignerIdentity? identity);
        verifiedSignerThumbprint = state == BinarySignatureState.VerifiedSigned ? identity?.Sha256Thumbprint : null;
        return state;
    }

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
        catch (Exception ex) when (ex is ArgumentException
            or NotSupportedException
            or PathTooLongException
            or IOException
            or UnauthorizedAccessException)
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

        string? thumbprint = TryGetVerifiedSignerIdentity(fullPath)?.Sha256Thumbprint;
        if (thumbprint is null)
        {
            // Never cache negative verification outcomes so transient sharing/lock errors cannot poison state.
            return null;
        }

        if (s_thumbprintCache.Count > MaxCacheEntries)
        {
            s_thumbprintCache.Clear();
        }

        s_thumbprintCache[cacheKey] = thumbprint;
        return thumbprint;
    }

    /// <summary>
    /// Verifies the offline Authenticode signature on <paramref name="filePath"/> without consulting the
    /// metadata cache and returns the verified leaf signer's thumbprint, normalized Subject DN, and Issuer Organization.
    /// </summary>
    public static SignerIdentity? TryGetVerifiedSignerIdentity(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(filePath);
            if (!File.Exists(fullPath))
            {
                return null;
            }

            using SafeFileHandle handle = File.OpenHandle(
                fullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read | FileShare.Delete);

            (int status, SignerIdentity? identity, _, _) = VerifyTrustAndExtractChainOnHandle(
                handle,
                fullPath,
                revocationMode: RevocationCheckMode.None,
                requireTimestampCounterSigner: false);

            return status == 0 ? identity : null;
        }
        catch (Exception ex) when (ex is ArgumentException
            or NotSupportedException
            or PathTooLongException
            or IOException
            or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Performs full uncached verification on a staged update installer file:
    /// streaming SHA-256 match, Authenticode chain verification (with revocation check and RFC 3161 timestamp
    /// verification), publisher pinning against <paramref name="referenceSignedBinaryPath"/>, PE identity check,
    /// strict SemVer 2.0.0 anti-downgrade, and channel pre-release enforcement.
    /// </summary>
    public static UpdatePackageVerificationResult VerifyUpdatePackageFile(
        string stagedFilePath,
        string referenceSignedBinaryPath,
        string expectedSha256,
        string expectedVersion,
        string currentInstalledVersion,
        UpdateChannel requestedChannel,
        bool checkOnlineRevocation,
        bool allowUnsignedDevOverride = false)
    {
        if (string.IsNullOrWhiteSpace(stagedFilePath) || !File.Exists(stagedFilePath))
        {
            return new UpdatePackageVerificationResult(false, "MissingFile", "Staged update package was not found.");
        }

        if (!SemVer2.TryParseStrict(expectedVersion, out SemVer2 expectedSemVer))
        {
            return new UpdatePackageVerificationResult(false, "InvalidVersion", $"Expected version '{expectedVersion}' is not valid SemVer 2.0.0.");
        }

        if (!SemVer2.TryParseLenient(currentInstalledVersion, out SemVer2 currentSemVer))
        {
            return new UpdatePackageVerificationResult(false, "InvalidCurrentVersion", $"Installed version '{currentInstalledVersion}' could not be parsed.");
        }

        if (expectedSemVer <= currentSemVer)
        {
            return new UpdatePackageVerificationResult(
                false,
                "DowngradeBlocked",
                $"Target version '{expectedSemVer}' is not newer than installed version '{currentSemVer}'.");
        }

        if (requestedChannel == UpdateChannel.Stable && expectedSemVer.IsPrerelease)
        {
            return new UpdatePackageVerificationResult(
                false,
                "ChannelMismatch",
                $"Pre-release version '{expectedSemVer}' is not permitted on the Stable channel.");
        }

        string fullStagedPath = Path.GetFullPath(stagedFilePath);
        string normalizedExpectedSha = (expectedSha256 ?? string.Empty).Trim().ToLowerInvariant();
        if (normalizedExpectedSha.Length != 64)
        {
            return new UpdatePackageVerificationResult(false, "InvalidSha256", "Expected SHA-256 digest is malformed.");
        }

        using SafeFileHandle handle = File.OpenHandle(
            fullStagedPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read);

        // Hash directly through RandomAccess so 'handle' stays open and write-locked (FileShare.Read)
        // across WinVerifyTrust and FileVersionInfo inspection (wrapping in FileStream would dispose handle).
        string computedSha = ComputeSha256HexOnOpenHandle(handle);

        if (!CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(computedSha),
                System.Text.Encoding.ASCII.GetBytes(normalizedExpectedSha)))
        {
            return new UpdatePackageVerificationResult(
                false,
                "Sha256Mismatch",
                "Downloaded update package SHA-256 digest did not match the release manifest.",
                ComputedSha256: computedSha);
        }

        BinarySignatureState referenceState = GetBinarySignatureState(referenceSignedBinaryPath, out SignerIdentity? referenceSigner);
        if (referenceState == BinarySignatureState.ConfirmedUnsigned)
        {
            if (!allowUnsignedDevOverride)
            {
                return new UpdatePackageVerificationResult(
                    false,
                    "UnsignedHostBuild",
                    "Automatic updates require a signed Sandvisor installation.");
            }

            return new UpdatePackageVerificationResult(
                IsValid: true,
                VerifiedVersion: expectedSemVer.NormalizedString,
                ComputedSha256: computedSha);
        }

        if (referenceState != BinarySignatureState.VerifiedSigned || referenceSigner is null)
        {
            return new UpdatePackageVerificationResult(
                false,
                "HostSignatureVerificationError",
                "Failed to verify the Authenticode signature of the installed Sandvisor binary.");
        }

        // Phase 1 (strictly offline / WTD_CACHE_ONLY_URL_RETRIEVAL — zero network I/O):
        // Verify signature integrity, trusted chain, EKU, RFC 3161 timestamp, publisher + Root CA pin,
        // and PE product/version identity BEFORE ever allowing LocalSystem to issue online CRL/OCSP
        // or AIA fetches on an untrusted caller-supplied binary.
        (int trustStatus, SignerIdentity? packageSigner, bool hasValidTimestamp, bool hasCodeSigningEku) =
            VerifyTrustAndExtractChainOnHandle(
                handle,
                fullStagedPath,
                revocationMode: RevocationCheckMode.CachedOnly,
                requireTimestampCounterSigner: true);

        if (trustStatus == AuthenticodeNative.CERT_E_REVOKED)
        {
            return new UpdatePackageVerificationResult(
                false,
                "CertificateRevoked",
                "Update installer signing certificate has been revoked.");
        }

        bool cachedRevocationSucceeded = trustStatus == 0;
        if (IsRevocationUnavailableError(trustStatus))
        {
            (trustStatus, packageSigner, hasValidTimestamp, hasCodeSigningEku) =
                VerifyTrustAndExtractChainOnHandle(
                    handle,
                    fullStagedPath,
                    revocationMode: RevocationCheckMode.None,
                    requireTimestampCounterSigner: true);

            if (trustStatus == AuthenticodeNative.CERT_E_REVOKED)
            {
                return new UpdatePackageVerificationResult(
                    false,
                    "CertificateRevoked",
                    "Update installer signing certificate has been revoked.");
            }
        }

        if (trustStatus != 0 || packageSigner is null)
        {
            return new UpdatePackageVerificationResult(
                false,
                "InvalidSignature",
                $"Update installer Authenticode verification failed (status 0x{trustStatus:X8}).");
        }

        if (!hasCodeSigningEku)
        {
            return new UpdatePackageVerificationResult(
                false,
                "MissingCodeSigningEku",
                "Update installer certificate does not carry the Code Signing EKU.");
        }

        if (!hasValidTimestamp)
        {
            return new UpdatePackageVerificationResult(
                false,
                "MissingTimestamp",
                "Update installer signature is missing a valid RFC 3161 timestamp counter-signature.");
        }

        if (!IsMatchingPublisher(referenceSigner, packageSigner))
        {
            return new UpdatePackageVerificationResult(
                false,
                "PublisherMismatch",
                "Update installer publisher identity does not match the installed Sandvisor binary.");
        }

        // Verify signed PE version resource identity & exact version match.
        FileVersionInfo versionInfo = FileVersionInfo.GetVersionInfo(fullStagedPath);
        if (!string.Equals(versionInfo.ProductName?.Trim(), ExpectedInstallerProductName, StringComparison.Ordinal))
        {
            return new UpdatePackageVerificationResult(
                false,
                "UnexpectedProduct",
                $"Update installer ProductName '{versionInfo.ProductName}' does not match '{ExpectedInstallerProductName}'.");
        }

        if (!string.Equals(versionInfo.OriginalFilename?.Trim(), ExpectedInstallerOriginalFilename, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(versionInfo.InternalName?.Trim(), ExpectedInstallerInternalName, StringComparison.OrdinalIgnoreCase))
        {
            return new UpdatePackageVerificationResult(
                false,
                "UnexpectedBinaryIdentity",
                $"Update binary identity '{versionInfo.OriginalFilename}' is not a Sandvisor Setup installer.");
        }

        if (!SemVer2.TryParseStrict(versionInfo.ProductVersion, out SemVer2 peSemVer))
        {
            return new UpdatePackageVerificationResult(
                false,
                "InvalidPeVersion",
                $"Update installer PE ProductVersion '{versionInfo.ProductVersion}' is not valid SemVer 2.0.0.");
        }

        if (peSemVer != expectedSemVer)
        {
            return new UpdatePackageVerificationResult(
                false,
                "PeVersionMismatch",
                $"Update installer version '{peSemVer}' does not match manifest version '{expectedSemVer}'.");
        }

        if (peSemVer <= currentSemVer)
        {
            return new UpdatePackageVerificationResult(
                false,
                "DowngradeBlocked",
                $"Update installer version '{peSemVer}' is not newer than installed version '{currentSemVer}'.");
        }

        if (requestedChannel == UpdateChannel.Stable && peSemVer.IsPrerelease)
        {
            return new UpdatePackageVerificationResult(
                false,
                "ChannelMismatch",
                $"Pre-release installer '{peSemVer}' cannot be staged on the Stable channel.");
        }

        // Phase 2 (online revocation ONLY after publisher, Root CA, and PE identity are verified,
        // and only when CachedOnly did not already confirm an unexpired local CRL/OCSP response):
        if (checkOnlineRevocation && !cachedRevocationSucceeded)
        {
            (int onlineStatus, _, _, _) = VerifyTrustAndExtractChainOnHandle(
                handle,
                fullStagedPath,
                revocationMode: RevocationCheckMode.Online,
                requireTimestampCounterSigner: true);

            if (onlineStatus == AuthenticodeNative.CERT_E_REVOKED)
            {
                return new UpdatePackageVerificationResult(
                    false,
                    "CertificateRevoked",
                    "Update installer signing certificate has been revoked.");
            }

            if (onlineStatus != 0 && !IsRevocationUnavailableError(onlineStatus))
            {
                return new UpdatePackageVerificationResult(
                    false,
                    "InvalidSignature",
                    $"Update installer online Authenticode verification failed (status 0x{onlineStatus:X8}).");
            }
        }

        return new UpdatePackageVerificationResult(
            IsValid: true,
            VerifiedVersion: peSemVer.NormalizedString,
            ComputedSha256: computedSha,
            Signer: packageSigner);
    }

    public static bool IsMatchingPublisher(SignerIdentity referenceSigner, SignerIdentity candidateSigner)
    {
        ArgumentNullException.ThrowIfNull(referenceSigner);
        ArgumentNullException.ThrowIfNull(candidateSigner);

        if (string.Equals(referenceSigner.Sha256Thumbprint, candidateSigner.Sha256Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(referenceSigner.NormalizedSubject)
            && !string.IsNullOrWhiteSpace(referenceSigner.IssuerOrganization)
            && !string.IsNullOrWhiteSpace(referenceSigner.RootSha256Thumbprint)
            && !string.IsNullOrWhiteSpace(candidateSigner.RootSha256Thumbprint)
            && string.Equals(referenceSigner.NormalizedSubject, candidateSigner.NormalizedSubject, StringComparison.OrdinalIgnoreCase)
            && string.Equals(referenceSigner.IssuerOrganization, candidateSigner.IssuerOrganization, StringComparison.OrdinalIgnoreCase)
            && string.Equals(referenceSigner.RootSha256Thumbprint, candidateSigner.RootSha256Thumbprint, StringComparison.OrdinalIgnoreCase);
    }

    public static (bool Allowed, string Reason) EvaluateClientAccess(
        string? clientImagePath,
        string? serviceImagePath,
        string? serviceSignerThumbprint,
        IReadOnlySet<string> allowedClientFileNames,
        Func<string, string?>? signerThumbprintResolver = null,
        bool selfSignatureVerificationFailed = false)
    {
        ArgumentNullException.ThrowIfNull(allowedClientFileNames);

        if (selfSignatureVerificationFailed)
        {
            return (false, "ServiceSignatureVerificationFailed");
        }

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
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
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

    /// <summary>
    /// Computes the Windows PE Authenticode SHA-256 image digest via
    /// <c>wintrust.dll!CryptCATAdminCalcHashFromFileHandle2</c>. This digest excludes the PE checksum
    /// and Authenticode certificate table, matching identically across unsigned and signed versions of the same PE.
    /// </summary>
    public static unsafe string? TryComputeAuthenticodeSha256Hex(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(filePath);
            if (!File.Exists(fullPath))
            {
                return null;
            }
        }
        catch (Exception ex) when (ex is ArgumentException
            or NotSupportedException
            or PathTooLongException
            or IOException
            or UnauthorizedAccessException)
        {
            return null;
        }

        try
        {
            using SafeFileHandle fileHandle = File.OpenHandle(
                fullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read);

            if (!AuthenticodeNative.CryptCATAdminAcquireContext2(
                    out nint catAdminHandle,
                    nint.Zero,
                    "SHA256",
                    nint.Zero,
                    0)
                || catAdminHandle == nint.Zero)
            {
                return null;
            }

            try
            {
                bool refAdded = false;
                fileHandle.DangerousAddRef(ref refAdded);
                try
                {
                    nint rawHandle = fileHandle.DangerousGetHandle();
                    uint hashSize = 0;
                    _ = AuthenticodeNative.CryptCATAdminCalcHashFromFileHandle2(
                        catAdminHandle,
                        rawHandle,
                        ref hashSize,
                        null,
                        0);

                    if (hashSize != 32)
                    {
                        return null;
                    }

                    Span<byte> hashBuffer = stackalloc byte[32];
                    fixed (byte* hashPtr = hashBuffer)
                    {
                        if (!AuthenticodeNative.CryptCATAdminCalcHashFromFileHandle2(
                                catAdminHandle,
                                rawHandle,
                                ref hashSize,
                                hashPtr,
                                0)
                            || hashSize != 32)
                        {
                            return null;
                        }
                    }

                    return Convert.ToHexStringLower(hashBuffer);
                }
                finally
                {
                    if (refAdded)
                    {
                        fileHandle.DangerousRelease();
                    }
                }
            }
            finally
            {
                _ = AuthenticodeNative.CryptCATAdminReleaseContext(catAdminHandle, 0);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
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

    private enum RevocationCheckMode
    {
        None = 0,
        CachedOnly = 1,
        Online = 2,
    }

    private static bool IsRevocationUnavailableError(int status) =>
        status == AuthenticodeNative.CERT_E_REVOCATION_FAILURE
        || status == AuthenticodeNative.CRYPT_E_REVOCATION_OFFLINE;

    private static string ComputeSha256HexOnOpenHandle(SafeFileHandle handle)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[65536];
        long offset = 0;
        while (true)
        {
            int read = RandomAccess.Read(handle, buffer, offset);
            if (read == 0)
            {
                break;
            }

            hasher.AppendData(buffer, 0, read);
            offset += read;
        }

        return Convert.ToHexStringLower(hasher.GetHashAndReset());
    }

    private static unsafe (int Status, SignerIdentity? Identity, bool HasValidTimestamp, bool HasCodeSigningEku)
        VerifyTrustAndExtractChainOnHandle(
            SafeFileHandle fileHandle,
            string fullPath,
            RevocationCheckMode revocationMode,
            bool requireTimestampCounterSigner)
    {
        Guid actionId = s_wintrustActionGenericVerifyV2;
        bool addedRef = false;
        fileHandle.DangerousAddRef(ref addedRef);
        try
        {
            fixed (char* filePathPtr = fullPath)
            {
                WINTRUST_FILE_INFO fileInfo = new()
                {
                    cbStruct = (uint)sizeof(WINTRUST_FILE_INFO),
                    pcwszFilePath = filePathPtr,
                    hFile = fileHandle.DangerousGetHandle(),
                    pgKnownSubject = null,
                };

                // Note: Intentionally NEVER set WTD_LIFETIME_SIGNING_FLAG so RFC 3161 timestamped
                // releases remain valid after annual signing certificate renewal.
                uint revocationChecks = revocationMode == RevocationCheckMode.None
                    ? AuthenticodeNative.WTD_REVOKE_NONE
                    : AuthenticodeNative.WTD_REVOKE_WHOLECHAIN;

                uint provFlags = revocationMode switch
                {
                    RevocationCheckMode.Online =>
                        AuthenticodeNative.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | AuthenticodeNative.WTD_DISABLE_MD2_MD4,
                    RevocationCheckMode.CachedOnly =>
                        AuthenticodeNative.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                        | AuthenticodeNative.WTD_CACHE_ONLY_URL_RETRIEVAL
                        | AuthenticodeNative.WTD_DISABLE_MD2_MD4,
                    _ =>
                        AuthenticodeNative.WTD_REVOCATION_CHECK_NONE
                        | AuthenticodeNative.WTD_CACHE_ONLY_URL_RETRIEVAL
                        | AuthenticodeNative.WTD_DISABLE_MD2_MD4,
                };

                WINTRUST_DATA trustData = new()
                {
                    cbStruct = (uint)sizeof(WINTRUST_DATA),
                    pPolicyCallbackData = nint.Zero,
                    pSIPClientData = nint.Zero,
                    dwUIChoice = AuthenticodeNative.WTD_UI_NONE,
                    fdwRevocationChecks = revocationChecks,
                    dwUnionChoice = AuthenticodeNative.WTD_CHOICE_FILE,
                    pFile = &fileInfo,
                    dwStateAction = AuthenticodeNative.WTD_STATEACTION_VERIFY,
                    hWVTStateData = nint.Zero,
                    pwszURLReference = null,
                    dwProvFlags = provFlags,
                    dwUIContext = AuthenticodeNative.WTD_UICONTEXT_EXECUTE,
                    pSignatureSettings = nint.Zero,
                };

                int status;
                SignerIdentity? identity = null;
                bool hasValidTimestamp = false;
                bool hasCodeSigningEku = false;

                try
                {
                    status = AuthenticodeNative.WinVerifyTrust(
                        AuthenticodeNative.s_invalidHandleValue,
                        ref actionId,
                        &trustData);

                    if (status == 0 && trustData.hWVTStateData != nint.Zero)
                    {
                        nint provData = AuthenticodeNative.WTHelperProvDataFromStateData(trustData.hWVTStateData);
                        if (provData != nint.Zero)
                        {
                            CRYPT_PROVIDER_SGNR* signer = AuthenticodeNative.WTHelperGetProvSignerFromChain(
                                provData,
                                idxSigner: 0,
                                fCounterSigner: 0,
                                idxCounterSigner: 0);

                            if (signer is not null && signer->dwError == 0)
                            {
                                CRYPT_PROVIDER_CERT* leafCert = AuthenticodeNative.WTHelperGetProvCertFromChain(signer, 0);
                                if (leafCert is not null && leafCert->pCert != nint.Zero)
                                {
                                    string? rootThumbprint = null;
                                    if (signer->csCertChain > 0)
                                    {
                                        CRYPT_PROVIDER_CERT* rootCert = AuthenticodeNative.WTHelperGetProvCertFromChain(
                                            signer,
                                            signer->csCertChain - 1);
                                        if (rootCert is not null
                                            && rootCert->pCert != nint.Zero
                                            && rootCert->fTrustedRoot != 0
                                            && rootCert->dwError == 0)
                                        {
                                            rootThumbprint = ExtractSha256ThumbprintFromCertContext(rootCert->pCert);
                                        }
                                    }

                                    identity = ExtractSignerIdentityFromCertContext(
                                        leafCert->pCert,
                                        rootThumbprint,
                                        out hasCodeSigningEku);
                                }

                                if (requireTimestampCounterSigner)
                                {
                                    hasValidTimestamp = HasValidTimestampCounterSigner(provData, signer);
                                }
                                else
                                {
                                    hasValidTimestamp = true;
                                }
                            }
                        }
                    }
                }
                finally
                {
                    if (trustData.hWVTStateData != nint.Zero)
                    {
                        trustData.dwStateAction = AuthenticodeNative.WTD_STATEACTION_CLOSE;
                        _ = AuthenticodeNative.WinVerifyTrust(
                            AuthenticodeNative.s_invalidHandleValue,
                            ref actionId,
                            &trustData);
                    }
                }

                return (status, identity, hasValidTimestamp, hasCodeSigningEku);
            }
        }
        finally
        {
            if (addedRef)
            {
                fileHandle.DangerousRelease();
            }
        }
    }

    private static unsafe bool HasValidTimestampCounterSigner(nint provData, CRYPT_PROVIDER_SGNR* primarySigner)
    {
        uint count = primarySigner->csCounterSigners;
        for (uint i = 0; i < count; i++)
        {
            CRYPT_PROVIDER_SGNR* counterSigner = AuthenticodeNative.WTHelperGetProvSignerFromChain(
                provData,
                idxSigner: 0,
                fCounterSigner: 1,
                idxCounterSigner: i);

            if (counterSigner is null)
            {
                continue;
            }

            bool hasTimestampFileTime = counterSigner->sftVerifyAsOf.dwLowDateTime != 0
                || counterSigner->sftVerifyAsOf.dwHighDateTime != 0;

            if (counterSigner->dwSignerType != AuthenticodeNative.SGNR_TYPE_TIMESTAMP
                || counterSigner->dwError != 0
                || !hasTimestampFileTime)
            {
                continue;
            }

            CRYPT_PROVIDER_CERT* tsaCert = AuthenticodeNative.WTHelperGetProvCertFromChain(counterSigner, 0);
            if (tsaCert is not null && tsaCert->pCert != nint.Zero && CertificateHasEku(tsaCert->pCert, TimeStampingEkuOid))
            {
                return true;
            }
        }

        return false;
    }

    private static unsafe SignerIdentity? ExtractSignerIdentityFromCertContext(
        nint certContext,
        string? rootSha256Thumbprint,
        out bool hasCodeSigningEku)
    {
        hasCodeSigningEku = false;
        string? sha256 = ExtractSha256ThumbprintFromCertContext(certContext);
        if (string.IsNullOrEmpty(sha256))
        {
            return null;
        }

        try
        {
            using var cert = new X509Certificate2(certContext);
            hasCodeSigningEku = CertificateHasEku(cert, CodeSigningEkuOid);
            string normalizedSubject = NormalizeDistinguishedName(cert.SubjectName.Name);
            string? issuerOrg = ExtractDistinguishedNameAttribute(cert.IssuerName.Name, "O");
            return new SignerIdentity(sha256, normalizedSubject, issuerOrg, rootSha256Thumbprint);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static bool CertificateHasEku(nint certContext, string expectedOid)
    {
        try
        {
            using var cert = new X509Certificate2(certContext);
            return CertificateHasEku(cert, expectedOid);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool CertificateHasEku(X509Certificate2 cert, string expectedOid)
    {
        foreach (X509Extension ext in cert.Extensions)
        {
            if (ext is X509EnhancedKeyUsageExtension ekuExt)
            {
                foreach (Oid oid in ekuExt.EnhancedKeyUsages)
                {
                    if (string.Equals(oid.Value, expectedOid, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    internal static string NormalizeDistinguishedName(string? rawDn)
    {
        if (string.IsNullOrWhiteSpace(rawDn))
        {
            return string.Empty;
        }

        List<string> parts = SplitDistinguishedNameParts(rawDn);
        parts.Sort(StringComparer.OrdinalIgnoreCase);
        return string.Join(", ", parts);
    }

    internal static string? ExtractDistinguishedNameAttribute(string? rawDn, string attributeKey)
    {
        if (string.IsNullOrWhiteSpace(rawDn))
        {
            return null;
        }

        List<string> parts = SplitDistinguishedNameParts(rawDn);
        string prefix = attributeKey + "=";
        for (int i = 0; i < parts.Count; i++)
        {
            if (parts[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                string val = parts[i][prefix.Length..].Trim().Trim('"');
                if (!string.IsNullOrWhiteSpace(val))
                {
                    return val;
                }
            }
        }

        return null;
    }

    private static List<string> SplitDistinguishedNameParts(string dn)
    {
        var result = new List<string>();
        bool inQuotes = false;
        int start = 0;

        for (int i = 0; i < dn.Length; i++)
        {
            char ch = dn[i];
            if (ch == '"')
            {
                inQuotes = !inQuotes;
            }
            else if (ch == ',' && !inQuotes)
            {
                string segment = dn[start..i].Trim();
                if (segment.Length > 0)
                {
                    result.Add(segment);
                }

                start = i + 1;
            }
        }

        if (start < dn.Length)
        {
            string tail = dn[start..].Trim();
            if (tail.Length > 0)
            {
                result.Add(tail);
            }
        }

        return result;
    }

    private static bool IsConfirmedUnsignedPeHandle(SafeFileHandle handle)
    {
        long fileLength = RandomAccess.GetLength(handle);
        if (fileLength < 64)
        {
            return false;
        }

        Span<byte> dosHeader = stackalloc byte[64];
        if (!TryReadExact(handle, 0, dosHeader))
        {
            return false;
        }

        if (dosHeader[0] != (byte)'M' || dosHeader[1] != (byte)'Z')
        {
            return false;
        }

        uint eLfaNew = BinaryPrimitives.ReadUInt32LittleEndian(dosHeader.Slice(0x3C, 4));
        if (eLfaNew < 64 || (long)eLfaNew + 24 > fileLength)
        {
            return false;
        }

        int peReadLength = (int)Math.Min(176L, fileLength - (long)eLfaNew);
        if (peReadLength < 26)
        {
            return false;
        }

        Span<byte> peHeader = stackalloc byte[176];
        Span<byte> peSlice = peHeader[..peReadLength];
        if (!TryReadExact(handle, eLfaNew, peSlice))
        {
            return false;
        }

        if (peSlice[0] != (byte)'P' || peSlice[1] != (byte)'E' || peSlice[2] != 0 || peSlice[3] != 0)
        {
            return false;
        }

        ushort sizeOfOptionalHeader = BinaryPrimitives.ReadUInt16LittleEndian(peSlice.Slice(20, 2));
        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(peSlice.Slice(24, 2));

        int numRvaOffsetInOptional;
        int certEntryOffsetInOptional;
        if (magic == 0x010B)
        {
            // PE32
            numRvaOffsetInOptional = 92;
            certEntryOffsetInOptional = 96 + (4 * 8); // DataDirectory[4] (128..136)
        }
        else if (magic == 0x020B)
        {
            // PE32+
            numRvaOffsetInOptional = 108;
            certEntryOffsetInOptional = 112 + (4 * 8); // DataDirectory[4] (144..152)
        }
        else
        {
            return false;
        }

        if (sizeOfOptionalHeader < numRvaOffsetInOptional + 4
            || 24 + numRvaOffsetInOptional + 4 > peReadLength)
        {
            return false;
        }

        uint numberOfRvaAndSizes = BinaryPrimitives.ReadUInt32LittleEndian(
            peSlice.Slice(24 + numRvaOffsetInOptional, 4));
        if (numberOfRvaAndSizes <= 4)
        {
            return true;
        }

        if (sizeOfOptionalHeader < certEntryOffsetInOptional + 8
            || 24 + certEntryOffsetInOptional + 8 > peReadLength)
        {
            return false;
        }

        uint certTableRva = BinaryPrimitives.ReadUInt32LittleEndian(peSlice.Slice(24 + certEntryOffsetInOptional, 4));
        uint certTableSize = BinaryPrimitives.ReadUInt32LittleEndian(peSlice.Slice(24 + certEntryOffsetInOptional + 4, 4));
        return certTableRva == 0 && certTableSize == 0;
    }

    private static bool TryReadExact(SafeFileHandle handle, long offset, Span<byte> buffer)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int read = RandomAccess.Read(handle, buffer[totalRead..], offset + totalRead);
            if (read <= 0)
            {
                return false;
            }

            totalRead += read;
        }

        return true;
    }

    private static unsafe string? ExtractSha256ThumbprintFromCertContext(nint certContext)
    {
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

[StructLayout(LayoutKind.Sequential)]
internal struct WINTRUST_FILETIME
{
    public uint dwLowDateTime;
    public uint dwHighDateTime;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CRYPT_PROVIDER_SGNR
{
    public uint cbStruct;
    public WINTRUST_FILETIME sftVerifyAsOf;
    public uint csCertChain;
    public nint pasCertChain;
    public uint dwSignerType;
    public nint psSigner;
    public uint dwError;
    public uint csCounterSigners;
    public nint pasCounterSigners;
    public nint pChainContext;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CRYPT_PROVIDER_CERT
{
    public uint cbStruct;
    public nint pCert;
    public int fCommercial;
    public int fTrustedRoot;
    public int fSelfSigned;
    public int fTestCert;
    public uint dwRevokedReason;
    public uint dwConfidence;
    public uint dwError;
    public nint pTrustListContext;
}

internal static partial class AuthenticodeNative
{
    internal const uint WTD_UI_NONE = 2;
    internal const uint WTD_REVOKE_NONE = 0;
    internal const uint WTD_REVOKE_WHOLECHAIN = 1;
    internal const uint WTD_CHOICE_FILE = 1;
    internal const uint WTD_STATEACTION_VERIFY = 1;
    internal const uint WTD_STATEACTION_CLOSE = 2;
    internal const uint WTD_REVOCATION_CHECK_NONE = 0x00000010u;
    internal const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080u;
    internal const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000u;
    internal const uint WTD_DISABLE_MD2_MD4 = 0x00002000u;
    internal const uint WTD_UICONTEXT_EXECUTE = 0;
    internal const uint SGNR_TYPE_TIMESTAMP = 0x00000010u;

    internal const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    internal const int CERT_E_REVOKED = unchecked((int)0x800B010C);
    internal const int CERT_E_REVOCATION_FAILURE = unchecked((int)0x800B010E);
    internal const int CRYPT_E_REVOCATION_OFFLINE = unchecked((int)0x80092013);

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

    [LibraryImport(WintrustDll, EntryPoint = "WTHelperProvDataFromStateData")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint WTHelperProvDataFromStateData(nint hStateData);

    [LibraryImport(WintrustDll, EntryPoint = "WTHelperGetProvSignerFromChain")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial CRYPT_PROVIDER_SGNR* WTHelperGetProvSignerFromChain(
        nint pProvData,
        uint idxSigner,
        int fCounterSigner,
        uint idxCounterSigner);

    [LibraryImport(WintrustDll, EntryPoint = "WTHelperGetProvCertFromChain")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static unsafe partial CRYPT_PROVIDER_CERT* WTHelperGetProvCertFromChain(
        CRYPT_PROVIDER_SGNR* pSgnr,
        uint idxCert);

    [LibraryImport(WintrustDll, EntryPoint = "CryptCATAdminAcquireContext2", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminAcquireContext2(
        out nint phCatAdmin,
        nint pgSubsystem,
        string? pwszHashAlgorithm,
        nint pStrongHashPolicy,
        uint dwFlags);

    [LibraryImport(WintrustDll, EntryPoint = "CryptCATAdminCalcHashFromFileHandle2", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CryptCATAdminCalcHashFromFileHandle2(
        nint hCatAdmin,
        nint hFile,
        ref uint pcbHash,
        byte* pbHash,
        uint dwFlags);

    [LibraryImport(WintrustDll, EntryPoint = "CryptCATAdminReleaseContext", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminReleaseContext(
        nint hCatAdmin,
        uint dwFlags);

    [LibraryImport(Crypt32Dll, EntryPoint = "CertGetCertificateContextProperty", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool CertGetCertificateContextProperty(
        nint pCertContext,
        uint dwPropId,
        void* pvData,
        ref uint pcbData);
}
