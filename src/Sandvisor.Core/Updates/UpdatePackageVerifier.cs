using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Versioning;

namespace Sandvisor.Core.Updates;

public sealed record UpdatePackageVerificationResult(
    bool IsValid,
    string? FailureCode = null,
    string? FailureReason = null,
    string? VerifiedVersion = null,
    string? ComputedSha256 = null,
    SignerIdentity? Signer = null);

public static class UpdatePackageVerifier
{
    public const string ExpectedInstallerProductName = "Sandvisor";
    public const string ExpectedInstallerOriginalFilename = "Sandvisor.Setup.dll";
    public const string ExpectedInstallerInternalName = "Sandvisor.Setup.dll";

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
                Encoding.ASCII.GetBytes(computedSha),
                Encoding.ASCII.GetBytes(normalizedExpectedSha)))
        {
            return new UpdatePackageVerificationResult(
                false,
                "Sha256Mismatch",
                "Downloaded update package SHA-256 digest did not match the release manifest.",
                ComputedSha256: computedSha);
        }

        BinarySignatureState referenceState = AuthenticodeVerifier.GetBinarySignatureState(
            referenceSignedBinaryPath,
            out SignerIdentity? referenceSigner);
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
            AuthenticodeVerifier.VerifyTrustAndExtractChainOnHandle(
                handle,
                fullStagedPath,
                revocationMode: AuthenticodeVerifier.RevocationCheckMode.CachedOnly,
                requireTimestampCounterSigner: true);

        if (trustStatus == AuthenticodeNative.CERT_E_REVOKED)
        {
            return new UpdatePackageVerificationResult(
                false,
                "CertificateRevoked",
                "Update installer signing certificate has been revoked.");
        }

        bool cachedRevocationSucceeded = trustStatus == 0;
        if (AuthenticodeVerifier.IsRevocationUnavailableError(trustStatus))
        {
            (trustStatus, packageSigner, hasValidTimestamp, hasCodeSigningEku) =
                AuthenticodeVerifier.VerifyTrustAndExtractChainOnHandle(
                    handle,
                    fullStagedPath,
                    revocationMode: AuthenticodeVerifier.RevocationCheckMode.None,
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

        if (!AuthenticodeVerifier.IsMatchingPublisher(referenceSigner, packageSigner))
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
            (int onlineStatus, _, _, _) = AuthenticodeVerifier.VerifyTrustAndExtractChainOnHandle(
                handle,
                fullStagedPath,
                revocationMode: AuthenticodeVerifier.RevocationCheckMode.Online,
                requireTimestampCounterSigner: true);

            if (onlineStatus == AuthenticodeNative.CERT_E_REVOKED)
            {
                return new UpdatePackageVerificationResult(
                    false,
                    "CertificateRevoked",
                    "Update installer signing certificate has been revoked.");
            }

            if (onlineStatus != 0 && !AuthenticodeVerifier.IsRevocationUnavailableError(onlineStatus))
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
}
